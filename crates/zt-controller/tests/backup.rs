//! Backup and restore: a controller's database and keys move to a fresh
//! database and state directory, and the restored controller has the same
//! identity, data and an intact audit chain.
//!
//! Needs `ZT_TEST_DATABASE_URL`; see `zt_controller::testing`.

use zt_controller::keys::Store;
use zt_controller::{backup, testing};

const PASS: &str = "correct horse battery staple";

async fn count(db: &sqlx::PgPool, table: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(db)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_restores_on_a_new_controller() {
    let Some(db_a) = testing::fresh_database().await else {
        return;
    };
    let a = testing::controller(db_a.clone()).await;
    let user = zt_controller::create_user(&db_a, "alice", "a long enough password", Some("owner"))
        .await
        .unwrap();
    testing::setup_key(&a.app, &["db"], true).await;
    testing::add_rule(&a.app, &["group:eng"], &["tag:db"], &["tcp:5432"]).await;
    testing::session_cookie(&a.app, user).await;
    let before = zt_controller::audit::verify(&a.app.db).await.unwrap();
    assert!(before.entries > 0 && before.broken_at.is_none());

    let file = backup::create(&a.app.db, &a.app.cfg.state_dir, &mut Store::plain(), PASS)
        .await
        .unwrap();
    // nothing readable without the passphrase
    assert!(!file.windows(5).any(|w| w == b"alice"));
    assert!(backup::inspect(&file, "wrong passphrase!").is_err());
    let mut tampered = file.clone();
    let n = tampered.len();
    tampered[n - 40] ^= 1;
    assert!(backup::inspect(&tampered, PASS).is_err());

    // restore into a new database and state directory
    let db_b = testing::fresh_database().await.unwrap();
    let pool_b = zt_controller::db::connect(&db_b).await.unwrap();
    let dir_b = testing::temp_dir("restored");
    let summary = backup::restore(&pool_b, &dir_b, &mut Store::plain(), &file, PASS)
        .await
        .unwrap();
    assert_eq!(summary.rows["users"], 1);
    for t in ["users", "setup_keys", "rules", "sessions"] {
        assert_eq!(count(&a.app.db, t).await, count(&pool_b, t).await, "{t}");
    }
    // the chain still verifies, including the restore's own entry
    let after = zt_controller::audit::verify(&pool_b).await.unwrap();
    assert_eq!(after.broken_at, None);
    assert_eq!(after.entries, before.entries + 1);
    // same identity: devices keep trusting the restored controller
    let keys = zt_controller::keys::load_or_create(&dir_b, &["localhost".into()]).unwrap();
    assert_eq!(keys.pin, a.app.keys.pin);
    assert_eq!(keys.map_key.as_bytes(), a.app.keys.map_key.as_bytes());
    // new audit entries continue the sequence
    zt_controller::audit::record(
        &pool_b,
        &zt_controller::audit::Actor::System,
        "test.after_restore",
        "x",
        serde_json::json!({}),
    )
    .await
    .unwrap();
    assert_eq!(
        zt_controller::audit::verify(&pool_b)
            .await
            .unwrap()
            .broken_at,
        None
    );

    // a standby takes only the keys (its database is a replica)
    let standby = testing::temp_dir("standby");
    backup::restore_keys(&standby, &mut Store::plain(), &file, PASS).unwrap();
    let k = zt_controller::keys::load_or_create(&standby, &["localhost".into()]).unwrap();
    assert_eq!(k.pin, a.app.keys.pin);
    assert!(
        backup::restore_keys(&standby, &mut Store::plain(), &file, PASS).is_err(),
        "never overwrites keys"
    );

    // never over existing data
    let again = backup::restore(
        &pool_b,
        &testing::temp_dir("again"),
        &mut Store::plain(),
        &file,
        PASS,
    )
    .await;
    assert!(again.unwrap_err().to_string().contains("not empty"));
    a.abort();
}

/// An older controller on a database that a newer one migrated refuses to
/// start, and says how to go back (appliance/rollback.sh).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_controller_explains_a_newer_database() {
    let Some(url) = testing::fresh_database().await else {
        return;
    };
    let db = zt_controller::db::connect(&url).await.unwrap();
    // a migration from a newer controller, unknown to this one
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (99999999, 'newer controller', true, '\\x00', 0)",
    )
    .execute(&db)
    .await
    .unwrap();
    db.close().await;
    let err = zt_controller::db::connect(&url)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("migration 99999999 from a newer controller"),
        "{err}"
    );
    assert!(err.contains("rollback.sh"), "{err}");
}

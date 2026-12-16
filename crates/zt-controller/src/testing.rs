//! Helpers for tests in this and other crates: a throwaway database and a
//! controller on loopback.
//!
//! Tests need `ZT_TEST_DATABASE_URL`, a PostgreSQL URL for a role that may
//! create databases (CI sets it). Without it they are skipped, unless
//! `ZT_REQUIRE_DB=1`, in which case they fail.

use crate::{Config, Running};
use sqlx::Connection;
use std::path::PathBuf;

/// A fresh, empty database. `None` when tests are not configured for one.
pub async fn fresh_database() -> Option<String> {
    let Ok(admin) = std::env::var("ZT_TEST_DATABASE_URL") else {
        assert!(
            std::env::var("ZT_REQUIRE_DB").is_err(),
            "ZT_REQUIRE_DB is set but ZT_TEST_DATABASE_URL is not"
        );
        eprintln!("skipped: set ZT_TEST_DATABASE_URL to run database tests");
        return None;
    };
    let name = format!("zt_test_{}", uuid::Uuid::new_v4().simple());
    let mut c = sqlx::PgConnection::connect(&admin)
        .await
        .expect("connecting to ZT_TEST_DATABASE_URL");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut c)
        .await
        .expect("creating test database");
    let (base, query) = match admin.split_once('?') {
        Some((b, q)) => (b.to_string(), format!("?{q}")),
        None => (admin.clone(), String::new()),
    };
    let base = base
        .rsplit_once('/')
        .map(|(b, _)| b.to_string())
        .unwrap_or(base);
    Some(format!("{base}/{name}{query}"))
}

/// A temporary state directory.
pub fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zt-{tag}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// A controller with everything on 127.0.0.1 and an embedded edge.
pub async fn controller(database_url: String) -> Running {
    let cfg = Config {
        database_url,
        state_dir: temp_dir("ctl"),
        device_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        edge_listen: Some("127.0.0.1:0".parse().unwrap()),
        edges: vec![],
        device_url: String::new(),
        names: vec!["localhost".into()],
        console_dir: None,
        overlay_net: "100.64.0.0/10".parse().unwrap(),
    };
    crate::start_with_edge_fixup(cfg)
        .await
        .expect("controller starts")
}

/// Creates a setup key directly in the database and returns it.
pub async fn setup_key(app: &crate::App, tags: &[&str], reusable: bool) -> String {
    use base64::Engine as _;
    let id = uuid::Uuid::new_v4();
    let secret = crate::util::random::<32>();
    sqlx::query(
        "INSERT INTO setup_keys (id, name, secret_hash, tags, reusable, expires_at, created_at) VALUES ($1, 'test', $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(crate::auth::sha256(&secret))
    .bind(tags.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    .bind(reusable)
    .bind(crate::util::now() + 3600)
    .bind(crate::util::now())
    .execute(&app.db)
    .await
    .expect("insert setup key");
    format!(
        "ztsk_{}_{}",
        id.simple(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret)
    )
}

/// Adds an allow rule directly and recomputes maps.
pub async fn add_rule(app: &crate::App, src: &[&str], dst: &[&str], ports: &[&str]) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO rules (id, name, src, dst, ports, created_at, updated_at) VALUES ($1, 'test', $2, $3, $4, 0, 0)",
    )
    .bind(id)
    .bind(v(src))
    .bind(v(dst))
    .bind(v(ports))
    .execute(&app.db)
    .await
    .expect("insert rule");
    app.hub.mark_dirty();
    id
}

/// Sets a device's state directly and recomputes maps.
pub async fn set_device_state(app: &crate::App, id: uuid::Uuid, state: &str) {
    sqlx::query("UPDATE devices SET state = $2 WHERE id = $1")
        .bind(id)
        .bind(state)
        .execute(&app.db)
        .await
        .expect("update device");
    app.hub.mark_dirty();
}

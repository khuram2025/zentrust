//! Prometheus metrics on the admin listener.

use serde_json::json;
use zt_controller::testing;

fn value(text: &str, series: &str) -> f64 {
    text.lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("{series} missing in:\n{text}"))
        .parse()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_for_a_scraper() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    zt_controller::create_user(&db, "ann", "long enough secret 9", None)
        .await
        .unwrap();
    let auditor = testing::api_token(&ctl.app, owner, "auditor").await;
    let scrape = || {
        let auditor = auditor.clone();
        let ctl = &ctl;
        async move {
            let (s, body) = testing::admin_raw(
                ctl,
                "GET",
                "/metrics",
                &[("authorization", &auditor)],
                String::new(),
            )
            .await;
            assert_eq!(s, 200);
            String::from_utf8(body).unwrap()
        }
    };

    // nobody else
    let (s, _) = testing::admin_raw(&ctl, "GET", "/metrics", &[], String::new()).await;
    assert_eq!(s, 401);
    let (s, _) = testing::admin_raw(
        &ctl,
        "GET",
        "/metrics",
        &[("authorization", "Bearer ztk_AAAA")],
        String::new(),
    )
    .await;
    assert_eq!(s, 401);

    // a device and a rule show up
    testing::add_rule(&ctl.app, &["*"], &["*"], &["*"]).await;
    sqlx::query(
        "INSERT INTO devices (id, name, os, wg_key, disco_key, identity_key, overlay_ip, state, created_at, client_version)
         VALUES ($1, 'kiosk', 'Linux 6.8', $2, $2, $3, $4, 'approved', 0, '0.0.5')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(vec![7u8; 32])
    .bind(vec![8u8; 32])
    .bind(0x6440_0020_i64)
    .execute(&ctl.app.db)
    .await
    .unwrap();
    ctl.app.hub.mark_dirty();

    // a wrong password counts as a sign-in failure
    let (s, _) = testing::admin_call(
        &ctl,
        "POST",
        "/api/login",
        None,
        Some(json!({ "username": "ann", "password": "wrong password 1234" })),
    )
    .await;
    assert_eq!(s, 401);

    let mut text = scrape().await;
    for _ in 0..50 {
        if value(&text, "zentrust_policy_recomputes_total") >= 1.0
            && value(&text, "zentrust_policy_last_recompute_timestamp_seconds") > 0.0
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        text = scrape().await;
    }
    assert!(text.contains("# TYPE zentrust_devices gauge"), "{text}");
    assert_eq!(value(&text, "zentrust_database_up"), 1.0);
    assert_eq!(value(&text, "zentrust_devices{state=\"approved\"}"), 1.0);
    assert_eq!(value(&text, "zentrust_devices{state=\"pending\"}"), 0.0);
    assert_eq!(
        value(&text, "zentrust_devices_by_platform{platform=\"linux\"}"),
        1.0
    );
    assert_eq!(
        value(
            &text,
            "zentrust_devices_by_client_version{version=\"0.0.5\"}"
        ),
        1.0
    );
    assert_eq!(value(&text, "zentrust_devices_connected"), 0.0);
    assert_eq!(value(&text, "zentrust_users{state=\"enabled\"}"), 2.0);
    assert_eq!(value(&text, "zentrust_rules"), 1.0);
    assert_eq!(value(&text, "zentrust_api_tokens_active"), 1.0);
    assert_eq!(value(&text, "zentrust_api_tokens_expiring_soon"), 1.0);
    assert!(value(&text, "zentrust_sign_in_failures_total") >= 1.0);
    assert!(value(&text, "zentrust_database_size_bytes") > 0.0);
    assert!(value(&text, "zentrust_policy_recomputes_total") >= 1.0);
    // no names of people or devices in labels
    assert!(
        !text.contains("\"kiosk\"") && !text.contains("\"ann\""),
        "{text}"
    );
    ctl.abort();
}

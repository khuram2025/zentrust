//! The security snapshot is compiled once per change, however many console
//! viewers read it, and every kind of change invalidates it.

use serde_json::{Value, json};
use zt_controller::testing;

const DEVICES: usize = 100;

async fn insert_devices(app: &zt_controller::App, n: usize) -> Vec<uuid::Uuid> {
    let mut ids = Vec::new();
    for i in 0..n {
        let id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO devices (id, name, wg_key, disco_key, identity_key, overlay_ip, tags, state, created_at, advertised_routes)
             VALUES ($1, $2, $3, $3, $4, $5, $6, 'approved', 0, $7)",
        )
        .bind(id)
        .bind(format!("dev-{i:03}"))
        .bind(vec![i as u8 + 1; 32])
        .bind(vec![i as u8 + 120; 32])
        .bind(0x6440_0100_i64 + i as i64)
        .bind(vec!["fleet".to_string()])
        .bind(vec!["198.51.100.0/24".to_string()])
        .execute(&app.db)
        .await
        .unwrap();
        ids.push(id);
    }
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn security_snapshot_is_compiled_once_per_change() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let ids = insert_devices(&ctl.app, DEVICES).await;
    testing::add_rule(&ctl.app, &["tag:fleet"], &["tag:fleet"], &["any"]).await;
    let hub = &ctl.app.hub;
    let get = |path: &'static str| {
        let cookie = cookie.clone();
        let ctl = &ctl;
        async move {
            let (s, body) = testing::admin_call(ctl, "GET", path, Some(&cookie), None).await;
            assert_eq!(s, 200, "{body}");
            body
        }
    };
    let check = |body: &Value| {
        let devices = body["devices"].as_array().unwrap();
        assert_eq!(devices.len(), DEVICES);
        for d in devices {
            assert_eq!(
                d["peers"].as_object().unwrap().len(),
                DEVICES - 1,
                "{}",
                d["name"]
            );
            assert!(d.get("observation").is_some(), "the response shape is kept");
            assert!(d.get("health").is_some() && d.get("selectors").is_some());
        }
    };

    // many viewers at once share one computation
    // Without a change the snapshot is still recompiled every ten seconds,
    // for health evidence that ages out; a slow debug build may cross that.
    // The controller counts in whole seconds, so ten can be just over nine.
    let ttl_builds = |since: std::time::Instant| (since.elapsed().as_secs() + 1) / 10;
    let t0 = std::time::Instant::now();
    let generation = hub.generation();
    let before = hub.security_builds();
    let reads = futures_util::future::join_all((0..40).map(|_| get("/api/security"))).await;
    for r in &reads {
        check(r);
    }
    for _ in 0..20 {
        check(&get("/api/security").await);
    }
    // the path read models use the same compiled snapshot
    let mesh = get("/api/paths").await;
    assert_eq!(
        mesh["pairs"].as_array().unwrap().len(),
        DEVICES * (DEVICES - 1) / 2
    );
    assert_eq!(
        mesh["summary"]["offline"],
        json!(DEVICES * (DEVICES - 1) / 2)
    );
    assert_eq!(hub.generation(), generation, "nothing changed");
    let built = hub.security_builds() - before;
    assert!(
        built >= 1 && built <= 1 + ttl_builds(t0),
        "61 viewers, one compilation (plus expiry): {built}"
    );

    // each kind of change invalidates it exactly once
    let mut builds = hub.security_builds();
    let mut generation = hub.generation();
    let mut changed = async |what: &str| {
        assert_ne!(
            hub.generation(),
            generation,
            "{what} invalidates the snapshot"
        );
        generation = hub.generation();
        let t = std::time::Instant::now();
        get("/api/security").await;
        get("/api/security").await;
        let now = hub.security_builds();
        assert!(
            now > builds && now <= builds + 1 + ttl_builds(t),
            "{what} invalidates the snapshot once: {builds} then {now}"
        );
        builds = now;
    };
    let call = |m: &'static str, p: String, b: Value| {
        let cookie = cookie.clone();
        let ctl = &ctl;
        async move {
            let (s, body) = testing::admin_call(ctl, m, &p, Some(&cookie), Some(b)).await;
            assert!((200..300).contains(&s), "{m} {p}: {s} {body}");
            body
        }
    };

    // policy
    call(
        "POST",
        "/api/rules".into(),
        json!({"name":"ssh","src":["tag:fleet"],"dst":["tag:fleet"],"ports":["tcp:22"]}),
    )
    .await;
    changed("a new rule").await;
    // membership
    let net = call("POST", "/api/networks".into(), json!({"name":"lab"})).await;
    let net = net["id"].as_str().unwrap().to_string();
    call(
        "PUT",
        format!("/api/networks/{net}/members/{}", ids[0]),
        json!({}),
    )
    .await;
    changed("an approved membership").await;
    // device state
    call(
        "POST",
        format!("/api/devices/{}/quarantine", ids[1]),
        json!({"reason":"test"}),
    )
    .await;
    changed("a quarantine").await;
    call("POST", format!("/api/devices/{}/revoke", ids[2]), json!({})).await;
    changed("a revocation").await;
    // health results from an outside system
    call(
        "POST",
        "/api/device-signals".into(),
        json!({"source":"edr","devices":[{"device":ids[3].to_string(),"attributes":{"edr_healthy":false}}]}),
    )
    .await;
    changed("a health signal").await;
    // route approval
    call(
        "PUT",
        format!("/api/devices/{}/routes", ids[4]),
        json!({"approved":["198.51.100.0/24"]}),
    )
    .await;
    changed("a route approval").await;
    // a device comes online and goes offline
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let conn = hub.register(ids[5], tx, vec![]).await;
    changed("a device online").await;
    hub.unregister(ids[5], conn).await;
    // the last compilation is no older than this
    let t = std::time::Instant::now();
    changed("a device offline").await;
    // nothing changed: nothing compiled
    for _ in 0..5 {
        get("/api/security").await;
        get("/api/paths").await;
    }
    assert!(hub.security_builds() <= builds + ttl_builds(t));
    ctl.abort();
}

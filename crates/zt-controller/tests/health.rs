//! Health profiles, per-network health status, consequences, grace
//! periods and the timeline, over the admin API and the database. Needs
//! `ZT_TEST_DATABASE_URL` (see `testing`).

use serde_json::{Value, json};
use uuid::Uuid;
use zt_controller::testing;

async fn add_device(
    pool: &sqlx::PgPool,
    n: u8,
    name: &str,
    posture: Value,
    networks: &[&str],
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, name, os, wg_key, disco_key, identity_key, overlay_ip, tags, state,
           created_at, client_version, posture, posture_at)
         VALUES ($1, $2, 'Windows 11 (windows x86_64)', $3, $3, $4, $5, $6, 'approved', 0, '0.0.40', $7, $8)",
    )
    .bind(id)
    .bind(name)
    .bind(vec![n; 32])
    .bind(vec![n + 100; 32])
    .bind(0x6440_0010_i64 + i64::from(n))
    .bind(vec![name.to_string()])
    .bind(posture)
    .bind(zt_controller::util::now())
    .execute(pool)
    .await
    .unwrap();
    for net in networks {
        sqlx::query(
            "INSERT INTO mesh_members (network_id, device_id, approved, requested_at) VALUES ($1, $2, true, 0)",
        )
        .bind(net)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    }
    id
}

fn results(disk: bool, patch: bool) -> Value {
    json!([
        { "name": "disk", "ok": disk, "detail": "" },
        { "name": "patch", "ok": patch, "detail": if patch { "" } else { "updates pending" } },
    ])
}

fn network<'a>(health: &'a Value, id: &str) -> &'a Value {
    health["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["network_id"] == id)
        .unwrap_or_else(|| panic!("{id} in {health}"))
}

fn check<'a>(net: &'a Value, name: &str) -> &'a Value {
    net["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
}

fn peer_names(access: &Value) -> Vec<String> {
    let mut v: Vec<String> = access["peers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_string())
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_profiles_networks_and_timeline() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let auditor = zt_controller::create_user(&db, "auditor", "correct horse 123", Some("auditor"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let auditor = testing::session_cookie(&ctl.app, auditor).await;
    let call = |m: &'static str, p: String, b: Option<Value>| {
        let cookie = cookie.clone();
        let ctl = &ctl;
        async move { testing::admin_call(ctl, m, &p, Some(&cookie), b).await }
    };

    for c in [
        json!({ "name": "disk", "spec": { "kind": "firewall" } }),
        json!({ "name": "patch", "spec": { "kind": "firewall" } }),
    ] {
        let (s, e) = call("POST", "/api/posture-checks".into(), Some(c)).await;
        assert_eq!(s, 201, "{e}");
    }
    let mut nets = Vec::new();
    for name in ["Red", "Blue"] {
        let (s, n) = call(
            "POST",
            "/api/networks".into(),
            Some(json!({ "name": name })),
        )
        .await;
        assert_eq!(s, 200, "{n}");
        nets.push(n["id"].as_str().unwrap().to_string());
    }
    let (red, blue) = (nets[0].clone(), nets[1].clone());
    let scoped = json!({ "name": "red-only", "network_id": red, "spec": { "kind": "firewall" } });
    assert_eq!(
        call("POST", "/api/posture-checks".into(), Some(scoped))
            .await
            .0,
        201
    );

    let laptop = add_device(&pool, 1, "laptop", results(true, false), &[&red, &blue]).await;
    add_device(&pool, 2, "red-srv", results(true, true), &[&red]).await;
    add_device(&pool, 3, "blue-srv", results(true, true), &[&blue]).await;
    add_device(&pool, 4, "wiki", results(true, true), &[]).await;
    for net in [&red, &blue] {
        let sel = format!("network:{net}");
        testing::add_rule(&ctl.app, &[&sel], &[&sel], &["tcp:22"]).await;
    }
    testing::add_rule(&ctl.app, &["tag:laptop"], &["tag:wiki"], &["tcp:443"]).await;

    // profiles are validated
    for bad in [
        json!({ "name": "x", "checks": [] }),
        json!({ "name": "", "checks": [{ "check": "disk", "severity": "critical" }] }),
        json!({ "name": "x", "checks": [{ "check": "nope", "severity": "critical" }] }),
        json!({ "name": "x", "checks": [{ "check": "red-only", "severity": "critical" }] }),
        json!({ "name": "x", "checks": [{ "check": "disk", "severity": "critical" }, { "check": "disk", "severity": "warning" }] }),
        json!({ "name": "x", "checks": [{ "check": "disk", "severity": "fatal" }] }),
        json!({ "name": "x", "checks": [{ "check": "disk", "severity": "critical", "grace_minutes": 43201 }] }),
        json!({ "name": "x", "checks": [{ "check": "disk", "severity": "critical" }], "extra": 1 }),
    ] {
        let s = call("POST", "/api/health-profiles".into(), Some(bad.clone()))
            .await
            .0;
        assert!(s == 400 || s == 422, "{bad}: {s}");
    }
    let corporate = json!({ "name": "Corporate laptop", "description": "Managed Windows laptops",
        "checks": [{ "check": "patch", "severity": "warning" }, { "check": "disk", "severity": "critical" }] });
    let (s, p) = call(
        "POST",
        "/api/health-profiles".into(),
        Some(corporate.clone()),
    )
    .await;
    assert_eq!(s, 201, "{p}");
    let corporate_id = p["id"].as_str().unwrap().to_string();
    assert_eq!(
        call("POST", "/api/health-profiles".into(), Some(corporate))
            .await
            .0,
        409,
        "names are unique"
    );
    let (s, p) = call(
        "POST",
        "/api/health-profiles".into(),
        Some(json!({ "name": "Lab", "checks": [{ "check": "disk", "severity": "critical" }] })),
    )
    .await;
    assert_eq!(s, 201, "{p}");
    let lab_id = p["id"].as_str().unwrap().to_string();
    // auditors read, but cannot change
    let (s, list) =
        testing::admin_call(&ctl, "GET", "/api/health-profiles", Some(&auditor), None).await;
    assert_eq!(s, 200);
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["name"], "Corporate laptop");
    assert_eq!(list[0]["checks"][0]["check"], "disk", "checks are sorted");
    assert_eq!(
        testing::admin_call(
            &ctl,
            "PUT",
            &format!("/api/networks/{red}/health"),
            Some(&auditor),
            Some(json!({ "profile_id": corporate_id }))
        )
        .await
        .0,
        403
    );

    // network requirements
    let red_health = format!("/api/networks/{red}/health");
    assert_eq!(
        call("GET", red_health.clone(), None).await,
        (200, Value::Null)
    );
    for bad in [
        json!({ "profile_id": Uuid::new_v4() }),
        json!({ "profile_id": corporate_id, "on_unhealthy": "warn", "on_at_risk": "quarantine" }),
        json!({ "profile_id": corporate_id, "on_unhealthy": "explode" }),
    ] {
        let s = call("PUT", red_health.clone(), Some(bad.clone())).await.0;
        assert!(s == 400 || s == 422, "{bad}: {s}");
    }
    assert_eq!(
        call(
            "PUT",
            "/api/networks/00000000000000ff/health".into(),
            Some(json!({ "profile_id": corporate_id }))
        )
        .await
        .0,
        404
    );
    let (s, e) = call(
        "PUT",
        red_health.clone(),
        Some(json!({ "profile_id": corporate_id })),
    )
    .await;
    assert_eq!(s, 204, "{e}");
    let (_, b) = call("GET", red_health.clone(), None).await;
    assert_eq!(
        b["on_unhealthy"], "block_network",
        "new requirements block the network"
    );
    assert_eq!(b["on_at_risk"], "warn");
    assert_eq!(b["profile"], "Corporate laptop");
    let (s, _) = call(
        "PUT",
        format!("/api/networks/{blue}/health"),
        Some(json!({ "profile_id": lab_id })),
    )
    .await;
    assert_eq!(s, 204);

    // at risk in red, healthy in blue, with the reason
    let (s, h) = call("GET", format!("/api/devices/{laptop}/health"), None).await;
    assert_eq!(s, 200, "{h}");
    let r = network(&h, &red);
    assert_eq!(r["status"], "at_risk", "{h}");
    assert_eq!(r["consequence"], "warn");
    assert_eq!(r["profile"], "Corporate laptop");
    let patch = check(r, "patch");
    assert_eq!(patch["severity"], "warning");
    assert_eq!(patch["outcome"], "fail");
    assert_eq!(patch["detail"], "updates pending");
    assert_eq!(patch["counts"], true);
    assert_eq!(check(r, "disk")["outcome"], "pass");
    assert_eq!(network(&h, &blue)["status"], "healthy");
    assert_eq!(h["worst"], "at_risk");
    assert_eq!(
        call(
            "GET",
            format!("/api/devices/{}/health", Uuid::new_v4()),
            None
        )
        .await
        .0,
        404
    );
    async fn access(ctl: &zt_controller::Running, cookie: String, laptop: Uuid) -> Value {
        let path = format!("/api/devices/{laptop}/access");
        testing::admin_call(ctl, "GET", &path, Some(&cookie), None)
            .await
            .1
    }
    assert_eq!(
        peer_names(&access(&ctl, cookie.clone(), laptop).await),
        ["blue-srv", "red-srv", "wiki"]
    );

    // block the network for at-risk members: only red's grants go
    let (s, _) = call(
        "PUT",
        red_health.clone(),
        Some(json!({ "profile_id": corporate_id, "on_at_risk": "block_network" })),
    )
    .await;
    assert_eq!(s, 204);
    assert_eq!(
        peer_names(&access(&ctl, cookie.clone(), laptop).await),
        ["blue-srv", "wiki"]
    );
    let (_, h) = call("GET", format!("/api/devices/{laptop}/health"), None).await;
    assert_eq!(network(&h, &red)["consequence"], "block_network");
    assert!(h["quarantine"].is_null());

    // timeline and audit on transitions
    zt_controller::hub::recompute(&ctl.app).await.unwrap();
    zt_controller::hub::recompute(&ctl.app).await.unwrap();
    let (s, t) = call(
        "GET",
        format!("/api/devices/{laptop}/health/timeline"),
        None,
    )
    .await;
    assert_eq!(s, 200);
    let t = t.as_array().unwrap().clone();
    assert_eq!(
        t.len(),
        2,
        "one entry per network, not per recompute: {t:?}"
    );
    let red_entry = t.iter().find(|e| e["network_id"] == red).unwrap();
    assert_eq!(red_entry["to"], "at_risk");
    assert!(red_entry["from"].is_null());
    assert_eq!(red_entry["checks"][0]["name"], "patch");
    sqlx::query("UPDATE devices SET posture = $2, posture_at = $3 WHERE id = $1")
        .bind(laptop)
        .bind(results(true, true))
        .bind(zt_controller::util::now())
        .execute(&pool)
        .await
        .unwrap();
    zt_controller::hub::recompute(&ctl.app).await.unwrap();
    let (_, t) = call(
        "GET",
        format!("/api/devices/{laptop}/health/timeline?network={red}"),
        None,
    )
    .await;
    assert_eq!(t[0]["from"], "at_risk", "{t}");
    assert_eq!(t[0]["to"], "healthy");
    assert_eq!(t.as_array().unwrap().len(), 2);
    assert_eq!(
        peer_names(&access(&ctl, cookie.clone(), laptop).await),
        ["blue-srv", "red-srv", "wiki"]
    );
    let (_, log) = call("GET", "/api/audit?category=health&limit=100".into(), None).await;
    let actions: Vec<&str> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for a in [
        "health.profile_create",
        "health.network_set",
        "health.changed",
    ] {
        assert!(actions.contains(&a), "{a} in {actions:?}");
    }
    assert_eq!(
        actions.iter().filter(|a| **a == "health.changed").count(),
        5,
        "first status of the laptop in both networks and of each server, then the laptop's recovery: {actions:?}"
    );

    // what is in use cannot be deleted
    assert_eq!(
        call(
            "DELETE",
            format!("/api/health-profiles/{corporate_id}"),
            None
        )
        .await
        .0,
        409
    );
    assert_eq!(
        call("DELETE", "/api/posture-checks/patch".into(), None)
            .await
            .0,
        409
    );
    // the profile can change; dropping the requirement frees it
    let (s, _) = call(
        "PUT",
        format!("/api/health-profiles/{corporate_id}"),
        Some(json!({ "name": "Corporate laptop", "checks": [{ "check": "disk", "severity": "critical", "grace_minutes": 30 }] })),
    )
    .await;
    assert_eq!(s, 204);
    let (_, p) = call("GET", format!("/api/health-profiles/{corporate_id}"), None).await;
    assert_eq!(
        p["checks"],
        json!([{ "check": "disk", "severity": "critical", "grace_minutes": 30 }])
    );
    assert_eq!(p["networks"], json!([red]));
    assert_eq!(call("DELETE", red_health.clone(), None).await.0, 204);
    assert_eq!(call("GET", red_health.clone(), None).await.1, Value::Null);
    assert_eq!(
        call(
            "DELETE",
            format!("/api/health-profiles/{corporate_id}"),
            None
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call("DELETE", "/api/posture-checks/patch".into(), None)
            .await
            .0,
        204
    );

    // with two-person approval, requirements wait for a second administrator
    zt_controller::create_user(&db, "second", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let mut st = call("GET", "/api/settings".into(), None).await.1;
    st["two_person_approval"] = json!(true);
    assert_eq!(call("PUT", "/api/settings".into(), Some(st)).await.0, 204);
    let (s, pending) = call(
        "PUT",
        format!("/api/networks/{blue}/health"),
        Some(json!({ "profile_id": lab_id, "on_unhealthy": "warn" })),
    )
    .await;
    assert_eq!(s, 202, "{pending}");
    let (_, b) = call("GET", format!("/api/networks/{blue}/health"), None).await;
    assert_eq!(
        b["on_unhealthy"], "block_network",
        "unchanged until approved"
    );
    let (_, changes) = call("GET", "/api/changes".into(), None).await;
    assert_eq!(
        changes[0]["change"]["op"], "network_health_put",
        "{changes}"
    );
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grace_periods_are_kept_across_recomputes() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let call = |m: &'static str, p: String, b: Option<Value>| {
        let cookie = cookie.clone();
        let ctl = &ctl;
        async move { testing::admin_call(ctl, m, &p, Some(&cookie), b).await }
    };
    for name in ["disk", "patch"] {
        let c = json!({ "name": name, "spec": { "kind": "firewall" } });
        assert_eq!(
            call("POST", "/api/posture-checks".into(), Some(c)).await.0,
            201
        );
    }
    let (_, n) = call(
        "POST",
        "/api/networks".into(),
        Some(json!({ "name": "Red" })),
    )
    .await;
    let red = n["id"].as_str().unwrap().to_string();
    let (_, p) = call(
        "POST",
        "/api/health-profiles".into(),
        Some(json!({ "name": "Strict", "checks": [
            { "check": "disk", "severity": "critical", "grace_minutes": 10 },
            { "check": "patch", "severity": "warning" },
        ] })),
    )
    .await;
    let (s, _) = call(
        "PUT",
        format!("/api/networks/{red}/health"),
        Some(json!({ "profile_id": p["id"], "on_unhealthy": "quarantine" })),
    )
    .await;
    assert_eq!(s, 204);
    let laptop = add_device(&pool, 1, "laptop", results(false, true), &[&red]).await;
    zt_controller::hub::recompute(&ctl.app).await.unwrap();
    let since: i64 = sqlx::query_scalar(
        "SELECT since FROM health_failures WHERE device_id = $1 AND check_name = 'disk'",
    )
    .bind(laptop)
    .fetch_one(&pool)
    .await
    .unwrap();

    // within grace: still healthy, with the marker
    let (_, h) = call("GET", format!("/api/devices/{laptop}/health"), None).await;
    let r = network(&h, &red);
    assert_eq!(r["status"], "healthy", "{h}");
    assert_eq!(r["consequence"], "warn");
    let disk = check(r, "disk");
    assert_eq!(disk["in_grace"], true);
    assert_eq!(disk["failing_since"], since);
    assert_eq!(disk["grace_until"], since + 600);
    assert_eq!(r["next_change"], since + 600);
    assert!(h["quarantine"].is_null());

    // a recompute keeps the start, so grace does not restart
    zt_controller::hub::recompute(&ctl.app).await.unwrap();
    let again: i64 = sqlx::query_scalar(
        "SELECT since FROM health_failures WHERE device_id = $1 AND check_name = 'disk'",
    )
    .bind(laptop)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(again, since);

    // past the boundary: unhealthy, quarantined everywhere as this network says
    sqlx::query("UPDATE health_failures SET since = since - 600 WHERE device_id = $1")
        .bind(laptop)
        .execute(&pool)
        .await
        .unwrap();
    let (_, h) = call("GET", format!("/api/devices/{laptop}/health"), None).await;
    let r = network(&h, &red);
    assert_eq!(r["status"], "unhealthy", "{h}");
    assert_eq!(r["consequence"], "quarantine");
    assert_eq!(check(r, "disk")["in_grace"], false);
    assert_eq!(check(r, "disk")["counts"], true);
    assert!(
        h["quarantine"]
            .as_str()
            .unwrap()
            .starts_with("unhealthy in network Red"),
        "{h}"
    );

    // a pass clears the failure
    sqlx::query("UPDATE devices SET posture = $2 WHERE id = $1")
        .bind(laptop)
        .bind(results(true, true))
        .execute(&pool)
        .await
        .unwrap();
    zt_controller::hub::recompute(&ctl.app).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM health_failures")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    ctl.abort();
}

/// A database from before health profiles, with a required check scoped to
/// a network, still quarantines failing members across the whole mesh
/// after migration 0018 and an upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn required_checks_keep_quarantining_everywhere_after_migration() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    {
        let pool = sqlx::PgPool::connect(&db).await.unwrap();
        zt_controller::db::MIGRATOR.run_to(17, &pool).await.unwrap();
        sqlx::query(
            "INSERT INTO mesh_networks (id, name, created_at) VALUES ('00000000000000aa', 'Red', 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO posture_checks (name, platforms, spec, required, created_at, network_id)
             VALUES ('edr', '{}', '{\"kind\":\"firewall\"}', true, 0, '00000000000000aa')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let failing = json!([{ "name": "edr", "ok": false, "detail": "off" }]);
        add_device(&pool, 1, "laptop", failing.clone(), &["00000000000000aa"]).await;
        add_device(&pool, 2, "server", failing, &[]).await;
        sqlx::query(
            "INSERT INTO rules (id, name, src, dst, ports, created_at, updated_at)
             VALUES ($1, 'all', '{*}', '{*}', '{any}', 0, 0)",
        )
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }
    // the upgraded controller applies 0018 on start
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(version >= 18);
    let bindings: i64 = sqlx::query_scalar("SELECT count(*) FROM network_health")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(bindings, 0, "no network gets new consequences by itself");
    let required: bool =
        sqlx::query_scalar("SELECT required FROM posture_checks WHERE name = 'edr'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(required);

    let judge = |pool: sqlx::PgPool| async move {
        let snap = zt_controller::db::snapshot(&pool).await.unwrap();
        let inputs = zt_controller::policy::build(
            &snap,
            300,
            &Default::default(),
            zt_controller::util::now(),
        );
        let laptop = snap
            .devices
            .values()
            .find(|d| d.name == "laptop")
            .unwrap()
            .id;
        let server = snap
            .devices
            .values()
            .find(|d| d.name == "server")
            .unwrap()
            .id;
        (
            inputs.quarantine.get(&laptop).cloned(),
            inputs.quarantine.get(&server).cloned(),
            inputs.health.is_empty(),
        )
    };
    let (laptop, server, no_health) = judge(pool.clone()).await;
    assert_eq!(laptop.as_deref(), Some("fails required posture: edr"));
    assert_eq!(server, None, "the check is scoped to red's members");
    assert!(no_health);

    // a new, milder requirement on the same network never relaxes it
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let fw = json!({ "name": "fw", "spec": { "kind": "firewall" } });
    let (s, _) =
        testing::admin_call(&ctl, "POST", "/api/posture-checks", Some(&cookie), Some(fw)).await;
    assert_eq!(s, 201);
    let (s, p) = testing::admin_call(
        &ctl,
        "POST",
        "/api/health-profiles",
        Some(&cookie),
        Some(json!({ "name": "Mild", "checks": [{ "check": "fw", "severity": "warning" }] })),
    )
    .await;
    assert_eq!(s, 201, "{p}");
    let (s, _) = testing::admin_call(
        &ctl,
        "PUT",
        "/api/networks/00000000000000aa/health",
        Some(&cookie),
        Some(json!({ "profile_id": p["id"], "on_unhealthy": "warn" })),
    )
    .await;
    assert_eq!(s, 204);
    let (laptop, _, no_health) = judge(pool.clone()).await;
    assert_eq!(laptop.as_deref(), Some("fails required posture: edr"));
    assert!(!no_health);
    ctl.abort();
}

/// What the device list and the security view say about the laptop's `disk`
/// check: the checks that limit it, whether the check is enforced and its result.
async fn disk_check(ctl: &zt_controller::Running, cookie: &str, laptop: Uuid) -> (Value, Value) {
    let find = |list: &Value| {
        let mut all = list.as_array().unwrap().iter();
        let id = json!(laptop.to_string());
        all.find(|d| d["id"] == id).unwrap().clone()
    };
    let (s, devices) = testing::admin_call(ctl, "GET", "/api/devices", Some(cookie), None).await;
    assert_eq!(s, 200, "{devices}");
    let (s, security) = testing::admin_call(ctl, "GET", "/api/security", Some(cookie), None).await;
    assert_eq!(s, 200, "{security}");
    let node = find(&security["devices"]);
    let mut checks = node["health"].as_array().unwrap().iter();
    let disk = checks.find(|c| c["name"] == "disk").unwrap().clone();
    assert_eq!(disk["ok"], false, "the check fails throughout: {disk}");
    (
        find(&devices)["limited_by"].clone(),
        disk["enforced"].clone(),
    )
}

/// Seen on 0.0.54: a failing check that nothing asks for was shown as a
/// problem to solve. It is only one when failing it takes access away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_that_only_reports_limits_nobody() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let call = |m: &'static str, p: String, b: Value| {
        let (cookie, ctl) = (cookie.clone(), &ctl);
        async move {
            let (s, e) = testing::admin_call(ctl, m, &p, Some(&cookie), Some(b)).await;
            assert!(s < 300, "{m} {p}: {s} {e}");
            e
        }
    };
    for name in ["disk", "patch"] {
        let check = json!({ "name": name, "spec": { "kind": "firewall" } });
        call("POST", "/api/posture-checks".into(), check).await;
    }
    let net = call("POST", "/api/networks".into(), json!({ "name": "Red" })).await;
    let net = net["id"].as_str().unwrap().to_string();
    let laptop = add_device(&ctl.app.db, 1, "laptop", results(false, true), &[&net]).await;
    ctl.app.hub.mark_dirty();
    let reports_only = (json!([]), json!(false));
    let limits = (json!(["disk"]), json!(true));
    assert_eq!(disk_check(&ctl, &cookie, laptop).await, reports_only);

    // a network that only warns still takes nothing away
    let profile =
        json!({ "name": "Laptops", "checks": [{ "check": "disk", "severity": "critical" }] });
    let profile = call("POST", "/api/health-profiles".into(), profile).await["id"].clone();
    let health = format!("/api/networks/{net}/health");
    let bind = |on_unhealthy: &str| json!({ "profile_id": profile, "on_unhealthy": on_unhealthy });
    call("PUT", health.clone(), bind("warn")).await;
    assert_eq!(disk_check(&ctl, &cookie, laptop).await, reports_only);
    call("PUT", health.clone(), bind("block_network")).await;
    assert_eq!(disk_check(&ctl, &cookie, laptop).await, limits);

    // the profile gives the failure an hour: nothing is limited until then
    let path = format!("/api/health-profiles/{}", profile.as_str().unwrap());
    let graced = |minutes: u32| {
        json!({ "name": "Laptops", "checks": [{ "check": "disk", "severity": "critical",
            "grace_minutes": minutes }] })
    };
    call("PUT", path.clone(), graced(60)).await;
    let (limited_by, enforced) = disk_check(&ctl, &cookie, laptop).await;
    assert_eq!((limited_by, enforced), (json!([]), json!(true)));
    let started = zt_controller::util::now() - 3601;
    sqlx::query(
        "INSERT INTO health_failures (device_id, check_name, since) VALUES ($1, 'disk', $2)
         ON CONFLICT (device_id, check_name) DO UPDATE SET since = $2",
    )
    .bind(laptop)
    .bind(started)
    .execute(&ctl.app.db)
    .await
    .unwrap();
    assert_eq!(disk_check(&ctl, &cookie, laptop).await, limits);
    call("PUT", path, graced(0)).await;
    call("PUT", health, bind("warn")).await;
    assert_eq!(disk_check(&ctl, &cookie, laptop).await, reports_only);
}

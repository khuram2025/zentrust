//! Read models and settings the console uses: member statuses with a
//! network's health requirement, one network's path policy, partial route
//! settings, and the quarantine step of an explanation. Needs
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
    routes: &[&str],
) -> Uuid {
    let id = Uuid::new_v4();
    let routes: Vec<String> = routes.iter().map(|r| r.to_string()).collect();
    sqlx::query(
        "INSERT INTO devices (id, name, os, wg_key, disco_key, identity_key, overlay_ip, tags, state,
           created_at, client_version, posture, posture_at, advertised_routes, approved_routes)
         VALUES ($1, $2, 'Windows 11 (windows x86_64)', $3, $3, $4, $5, $6, 'approved', 0, '0.0.40', $7, $8, $9, $9)",
    )
    .bind(id)
    .bind(name)
    .bind(vec![n; 32])
    .bind(vec![n + 100; 32])
    .bind(0x6440_0010_i64 + i64::from(n))
    .bind(vec![name.to_string()])
    .bind(posture)
    .bind(zt_controller::util::now())
    .bind(routes)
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
        { "name": "disk", "ok": disk, "detail": if disk { "" } else { "disk not encrypted" } },
        { "name": "patch", "ok": patch, "detail": "" },
    ])
}

struct Admin<'a> {
    ctl: &'a zt_controller::Running,
    cookie: String,
}

impl Admin<'_> {
    async fn call(&self, m: &str, p: &str, b: Option<Value>) -> (u16, Value) {
        testing::admin_call(self.ctl, m, p, Some(&self.cookie), b).await
    }

    async fn ok(&self, m: &str, p: &str, b: Option<Value>) -> Value {
        let (s, v) = self.call(m, p, b).await;
        assert!((200..300).contains(&s), "{m} {p}: {s} {v}");
        v
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_statuses_path_policy_route_settings_and_quarantine_steps() {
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
    let a = Admin {
        ctl: &ctl,
        cookie: testing::session_cookie(&ctl.app, owner).await,
    };
    let au = Admin {
        ctl: &ctl,
        cookie: testing::session_cookie(&ctl.app, auditor).await,
    };
    for c in ["disk", "patch"] {
        a.ok(
            "POST",
            "/api/posture-checks",
            Some(json!({ "name": c, "spec": { "kind": "firewall" } })),
        )
        .await;
    }
    let mut nets = Vec::new();
    for name in ["Red", "Blue"] {
        let n = a
            .ok("POST", "/api/networks", Some(json!({ "name": name })))
            .await;
        let id = n["id"].as_str().unwrap().to_string();
        // the explanations below are about rules alone, without the
        // network default that new networks start with
        a.ok(
            "PUT",
            &format!("/api/networks/{id}/firewall/default"),
            Some(json!({ "members_can_reach": false })),
        )
        .await;
        nets.push(id);
    }
    let (red, blue) = (nets[0].clone(), nets[1].clone());
    let laptop = add_device(&pool, 1, "laptop", results(true, false), &[&red], &[]).await;
    let server = add_device(&pool, 2, "server", results(false, true), &[&red], &[]).await;
    let quiet = add_device(&pool, 3, "quiet", Value::Null, &[&red], &[]).await;
    sqlx::query("UPDATE devices SET posture_at = NULL WHERE id = $1")
        .bind(quiet)
        .execute(&pool)
        .await
        .unwrap();
    let gw = add_device(
        &pool,
        4,
        "gw",
        results(true, true),
        &[&blue],
        &["198.51.100.0/24"],
    )
    .await;

    // ---- member statuses with the requirement ----
    let red_health = format!("/api/networks/{red}/health");
    assert_eq!(a.ok("GET", &red_health, None).await, Value::Null);
    let p = a
        .ok(
            "POST",
            "/api/health-profiles",
            Some(json!({ "name": "Corporate", "checks": [
                { "check": "disk", "severity": "critical", "grace_minutes": 10 },
                { "check": "patch", "severity": "warning" },
            ] })),
        )
        .await;
    a.ok(
        "PUT",
        &red_health,
        Some(json!({ "profile_id": p["id"], "on_at_risk": "remediation" })),
    )
    .await;
    // the recompute records when failures started
    zt_controller::hub::recompute(&ctl.app).await.unwrap();
    let h = au.ok("GET", &red_health, None).await;
    // the existing fields are kept
    assert_eq!(h["profile_id"], p["id"]);
    assert_eq!(h["profile"], "Corporate");
    assert_eq!(h["on_unhealthy"], "block_network");
    assert_eq!(h["on_at_risk"], "remediation");
    assert!(h["at"].as_i64().is_some());
    let members = h["members"].as_array().unwrap();
    let names: Vec<&str> = members
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["laptop", "quiet", "server"],
        "approved members by name"
    );
    let m = |id: Uuid| members.iter().find(|m| m["device"] == json!(id)).unwrap();
    // at risk: patch fails, which counts now
    let l = m(laptop);
    assert_eq!(l["status"], "at_risk", "{h}");
    assert_eq!(l["consequence"], "remediation");
    assert_eq!(l["state"], "approved");
    assert_eq!(l["failing"].as_array().unwrap().len(), 1);
    assert_eq!(l["failing"][0]["name"], "patch");
    assert_eq!(l["failing"][0]["outcome"], "fail");
    assert!(l["next_change"].is_null());
    // disk fails within its grace period: healthy until it ends
    let s = m(server);
    assert_eq!(s["status"], "healthy", "{h}");
    assert_eq!(s["consequence"], "warn");
    assert_eq!(s["failing"][0]["name"], "disk");
    assert_eq!(s["failing"][0]["in_grace"], true);
    assert_eq!(s["failing"][0]["detail"], "disk not encrypted");
    assert!(s["next_change"].as_i64().is_some());
    assert_eq!(s["next_change"], s["failing"][0]["grace_until"]);
    // no report: unknown, both checks listed
    let q = m(quiet);
    assert_eq!(q["status"], "unknown", "{h}");
    assert_eq!(q["consequence"], "block_network");
    assert_eq!(q["failing"].as_array().unwrap().len(), 2);
    assert!(
        q["failing"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["outcome"] == "unknown")
    );
    // the same as the device's own health page says
    let d = a
        .ok("GET", &format!("/api/devices/{laptop}/health"), None)
        .await;
    assert_eq!(d["networks"][0]["status"], l["status"]);
    assert_eq!(d["networks"][0]["consequence"], l["consequence"]);
    // unknown networks and missing sessions
    assert_eq!(
        a.call("GET", "/api/networks/00000000000000ff/health", None)
            .await
            .0,
        404
    );
    assert_eq!(
        testing::admin_call(&ctl, "GET", &red_health, None, None)
            .await
            .0,
        401
    );

    // ---- one network's path policy ----
    let path = format!("/api/networks/{red}/path-policy");
    assert_eq!(
        au.ok("GET", &path, None).await,
        json!({ "network": red, "policy": "automatic" })
    );
    a.ok("PUT", &path, Some(json!({ "policy": "relay_only" })))
        .await;
    assert_eq!(
        au.ok("GET", &path, None).await,
        json!({ "network": red, "policy": "relay_only" })
    );
    // what the mesh view says for the same network
    let mesh = a.ok("GET", "/api/paths", None).await;
    let listed = mesh["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == red.as_str())
        .unwrap();
    assert_eq!(listed["policy"], "relay_only");
    assert_eq!(
        au.ok("GET", &format!("/api/networks/{blue}/path-policy"), None)
            .await["policy"],
        "automatic"
    );
    assert_eq!(
        a.call("GET", "/api/networks/00000000000000ff/path-policy", None)
            .await
            .0,
        404
    );

    // ---- route settings: a field left out keeps its value ----
    let settings = "/api/routes/settings";
    let route = || async {
        let all = a.ok("GET", "/api/routes", None).await;
        all["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == format!("{gw}:198.51.100.0/24"))
            .unwrap()
            .clone()
    };
    let shape = |r: &Value| {
        (
            r["priority"].as_i64().unwrap(),
            r["priority_set"].as_bool().unwrap(),
            r["network"].as_str().map(str::to_string),
            r["scope"].as_str().unwrap().to_string(),
        )
    };
    let body = |extra: Value| {
        let mut b = json!({ "gateway": gw, "prefix": "198.51.100.0/24" });
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };
    assert_eq!(shape(&route().await), (100, false, None, "global".into()));
    // the console's call: both fields, always
    a.ok(
        "PUT",
        settings,
        Some(body(json!({ "priority": 20, "network": blue }))),
    )
    .await;
    assert_eq!(
        shape(&route().await),
        (20, true, Some(blue.clone()), "network".into())
    );
    // priority alone keeps the network
    a.ok("PUT", settings, Some(body(json!({ "priority": 30 }))))
        .await;
    assert_eq!(
        shape(&route().await),
        (30, true, Some(blue.clone()), "network".into())
    );
    // network alone keeps the priority
    a.ok("PUT", settings, Some(body(json!({ "network": red }))))
        .await;
    assert_eq!(
        shape(&route().await),
        (30, true, Some(red.clone()), "network".into())
    );
    // null clears: the network back to global, the priority to the default
    a.ok("PUT", settings, Some(body(json!({ "network": null }))))
        .await;
    assert_eq!(shape(&route().await), (30, true, None, "global".into()));
    a.ok("PUT", settings, Some(body(json!({ "priority": null }))))
        .await;
    assert_eq!(shape(&route().await), (100, false, None, "global".into()));
    // the first save of a route sets only what is given
    let fresh = add_device(
        &pool,
        5,
        "gw2",
        results(true, true),
        &[],
        &["203.0.113.0/24"],
    )
    .await;
    a.ok(
        "PUT",
        settings,
        Some(json!({ "gateway": fresh, "prefix": "203.0.113.0/24", "priority": 5 })),
    )
    .await;
    let all = a.ok("GET", "/api/routes", None).await;
    let r = all["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["gateway"] == json!(fresh))
        .unwrap();
    assert_eq!(shape(r), (5, true, None, "global".into()));
    // nothing given, bad values
    for bad in [
        body(json!({})),
        body(json!({ "priority": 1001 })),
        body(json!({ "network": "00000000000000ff" })),
        body(json!({ "priority": "high" })),
    ] {
        let s = a.call("PUT", settings, Some(bad.clone())).await.0;
        assert!(s == 400 || s == 422, "{bad}: {s}");
    }
    assert_eq!(shape(&route().await), (100, false, None, "global".into()));

    // ---- the quarantine step of an explanation ----
    testing::add_rule(&ctl.app, &["tag:laptop"], &["tag:server"], &["tcp:22"]).await;
    a.ok(
        "POST",
        &format!("/api/devices/{laptop}/quarantine"),
        Some(json!({ "reason": "lost on a train" })),
    )
    .await;
    let explain = |port: u16| {
        a.ok(
            "POST",
            "/api/firewall/explain",
            Some(json!({ "src": laptop, "dst": server, "proto": "tcp", "port": port })),
        )
    };
    // a rule would allow it: the decision is the quarantine
    let e = explain(22).await;
    assert_eq!(e["allowed"], false, "{e}");
    assert_eq!(e["decision"]["kind"], "quarantine", "{e}");
    assert_eq!(e["steps"][0]["effect"], "quarantined");
    assert_eq!(e["steps"][0]["rule"], json!(Uuid::nil()));
    assert_eq!(e["steps"][0]["side"], "source");
    assert!(
        e["steps"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("lost on a train"),
        "{e}"
    );
    assert_eq!(e["steps"][1]["effect"], "not_applied");
    // no rule would: default deny, and the steps still say why
    let e = explain(5432).await;
    assert_eq!(e["decision"]["kind"], "default_deny", "{e}");
    assert_eq!(e["decided_by"], "default_deny");
    let steps = e["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "{e}");
    assert_eq!(steps[0]["effect"], "quarantined");
    assert_eq!(steps[0]["unmet"]["condition"], "quarantined");
    assert!(
        steps[0]["reason"]
            .as_str()
            .unwrap()
            .contains("lost on a train")
    );
    // released: no such step
    a.ok(
        "POST",
        &format!("/api/devices/{laptop}/release"),
        Some(json!({})),
    )
    .await;
    let e = explain(5432).await;
    assert_eq!(e["steps"], json!([]), "{e}");
    ctl.abort();
}

/// What the menu and the list of networks count, and setup keys that put
/// their devices in a network.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_counts_pending_counts_and_setup_keys_of_a_network() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let mut people = Vec::new();
    for role in ["owner", "auditor", "helpdesk"] {
        let id = zt_controller::create_user(&db, role, "correct horse 123", Some(role))
            .await
            .unwrap();
        people.push(Admin {
            ctl: &ctl,
            cookie: testing::session_cookie(&ctl.app, id).await,
        });
    }
    let (a, au, desk) = (&people[0], &people[1], &people[2]);
    let mut nets = Vec::new();
    for name in ["Red", "Blue"] {
        let n = a
            .ok("POST", "/api/networks", Some(json!({ "name": name })))
            .await;
        nets.push(n["id"].as_str().unwrap().to_string());
    }
    let (red, blue) = (nets[0].as_str(), nets[1].as_str());

    let up = add_device(&pool, 1, "up", Value::Null, &[red], &[]).await;
    let held = add_device(&pool, 2, "held", Value::Null, &[red], &[]).await;
    let gone = add_device(&pool, 3, "gone", Value::Null, &[red], &[]).await;
    let asks = add_device(&pool, 4, "asks", Value::Null, &[], &[]).await;
    testing::set_device_state(&ctl.app, gone, "revoked").await;
    a.ok(
        "POST",
        &format!("/api/devices/{held}/quarantine"),
        Some(json!({ "reason": "lost" })),
    )
    .await;
    sqlx::query("INSERT INTO mesh_members (network_id, device_id, approved, requested_at) VALUES ($1, $2, false, 0)")
        .bind(red)
        .bind(asks)
        .execute(&pool)
        .await
        .unwrap();
    let (tx, _keep) = tokio::sync::mpsc::channel(64);
    let _conn = ctl.app.hub.register(up, tx, vec![]).await;

    // a revoked member counts nowhere, one asking to join counts as waiting
    let list = au.ok("GET", "/api/networks", None).await;
    let of = |id: &str| {
        let n = list.as_array().unwrap().iter().find(|n| n["id"] == id);
        let n = n.unwrap();
        json!([n["members"], n["online"], n["waiting"], n["attention"]])
    };
    assert_eq!(of(red), json!([2, 1, 1, 1]), "{list}");
    assert_eq!(of(blue), json!([0, 0, 0, 0]));

    // the menu's counts; changes only once two-person approval asks for them
    let counts = json!({ "devices": 0, "members": 1, "requests": 0, "routes": 0, "changes": null });
    assert_eq!(au.ok("GET", "/api/pending", None).await, counts);
    let (s, _) = testing::admin_call(&ctl, "GET", "/api/pending", None, None).await;
    assert_eq!(s, 401);

    // a key for a network approves members, so it takes both rights
    let key = |net: &str| json!({ "name": "kiosks", "expires_in_hours": 1, "network_id": net });
    for (who, net, want) in [
        (a, blue, 200),
        (a, "0000000000000000", 400),
        (au, blue, 403),
        (desk, blue, 403),
    ] {
        assert_eq!(
            who.call("POST", "/api/setup-keys", Some(key(net))).await.0,
            want
        );
    }
    let keys = au.ok("GET", "/api/setup-keys", None).await;
    assert_eq!(keys[0]["network_id"], blue);
    // deleting the network ends its keys instead of leaving them general
    a.ok("DELETE", &format!("/api/networks/{blue}"), None).await;
    let keys = au.ok("GET", "/api/setup-keys", None).await;
    assert_eq!(
        (&keys[0]["network_id"], &keys[0]["revoked"]),
        (&Value::Null, &json!(true))
    );
    ctl.abort();
}

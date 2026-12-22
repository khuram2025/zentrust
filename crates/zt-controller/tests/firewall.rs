//! Firewall rules per network, deny rules, health conditions, network
//! defaults, explanations, hit counters, the flow log and the upgrade from
//! schema 18 and 20. Needs `ZT_TEST_DATABASE_URL` (see `testing`).

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use uuid::Uuid;
use zt_controller::firewall::{self, Settings};
use zt_controller::testing;
use zt_wire::control::FlowRecord;

fn ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::from(0x6440_0010_u32 + u32::from(n))
}

async fn add_device(
    pool: &sqlx::PgPool,
    id: Uuid,
    n: u8,
    name: &str,
    posture: Value,
    networks: &[&str],
) -> Uuid {
    sqlx::query(
        "INSERT INTO devices (id, name, os, wg_key, disco_key, identity_key, overlay_ip, tags, state,
           created_at, client_version, posture, posture_at)
         VALUES ($1, $2, 'Windows 11 (windows x86_64)', $3, $3, $4, $5, $6, 'approved', 0, '0.0.40', $7, $8)",
    )
    .bind(id)
    .bind(name)
    .bind(vec![n; 32])
    .bind(vec![n + 100; 32])
    .bind(i64::from(u32::from(ip(n))))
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

    async fn explain(&self, src: Uuid, dst: Uuid, proto: &str, port: Option<u16>) -> Value {
        let (s, e) = self
            .call(
                "POST",
                "/api/firewall/explain",
                Some(json!({ "src": src, "dst": dst, "proto": proto, "port": port })),
            )
            .await;
        assert_eq!(s, 200, "{e}");
        e
    }

    async fn create(&self, path: &str, rule: Value) -> Uuid {
        let (s, r) = self.call("POST", path, Some(rule)).await;
        assert_eq!(s, 200, "{r}");
        r["id"].as_str().unwrap().parse().unwrap()
    }
}

fn decision(e: &Value) -> (bool, String, Option<String>) {
    (
        e["allowed"].as_bool().unwrap(),
        e["decision"]["kind"].as_str().unwrap().to_string(),
        e["decision"]["rule"].as_str().map(str::to_string),
    )
}

fn ids(rules: &Value) -> BTreeSet<String> {
    rules
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_sets_deny_health_defaults_and_explain() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let second =
        zt_controller::create_user(&db, "second", "correct horse 123", Some("policy_admin"))
            .await
            .unwrap();
    let auditor = zt_controller::create_user(&db, "auditor", "correct horse 123", Some("auditor"))
        .await
        .unwrap();
    let a = Admin {
        ctl: &ctl,
        cookie: testing::session_cookie(&ctl.app, owner).await,
    };
    let b = Admin {
        ctl: &ctl,
        cookie: testing::session_cookie(&ctl.app, second).await,
    };
    let au = Admin {
        ctl: &ctl,
        cookie: testing::session_cookie(&ctl.app, auditor).await,
    };
    for c in ["disk", "patch"] {
        let (s, e) = a
            .call(
                "POST",
                "/api/posture-checks",
                Some(json!({ "name": c, "spec": { "kind": "firewall" } })),
            )
            .await;
        assert_eq!(s, 201, "{e}");
    }
    let mut nets = Vec::new();
    for name in ["Red", "Blue"] {
        let (s, n) = a
            .call("POST", "/api/networks", Some(json!({ "name": name })))
            .await;
        assert_eq!(s, 200, "{n}");
        nets.push(n["id"].as_str().unwrap().to_string());
    }
    let (red, blue) = (nets[0].clone(), nets[1].clone());
    let laptop = add_device(
        &pool,
        Uuid::new_v4(),
        1,
        "laptop",
        results(true, false),
        &[&red],
    )
    .await;
    let red_db = add_device(&pool, Uuid::new_v4(), 2, "db", results(true, true), &[&red]).await;
    let blue_db = add_device(
        &pool,
        Uuid::new_v4(),
        3,
        "db",
        results(true, true),
        &[&blue],
    )
    .await;
    let wiki = add_device(&pool, Uuid::new_v4(), 4, "wiki", results(true, true), &[]).await;
    let blue_laptop = add_device(
        &pool,
        Uuid::new_v4(),
        5,
        "laptop",
        results(true, true),
        &[&blue],
    )
    .await;

    // a network made through the API starts with members able to reach each
    // other, with no rule, and only its members
    for net in [&red, &blue] {
        let (s, r) = a
            .call("GET", &format!("/api/networks/{net}/firewall"), None)
            .await;
        assert_eq!(s, 200, "{r}");
        assert_eq!(r["members_can_reach"], true, "{r}");
        assert_eq!(r["default_rule"]["enabled"], true, "{r}");
    }
    let created: Value = sqlx::query_scalar(
        "SELECT detail::jsonb FROM audit_log WHERE action = 'network.create' AND target = $1",
    )
    .bind(&red)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(created["members_can_reach"], true, "{created}");
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert_eq!(
        decision(&e),
        (
            true,
            "allow".into(),
            Some(firewall::default_id(&red).to_string())
        ),
        "{e}"
    );
    assert_eq!(e["decided_by"], "network_default");
    assert!(decision(&a.explain(blue_laptop, blue_db, "tcp", Some(22)).await).0);
    assert!(!decision(&a.explain(laptop, blue_db, "tcp", Some(22)).await).0);
    assert!(!decision(&a.explain(laptop, wiki, "tcp", Some(22)).await).0);
    // turning it off closes that; the rest of this test starts from off
    for net in [&red, &blue] {
        let (s, e) = a
            .call(
                "PUT",
                &format!("/api/networks/{net}/firewall/default"),
                Some(json!({ "members_can_reach": false })),
            )
            .await;
        assert_eq!(s, 204, "{e}");
    }
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert_eq!(decision(&e), (false, "default_deny".into(), None), "{e}");
    assert!(!decision(&a.explain(blue_laptop, blue_db, "tcp", Some(22)).await).0);

    // the global section and a network's rule set
    let web = a
        .create(
            "/api/firewall/global/rules",
            json!({ "name": "web", "src": ["tag:laptop"], "dst": ["tag:wiki"], "ports": ["tcp:443"] }),
        )
        .await;
    let red_rules = format!("/api/networks/{red}/firewall/rules");
    let red_sql = a
        .create(
            &red_rules,
            json!({ "name": "sql", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:5432"], "log": true }),
        )
        .await;
    let (_, g) = a.call("GET", "/api/firewall/global", None).await;
    assert_eq!(ids(&g["rules"]), BTreeSet::from([web.to_string()]));
    let (s, r) = a
        .call("GET", &format!("/api/networks/{red}/firewall"), None)
        .await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(ids(&r["rules"]), BTreeSet::from([red_sql.to_string()]));
    assert_eq!(r["rules"][0]["network"], red.as_str());
    assert_eq!(r["rules"][0]["log"], true);
    assert_eq!(r["members_can_reach"], false);
    assert_eq!(r["default_rule"]["enabled"], false);
    // the global rules that also apply between its members: not one that
    // reaches none of them, and not a disabled one
    assert_eq!(r["inherited"], json!([]), "{r}");
    let mut test = json!({ "name": "ICMP test", "src": ["*"], "dst": ["*"], "ports": ["any"] });
    let wide = a.create("/api/firewall/global/rules", test.clone()).await;
    let own = format!("/api/networks/{red}/firewall");
    let (_, r) = a.call("GET", &own, None).await;
    assert_eq!(r["inherited"], json!([wide]), "{r}");
    test["enabled"] = json!(false);
    let (s, e) = a
        .call("PUT", &format!("/api/rules/{wide}"), Some(test))
        .await;
    assert!(s < 300, "{e}");
    let (_, r) = a.call("GET", &own, None).await;
    assert_eq!(r["inherited"], json!([]), "{r}");
    let (s, e) = a.call("DELETE", &format!("/api/rules/{wide}"), None).await;
    assert!(s < 300, "{e}");
    let default_id = r["default_rule"]["id"].as_str().unwrap().to_string();
    assert_eq!(default_id, firewall::default_id(&red).to_string());
    // the classic list shows every rule with its section
    let (_, all) = a.call("GET", "/api/rules", None).await;
    assert_eq!(all.as_array().unwrap().len(), 2);

    // validation
    for (path, bad) in [
        (
            red_rules.clone(),
            json!({ "name": "x", "src": [format!("network:{blue}")], "dst": ["tag:db"], "ports": ["tcp:1"] }),
        ),
        (
            "/api/firewall/global/rules".to_string(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"], "min_health": "healthy" }),
        ),
        (
            red_rules.clone(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"], "min_health": "great" }),
        ),
        (
            red_rules.clone(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"], "action": "deny", "min_health": "healthy" }),
        ),
        (
            red_rules.clone(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"], "action": "deny", "requestable": true }),
        ),
        (
            red_rules.clone(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"], "action": "block" }),
        ),
        (
            red_rules.clone(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"], "network": blue }),
        ),
    ] {
        let (s, e) = a.call("POST", &path, Some(bad.clone())).await;
        assert_eq!(s, 400, "{bad}: {e}");
    }
    let (s, _) = a
        .call(
            "POST",
            "/api/networks/00000000000000ff/firewall/rules",
            Some(json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"] })),
        )
        .await;
    assert_eq!(s, 404);

    // a network rule does not leak to devices outside its network
    let e = a.explain(laptop, red_db, "tcp", Some(5432)).await;
    assert_eq!(
        decision(&e),
        (true, "allow".into(), Some(red_sql.to_string())),
        "{e}"
    );
    let e = a.explain(laptop, blue_db, "tcp", Some(5432)).await;
    // the red rule names it, but the destination is not in red
    assert_eq!(
        decision(&e),
        (false, "condition".into(), Some(red_sql.to_string())),
        "{e}"
    );
    assert_eq!(e["steps"][0]["unmet"]["condition"], "not_member");
    assert_eq!(e["steps"][0]["side"], "destination");
    let e = a.explain(laptop, wiki, "tcp", Some(5432)).await;
    assert_eq!(decision(&e), (false, "default_deny".into(), None), "{e}");
    let e = a.explain(blue_laptop, blue_db, "tcp", Some(5432)).await;
    assert!(!decision(&e).0, "{e}");
    let e = a.explain(laptop, wiki, "tcp", Some(443)).await;
    assert_eq!(decision(&e), (true, "allow".into(), Some(web.to_string())));

    // deny beats allow, from any section, and only on its ports
    let deny = a
        .create(
            "/api/firewall/global/rules",
            json!({ "name": "no sql", "action": "deny", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:5432"] }),
        )
        .await;
    let e = a.explain(laptop, red_db, "tcp", Some(5432)).await;
    assert_eq!(
        decision(&e),
        (false, "deny".into(), Some(deny.to_string())),
        "{e}"
    );
    let steps: Vec<&str> = e["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["effect"].as_str().unwrap())
        .collect();
    assert_eq!(steps.len(), 2, "both rules are listed: {e}");
    assert!(steps.contains(&"allows") && steps.contains(&"denies"));
    let e = a.explain(laptop, wiki, "tcp", Some(443)).await;
    assert!(decision(&e).0, "other ports stay open");
    assert_eq!(
        a.call("DELETE", &format!("/api/rules/{deny}"), None)
            .await
            .0,
        204
    );
    assert!(decision(&a.explain(laptop, red_db, "tcp", Some(5432)).await).0);

    // a console that predates sections keeps the rule in its network
    let (s, e) = a
        .call(
            "PUT",
            &format!("/api/rules/{red_sql}"),
            Some(json!({ "name": "sql", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:5432", "tcp:5433"] })),
        )
        .await;
    assert_eq!(s, 204, "{e}");
    let (_, r) = a
        .call("GET", &format!("/api/networks/{red}/firewall"), None)
        .await;
    assert_eq!(r["rules"][0]["ports"], json!(["tcp:5432", "tcp:5433"]));
    assert_eq!(r["rules"][0]["network"], red.as_str());
    assert_eq!(r["rules"][0]["log"], true);
    assert!(!decision(&a.explain(laptop, blue_db, "tcp", Some(5433)).await).0);

    // the network default: off, then on for members only, then off again
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert_eq!(decision(&e), (false, "default_deny".into(), None));
    let default_path = format!("/api/networks/{red}/firewall/default");
    assert_eq!(
        a.call(
            "PUT",
            &default_path,
            Some(json!({ "members_can_reach": true }))
        )
        .await
        .0,
        204
    );
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert_eq!(
        decision(&e),
        (true, "allow".into(), Some(default_id.clone())),
        "{e}"
    );
    assert_eq!(e["decided_by"], "network_default");
    assert!(!decision(&a.explain(laptop, wiki, "tcp", Some(22)).await).0);
    assert!(!decision(&a.explain(laptop, blue_db, "tcp", Some(22)).await).0);
    assert!(!decision(&a.explain(blue_laptop, blue_db, "tcp", Some(22)).await).0);
    let (_, r) = a
        .call("GET", &format!("/api/networks/{red}/firewall"), None)
        .await;
    assert_eq!(r["default_rule"]["enabled"], true);
    assert_eq!(r["default_rule"]["src"], json!([format!("network:{red}")]));
    // a deny still beats the default
    let deny22 = a
        .create(
            &red_rules,
            json!({ "name": "no ssh", "action": "deny", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:22"] }),
        )
        .await;
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert_eq!(
        decision(&e),
        (false, "deny".into(), Some(deny22.to_string()))
    );
    assert!(decision(&a.explain(laptop, red_db, "udp", Some(53)).await).0);
    assert_eq!(
        a.call("DELETE", &format!("/api/rules/{deny22}"), None)
            .await
            .0,
        204
    );
    // so does an isolation rule
    let split = a
        .create(
            &red_rules,
            json!({ "name": "split", "action": "isolate", "src": ["tag:laptop"], "dst": ["tag:db"] }),
        )
        .await;
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert_eq!(
        decision(&e),
        (false, "isolate".into(), Some(split.to_string())),
        "{e}"
    );
    assert_eq!(
        a.call("DELETE", &format!("/api/rules/{split}"), None)
            .await
            .0,
        204
    );
    // and a quarantine
    let quarantine = format!("/api/devices/{laptop}/quarantine");
    assert_eq!(
        a.call("POST", &quarantine, Some(json!({ "reason": "test" })))
            .await
            .0,
        204
    );
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert!(!decision(&e).0, "{e}");
    assert_eq!(e["steps"][0]["effect"], "quarantined", "{e}");
    assert_eq!(
        a.call("POST", &format!("/api/devices/{laptop}/release"), None)
            .await
            .0,
        204
    );
    // and a health requirement that blocks the network for at-risk members
    let (s, gate) = a
        .call(
            "POST",
            "/api/health-profiles",
            Some(json!({ "name": "Patched", "checks": [{ "check": "patch", "severity": "warning" }] })),
        )
        .await;
    assert_eq!(s, 201, "{gate}");
    let red_health = format!("/api/networks/{red}/health");
    let (s, e) = a
        .call(
            "PUT",
            &red_health,
            Some(json!({ "profile_id": gate["id"], "on_at_risk": "block_network" })),
        )
        .await;
    assert_eq!(s, 204, "{e}");
    let e = a.explain(laptop, red_db, "tcp", Some(22)).await;
    assert!(!decision(&e).0, "the at-risk laptop is blocked in red: {e}");
    assert!(
        !decision(&a.explain(red_db, laptop, "tcp", Some(22)).await).0,
        "nor can red members reach it there"
    );
    assert_eq!(a.call("DELETE", &red_health, None).await.0, 204);
    assert!(decision(&a.explain(laptop, red_db, "tcp", Some(22)).await).0);
    assert_eq!(
        a.call(
            "DELETE",
            &format!("/api/health-profiles/{}", gate["id"].as_str().unwrap()),
            None
        )
        .await
        .0,
        204
    );
    assert_eq!(
        a.call(
            "PUT",
            &default_path,
            Some(json!({ "members_can_reach": false }))
        )
        .await
        .0,
        204
    );
    assert!(!decision(&a.explain(laptop, red_db, "tcp", Some(22)).await).0);

    // health conditions: at risk fails "healthy", unknown fails everything
    let (s, p) = a
        .call(
            "POST",
            "/api/health-profiles",
            Some(json!({ "name": "Corporate", "checks": [
                { "check": "patch", "severity": "warning" }, { "check": "disk", "severity": "critical" }] })),
        )
        .await;
    assert_eq!(s, 201, "{p}");
    let (s, e) = a
        .call(
            "PUT",
            &format!("/api/networks/{red}/health"),
            Some(json!({ "profile_id": p["id"] })),
        )
        .await;
    assert_eq!(s, 204, "{e}");
    let healthy_only = a
        .create(
            &red_rules,
            json!({ "name": "admin", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:8443"], "min_health": "healthy" }),
        )
        .await;
    let e = a.explain(laptop, red_db, "tcp", Some(8443)).await;
    assert_eq!(
        decision(&e),
        (false, "condition".into(), Some(healthy_only.to_string())),
        "{e}"
    );
    let step = &e["steps"][0];
    assert_eq!(step["unmet"]["condition"], "health", "{e}");
    assert_eq!(step["unmet"]["required"], "healthy");
    assert_eq!(step["unmet"]["actual"], "at_risk");
    assert!(
        step["reason"].as_str().unwrap().contains("at_risk")
            || step["reason"].as_str().unwrap().contains("at risk"),
        "{e}"
    );
    let at_risk_ok = a
        .create(
            &red_rules,
            json!({ "name": "admin read", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:8080"], "min_health": "at_risk" }),
        )
        .await;
    assert_eq!(
        decision(&a.explain(laptop, red_db, "tcp", Some(8080)).await),
        (true, "allow".into(), Some(at_risk_ok.to_string()))
    );
    sqlx::query("UPDATE devices SET posture = $2, posture_at = $3 WHERE id = $1")
        .bind(laptop)
        .bind(results(true, true))
        .bind(zt_controller::util::now())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        decision(&a.explain(laptop, red_db, "tcp", Some(8443)).await),
        (true, "allow".into(), Some(healthy_only.to_string()))
    );
    // blue has no health profile: nobody has a status there
    let blue_rules = format!("/api/networks/{blue}/firewall/rules");
    let unknown = a
        .create(
            &blue_rules,
            json!({ "name": "needs status", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:8443"], "min_health": "at_risk" }),
        )
        .await;
    let e = a.explain(blue_laptop, blue_db, "tcp", Some(8443)).await;
    assert_eq!(
        decision(&e),
        (false, "condition".into(), Some(unknown.to_string())),
        "{e}"
    );
    assert_eq!(e["steps"][0]["unmet"]["actual"], Value::Null);

    // roles: auditors read and explain, but change nothing
    assert_eq!(au.call("GET", "/api/firewall/global", None).await.0, 200);
    assert_eq!(
        au.call("GET", &format!("/api/networks/{red}/firewall"), None)
            .await
            .0,
        200
    );
    assert_eq!(au.call("GET", "/api/firewall/hits", None).await.0, 200);
    assert_eq!(au.call("GET", "/api/firewall/flows", None).await.0, 200);
    assert_eq!(au.call("GET", "/api/firewall/settings", None).await.0, 200);
    let _ = au.explain(laptop, red_db, "tcp", Some(22)).await;
    for (m, p, body) in [
        (
            "POST",
            "/api/firewall/global/rules".to_string(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"] }),
        ),
        (
            "POST",
            red_rules.clone(),
            json!({ "name": "x", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:1"] }),
        ),
        (
            "PUT",
            default_path.clone(),
            json!({ "members_can_reach": true }),
        ),
        (
            "PUT",
            "/api/firewall/settings".to_string(),
            json!(Settings::default()),
        ),
    ] {
        assert_eq!(au.call(m, &p, Some(body)).await.0, 403, "{m} {p}");
    }

    // two-person approval covers rule sets and defaults
    let create = |name: &'static str| {
        let a = &a;
        async move {
            let (s, n) = a
                .call("POST", "/api/networks", Some(json!({ "name": name })))
                .await;
            assert_eq!(s, 200, "{n}");
            n
        }
    };
    let green = create("Green").await;
    assert_eq!(green["members_can_reach"], true, "approval off: on");
    let green = green["id"].as_str().unwrap().to_string();
    let mut st = zt_controller::db::settings(&pool).await.unwrap();
    st.two_person_approval = true;
    zt_controller::db::save_settings(&pool, &st).await.unwrap();
    // with approval on a new network starts off, and the list says so
    let amber = create("Amber").await;
    assert_eq!(amber["members_can_reach"], false, "approval on: off");
    let amber = amber["id"].as_str().unwrap().to_string();
    let (_, r) = a
        .call("GET", &format!("/api/networks/{amber}/firewall"), None)
        .await;
    assert_eq!(r["members_can_reach"], false);
    let (_, list) = a.call("GET", "/api/networks", None).await;
    let listed = |id: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id)
            .unwrap()["members_can_reach"]
            .clone()
    };
    assert_eq!(listed(&amber), false);
    // a network created before approval was turned on keeps its setting
    assert_eq!(listed(&green), true, "no silent change");
    let created: Value = sqlx::query_scalar(
        "SELECT detail::jsonb FROM audit_log WHERE action = 'network.create' AND target = $1",
    )
    .bind(&amber)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(created["members_can_reach"], false, "{created}");
    // turning it on is a pending change
    let (s, p) = a
        .call(
            "PUT",
            &format!("/api/networks/{amber}/firewall/default"),
            Some(json!({ "members_can_reach": true })),
        )
        .await;
    assert_eq!(s, 202, "{p}");
    let (_, r) = a
        .call("GET", &format!("/api/networks/{amber}/firewall"), None)
        .await;
    assert_eq!(r["members_can_reach"], false, "unchanged until approved");
    let (s, e) = a
        .call(
            "POST",
            &format!("/api/changes/{}/cancel", p["pending"].as_str().unwrap()),
            Some(json!({})),
        )
        .await;
    assert!((200..300).contains(&s), "{e}");
    let (s, p) = a
        .call(
            "PUT",
            &default_path,
            Some(json!({ "members_can_reach": true })),
        )
        .await;
    assert_eq!(s, 202, "{p}");
    let (s, q) = a
        .call(
            "POST",
            &red_rules,
            Some(json!({ "name": "pending", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:9"] })),
        )
        .await;
    assert_eq!(s, 202, "{q}");
    assert!(
        !decision(&a.explain(laptop, red_db, "tcp", Some(22)).await).0,
        "not yet"
    );
    let pending = p["pending"].as_str().unwrap();
    assert_eq!(
        a.call(
            "POST",
            &format!("/api/changes/{pending}/approve"),
            Some(json!({}))
        )
        .await
        .0,
        403,
        "nobody approves their own change"
    );
    let (s, e) = b
        .call(
            "POST",
            &format!("/api/changes/{pending}/approve"),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, 200, "{e}");
    assert!(decision(&a.explain(laptop, red_db, "tcp", Some(22)).await).0);
    let (s, e) = b
        .call(
            "POST",
            &format!("/api/changes/{}/approve", q["pending"].as_str().unwrap()),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, 200, "{e}");
    let (_, r) = a
        .call("GET", &format!("/api/networks/{red}/firewall"), None)
        .await;
    assert!(
        r["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "pending")
    );

    // every change is audited
    let (_, log) = a.call("GET", "/api/audit?limit=500", None).await;
    let entries = log.as_array().unwrap();
    let has = |action: &str, target: &str| {
        entries
            .iter()
            .any(|e| e["action"] == action && (target.is_empty() || e["target"] == target))
    };
    assert!(has("rule.create", &red_sql.to_string()));
    assert!(has("rule.update", &red_sql.to_string()));
    assert!(has("rule.delete", &deny.to_string()));
    assert!(has("firewall.network_default", &red));
    assert!(has("change.request", "") && has("change.approve", ""));
    let created = entries
        .iter()
        .find(|e| e["action"] == "rule.create" && e["target"] == red_sql.to_string())
        .unwrap();
    assert_eq!(created["detail"]["network"], red.as_str(), "{created}");
    ctl.abort();
}

/// Conditions on both sides, in network and global rules; who meets them
/// before saving; and what each health state may reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_conditions_previews_and_tiers() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let a = Admin {
        ctl: &ctl,
        cookie: testing::session_cookie(&ctl.app, owner).await,
    };
    for c in ["disk", "patch"] {
        let (s, e) = a
            .call(
                "POST",
                "/api/posture-checks",
                Some(json!({ "name": c, "spec": { "kind": "firewall" } })),
            )
            .await;
        assert_eq!(s, 201, "{e}");
    }
    let (_, n) = a
        .call("POST", "/api/networks", Some(json!({ "name": "Office" })))
        .await;
    let net = n["id"].as_str().unwrap().to_string();
    let (s, e) = a
        .call(
            "PUT",
            &format!("/api/networks/{net}/firewall/default"),
            Some(json!({ "members_can_reach": false })),
        )
        .await;
    assert_eq!(s, 204, "{e}");
    let mut ids = Vec::new();
    for (i, (tag, disk, patch)) in [
        ("laptop", true, true),
        ("laptop", true, false),
        ("laptop", false, true),
        ("server", true, true),
        ("desk", true, false),
    ]
    .into_iter()
    .enumerate()
    {
        ids.push(
            add_device(
                &pool,
                Uuid::new_v4(),
                i as u8 + 1,
                tag,
                results(disk, patch),
                &[&net],
            )
            .await,
        );
    }
    let (healthy, at_risk, unhealthy, server, desk) = (ids[0], ids[1], ids[2], ids[3], ids[4]);
    let (s, p) = a
        .call(
            "POST",
            "/api/health-profiles",
            Some(json!({ "name": "Managed", "checks": [
                { "check": "disk", "severity": "critical" },
                { "check": "patch", "severity": "warning" }] })),
        )
        .await;
    assert_eq!(s, 201, "{p}");
    let (s, e) = a
        .call(
            "PUT",
            &format!("/api/networks/{net}/health"),
            Some(json!({ "profile_id": p["id"], "on_unhealthy": "warn", "on_at_risk": "warn" })),
        )
        .await;
    assert_eq!(s, 204, "{e}");

    let rules = format!("/api/networks/{net}/firewall/rules");
    let least = |l: &str| json!({ "all": [{ "health": { "least": l } }] });
    let servers = json!({ "name": "servers", "src": ["tag:laptop"], "dst": ["tag:server"],
        "ports": ["tcp:443"], "src_when": least("healthy") });
    let help = json!({ "name": "help desk", "src": ["tag:laptop"], "dst": ["tag:desk"],
        "ports": ["tcp:443"], "src_when": least("at_risk") });

    // before saving: who the two rules together would let in
    let draft = |r: &Value| {
        let mut r = r.clone();
        r["network"] = json!(net);
        json!({ "rule": r })
    };
    let (s, v) = a
        .call(
            "POST",
            "/api/security/simulate",
            Some(json!({ "kind": "rules", "rules": [draft(&servers), draft(&help)] })),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["gain"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["lose"], json!([]), "{v}");
    assert_eq!(v["changes"].as_array().unwrap().len(), 3, "{v}");
    let mut one = draft(&servers);
    one["kind"] = json!("rule");
    let (s, v) = a.call("POST", "/api/security/simulate", Some(one)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["sides"]["source"]["named"], 3, "{v}");
    assert_eq!(v["sides"]["source"]["meet"], 1, "{v}");
    assert_eq!(
        v["sides"]["source"]["short"][0]["unmet"]["condition"],
        "health"
    );
    assert_eq!(v["sides"]["destination"]["meet"], 1, "{v}");
    let tiers = format!("/api/networks/{net}/health/tiers");
    let (s, v) = a
        .call(
            "POST",
            &tiers,
            Some(json!({ "rules": [draft(&servers), draft(&help)] })),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["rules"][1]["draft"], 1, "{v}");
    assert_eq!(v["rules"][1]["access"]["at_risk"], "yes", "{v}");
    assert_eq!(v["rules"][1]["access"]["unhealthy"], "no", "{v}");
    let (_, all) = a.call("GET", "/api/rules", None).await;
    assert_eq!(all, json!([]), "a preview saves nothing");

    let servers_id = a.create(&rules, servers.clone()).await;
    let help_id = a.create(&rules, help).await;
    for (src, dst, ok) in [
        (healthy, server, true),
        (healthy, desk, true),
        (at_risk, server, false),
        (at_risk, desk, true),
        (unhealthy, server, false),
        (unhealthy, desk, false),
    ] {
        let e = a.explain(src, dst, "tcp", Some(443)).await;
        assert_eq!(decision(&e).0, ok, "{e}");
    }

    // the same, as one view of the network
    let (s, v) = a.call("GET", &tiers, None).await;
    assert_eq!(s, 200, "{v}");
    let access = |v: &Value, id: Uuid| {
        v["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rule"]["id"] == id.to_string())
            .map(|r| r["access"].clone())
            .unwrap()
    };
    assert_eq!(
        access(&v, servers_id),
        json!({ "healthy": "yes", "at_risk": "no", "unhealthy": "no", "unknown": "no" })
    );
    assert_eq!(access(&v, help_id)["at_risk"], "yes");
    assert_eq!(v["states"][1]["status"], "at_risk");
    assert_eq!(
        v["states"][1]["devices"].as_array().unwrap().len(),
        2,
        "{v}"
    );
    assert_eq!(v["unjudged"], 0);
    // the network's own answer to at-risk members comes on top
    let (s, _) = a
        .call(
            "PUT",
            &format!("/api/networks/{net}/health"),
            Some(json!({ "profile_id": p["id"], "on_unhealthy": "block_network", "on_at_risk": "block_network" })),
        )
        .await;
    assert_eq!(s, 204);
    let (_, v) = a.call("GET", &tiers, None).await;
    assert_eq!(access(&v, help_id)["at_risk"], "no", "{v}");
    assert_eq!(v["states"][1]["consequence"], "block_network");
    let (s, _) = a
        .call(
            "PUT",
            &format!("/api/networks/{net}/health"),
            Some(json!({ "profile_id": p["id"], "on_unhealthy": "warn", "on_at_risk": "warn" })),
        )
        .await;
    assert_eq!(s, 204);
    let (s, _) = a
        .call("GET", "/api/networks/00000000000000ff/health/tiers", None)
        .await;
    assert_eq!(s, 404);

    // the destination, in the global section
    let to_desk = a
        .create(
            "/api/firewall/global/rules",
            json!({ "name": "to healthy", "src": ["tag:server"], "dst": ["tag:desk", "tag:laptop"], "ports": ["tcp:22"],
                    "dst_when": { "all": [{ "health": { "least": "healthy", "network": net } }] } }),
        )
        .await;
    assert!(decision(&a.explain(server, healthy, "tcp", Some(22)).await).0);
    let e = a.explain(server, at_risk, "tcp", Some(22)).await;
    assert_eq!(
        decision(&e),
        (false, "condition".into(), Some(to_desk.to_string())),
        "{e}"
    );
    assert_eq!(e["steps"][0]["side"], "destination", "{e}");

    // system, client version, last check-in and a posture check
    sqlx::query("UPDATE devices SET os = 'windows x86_64', client_version = '0.0.54', last_seen = $2 WHERE id = $1")
        .bind(healthy)
        .bind(zt_controller::util::now() - 600)
        .execute(&pool)
        .await
        .unwrap();
    let set = |when: Value| {
        let mut r = servers.clone();
        r["src_when"] = when;
        r["network"] = json!(net);
        r
    };
    let path = format!("/api/rules/{servers_id}");
    for (when, ok) in [
        (
            json!({ "all": [{ "os": { "platforms": ["windows"] } }, { "client": { "at_least": "0.0.54" } }] }),
            true,
        ),
        (
            json!({ "all": [{ "os": { "platforms": ["linux"] } }] }),
            false,
        ),
        (
            json!({ "all": [{ "client": { "at_least": "0.0.55" } }] }),
            false,
        ),
        (
            json!({ "any": [{ "client": { "at_least": "0.0.55" } }, { "posture": { "check": "disk" } }] }),
            true,
        ),
        (
            json!({ "all": [{ "checked_in": { "within_minutes": 30 } }] }),
            true,
        ),
        (
            json!({ "all": [{ "checked_in": { "within_minutes": 5 } }] }),
            false,
        ),
    ] {
        let (s, e) = a.call("PUT", &path, Some(set(when.clone()))).await;
        assert_eq!(s, 204, "{e}");
        let e = a.explain(healthy, server, "tcp", Some(443)).await;
        assert_eq!(decision(&e).0, ok, "{when}: {e}");
    }
    // the check-in window ends by itself, without a change to anything
    let (s, _) = a
        .call(
            "PUT",
            &path,
            Some(set(
                json!({ "all": [{ "checked_in": { "within_minutes": 30 } }] }),
            )),
        )
        .await;
    assert_eq!(s, 204);
    let snap = zt_controller::db::snapshot(&pool).await.unwrap();
    let t = zt_controller::util::now();
    let next = zt_controller::policy::build(&snap, 300, &BTreeSet::new(), t).next_change;
    assert!(next.is_some_and(|n| n > t && n <= t + 1201), "{next:?}");

    // an older console that does not know conditions keeps them
    let mut old = servers.clone();
    old.as_object_mut().unwrap().remove("src_when");
    let (s, e) = a.call("PUT", &path, Some(old)).await;
    assert_eq!(s, 204, "{e}");
    let (_, all) = a.call("GET", "/api/rules", None).await;
    let kept = all
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == servers_id.to_string())
        .unwrap();
    assert_eq!(
        kept["src_when"]["all"][0]["checked_in"]["within_minutes"], 30,
        "{kept}"
    );

    // a check a condition needs cannot be deleted
    let (s, e) = a
        .call(
            "PUT",
            &path,
            Some(set(
                json!({ "all": [{ "any": [{ "posture": { "check": "disk" } }] }] }),
            )),
        )
        .await;
    assert_eq!(s, 204, "{e}");
    let (s, e) = a.call("DELETE", "/api/posture-checks/disk", None).await;
    assert_eq!(s, 409, "{e}");
    assert!(e.to_string().contains("servers"), "{e}");

    // validation
    let deep = json!({ "all": [{ "any": [{ "all": [{ "os": { "platforms": ["linux"] } }] }] }] });
    let many: Vec<Value> = (0..17)
        .map(|_| json!({ "posture": { "check": "disk" } }))
        .collect();
    for when in [
        json!({ "all": [] }),
        json!({ "any": [{ "all": [] }] }),
        deep,
        json!({ "all": many }),
        json!({ "all": [{ "health": { "least": "unhealthy" } }] }),
        json!({ "all": [{ "health": { "least": "healthy", "network": "00000000000000ff" } }] }),
        json!({ "all": [{ "posture": { "check": "nope" } }] }),
        json!({ "all": [{ "os": { "platforms": ["beos"] } }] }),
        json!({ "all": [{ "client": { "at_least": "new" } }] }),
        json!({ "all": [{ "checked_in": { "within_minutes": 1 } }] }),
        json!({ "all": [{ "mood": {} }] }),
    ] {
        let (s, e) = a.call("POST", &rules, Some(set(when.clone()))).await;
        assert_eq!(s, 400, "{when}: {e}");
    }
    for bad in [
        json!({ "name": "x", "src": ["*"], "dst": ["net:10.0.0.0/8"], "ports": ["any"], "dst_when": least("healthy") }),
        json!({ "name": "x", "src": ["*"], "dst": ["*"], "ports": ["any"], "action": "deny", "src_when": least("healthy") }),
    ] {
        let (s, e) = a.call("POST", &rules, Some(bad.clone())).await;
        assert_eq!(s, 400, "{bad}: {e}");
    }
    // a stored condition nobody can read admits nobody
    sqlx::query("UPDATE rules SET src_when = '{\"later\": 1}' WHERE id = $1")
        .bind(servers_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!decision(&a.explain(healthy, server, "tcp", Some(443)).await).0);
    ctl.abort();
}

fn rec(
    outbound: bool,
    peer: Option<Uuid>,
    src: u8,
    dst: u8,
    port: u16,
    allowed: bool,
    count: u32,
) -> FlowRecord {
    FlowRecord {
        outbound,
        peer,
        src: ip(src),
        dst: ip(dst),
        proto: 6,
        port: Some(port),
        allowed,
        count,
        first: 1,
        last: 2,
    }
}

async fn hits_of(a: &Admin<'_>) -> Value {
    let (s, h) = a.call("GET", "/api/firewall/hits", None).await;
    assert_eq!(s, 200, "{h}");
    h
}

fn rule_hits(h: &Value, id: Uuid) -> i64 {
    h["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule_id"] == id.to_string())
        .map_or(0, |r| r["hits"].as_i64().unwrap())
}

async fn rows(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM flow_log")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counters_flow_log_rate_limit_retention_and_cap() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let a = Admin {
        ctl: &ctl,
        cookie: testing::session_cookie(&ctl.app, owner).await,
    };
    let (_, n) = a
        .call("POST", "/api/networks", Some(json!({ "name": "Red" })))
        .await;
    let red = n["id"].as_str().unwrap().to_string();
    // these counters are about rules and the default deny: no network default
    let (s, e) = a
        .call(
            "PUT",
            &format!("/api/networks/{red}/firewall/default"),
            Some(json!({ "members_can_reach": false })),
        )
        .await;
    assert_eq!(s, 204, "{e}");
    let laptop = add_device(
        &pool,
        Uuid::new_v4(),
        1,
        "laptop",
        results(true, true),
        &[&red],
    )
    .await;
    let db_dev = add_device(&pool, Uuid::new_v4(), 2, "db", results(true, true), &[&red]).await;
    let logged = a
        .create(
            &format!("/api/networks/{red}/firewall/rules"),
            json!({ "name": "sql", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:5432"], "log": true }),
        )
        .await;
    let quiet = a
        .create(
            "/api/firewall/global/rules",
            json!({ "name": "web", "src": ["tag:laptop"], "dst": ["tag:db"], "ports": ["tcp:80"] }),
        )
        .await;
    // the map asks clients to report
    let (_, cfg) = a.call("GET", "/api/firewall/settings", None).await;
    assert_eq!(cfg, json!(Settings::default()));
    assert_eq!(Settings::default().flow_log_days, 7);
    zt_controller::hub::recompute(&ctl.app).await.unwrap();

    let t = zt_controller::util::now();
    let report = vec![
        rec(true, Some(db_dev), 1, 2, 5432, true, 3),
        rec(true, Some(db_dev), 1, 2, 80, true, 2),
        rec(true, Some(db_dev), 1, 2, 22, false, 4),
    ];
    firewall::ingest(&ctl.app, laptop, report, 1, t)
        .await
        .unwrap();
    let h = hits_of(&a).await;
    assert_eq!(rule_hits(&h, logged), 3, "{h}");
    assert_eq!(rule_hits(&h, quiet), 2);
    assert_eq!(h["default_deny"]["hits"], 4);
    assert_eq!(h["reporting_devices"], 1);
    assert_eq!(h["lost"], 1);
    // only the logging rule writes rows
    assert_eq!(rows(&pool).await, 1);
    let (_, f) = a.call("GET", "/api/firewall/flows", None).await;
    let row = &f["flows"][0];
    assert_eq!(row["rule_id"], logged.to_string(), "{f}");
    assert_eq!(row["src_device"], laptop.to_string());
    assert_eq!(row["dst_device"], db_dev.to_string());
    assert_eq!(row["network_id"], red.as_str());
    assert_eq!(
        (row["proto"].as_str(), row["port"].as_i64()),
        (Some("tcp"), Some(5432))
    );
    assert_eq!(row["action"], "allow");
    assert_eq!(row["decided_by"], "rule");
    assert_eq!(row["count"], 3);
    assert_eq!(row["at"], t);

    // the destination's report of the same connection is not counted again
    firewall::ingest(
        &ctl.app,
        db_dev,
        vec![rec(false, Some(laptop), 1, 2, 5432, true, 3)],
        0,
        t,
    )
    .await
    .unwrap();
    assert_eq!(rule_hits(&hits_of(&a).await, logged), 3);

    // default denies are logged when asked
    let s = Settings {
        log_default_denies: true,
        device_rows_per_minute: 10,
        ..Settings::default()
    };
    let (code, e) = a
        .call("PUT", "/api/firewall/settings", Some(json!(s)))
        .await;
    assert_eq!(code, 204, "{e}");
    let mut bad = s.clone();
    bad.flow_log_days = 0;
    assert_eq!(
        a.call("PUT", "/api/firewall/settings", Some(json!(bad)))
            .await
            .0,
        400
    );
    firewall::ingest(
        &ctl.app,
        laptop,
        vec![rec(true, Some(db_dev), 1, 2, 22, false, 1)],
        0,
        t + 1,
    )
    .await
    .unwrap();
    let (_, f) = a.call("GET", "/api/firewall/flows?action=deny", None).await;
    assert_eq!(f["flows"].as_array().unwrap().len(), 1, "{f}");
    assert_eq!(f["flows"][0]["decided_by"], "default_deny");
    assert!(f["flows"][0]["rule_id"].is_null());

    // filters and paging
    let (_, f) = a
        .call("GET", &format!("/api/firewall/flows?network={red}"), None)
        .await;
    assert_eq!(f["flows"].as_array().unwrap().len(), 1);
    let (_, f) = a
        .call(
            "GET",
            &format!("/api/firewall/flows?device={db_dev}&limit=1"),
            None,
        )
        .await;
    assert_eq!(f["flows"].as_array().unwrap().len(), 1);
    let next = f["next"].as_i64().unwrap();
    let (_, f2) = a
        .call(
            "GET",
            &format!("/api/firewall/flows?device={db_dev}&limit=1&before={next}"),
            None,
        )
        .await;
    assert_eq!(f2["flows"].as_array().unwrap().len(), 1);
    assert_ne!(f2["flows"][0]["id"], f["flows"][0]["id"]);
    let (_, f) = a
        .call(
            "GET",
            &format!("/api/firewall/flows?from={}&to={}", t + 1, t + 1),
            None,
        )
        .await;
    assert_eq!(f["flows"].as_array().unwrap().len(), 1);
    assert_eq!(
        a.call("GET", "/api/firewall/flows?action=maybe", None)
            .await
            .0,
        400
    );

    // per-device rate limit: 10 rows a minute, the rest only counted
    let minute = (t + 120).div_euclid(60) * 60;
    let burst: Vec<_> = (0..15)
        .map(|i| rec(true, Some(db_dev), 1, 2, 1000 + i, false, 1))
        .collect();
    let before = rows(&pool).await;
    firewall::ingest(&ctl.app, laptop, burst.clone(), 0, minute)
        .await
        .unwrap();
    assert_eq!(rows(&pool).await - before, 10);
    assert_eq!(hits_of(&a).await["rate_limited"], 5);
    assert_eq!(hits_of(&a).await["default_deny"]["hits"], 4 + 1 + 15);
    firewall::ingest(&ctl.app, laptop, burst, 0, minute + 60)
        .await
        .unwrap();
    assert_eq!(rows(&pool).await - before, 20, "a new minute");

    // retention with an injected clock: rows older than the setting go
    let s = firewall::settings(&pool).await.unwrap();
    let total = rows(&pool).await;
    let p = firewall::prune(&pool, &s, t + 7 * 86_400 - 10)
        .await
        .unwrap();
    assert_eq!((p.expired, p.over_cap), (0, 0));
    let p = firewall::prune(&pool, &s, t + 7 * 86_400 + 61)
        .await
        .unwrap();
    assert_eq!(p.expired, 2, "the rows at t and t+1");
    assert_eq!(rows(&pool).await, total - 2);
    // the cap keeps the newest rows
    let capped = Settings {
        flow_log_max_rows: 3,
        ..s.clone()
    };
    let newest: Vec<i64> = sqlx::query_scalar("SELECT id FROM flow_log ORDER BY id DESC LIMIT 3")
        .fetch_all(&pool)
        .await
        .unwrap();
    let p = firewall::prune(&pool, &capped, t).await.unwrap();
    assert_eq!(p.over_cap as i64, total - 2 - 3);
    let left: Vec<i64> = sqlx::query_scalar("SELECT id FROM flow_log ORDER BY id DESC")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(left, newest);

    // counters of deleted rules are pruned; the rest stay
    assert_eq!(
        a.call("DELETE", &format!("/api/rules/{quiet}"), None)
            .await
            .0,
        204
    );
    let p = firewall::prune(&pool, &s, t).await.unwrap();
    assert_eq!(p.stale_counters, 1);
    let h = hits_of(&a).await;
    assert_eq!(rule_hits(&h, quiet), 0);
    assert_eq!(rule_hits(&h, logged), 3);

    // switching reporting off is audited
    let (_, log) = a.call("GET", "/api/audit?limit=100", None).await;
    assert!(
        log.as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "firewall.settings")
    );
    ctl.abort();
}

// ---- upgrade ---------------------------------------------------------------------

const RED: &str = "00000000000000aa";
const BLUE: &str = "00000000000000bb";

fn dev(n: u8) -> Uuid {
    Uuid::from_u128(0xf00 + u128::from(n))
}

/// Networks, devices, memberships and rules as an installation before
/// firewall rules has them, written with the columns that existed then.
async fn representative_data(pool: &sqlx::PgPool) {
    for (id, name) in [(RED, "Red"), (BLUE, "Blue")] {
        sqlx::query("INSERT INTO mesh_networks (id, name, created_at) VALUES ($1, $2, 0)")
            .bind(id)
            .bind(name)
            .execute(pool)
            .await
            .unwrap();
    }
    for (n, name, nets) in [
        (1, "laptop", vec![RED]),
        (2, "db", vec![RED, BLUE]),
        (3, "kiosk", vec![BLUE]),
        (4, "wiki", vec![]),
        (5, "gateway", vec![]),
        (6, "laptop", vec![BLUE]),
    ] {
        add_device(pool, dev(n), n, name, results(true, true), &nets).await;
    }
    sqlx::query("UPDATE devices SET advertised_routes = '{10.20.0.0/24}', approved_routes = '{10.20.0.0/24}' WHERE id = $1")
        .bind(dev(5))
        .execute(pool)
        .await
        .unwrap();
    let rule = |n: u128, name: &str, src: &[&str], dst: &[&str], ports: &[&str], action: &str| {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        sqlx::query(
            "INSERT INTO rules (id, name, src, dst, ports, action, created_at, updated_at, position)
             VALUES ($1, $2, $3, $4, $5, $6, 0, 0, $7)",
        )
        .bind(Uuid::from_u128(0xa000 + n))
        .bind(name.to_string())
        .bind(v(src))
        .bind(v(dst))
        .bind(v(ports))
        .bind(action.to_string())
        .bind(name.len() as i32)
    };
    let red = format!("network:{RED}");
    let blue = format!("network:{BLUE}");
    for q in [
        rule(1, "ssh", &["tag:laptop"], &["tag:db"], &["tcp:22"], "allow"),
        rule(2, "red mesh", &[&red], &[&red], &["any"], "allow"),
        rule(
            3,
            "blue web",
            &[&blue],
            &[&blue],
            &["tcp:80", "tcp:443"],
            "allow",
        ),
        rule(
            4,
            "wiki",
            &["*"],
            &["tag:wiki"],
            &["tcp:443", "icmp"],
            "allow",
        ),
        rule(
            5,
            "lan",
            &["tag:laptop"],
            &["10.20.0.0/24"],
            &["any"],
            "allow",
        ),
        rule(6, "kiosks", &["tag:kiosk"], &["*"], &["any"], "isolate"),
    ] {
        q.execute(pool).await.unwrap();
    }
    // one that is off and one that has ended
    rule(7, "off", &["*"], &["*"], &["any"], "allow")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE rules SET enabled = false WHERE name = 'off'")
        .execute(pool)
        .await
        .unwrap();
    rule(8, "ended", &["*"], &["*"], &["tcp:3389"], "allow")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE rules SET valid_until = 100 WHERE name = 'ended'")
        .execute(pool)
        .await
        .unwrap();
}

/// What the compiler makes of the database, as JSON for comparison.
async fn compiled(pool: &sqlx::PgPool) -> Value {
    let snap = zt_controller::db::snapshot(pool).await.unwrap();
    let inputs = zt_controller::policy::build(&snap, 300, &BTreeSet::new(), 1_000_000);
    let views = zt_controller::fabric::views(&snap, &inputs);
    json!(
        views
            .into_iter()
            .map(|(id, v)| (id, v.peers))
            .collect::<std::collections::BTreeMap<_, _>>()
    )
}

/// Stored rules, without the columns 0019 adds.
async fn stored_rules(pool: &sqlx::PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT coalesce(jsonb_agg(to_jsonb(r) - 'network_id' - 'log' - 'min_health' - 'src_when' - 'dst_when' ORDER BY id), '[]')
         FROM rules r",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrades_from_schema_18_and_20_keep_every_rule_and_its_effect() {
    let (Some(db20), Some(db18)) = (
        testing::fresh_database().await,
        testing::fresh_database().await,
    ) else {
        return;
    };
    use sqlx::migrate::Migrator;
    use std::borrow::Cow;

    // schema 20: every migration up to 0020 except this one
    let pool = sqlx::PgPool::connect(&db20).await.unwrap();
    let without = Migrator {
        migrations: Cow::Owned(
            zt_controller::db::MIGRATOR
                .iter()
                .filter(|m| m.version <= 20 && m.version != 19)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    };
    without.run(&pool).await.unwrap();
    representative_data(&pool).await;
    let rules_before = stored_rules(&pool).await;
    // what the compiler makes of it, reading the old rows with the new
    // columns at their neutral values (the old compiler had no others)
    let before = {
        let one = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&db20)
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE TEMP VIEW rules AS SELECT r.*, NULL::text AS network_id, false AS log, NULL::text AS min_health, NULL::jsonb AS src_when, NULL::jsonb AS dst_when FROM public.rules r;
             CREATE TEMP TABLE policy_objects (id uuid, name text, kind text, members text[], description text, updated_at bigint);
             CREATE TEMP VIEW devices AS SELECT d.*, NULL::bigint AS access_until, false AS access_unlimited, false AS temporary FROM public.devices d;
             CREATE TEMP VIEW route_settings AS SELECT s.*, NULL::text AS check_target, NULL::integer AS check_port FROM public.route_settings s;
             CREATE TEMP VIEW mesh_networks AS SELECT n.*, false AS members_reach FROM public.mesh_networks n;",
        )
        .execute(&one)
        .await
        .unwrap();
        let v = compiled(&one).await;
        one.close().await;
        v
    };
    assert!(
        before.as_object().unwrap().len() >= 5,
        "the data compiles to real views: {before}"
    );
    pool.close().await;

    // the upgraded controller applies 0019 on start
    let ctl = testing::controller(db20.clone()).await;
    let pool = ctl.app.db.clone();
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(versions.contains(&19) && versions.contains(&20));
    assert_eq!(stored_rules(&pool).await, rules_before, "no rule changed");
    let (sections, logs, health): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(network_id), count(*) FILTER (WHERE log), count(min_health) FROM rules",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (sections, logs, health),
        (0, 0, 0),
        "all global, quiet, unconditional"
    );
    let reach: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_networks WHERE members_reach")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(reach, 0, "no network default turns on");
    let after20 = compiled(&pool).await;
    assert_eq!(after20, before, "same compiled access after the upgrade");
    // a network created after the upgrade starts on; the old ones stay off
    let owner = zt_controller::create_user(&db20, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let (s, n) = testing::admin_call(
        &ctl,
        "POST",
        "/api/networks",
        Some(&cookie),
        Some(json!({ "name": "After upgrade" })),
    )
    .await;
    assert_eq!(s, 200, "{n}");
    let on: Vec<String> = sqlx::query_scalar("SELECT id FROM mesh_networks WHERE members_reach")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(on, vec![n["id"].as_str().unwrap().to_string()]);
    ctl.abort();

    // schema 18: 0019 and 0020 both apply on start
    {
        let pool = sqlx::PgPool::connect(&db18).await.unwrap();
        zt_controller::db::MIGRATOR.run_to(18, &pool).await.unwrap();
        representative_data(&pool).await;
        pool.close().await;
    }
    let ctl = testing::controller(db18.clone()).await;
    let pool = ctl.app.db.clone();
    assert_eq!(stored_rules(&pool).await, rules_before);
    assert_eq!(compiled(&pool).await, before);
    ctl.abort();
}

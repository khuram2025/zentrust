//! The route APIs over the admin listener: one listing, network scope,
//! priority, effective routes and the approvals inbox.

use serde_json::{Value, json};
use uuid::Uuid;
use zt_controller::testing;

const NET: &str = "0123456789abcdef";

async fn device(
    app: &zt_controller::App,
    n: u8,
    name: &str,
    advertised: &[&str],
    approved: &[&str],
) -> Uuid {
    let id = Uuid::new_v4();
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO devices (id, name, wg_key, disco_key, identity_key, overlay_ip, state, created_at, advertised_routes, approved_routes)
         VALUES ($1, $2, $3, $3, $4, $5, 'approved', $6, $7, $8)",
    )
    .bind(id)
    .bind(name)
    .bind(vec![n; 32])
    .bind(vec![n + 100; 32])
    .bind(0x6440_0010_i64 + i64::from(n))
    .bind(i64::from(n))
    .bind(v(advertised))
    .bind(v(approved))
    .execute(&app.db)
    .await
    .unwrap();
    id
}

fn find<'a>(routes: &'a Value, gw: Uuid, dst: &str) -> &'a Value {
    routes
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["gateway"] == json!(gw) && r["destination"] == dst)
        .unwrap_or_else(|| panic!("{gw} {dst} not in {routes}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_listing_scope_priority_and_approvals() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let auditor = zt_controller::create_user(&db, "auditor", "correct horse 456", Some("auditor"))
        .await
        .unwrap();
    let owner = testing::session_cookie(app, owner).await;
    let auditor = testing::session_cookie(app, auditor).await;
    let call = |cookie: &str, m: &str, p: &str, b: Option<Value>| {
        let (cookie, m, p) = (cookie.to_string(), m.to_string(), p.to_string());
        let ctl = &ctl;
        async move { testing::admin_call(ctl, &m, &p, Some(&cookie), b).await }
    };

    let client = device(app, 1, "client", &[], &[]).await;
    let member = device(app, 2, "member", &[], &[]).await;
    let gw_a = device(
        app,
        3,
        "gw-a",
        &["10.1.0.0/16", "192.0.2.0/24"],
        &["10.1.0.0/16"],
    )
    .await;
    let gw_b = device(app, 4, "gw-b", &["10.1.0.0/16"], &["10.1.0.0/16"]).await;
    sqlx::query("INSERT INTO mesh_networks (id, name, created_at) VALUES ($1, 'Lab', 0)")
        .bind(NET)
        .execute(&app.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_members (network_id, device_id, approved, requested_at) VALUES ($1, $2, true, 0)")
        .bind(NET)
        .bind(member)
        .execute(&app.db)
        .await
        .unwrap();
    testing::add_rule(app, &["*"], &["net:10.1.0.0/16"], &["tcp:443"]).await;

    // one listing, readable by every role
    let (s, list) = call(&auditor, "GET", "/api/routes", None).await;
    assert_eq!(s, 200, "{list}");
    assert_eq!(list["default_priority"], 100);
    let a = find(&list["routes"], gw_a, "10.1.0.0/16");
    assert_eq!(a["scope"], "global");
    assert_eq!(a["kind"], "subnet");
    assert_eq!(a["managed_in"], "device");
    assert_eq!(a["mode"], "nat");
    assert_eq!(a["approval"], "approved");
    assert_eq!(a["live"], "offline");
    assert_eq!(
        find(&list["routes"], gw_a, "192.0.2.0/24")["approval"],
        "pending"
    );

    // without priority the lowest id serves, as before
    let lower = if gw_a < gw_b { gw_a } else { gw_b };
    let higher = if gw_a < gw_b { gw_b } else { gw_a };
    let path = format!("/api/devices/{client}/effective-routes");
    let (s, e) = call(&auditor, "GET", &path, None).await;
    assert_eq!(s, 200, "{e}");
    assert_eq!(e["routes"][0]["gateway"], json!(lower));
    assert_eq!(e["routes"][0]["status"], "granted");

    // priority: only route administrators may set it, within bounds
    let prio = |gw: Uuid, p: Value, net: Value| json!({"gateway":gw,"prefix":"10.1.0.0/16","priority":p,"network":net});
    let settings = "/api/routes/settings";
    assert_eq!(
        call(
            &auditor,
            "PUT",
            settings,
            Some(prio(higher, json!(10), Value::Null))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &owner,
            "PUT",
            settings,
            Some(prio(higher, json!(2000), Value::Null))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &owner,
            "PUT",
            settings,
            Some(prio(higher, json!(10), json!("fedcba9876543210")))
        )
        .await
        .0,
        400
    );
    let (s, b) = call(
        &owner,
        "PUT",
        settings,
        Some(prio(higher, json!(10), Value::Null)),
    )
    .await;
    assert_eq!(s, 204, "{b}");
    let (_, e) = call(&auditor, "GET", &path, None).await;
    let r = &e["routes"][0];
    assert_eq!(r["gateway"], json!(higher), "{e}");
    assert_eq!(r["rules"][0]["name"], "test");
    let lost = r["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["gateway"] == json!(lower))
        .unwrap();
    assert_eq!(lost["chosen"], false);
    assert!(
        lost["reason"]
            .as_str()
            .unwrap()
            .starts_with("priority 100 loses to 10"),
        "{lost}"
    );

    // scope the lower one to the network: members use it, the global one
    // is overridden for them and still serves everybody else
    let (s, b) = call(
        &owner,
        "PUT",
        settings,
        Some(prio(lower, Value::Null, json!(NET))),
    )
    .await;
    assert_eq!(s, 204, "{b}");
    let (s, n) = call(
        &auditor,
        "GET",
        &format!("/api/networks/{NET}/routes"),
        None,
    )
    .await;
    assert_eq!(s, 200, "{n}");
    assert_eq!(n["network"]["name"], "Lab");
    assert_eq!(find(&n["routes"], lower, "10.1.0.0/16")["relation"], "own");
    let over = find(&n["routes"], higher, "10.1.0.0/16");
    assert_eq!(over["relation"], "overridden");
    assert_eq!(
        over["overridden_by"],
        json!([format!("{lower}:10.1.0.0/16")])
    );
    assert_eq!(
        call(
            &auditor,
            "GET",
            "/api/networks/ffffffffffffffff/routes",
            None
        )
        .await
        .0,
        404
    );
    let (_, e) = call(
        &auditor,
        "GET",
        &format!("/api/devices/{member}/effective-routes"),
        None,
    )
    .await;
    assert_eq!(e["routes"][0]["gateway"], json!(lower), "{e}");
    assert_eq!(e["routes"][0]["scope"], "network");
    let (_, e) = call(&auditor, "GET", &path, None).await;
    assert_eq!(e["routes"][0]["gateway"], json!(higher));
    assert_eq!(
        call(
            &auditor,
            "GET",
            &format!("/api/devices/{}/effective-routes", Uuid::new_v4()),
            None
        )
        .await
        .0,
        404
    );

    // the approvals inbox
    let (s, inbox) = call(&auditor, "GET", "/api/route-approvals", None).await;
    assert_eq!(s, 200, "{inbox}");
    let items = inbox["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{inbox}");
    assert_eq!(items[0]["destination"], "192.0.2.0/24");
    assert_eq!(items[0]["gateway"], json!(gw_a));
    let body = items[0]["actions"]["approve"]["body"].clone();
    assert_eq!(
        call(
            &auditor,
            "POST",
            "/api/route-approvals/reject",
            Some(body.clone())
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &owner,
            "POST",
            "/api/route-approvals/reject",
            Some(body.clone())
        )
        .await
        .0,
        204
    );
    let (_, inbox) = call(&auditor, "GET", "/api/route-approvals", None).await;
    assert_eq!(inbox["items"], json!([]));
    let (_, list) = call(&auditor, "GET", "/api/routes", None).await;
    assert_eq!(
        find(&list["routes"], gw_a, "192.0.2.0/24")["approval"],
        "rejected"
    );
    assert_eq!(
        call(
            &auditor,
            "POST",
            "/api/route-approvals/approve",
            Some(body.clone())
        )
        .await
        .0,
        403
    );
    let (s, b) = call(
        &owner,
        "POST",
        "/api/route-approvals/approve",
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, 204, "{b}");
    let (_, list) = call(&auditor, "GET", "/api/routes", None).await;
    assert_eq!(
        find(&list["routes"], gw_a, "192.0.2.0/24")["approval"],
        "approved"
    );
    let approved: Vec<String> =
        sqlx::query_scalar("SELECT unnest(approved_routes) FROM devices WHERE id = $1 ORDER BY 1")
            .bind(gw_a)
            .fetch_all(&app.db)
            .await
            .unwrap();
    assert_eq!(approved, ["10.1.0.0/16", "192.0.2.0/24"]);
    // an approved route cannot be rejected; a route not offered cannot be approved
    assert_eq!(
        call(&owner, "POST", "/api/route-approvals/reject", Some(body))
            .await
            .0,
        409
    );
    let missing = json!({"gateway":gw_b,"prefix":"198.51.100.0/24"});
    assert_eq!(
        call(
            &owner,
            "POST",
            "/api/route-approvals/approve",
            Some(missing)
        )
        .await
        .0,
        409
    );
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'route.%' ORDER BY at, action",
    )
    .fetch_all(&app.db)
    .await
    .unwrap();
    for a in ["route.settings", "route.reject", "route.approve"] {
        assert!(actions.iter().any(|x| x == a), "{actions:?}");
    }
    // the existing endpoint still works unchanged
    let (s, b) = call(
        &owner,
        "PUT",
        &format!("/api/devices/{gw_a}/routes"),
        Some(json!({"approved":["10.1.0.0/16"]})),
    )
    .await;
    assert_eq!(s, 204, "{b}");
    let (_, inbox) = call(&auditor, "GET", "/api/route-approvals", None).await;
    assert_eq!(
        inbox["items"][0]["destination"], "192.0.2.0/24",
        "a withdrawn approval waits again: the earlier rejection was cleared"
    );
    ctl.abort();
}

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

/// Connects `id` as a gateway's control channel does.
async fn connect(
    app: &zt_controller::App,
    id: Uuid,
) -> tokio::sync::mpsc::Receiver<zt_wire::control::ControllerMsg> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    app.hub.register(id, tx, vec![]).await;
    rx
}

/// The checks in the newest map `rx` holds.
fn checks_in_map(
    rx: &mut tokio::sync::mpsc::Receiver<zt_wire::control::ControllerMsg>,
    app: &zt_controller::App,
    id: Uuid,
) -> Option<zt_wire::control::RouteChecks> {
    let key = zt_wire::control::public_key(&app.keys.map_key);
    let mut last = None;
    while let Ok(m) = rx.try_recv() {
        if let zt_wire::control::ControllerMsg::Map { map } = m {
            let now = zt_controller::util::now() as u64;
            last = Some(map.verify(&key, id, None, now).unwrap());
        }
    }
    last.expect("a map was sent").route_checks
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_that_lost_its_network_hands_the_route_over() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(app, owner).await;
    let call = |m: &str, p: String, b: Option<Value>| {
        let (cookie, m, ctl) = (cookie.clone(), m.to_string(), &ctl);
        async move { testing::admin_call(ctl, &m, &p, Some(&cookie), b).await }
    };
    let lan = "10.1.0.0/16";
    let client = device(app, 1, "client", &[], &[]).await;
    let gw_a = device(app, 2, "gw-a", &[lan], &[lan]).await;
    let gw_b = device(app, 3, "gw-b", &[lan], &[lan]).await;
    let rule = testing::add_rule(app, &["*"], &["net:10.0.0.0/8"], &["tcp:443"]).await;
    let set = |gw: Uuid, body: Value| {
        let mut b = json!({"gateway": gw, "prefix": lan});
        b.as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        call("PUT", "/api/routes/settings".into(), Some(b))
    };
    // A is preferred and checks a target; B has no check
    for bad in [
        json!({"check": {"address": "10.2.0.1"}}),
        json!({"check": {"address": "10.1.0.0"}}),
        json!({"check": {"address": "10.1.255.255"}}),
        json!({"check": {"address": "10.1.0.1", "port": 0}}),
        json!({}),
    ] {
        assert_eq!(set(gw_a, bad.clone()).await.0, 400, "{bad}");
    }
    let (s, b) = set(
        gw_a,
        json!({"priority": 10, "check": {"address": "10.1.0.1", "port": 443}}),
    )
    .await;
    assert_eq!(s, 204, "{b}");
    let mut rx_a = connect(app, gw_a).await;
    let mut rx_b = connect(app, gw_b).await;
    zt_controller::hub::recompute(app).await.unwrap();
    let asked = checks_in_map(&mut rx_a, app, gw_a).expect("A is asked to check");
    assert_eq!(asked.checks.len(), 1);
    assert_eq!(asked.checks[0].target.to_string(), "10.1.0.1");
    assert!(checks_in_map(&mut rx_b, app, gw_b).is_none());

    let route = async |gw: Uuid| {
        let (_, l) = call("GET", "/api/routes".into(), None).await;
        find(&l["routes"], gw, lan).clone()
    };
    let carried_by = async || {
        let (_, e) = call(
            "GET",
            format!("/api/devices/{client}/effective-routes"),
            None,
        )
        .await;
        (e["routes"][0]["gateway"].clone(), e)
    };
    let report = async |ok: bool| {
        app.route_checks.report(
            gw_a,
            &[zt_wire::control::RouteCheckResult {
                check: asked.checks[0].clone(),
                ok,
                rtt_ms: ok.then_some(3),
                detail: if ok {
                    String::new()
                } else {
                    "no answer".into()
                },
            }],
            zt_controller::util::now(),
        );
        zt_controller::hub::recompute(app).await.unwrap();
    };
    let a = route(gw_a).await;
    assert_eq!(
        (&a["live"], &a["check"]["state"]),
        (&json!("active"), &json!("waiting"))
    );
    assert_eq!(a["rules"][0]["id"], json!(rule));
    report(true).await;
    let a = route(gw_a).await;
    assert_eq!(
        (&a["check"]["state"], &a["check"]["rtt_ms"]),
        (&json!("ok"), &json!(3))
    );
    assert_eq!(carried_by().await.0, json!(gw_a));

    // one lost answer moves nothing, three do
    report(false).await;
    assert_eq!(carried_by().await.0, json!(gw_a));
    report(false).await;
    report(false).await;
    let (gw, e) = carried_by().await;
    assert_eq!(gw, json!(gw_b), "{e}");
    let a = route(gw_a).await;
    assert_eq!(a["live"], "unreachable");
    assert_eq!(
        a["reason"],
        "10.1.0.1 port 443 behind this gateway does not answer"
    );
    assert_eq!(route(gw_b).await["live"], "active");
    // the only gateway left still carries it, and says so
    let (s, _) = call(
        "PUT",
        format!("/api/devices/{gw_b}/routes"),
        Some(json!({"approved": []})),
    )
    .await;
    assert_eq!(s, 204);
    assert_eq!(carried_by().await.0, json!(gw_a));
    let why = route(gw_a).await["reason"].as_str().unwrap().to_string();
    assert!(
        why.ends_with("Still used, because no other gateway is ready"),
        "{why}"
    );
    let (s, _) = call(
        "PUT",
        format!("/api/devices/{gw_b}/routes"),
        Some(json!({"approved": [lan]})),
    )
    .await;
    assert_eq!(s, 204);
    // it takes the route back after three answers
    report(true).await;
    report(true).await;
    assert_eq!(carried_by().await.0, json!(gw_b));
    report(true).await;
    assert_eq!(carried_by().await.0, json!(gw_a));
    // without a check nothing is asked or shown
    assert_eq!(set(gw_a, json!({"check": null})).await.0, 204);
    zt_controller::hub::recompute(app).await.unwrap();
    assert!(checks_in_map(&mut rx_a, app, gw_a).is_none());
    let a = route(gw_a).await;
    assert_eq!((&a["check"], &a["priority"]), (&Value::Null, &json!(10)));
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_tags_approve_their_routes() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let mut cookies = Vec::new();
    for role in ["owner", "auditor"] {
        let id = zt_controller::create_user(&db, role, "correct horse 123", Some(role))
            .await
            .unwrap();
        cookies.push(testing::session_cookie(app, id).await);
    }
    let call = |who: usize, m: &str, p: String, b: Option<Value>| {
        let (cookie, m, ctl) = (cookies[who].clone(), m.to_string(), &ctl);
        async move { testing::admin_call(ctl, &m, &p, Some(&cookie), b).await }
    };
    let offers = ["10.1.0.0/16", "192.0.2.0/24", "0.0.0.0/0", "100.64.9.0/24"];
    let trusted = device(app, 1, "router", &offers, &[]).await;
    let other = device(app, 2, "laptop", &["10.7.0.0/16"], &[]).await;
    sqlx::query("UPDATE devices SET tags = '{router}' WHERE id = $1")
        .bind(trusted)
        .execute(&app.db)
        .await
        .unwrap();
    let approved = async |id: Uuid| -> Vec<String> {
        sqlx::query_scalar("SELECT unnest(approved_routes) FROM devices WHERE id = $1 ORDER BY 1")
            .bind(id)
            .fetch_all(&app.db)
            .await
            .unwrap()
    };
    let path = "/api/route-auto-approvals";
    let add = |who: usize, tag: &str, prefix: &str| {
        call(
            who,
            "POST",
            path.into(),
            Some(json!({"tag": tag, "prefix": prefix})),
        )
    };
    assert_eq!(add(1, "router", "10.0.0.0/8").await.0, 403);
    for (tag, prefix) in [
        ("a b", "10.0.0.0/8"),
        ("router", "10.0.0.1/8"),
        ("router", "8.0.0.0/5"),
    ] {
        assert_eq!(add(0, tag, prefix).await.0, 400, "{tag} {prefix}");
    }
    let (s, r) = add(0, "tag:router", "10.0.0.0/8").await;
    assert_eq!((s, &r["approved"]), (200, &json!(1)), "{r}");
    assert_eq!(add(0, "router", "10.0.0.0/8").await.0, 409);
    assert_eq!(
        approved(trusted).await,
        ["10.1.0.0/16"],
        "nothing else is inside it"
    );
    assert!(
        approved(other).await.is_empty(),
        "the tag decides, not the subnet"
    );
    // the internet exit has to be named
    assert_eq!(add(0, "router", "0.0.0.0/0").await.1["approved"], 1);
    assert_eq!(approved(trusted).await, ["0.0.0.0/0", "10.1.0.0/16"]);

    // a tag given later counts at the next recompute
    sqlx::query("UPDATE devices SET tags = '{router}' WHERE id = $1")
        .bind(other)
        .execute(&app.db)
        .await
        .unwrap();
    zt_controller::hub::recompute(app).await.unwrap();
    assert_eq!(approved(other).await, ["10.7.0.0/16"]);
    // an approval taken back is not given again
    let (s, b) = call(
        0,
        "PUT",
        format!("/api/devices/{other}/routes"),
        Some(json!({"approved": []})),
    )
    .await;
    assert_eq!(s, 204, "{b}");
    zt_controller::hub::recompute(app).await.unwrap();
    assert!(approved(other).await.is_empty());
    let (_, l) = call(1, "GET", "/api/routes".into(), None).await;
    assert_eq!(
        find(&l["routes"], other, "10.7.0.0/16")["approval"],
        "rejected"
    );

    let (s, l) = call(1, "GET", path.into(), None).await;
    assert_eq!(s, 200, "{l}");
    let item = l["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["prefix"] == "10.0.0.0/8")
        .unwrap()
        .clone();
    assert_eq!(item["devices"].as_array().unwrap().len(), 2, "{item}");
    assert_eq!(item["devices"][1]["routes"], json!(["10.1.0.0/16"]));
    let one = format!("{path}/{}", item["id"].as_str().unwrap());
    assert_eq!(call(1, "DELETE", one.clone(), None).await.0, 403);
    assert_eq!(call(0, "DELETE", one.clone(), None).await.0, 204);
    assert_eq!(call(0, "DELETE", one, None).await.0, 404);
    assert_eq!(
        approved(trusted).await,
        ["0.0.0.0/0", "10.1.0.0/16"],
        "approvals stay"
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'route.auto_approve' AND actor = 'system'",
    )
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert_eq!(recorded, 3);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_path_to_an_address_is_explained() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(app, owner).await;
    let call = |p: String| {
        let (cookie, ctl) = (cookie.clone(), &ctl);
        async move { testing::admin_call(ctl, "GET", &p, Some(&cookie), None).await }
    };
    let (wide, narrow) = ("10.1.0.0/16", "10.1.5.0/24");
    let client = device(app, 1, "client", &[], &[]).await;
    let gw_a = device(app, 2, "gw-a", &[wide], &[wide]).await;
    let gw_b = device(
        app,
        3,
        "gw-b",
        &[narrow, "0.0.0.0/0"],
        &[narrow, "0.0.0.0/0"],
    )
    .await;
    device(app, 4, "gw-c", &["10.1.6.0/24"], &[]).await;
    let _online = (connect(app, gw_a).await, connect(app, gw_b).await);
    let lan = testing::add_rule(app, &["*"], &["net:10.1.0.0/16"], &["tcp:443"]).await;
    testing::add_rule(app, &["*"], &["net:10.1.9.0/24"], &["tcp:22"]).await;
    let to = async |id: Uuid, address: &str| {
        let (s, v) = call(format!("/api/devices/{id}/path-to?address={address}")).await;
        assert_eq!(s, 200, "{v}");
        v
    };
    let v = to(client, "10.1.2.3").await;
    assert_eq!(
        (&v["kind"], &v["peer"]["name"]),
        (&json!("gateway"), &json!("gw-a")),
        "{v}"
    );
    assert_eq!(
        (&v["route"], &v["ports"]),
        (&json!(wide), &json!(["tcp:443"]))
    );
    assert_eq!(v["rules"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["rules"][0]["id"], json!(lan));
    assert_eq!(v["summary"], "Through gw-a, by the route 10.1.0.0/16.");
    // the more specific route wins, and the wide one says why it does not
    let v = to(client, "10.1.5.9").await;
    assert_eq!(
        (&v["peer"]["name"], &v["route"]),
        (&json!("gw-b"), &json!(narrow)),
        "{v}"
    );
    let c = v["considered"].as_array().unwrap();
    assert_eq!(
        c.len(),
        2,
        "the internet exit never carries a private address"
    );
    assert_eq!(
        (&c[0]["used"], &c[1]["used"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(c[1]["reason"], "10.1.5.0/24 is more specific");
    // both rules open their own ports
    assert_eq!(
        to(client, "10.1.9.1").await["ports"],
        json!(["tcp:22", "tcp:443"])
    );
    assert_eq!(to(gw_a, "10.1.2.3").await["kind"], "own_gateway");
    assert_eq!(to(gw_a, "10.1.5.9").await["peer"]["name"], "gw-b");
    let v = to(client, "100.64.0.18").await;
    assert_eq!(
        (&v["kind"], &v["peer"]["name"]),
        (&json!("blocked"), &json!("gw-a")),
        "{v}"
    );
    assert_eq!(to(client, "100.64.0.17").await["kind"], "self");
    assert_eq!(to(client, "100.64.7.7").await["kind"], "unused");
    assert_eq!(to(client, "192.168.77.1").await["kind"], "outside");
    let v = to(client, "8.8.8.8").await;
    assert_eq!(
        (&v["kind"], &v["considered"][0]["gateway_name"]),
        (&json!("outside"), &json!("gw-b"))
    );
    sqlx::query("DELETE FROM rules")
        .execute(&app.db)
        .await
        .unwrap();
    assert_eq!(to(client, "10.1.2.3").await["kind"], "blocked");
    assert_eq!(
        call(format!("/api/devices/{client}/path-to?address=nope"))
            .await
            .0,
        400
    );
    assert_eq!(
        call(format!(
            "/api/devices/{}/path-to?address=10.1.2.3",
            Uuid::new_v4()
        ))
        .await
        .0,
        404
    );

    // the listing says which routes share addresses
    let (_, l) = call("/api/routes".into()).await;
    let notes = |gw: Uuid, dst: &str| find(&l["routes"], gw, dst)["overlaps"].clone();
    assert_eq!(
        notes(gw_a, wide),
        json!(["10.1.5.0/24 goes through gw-b, which has the more specific route"])
    );
    assert_eq!(
        notes(gw_b, narrow),
        json!(["Takes its part of 10.1.0.0/16 from gw-a: the more specific route is used"])
    );
    assert_eq!(notes(gw_b, "0.0.0.0/0"), json!([]));
    let (_, inbox) = call("/api/route-approvals".into()).await;
    assert_eq!(
        inbox["items"][0]["overlaps"],
        json!(["Would take its part of 10.1.0.0/16 from gw-a: the more specific route is used"])
    );
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_person_routes_require_an_independent_current_review() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let mut cookies = Vec::new();
    for role in ["owner", "network_admin", "policy_admin"] {
        let id = zt_controller::create_user(&db, role, "correct horse 123", Some(role))
            .await
            .unwrap();
        cookies.push(testing::session_cookie(app, id).await);
    }
    let call = |who: usize, m: &str, p: String, b: Option<Value>| {
        let (cookie, m, ctl) = (cookies[who].clone(), m.to_string(), &ctl);
        async move { testing::admin_call(ctl, &m, &p, Some(&cookie), b).await }
    };

    let mut settings = zt_controller::db::settings(&app.db).await.unwrap();
    settings.two_person_approval = true;
    zt_controller::db::save_settings(&app.db, &settings)
        .await
        .unwrap();
    let prefix = "192.0.2.0/24";
    let gateway = device(app, 1, "gateway", &[prefix, "10.1.0.0/16"], &[]).await;
    let second = device(app, 2, "other", &["10.2.0.0/16"], &[]).await;
    let approved = async |id: Uuid| -> Vec<String> {
        sqlx::query_scalar("SELECT unnest(approved_routes) FROM devices WHERE id=$1 ORDER BY 1")
            .bind(id)
            .fetch_all(&app.db)
            .await
            .unwrap()
    };
    let pending = async |verb: &str, path: &str, body: Value| -> Uuid {
        let (status, r) = call(1, verb, path.into(), Some(body)).await;
        assert_eq!(status, 202, "{r}");
        serde_json::from_value(r["pending"].clone()).unwrap()
    };
    let decide = |who, id, action: &str| {
        call(
            who,
            "POST",
            format!("/api/changes/{id}/{action}"),
            Some(json!({"note":"reviewed"})),
        )
    };
    let grant = "/api/route-approvals/approve";
    let req = json!({"gateway":gateway,"prefix":prefix});
    let id = pending("POST", grant, req.clone()).await;
    assert_eq!(decide(1, id, "approve").await.0, 403);
    assert_eq!(decide(2, id, "approve").await.0, 403);
    assert!(approved(gateway).await.is_empty());
    assert_eq!(decide(0, id, "reject").await.0, 204);
    assert_eq!(decide(0, id, "approve").await.0, 409);
    assert!(approved(gateway).await.is_empty());
    let id = pending("POST", grant, req.clone()).await;
    sqlx::query("UPDATE change_requests SET created_at=0 WHERE id=$1")
        .bind(id)
        .execute(&app.db)
        .await
        .unwrap();
    assert_eq!(decide(0, id, "approve").await.0, 409);
    assert_eq!(
        call(0, "GET", "/api/pending".into(), None).await.1["changes"],
        0
    );
    let id = pending("POST", grant, req.clone()).await;
    sqlx::query("UPDATE devices SET tags='{router}' WHERE id=$1")
        .bind(gateway)
        .execute(&app.db)
        .await
        .unwrap();
    assert_eq!(decide(0, id, "approve").await.0, 409);
    assert!(approved(gateway).await.is_empty());
    let id = pending("POST", grant, req.clone()).await;
    let (a, b) = tokio::join!(decide(0, id, "approve"), decide(0, id, "approve"));
    assert!(matches!((a.0, b.0), (200, 409) | (409, 200)), "{a:?} {b:?}");
    assert_eq!(approved(gateway).await, [prefix]);

    sqlx::query("INSERT INTO mesh_networks (id,name,created_at) VALUES ($1,'Lab',0)")
        .bind(NET)
        .execute(&app.db)
        .await
        .unwrap();
    let path = "/api/routes/settings";
    let id = pending(
        "PUT",
        path,
        json!({"gateway":gateway,"prefix":prefix,"network":NET,"priority":10}),
    )
    .await;
    assert_eq!(decide(0, id, "approve").await.0, 200);
    let id = pending(
        "PUT",
        path,
        json!({"gateway":gateway,"prefix":prefix,"check":{"address":"192.0.2.20","port":80}}),
    )
    .await;
    assert_eq!(decide(0, id, "approve").await.0, 200);
    let read = async || -> (Option<String>, i32, Option<String>) {
        sqlx::query_as("SELECT network_id,priority,check_target FROM route_settings WHERE gateway_id=$1 AND prefix=$2").bind(gateway).bind(prefix).fetch_one(&app.db).await.unwrap()
    };
    let id = pending(
        "PUT",
        path,
        json!({"gateway":gateway,"prefix":prefix,"network":null,"check":null}),
    )
    .await;
    assert_eq!(
        read().await,
        (Some(NET.into()), 10, Some("192.0.2.20".into()))
    );
    assert_eq!(decide(0, id, "approve").await.0, 200);
    assert_eq!(read().await, (None, 10, None));

    let replace = format!("/api/devices/{gateway}/routes");
    let id = pending("PUT", &replace, json!({"approved":[prefix,"10.1.0.0/16"]})).await;
    assert_eq!(
        call(1, "PUT", replace.clone(), Some(json!({"approved":[]})))
            .await
            .0,
        204
    );
    assert_eq!(decide(0, id, "approve").await.0, 409);
    assert!(approved(gateway).await.is_empty());

    let trust = "/api/route-auto-approvals";
    let id = pending("POST", trust, json!({"tag":"router","prefix":"10.0.0.0/8"})).await;
    zt_controller::hub::recompute(app).await.unwrap();
    assert!(approved(gateway).await.is_empty());
    assert_eq!(decide(0, id, "approve").await.0, 200);
    sqlx::query("UPDATE devices SET tags='{router}' WHERE id=$1")
        .bind(second)
        .execute(&app.db)
        .await
        .unwrap();
    zt_controller::hub::recompute(app).await.unwrap();
    assert_eq!(approved(gateway).await, ["10.1.0.0/16"]);
    assert!(approved(second).await.is_empty());
    assert_eq!(
        call(1, "PUT", replace.clone(), Some(json!({"approved":[]})))
            .await
            .0,
        204
    );
    zt_controller::hub::recompute(app).await.unwrap();
    assert!(approved(gateway).await.is_empty());
    // A failed device write cannot leave either a recorded approval or a
    // partially applied grant. Retry the same request after the error clears.
    let id = pending("PUT", &replace, json!({"approved":[prefix]})).await;
    sqlx::query(
        "ALTER TABLE devices ADD CONSTRAINT test_no_grant CHECK(cardinality(approved_routes)=0)",
    )
    .execute(&app.db)
    .await
    .unwrap();
    let (status, _) = decide(0, id, "approve").await;
    assert!(status >= 400);
    assert!(approved(gateway).await.is_empty());
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT state FROM change_requests WHERE id=$1")
            .bind(id)
            .fetch_one(&app.db)
            .await
            .unwrap(),
        "pending"
    );
    sqlx::query("ALTER TABLE devices DROP CONSTRAINT test_no_grant")
        .execute(&app.db)
        .await
        .unwrap();
    assert_eq!(decide(0, id, "approve").await.0, 200);
    assert_eq!(approved(gateway).await, [prefix]);
    assert_eq!(
        call(1, "PUT", replace.clone(), Some(json!({"approved":[]})))
            .await
            .0,
        204
    );

    let id = pending("PUT", &replace, json!({"approved":[prefix]})).await;
    sqlx::query("UPDATE users SET admin_role='auditor' WHERE username='network_admin'")
        .execute(&app.db)
        .await
        .unwrap();
    assert_eq!(decide(0, id, "approve").await.0, 409);
    assert!(approved(gateway).await.is_empty());
}

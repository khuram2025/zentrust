//! Reusable objects, rule set drafts, review, publishing, versions, hints
//! and saved access tests. Needs `ZT_TEST_DATABASE_URL` (see `testing`).

use serde_json::{Value, json};
use uuid::Uuid;
use zt_controller::testing;

struct Admin<'a> {
    ctl: &'a zt_controller::Running,
    cookie: String,
}

impl Admin<'_> {
    async fn call(&self, m: &str, p: &str, b: Option<Value>) -> (u16, Value) {
        testing::admin_call(self.ctl, m, p, Some(&self.cookie), b).await
    }

    async fn ok(&self, m: &str, p: &str, b: Option<Value>) -> Value {
        let (s, r) = self.call(m, p, b).await;
        assert!((200..300).contains(&s), "{m} {p}: {s} {r}");
        r
    }

    /// The error of a call that must be refused with `status`.
    async fn no(&self, status: u16, m: &str, p: &str, b: Option<Value>) -> String {
        let (s, r) = self.call(m, p, b).await;
        assert_eq!(s, status, "{m} {p}: {r}");
        r["error"].as_str().unwrap_or_default().to_string()
    }

    async fn id(&self, p: &str, b: Value) -> String {
        self.ok("POST", p, Some(b)).await["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn reaches(&self, src: Uuid, dst: Uuid, port: u16) -> bool {
        self.ok(
            "POST",
            "/api/firewall/explain",
            Some(json!({ "src": src, "dst": dst, "proto": "tcp", "port": port })),
        )
        .await["allowed"]
            .as_bool()
            .unwrap()
    }
}

async fn device(pool: &sqlx::PgPool, n: u8, tag: &str, network: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, name, os, wg_key, disco_key, identity_key, overlay_ip, tags, state,
           created_at, client_version, posture_at)
         VALUES ($1, $2, 'Windows 11 (windows x86_64)', $3, $3, $4, $5, $6, 'approved', 0, '0.0.40', $7)",
    )
    .bind(id)
    .bind(format!("{tag}-{n}"))
    .bind(vec![n; 32])
    .bind(vec![n + 100; 32])
    .bind(i64::from(0x6440_0010_u32 + u32::from(n)))
    .bind(vec![tag.to_string()])
    .bind(zt_controller::util::now())
    .execute(pool)
    .await
    .unwrap();
    if let Some(net) = network {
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

fn list<'a>(v: &'a Value, key: &str) -> Vec<&'a str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x[key].as_str().unwrap_or_default())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn objects_stand_for_their_members() {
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
    let red = a.id("/api/networks", json!({ "name": "Red" })).await;
    let staff = device(&pool, 1, "staff", None).await;
    let guest = device(&pool, 2, "guest", None).await;
    let server = device(&pool, 3, "server", None).await;

    let object = |name: &str, kind: &str, members: Value| json!({ "name": name, "kind": kind, "members": members });
    let people = a
        .id(
            "/api/policy-objects",
            object("People", "devices", json!(["tag:staff", "tag:staff"])),
        )
        .await;
    let admin = a
        .id(
            "/api/policy-objects",
            object("Admin ports", "services", json!(["tcp:22", "tcp:3389"])),
        )
        .await;
    let office = a
        .id(
            "/api/policy-objects",
            object("Office", "addresses", json!(["10.20.0.0/16"])),
        )
        .await;
    // refused: names, kinds and members that do not fit
    for (status, body) in [
        (409, object("people", "devices", json!(["tag:x"]))),
        (400, object("", "devices", json!(["tag:x"]))),
        (400, object("a", "devices", json!([]))),
        (400, object("a", "devices", json!(["net:10.0.0.0/8"]))),
        (400, object("a", "devices", json!(["object:x"]))),
        (
            400,
            object("a", "devices", json!([format!("object:{people}")])),
        ),
        (
            400,
            object("a", "devices", json!(["network:00000000000000ff"])),
        ),
        (400, object("a", "addresses", json!(["0.0.0.0/0"]))),
        (400, object("a", "services", json!(["any"]))),
        (400, object("a", "things", json!(["tag:x"]))),
    ] {
        a.no(status, "POST", "/api/policy-objects", Some(body))
            .await;
    }
    au.no(
        403,
        "POST",
        "/api/policy-objects",
        Some(object("b", "devices", json!(["tag:x"]))),
    )
    .await;

    // a rule keeps the reference and acts on the members
    let rule = |src: &str, dst: &str, port: &str| json!({ "name": "admin", "src": [src], "dst": [dst], "ports": [port] });
    let (p, s, o) = (
        format!("object:{people}"),
        format!("object:{admin}"),
        format!("object:{office}"),
    );
    let id = a.id("/api/rules", rule(&p, "tag:server", &s)).await;
    let (_, rules) = a.call("GET", "/api/rules", None).await;
    assert_eq!(rules[0]["src"], json!([p]));
    assert_eq!(rules[0]["ports"], json!([s]));
    assert!(a.reaches(staff, server, 22).await);
    assert!(a.reaches(staff, server, 3389).await);
    assert!(!a.reaches(staff, server, 443).await);
    assert!(!a.reaches(guest, server, 22).await);
    // each kind only where it makes sense, and only if it exists
    for bad in [
        rule(&o, "tag:server", "any"),
        rule(&s, "tag:server", "any"),
        rule("tag:staff", &s, "any"),
        rule("tag:staff", "tag:server", &p),
        rule(&format!("object:{}", Uuid::new_v4()), "tag:server", "any"),
    ] {
        a.no(400, "POST", "/api/rules", Some(bad)).await;
    }
    let lan = a.id("/api/rules", rule("tag:staff", &o, "tcp:443")).await;

    // what a change to an object would do, then the change itself
    let wider = object("People", "devices", json!(["tag:staff", "tag:guest"]));
    let sim = a
        .ok(
            "POST",
            "/api/security/simulate",
            Some(json!({ "kind": "object", "id": people, "object": wider })),
        )
        .await;
    assert_eq!(sim["gain"], json!(["guest-2"]), "{sim}");
    a.ok("PUT", &format!("/api/policy-objects/{people}"), Some(wider))
        .await;
    assert!(a.reaches(guest, server, 22).await);
    let all = a.ok("GET", "/api/policy-objects", None).await;
    let used = all
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == people.as_str())
        .unwrap();
    assert_eq!(used["members"], json!(["tag:staff", "tag:guest"]));
    assert_eq!(used["used_by"][0]["name"], "admin");

    // one that a rule uses keeps its kind, stays valid and stays
    a.no(
        400,
        "PUT",
        &format!("/api/policy-objects/{people}"),
        Some(object("People", "services", json!(["tcp:1"]))),
    )
    .await;
    // a rule with destination conditions cannot be given a subnet, but an
    // object of devices can carry a network, which then cannot be deleted
    let e = a
        .no(
            409,
            "DELETE",
            &format!("/api/policy-objects/{people}"),
            None,
        )
        .await;
    assert!(e.contains("admin"), "{e}");
    a.ok(
        "PUT",
        &format!("/api/policy-objects/{people}"),
        Some(object(
            "People",
            "devices",
            json!([format!("network:{red}")]),
        )),
    )
    .await;
    assert!(!a.reaches(staff, server, 22).await);
    a.no(409, "DELETE", &format!("/api/networks/{red}"), None)
        .await;
    // a network's rule may not reach another network through an object
    let blue = a.id("/api/networks", json!({ "name": "Blue" })).await;
    a.no(
        400,
        "POST",
        &format!("/api/networks/{blue}/firewall/rules"),
        Some(rule(&p, "*", "any")),
    )
    .await;

    // a reference that dangles closes: allow rules lose it, deny rules
    // cover everything there
    for r in [&id, &lan] {
        a.ok("DELETE", &format!("/api/rules/{r}"), None).await;
    }
    a.id("/api/rules", rule("tag:staff", "tag:server", "any"))
        .await;
    let mut deny = rule("tag:staff", "tag:server", &s);
    deny["action"] = json!("deny");
    a.id("/api/rules", deny).await;
    assert!(a.reaches(staff, server, 443).await);
    sqlx::query("DELETE FROM policy_objects WHERE id = $1")
        .bind(admin.parse::<Uuid>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    assert!(!a.reaches(staff, server, 443).await);
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'object.save'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audited, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_review_publish_and_restore() {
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
    let red = a.id("/api/networks", json!({ "name": "Red" })).await;
    let laptop = device(&pool, 1, "laptop", Some(&red)).await;
    let server = device(&pool, 2, "server", Some(&red)).await;
    let printer = device(&pool, 3, "printer", Some(&red)).await;
    let set = format!("/api/rule-sets/{red}");
    let (draft, review, publish) = (
        format!("{set}/draft"),
        format!("{set}/draft/review"),
        format!("{set}/draft/publish"),
    );

    // saved tests: what must keep working and what must stay closed
    for (name, dst, port, expect) in [
        ("Servers over HTTPS", "tag:server", 443, "allowed"),
        ("No printing", "tag:printer", 9100, "blocked"),
        ("Nothing there", "tag:none", 1, "allowed"),
    ] {
        a.id(
            "/api/access-tests",
            json!({ "name": name, "src": "tag:laptop", "dst": dst, "proto": "tcp",
                    "port": port, "expect": expect }),
        )
        .await;
    }
    for bad in [
        json!({ "name": "x", "src": "net:10.0.0.0/8", "dst": "*", "proto": "tcp", "port": 1, "expect": "allowed" }),
        json!({ "name": "x", "src": "*", "dst": "net:10.0.0.0/8", "proto": "tcp", "port": 1, "expect": "allowed" }),
        json!({ "name": "x", "src": "*", "dst": "*", "proto": "tcp", "expect": "allowed" }),
        json!({ "name": "x", "src": "*", "dst": "*", "proto": "icmp", "port": 1, "expect": "allowed" }),
        json!({ "name": "x", "src": "*", "dst": "*", "proto": "tcp", "port": 1, "expect": "maybe" }),
    ] {
        a.no(400, "POST", "/api/access-tests", Some(bad)).await;
    }
    let tests = a.ok("GET", "/api/access-tests", None).await;
    let status = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|t| {
                let r = t.get("result").unwrap_or(t);
                format!(
                    "{}: {}",
                    r["name"].as_str().unwrap(),
                    r["status"].as_str().unwrap()
                )
            })
            .collect()
    };
    // members reach each other by default, so printing is open
    assert_eq!(
        status(&tests),
        [
            "No printing: fail",
            "Nothing there: empty",
            "Servers over HTTPS: pass"
        ],
        "{tests}"
    );
    let example = &tests[0]["result"]["examples"][0];
    assert_eq!(example["from"], "laptop-1");
    assert_eq!(example["to"], "printer-3");
    assert_eq!(example["rule"], "Members can reach each other");

    // nothing is there yet
    let r = a.ok("GET", &set, None).await;
    assert_eq!(r["draft"], Value::Null);
    assert_eq!(r["versions"], json!([]));
    a.no(404, "GET", "/api/rule-sets/00000000000000ff", None)
        .await;
    a.no(404, "GET", &review, None).await;

    // a draft that closes everything: applies nothing, fails a test
    au.no(
        403,
        "PUT",
        &draft,
        Some(json!({ "revision": 0, "rules": [] })),
    )
    .await;
    let r = a
        .ok(
            "PUT",
            &draft,
            Some(json!({ "revision": 0, "members_can_reach": false, "rules": [] })),
        )
        .await;
    assert_eq!(r["revision"], 1);
    assert!(a.reaches(laptop, server, 443).await);
    let r = a.ok("GET", &review, None).await;
    assert_eq!(
        r["members_can_reach"],
        json!({ "before": true, "after": false })
    );
    assert_eq!(r["impact"]["lose"].as_array().unwrap().len(), 3, "{r}");
    assert_eq!(
        status(&r["tests"]),
        [
            "No printing: pass",
            "Nothing there: empty",
            "Servers over HTTPS: fail"
        ]
    );
    assert_eq!(r["tests"][0]["fails_now"], true);
    assert_eq!(r["tests"][2]["fails_now"], false);
    let e = a
        .no(409, "POST", &publish, Some(json!({ "over": r["over"] })))
        .await;
    assert!(e.contains("Servers over HTTPS"), "{e}");
    assert!(a.reaches(laptop, printer, 9100).await);

    // the draft as it should be; someone else's old copy is refused
    let https = json!({ "name": "https", "src": ["tag:laptop"], "dst": ["tag:server"], "ports": ["tcp:443"] });
    let good = |revision: i64| json!({ "revision": revision, "members_can_reach": false, "rules": [{ "rule": https }] });
    b.no(409, "PUT", &draft, Some(good(0))).await;
    b.ok("PUT", &draft, Some(good(1))).await;
    let r = a.ok("GET", &set, None).await;
    assert_eq!(r["draft"]["updated_by"], "second");
    assert_eq!(r["draft"]["stale"], false);
    assert_eq!(list(&r["draft"]["changes"], "kind"), ["added"]);
    let rule_id = r["draft"]["rules"][0]["id"].as_str().unwrap().to_string();
    // a rule that is wrong is named, and stops a publish
    let mut wrong = good(2);
    wrong["rules"][0]["rule"]["ports"] = json!(["tcp:99999"]);
    a.ok("PUT", &draft, Some(wrong)).await;
    let r = a.ok("GET", &review, None).await;
    assert_eq!(list(&r["problems"], "name"), ["https"]);
    a.no(400, "POST", &publish, Some(json!({ "over": r["over"] })))
        .await;
    let mut fixed = good(3);
    fixed["rules"][0]["id"] = json!(rule_id);
    a.ok("PUT", &draft, Some(fixed)).await;

    // a rule changed meanwhile: the review no longer holds
    let seen = a.ok("GET", &review, None).await;
    let direct = a
        .id(
            &format!("/api/networks/{red}/firewall/rules"),
            json!({ "name": "direct", "src": ["tag:laptop"], "dst": ["tag:server"], "ports": ["tcp:22"] }),
        )
        .await;
    a.no(409, "POST", &publish, Some(json!({ "over": seen["over"] })))
        .await;
    let r = a.ok("GET", &set, None).await;
    assert_eq!(r["draft"]["stale"], true);
    assert_eq!(list(&r["versions"], "source"), ["edit", "start"]);
    assert_eq!(r["versions"][0]["by"], "owner");
    // the direct rule adds nothing while members reach each other anyway
    assert_eq!(
        r["hints"][direct.as_str()][0]["kind"],
        "covered",
        "{}",
        r["hints"]
    );
    let r = a.ok("GET", &review, None).await;
    assert_eq!(list(&r["changes"], "kind"), ["added", "removed"]);
    a.ok(
        "POST",
        &publish,
        Some(json!({ "over": r["over"], "note": "Servers only" })),
    )
    .await;
    assert!(a.reaches(laptop, server, 443).await);
    assert!(!a.reaches(laptop, server, 22).await);
    assert!(!a.reaches(laptop, printer, 9100).await);
    let r = a.ok("GET", &set, None).await;
    assert_eq!(r["draft"], Value::Null);
    assert_eq!(r["members_can_reach"], false);
    assert_eq!(list(&r["versions"], "source"), ["publish", "edit", "start"]);
    assert_eq!(r["versions"][0]["note"], "Servers only");
    assert_eq!(r["versions"][0]["live"], true);
    let (_, rules) = a
        .call("GET", &format!("/api/networks/{red}/firewall"), None)
        .await;
    assert_eq!(rules["rules"][0]["id"], rule_id.as_str());

    // back to how it was, in one step; the failing test must be accepted
    let first = r["versions"][2]["number"].as_i64().unwrap();
    let back = a
        .ok("GET", &format!("{set}/versions/{first}/review"), None)
        .await;
    assert_eq!(list(&back["changes"], "kind"), ["removed"]);
    let restore = format!("{set}/versions/{first}/restore");
    a.no(409, "POST", &restore, Some(json!({ "over": back["over"] })))
        .await;
    au.no(
        403,
        "POST",
        &restore,
        Some(json!({ "over": back["over"], "anyway": true })),
    )
    .await;
    a.ok(
        "POST",
        &restore,
        Some(json!({ "over": back["over"], "anyway": true })),
    )
    .await;
    assert!(a.reaches(laptop, printer, 9100).await);
    let detail: Value =
        sqlx::query_scalar("SELECT detail::jsonb FROM audit_log WHERE action = 'rule_set.restore'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(detail["failing_tests"], json!(["No printing"]), "{detail}");
    assert_eq!(detail["version"], first);

    // two people: the publish waits, and falls if the rules change first
    let (_, mut st) = a.call("GET", "/api/settings", None).await;
    st["two_person_approval"] = json!(true);
    a.ok("PUT", "/api/settings", Some(st)).await;
    a.ok("PUT", &draft, Some(good(0))).await;
    let r = a.ok("GET", &review, None).await;
    let (s, r) = a
        .call("POST", &publish, Some(json!({ "over": r["over"] })))
        .await;
    assert_eq!(s, 202, "{r}");
    assert!(a.reaches(laptop, printer, 9100).await);
    let change = r["pending"].as_str().unwrap();
    a.no(
        403,
        "POST",
        &format!("/api/changes/{change}/approve"),
        Some(json!({})),
    )
    .await;
    b.ok(
        "POST",
        &format!("/api/changes/{change}/approve"),
        Some(json!({})),
    )
    .await;
    assert!(!a.reaches(laptop, printer, 9100).await);
    let r = a.ok("GET", &set, None).await;
    assert_eq!(r["draft"], Value::Null, "{r}");
    assert_eq!(r["versions"][0]["by"], "owner (approved by second)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hints_scopes_and_whole_set_previews() {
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
    let red = a.id("/api/networks", json!({ "name": "Red" })).await;
    device(&pool, 1, "laptop", Some(&red)).await;
    device(&pool, 2, "server", Some(&red)).await;
    let rule = |name: &str, action: &str, src: &str, dst: &str, port: &str| json!({ "name": name, "action": action, "src": [src], "dst": [dst], "ports": [port] });
    let mut ids = Vec::new();
    for r in [
        rule("wide", "allow", "tag:laptop", "tag:server", "any"),
        rule("narrow", "allow", "tag:laptop", "tag:server", "tcp:443"),
        rule("twin", "allow", "tag:laptop", "tag:server", "any"),
        rule("closed", "deny", "tag:laptop", "tag:closed", "any"),
        rule("shut", "allow", "tag:laptop", "tag:closed", "tcp:1"),
        rule("lan", "allow", "tag:laptop", "net:10.0.0.0/8", "any"),
    ] {
        let mut r = r;
        r["position"] = json!(ids.len());
        ids.push(a.id("/api/rules", r).await);
    }
    let r = a.ok("GET", "/api/rule-sets/global", None).await;
    let hint = |i: usize| -> Vec<(String, String)> {
        r["hints"][&ids[i]]
            .as_array()
            .map(|l| {
                l.iter()
                    .map(|h| {
                        let of = h["name"].as_str().or(h["side"].as_str());
                        (
                            h["kind"].as_str().unwrap().to_string(),
                            of.unwrap_or_default().to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let one = |k: &str, n: &str| (k.to_string(), n.to_string());
    assert_eq!(hint(0), [], "{r}");
    assert_eq!(hint(1), [one("covered", "wide")]);
    assert_eq!(hint(2), [one("covered", "wide")]);
    assert_eq!(hint(3), [one("no_device", "destination")]);
    assert_eq!(
        hint(4),
        [one("blocked", "closed"), one("no_device", "destination")]
    );
    assert_eq!(hint(5), []);
    assert_eq!(r["members_can_reach"], Value::Null);
    assert_eq!(r["inherited"], Value::Null);

    // the network's own view names the global rules that also apply there:
    // not those that reach none of its members, and not a disabled one
    let own = format!("/api/rule-sets/{red}");
    let r = a.ok("GET", &own, None).await;
    assert_eq!(
        r["inherited"],
        json!([ids[0], ids[1], ids[2], ids[5]]),
        "{r}"
    );
    let blue = a.id("/api/networks", json!({ "name": "Blue" })).await;
    let r = a.ok("GET", &format!("/api/rule-sets/{blue}"), None).await;
    assert_eq!(r["inherited"], json!([]), "{r}");
    let mut test = rule("ICMP test", "allow", "*", "*", "any");
    test["position"] = json!(ids.len());
    let wide = a.id("/api/rules", test.clone()).await;
    let r = a.ok("GET", &own, None).await;
    let listed = |r: &Value| {
        let found = r["inherited"].as_array().unwrap();
        found.iter().any(|x| *x == json!(wide))
    };
    assert!(listed(&r), "{r}");
    test["enabled"] = json!(false);
    a.ok("PUT", &format!("/api/rules/{wide}"), Some(test)).await;
    let r = a.ok("GET", &own, None).await;
    assert!(!listed(&r), "{r}");
    a.ok("DELETE", &format!("/api/rules/{wide}"), None).await;

    // a rule cannot be taken over from another set
    let steal = json!({ "revision": 0, "rules": [
        { "id": ids[0], "rule": rule("wide", "allow", "*", "*", "any") }] });
    let set = format!("/api/rule-sets/{red}");
    a.ok("PUT", &format!("{set}/draft"), Some(steal)).await;
    let r = a.ok("GET", &format!("{set}/draft/review"), None).await;
    assert_eq!(r["problems"][0]["id"], ids[0].as_str(), "{r}");
    a.ok("DELETE", &format!("{set}/draft"), None).await;
    a.no(404, "DELETE", &format!("{set}/draft"), None).await;

    // previewing a set with one rule in focus saves nothing
    let sim = a
        .ok(
            "POST",
            "/api/security/simulate",
            Some(
                json!({ "kind": "set", "network": red, "members_can_reach": false, "focus": 0,
                         "rules": [{ "rule": rule("ssh", "allow", "tag:server", "tag:laptop", "tcp:22") }] }),
            ),
        )
        .await;
    assert_eq!(sim["label"], "Draft · ssh");
    assert_eq!(sim["sides"]["source"]["named"], 1, "{sim}");
    assert_eq!(sim["broken_tests"], json!([]));
    let r = a.ok("GET", &set, None).await;
    assert_eq!(r["draft"], Value::Null);
    assert_eq!(r["members_can_reach"], true);

    // a direct change says which saved tests it breaks
    a.id(
        "/api/access-tests",
        json!({ "name": "Ping", "src": "tag:laptop", "dst": "tag:server", "proto": "icmp", "expect": "allowed" }),
    )
    .await;
    let sim = a
        .ok(
            "POST",
            "/api/security/simulate",
            Some(json!({ "kind": "rule", "rule": rule("no", "deny", "tag:laptop", "*", "any") })),
        )
        .await;
    assert_eq!(list(&sim["broken_tests"], "name"), ["Ping"], "{sim}");

    // deleting a network takes its draft and versions along
    a.ok(
        "PUT",
        &format!("{set}/draft"),
        Some(json!({ "revision": 0, "rules": [] })),
    )
    .await;
    a.ok(
        "PUT",
        &format!("/api/networks/{red}/firewall/default"),
        Some(json!({ "members_can_reach": false })),
    )
    .await;
    let kept = "SELECT (SELECT count(*) FROM rule_set_drafts) + (SELECT count(*) FROM rule_set_versions WHERE network_id IS NOT NULL)";
    let n: i64 = sqlx::query_scalar(kept).fetch_one(&pool).await.unwrap();
    assert_eq!(n, 3);
    a.ok("DELETE", &format!("/api/networks/{red}"), None).await;
    let n: i64 = sqlx::query_scalar(kept).fetch_one(&pool).await.unwrap();
    assert_eq!(n, 0);
}

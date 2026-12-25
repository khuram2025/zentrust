//! The direct addresses devices are told, who may change them, and how
//! connected devices are counted. Needs `ZT_TEST_DATABASE_URL`.

use serde_json::{Value, json};
use zt_controller::testing;

async fn setup() -> Option<(zt_controller::Running, String, String)> {
    let db = testing::fresh_database().await?;
    let ctl = testing::controller(db.clone()).await;
    let mut cookies = Vec::new();
    for (name, role) in [("owner", "owner"), ("viewer", "auditor")] {
        let id = zt_controller::create_user(&db, name, "correct horse 123", Some(role))
            .await
            .unwrap();
        cookies.push(testing::session_cookie(&ctl.app, id).await);
    }
    let viewer = cookies.pop()?;
    Some((ctl, cookies.pop()?, viewer))
}

const URL: &str = "/api/v1/connectivity";

fn publish(ctl: &zt_controller::Running, doc: &Value) {
    let dir = &ctl.app.cfg.appliance_dir;
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("directory-state.json"), doc.to_string()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_administrators_choose_addresses_and_unsafe_ones_are_refused() {
    let Some((ctl, owner, viewer)) = setup().await else {
        return;
    };
    let (code, view) = testing::admin_call(&ctl, "GET", URL, Some(&viewer), None).await;
    assert_eq!(code, 200, "{view}");
    assert_eq!(
        view["settings"],
        json!({"lan": true, "private": [], "public": [], "router_port": false})
    );
    // not an appliance: it does not know its address and tells none
    assert_eq!(
        (&view["withheld"], &view["endpoints"]),
        (&json!("no_address"), &json!([]))
    );
    assert_eq!(view["router_port"], json!({"state": "off"}));
    let (code, _) = testing::admin_call(&ctl, "GET", URL, None, None).await;
    assert_eq!(code, 401);

    let good = json!({"lan": true, "private": ["10.9.0.5:8443"], "public": ["8.8.4.4:8443"]});
    let (code, _) = testing::admin_call(&ctl, "PUT", URL, Some(&viewer), Some(good.clone())).await;
    assert_eq!(code, 403);
    for bad in [
        json!({"public": ["192.168.1.95:8443"]}),
        json!({"private": ["127.0.0.1:8443"]}),
        json!({"private": ["100.64.0.9:8443"]}),
        json!({"private": ["controller.example:8443"]}),
        json!({"lan": true, "trust_any": true}),
    ] {
        let (code, _) =
            testing::admin_call(&ctl, "PUT", URL, Some(&owner), Some(bad.clone())).await;
        assert!((400..500).contains(&code), "{bad}: {code}");
    }
    let (code, view) = testing::admin_call(&ctl, "PUT", URL, Some(&owner), Some(good)).await;
    assert_eq!(code, 200, "{view}");
    assert_eq!(
        view["endpoints"],
        json!([
            {"kind": "lan", "addr": "10.9.0.5:8443"},
            {"kind": "wan", "addr": "8.8.4.4:8443"}
        ])
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.direct_access'",
    )
    .fetch_one(&ctl.app.db)
    .await
    .unwrap();
    assert_eq!(audited, 1);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_appliance_tells_its_own_address_while_its_registration_holds() {
    let Some((ctl, owner, _)) = setup().await else {
        return;
    };
    let port = ctl.device_addr.port();
    let far = 4_102_444_800_i64;
    let read = || async {
        let (code, v) = testing::admin_call(&ctl, "GET", URL, Some(&owner), None).await;
        assert_eq!(code, 200);
        v
    };
    let mut state = json!({"cloud": true, "connected": false, "address": "192.168.1.95",
                           "status": "Active", "until": far});
    publish(&ctl, &state);
    // the internet being away does not matter here
    let v = read().await;
    assert_eq!(v["withheld"], Value::Null);
    assert_eq!(v["endpoints"][0]["addr"], format!("192.168.1.95:{port}"));
    for (key, value, why) in [
        ("until", json!(1), "license_ended"),
        ("status", json!("Revoked"), "not_registered"),
        ("address", json!("8.8.4.4"), "no_address"),
    ] {
        let was = state[key].clone();
        state[key] = value;
        publish(&ctl, &state);
        let v = read().await;
        assert_eq!((&v["withheld"], &v["endpoints"]), (&json!(why), &json!([])));
        state[key] = was;
    }
    std::fs::write(
        ctl.app.cfg.appliance_dir.join("directory-state.json"),
        "{\"cloud\": tr",
    )
    .unwrap();
    assert_eq!(read().await["withheld"], "unreadable");
    ctl.abort();
}

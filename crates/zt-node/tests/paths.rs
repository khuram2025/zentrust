//! Peer-to-peer visibility end to end: what nodes report about their paths
//! reaches the controller's read models, and the administrator's path policy
//! reaches the nodes and is enforced there.
//!
//! Needs `ZT_TEST_DATABASE_URL`; see `zt_controller::testing`.

use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use zt_controller::testing;
use zt_node::control::{self, Enrolment};
use zt_node::keys::DeviceKeys;
use zt_node::node::{self, NodeConfig, NodeHandle};
use zt_wire::control::EnrolMethod;

struct TestNode {
    h: NodeHandle,
    enr: Enrolment,
    control: tokio::task::AbortHandle,
}

async fn join(ctl: &zt_controller::Running, name: &str, key: &str, relay_only: bool) -> TestNode {
    let keys = DeviceKeys::generate();
    let url = format!("https://localhost:{}", ctl.device_addr.port());
    let enr = control::enrol(
        &url,
        &ctl.app.keys.pin,
        &keys,
        name,
        "test",
        EnrolMethod::SetupKey { key: key.into() },
        |_| {},
    )
    .await
    .expect("enrolment");
    let h = node::spawn(NodeConfig {
        name: name.into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: true,
        relay_only,
        edge_udp_blocked: false,
        status_file: None,
        lock_file: None,
        exit_node: None,
        port_mapping: zt_node::portmap::PortMapping::Off,
        lockdown: Vec::new(),
    })
    .await
    .unwrap();
    let control = tokio::spawn(control::run(
        enr.clone(),
        keys.identity_secret,
        h.candidates.clone(),
        h.links.clone(),
        h.control.clone(),
        None,
        vec![],
        None,
    ))
    .abort_handle();
    TestNode { h, enr, control }
}

fn path_of(n: &TestNode, peer: &str) -> Option<String> {
    n.h.status
        .borrow()
        .peers
        .iter()
        .find(|p| p.name == peer)
        .map(|p| p.path.clone())
}

async fn wait_path(n: &TestNode, peer: &str, prefix: &str) {
    let mut st = n.h.status.clone();
    timeout(Duration::from_secs(20), async {
        loop {
            if path_of(n, peer).is_some_and(|p| p.starts_with(prefix)) {
                return;
            }
            st.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{peer} never via {prefix}: {:?}", n.h.status.borrow()));
}

async fn eventually(what: &str, mut f: impl AsyncFnMut() -> Option<String>) {
    let deadline = std::time::Instant::now() + Duration::from_secs(25);
    let mut last = None;
    while std::time::Instant::now() < deadline {
        match f().await {
            None => return,
            Some(why) => last = Some(why),
        }
        sleep(Duration::from_millis(300)).await;
    }
    panic!("never saw: {what}; last: {last:?}");
}

/// The observation the controller holds for `dev`, from `/api/security`.
fn observation(security: &Value, dev: uuid::Uuid) -> Value {
    security["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == json!(dev))
        .map(|d| d["observation"].clone())
        .unwrap_or(Value::Null)
}

fn link(obs: &Value, peer: uuid::Uuid) -> Value {
    obs["links"]
        .as_array()
        .and_then(|l| l.iter().find(|s| s["peer"] == json!(peer)).cloned())
        .unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_reports_reach_the_controller() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    testing::add_rule(&ctl.app, &["tag:lab"], &["tag:lab"], &["any"]).await;
    let a = join(&ctl, "a", &k, false).await;
    let b = join(&ctl, "b", &k, false).await;
    let c = join(&ctl, "c", &k, true).await;
    wait_path(&a, "b", "direct").await;
    wait_path(&a, "c", "relay").await;
    let (ida, idb, idc) = (a.enr.device_id, b.enr.device_id, c.enr.device_id);
    eventually("path reports at the controller", async || {
        let (s, sec) = testing::admin_call(&ctl, "GET", "/api/security", Some(&cookie), None).await;
        if s != 200 {
            return Some(format!("status {s}"));
        }
        let oa = observation(&sec, ida);
        let oc = observation(&sec, idc);
        // loopback: STUN sees the socket's own address; no port mapping
        let want_net =
            json!({"nat":"no_nat","nat_evidence":1,"port_mapping":"none","public_family":"ipv4"});
        if oa["net"] != want_net || oc["net"] != want_net {
            return Some(format!("net {} / {}", oa["net"], oc["net"]));
        }
        let ab = link(&oa, idb);
        if ab["direct"] != json!(true)
            || ab.get("relay_reason").is_some()
            || ab["policy"] != json!("automatic")
        {
            return Some(format!("a to b {ab}"));
        }
        // c answers no probes: a reports why it stays on the relay
        let ac = link(&oa, idc);
        if ac["direct"] != json!(false)
            || !["probing", "no_response"].contains(&ac["relay_reason"].as_str().unwrap_or(""))
        {
            return Some(format!("a to c {ac}"));
        }
        let ca = link(&oc, ida);
        if ca["relay_reason"] != json!("local_relay_only") || ca["policy"] != json!("relay_only") {
            return Some(format!("c to a {ca}"));
        }
        None
    })
    .await;

    // the read models: every pair, the ratio, one device's paths
    eventually("path read models", async || {
        let (s, mesh) = testing::admin_call(&ctl, "GET", "/api/paths", Some(&cookie), None).await;
        if s != 200 {
            return Some(format!("status {s}"));
        }
        let want =
            json!({"pairs":3,"direct":1,"relay":2,"mixed":0,"unknown":0,"direct_ratio":1.0/3.0});
        if mesh["summary"] != want {
            return Some(format!("summary {}", mesh["summary"]));
        }
        let pair = |x: uuid::Uuid, y: uuid::Uuid| {
            mesh["pairs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| {
                    (p["a"] == json!(x) && p["b"] == json!(y))
                        || (p["a"] == json!(y) && p["b"] == json!(x))
                })
                .cloned()
                .unwrap_or(Value::Null)
        };
        let ab = pair(ida, idb);
        if ab["state"] != json!("direct") || ab["policy"] != json!("automatic") {
            return Some(format!("a-b {ab}"));
        }
        let bc = pair(idb, idc);
        if bc["state"] != json!("relay") {
            return Some(format!("b-c {bc}"));
        }
        if mesh["devices"][ida.to_string()]["net"]["nat"] != json!("no_nat") {
            return Some(format!("devices {}", mesh["devices"]));
        }
        let path = format!("/api/paths/devices/{ida}");
        let (s, dev) = testing::admin_call(&ctl, "GET", &path, Some(&cookie), None).await;
        if s != 200 {
            return Some(format!("device status {s}"));
        }
        let peer = |id: uuid::Uuid| {
            dev["peers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["peer"] == json!(id))
                .cloned()
                .unwrap_or(Value::Null)
        };
        let (pb, pc) = (peer(idb), peer(idc));
        if pb["state"] != json!("direct")
            || pb["rtt_us"].as_u64().is_none()
            || pb["name"] != json!("b")
        {
            return Some(format!("a's path to b {pb}"));
        }
        if pc["state"] != json!("relay")
            || !["probing", "no_response"].contains(&pc["relay_reason"].as_str().unwrap_or(""))
            || pc["reported_policy"] != json!("automatic")
        {
            return Some(format!("a's path to c {pc}"));
        }
        if dev["net"]["public_family"] != json!("ipv4") {
            return Some(format!("a's net {}", dev["net"]));
        }
        None
    })
    .await;
    let missing = format!("/api/paths/devices/{}", uuid::Uuid::new_v4());
    assert_eq!(
        testing::admin_call(&ctl, "GET", &missing, Some(&cookie), None)
            .await
            .0,
        404
    );
    assert_eq!(
        testing::admin_call(&ctl, "GET", "/api/paths", None, None)
            .await
            .0,
        401,
        "a session is required"
    );
    // c goes away: a and b see it as offline at the controller
    c.control.abort();
    c.h.abort();
    eventually("c offline", async || {
        let path = format!("/api/paths/devices/{idb}");
        let (_, dev) = testing::admin_call(&ctl, "GET", &path, Some(&cookie), None).await;
        let pc = dev["peers"]
            .as_array()
            .and_then(|p| p.iter().find(|p| p["peer"] == json!(idc)).cloned())
            .unwrap_or(Value::Null);
        (pc["online"] != json!(false) || pc["relay_reason"] != json!("peer_offline"))
            .then(|| format!("{pc}"))
    })
    .await;
    ctl.abort();
}

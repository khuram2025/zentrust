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
    disco_secret: [u8; 32],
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
    TestNode {
        h,
        enr,
        control,
        disco_secret: keys.disco_secret,
    }
}

/// An ICMP echo request from `src` to `dst`.
fn ping(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20] = 8;
    p
}

/// A UDP packet between the nodes from this source port.
fn udp(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, port: u16) -> Vec<u8> {
    let mut p = ping(src, dst);
    p[9] = 17;
    p[20..22].copy_from_slice(&port.to_be_bytes());
    p[22..24].copy_from_slice(&9u16.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

async fn reaches(from: &TestNode, to: &mut TestNode) -> bool {
    let p = ping(from.enr.overlay_ip, to.enr.overlay_ip);
    from.h.from_os.send(p.clone()).await.unwrap();
    matches!(timeout(Duration::from_secs(5), to.h.to_os.recv()).await, Ok(Some(got)) if got == p)
}

/// Sends `target` a discovery ping sealed with `as_peer`'s key, straight to
/// its socket from a fresh one, as a peer probing for a direct path would.
/// True if an authenticated pong comes back.
async fn probe_answered(target: &TestNode, as_peer: &TestNode) -> bool {
    use zt_wire::disco::{DiscoKey, DiscoMsg};
    let me = DiscoKey::from_secret_bytes(as_peer.disco_secret);
    let them = DiscoKey::from_secret_bytes(target.disco_secret).public();
    let to = target.h.status.borrow().local_addr.unwrap();
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 2048];
    for _ in 0..3 {
        let sealed = me.seal(&them, &DiscoMsg::Ping { tx: [7; 12] }).unwrap();
        sock.send_to(&sealed, to).await.unwrap();
        if let Ok(Ok((n, _))) = timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await
            && matches!(me.open(&them, &buf[..n]), Some(DiscoMsg::Pong { .. }))
        {
            return true;
        }
    }
    false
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

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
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

/// Network path policies reach the nodes, the most restrictive shared one
/// wins, and relay only holds even against a peer that keeps probing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_policy_is_enforced_by_the_nodes() {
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
    let mut a = join(&ctl, "a", &k, false).await;
    let mut b = join(&ctl, "b", &k, false).await;
    wait_path(&a, "b", "direct").await;
    wait_path(&b, "a", "direct").await;
    // an authenticated probe gets an answer while direct paths are allowed
    assert!(probe_answered(&b, &a).await);

    // a route through the mesh that covers b's own address brings a's
    // transport packets back to a: carrying them would wrap them for ever
    let own = a.h.status.borrow().local_addr.unwrap().port();
    let (from, to) = (a.enr.overlay_ip, b.enr.overlay_ip);
    let other = udp(from, to, own ^ 1);
    a.h.from_os.send(udp(from, to, own)).await.unwrap();
    a.h.from_os.send(other.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(5), b.h.to_os.recv()).await;
    assert_eq!(got.unwrap().unwrap(), other, "only the other packet");

    let call = async |m: &str, p: String, body: Value| {
        let (s, r) = testing::admin_call(&ctl, m, &p, Some(&cookie), Some(body)).await;
        assert!((200..300).contains(&s), "{m} {p}: {s} {r}");
        r
    };
    let mut nets = Vec::new();
    for name in ["office", "secure"] {
        let n = call("POST", "/api/networks".into(), json!({ "name": name })).await;
        let id = n["id"].as_str().unwrap().to_string();
        for d in [a.enr.device_id, b.enr.device_id] {
            call("PUT", format!("/api/networks/{id}/members/{d}"), json!({})).await;
        }
        nets.push(id);
    }
    let set = async |net: &str, policy: &str| {
        call(
            "PUT",
            format!("/api/networks/{net}/path-policy"),
            json!({ "policy": policy }),
        )
        .await;
    };
    let reported = async |from: uuid::Uuid, to: uuid::Uuid| {
        let (_, sec) = testing::admin_call(&ctl, "GET", "/api/security", Some(&cookie), None).await;
        link(&observation(&sec, from), to)
    };
    let (ida, idb) = (a.enr.device_id, b.enr.device_id);

    // direct preferred in one network, relay only in the other: relay only
    set(&nets[0], "direct_preferred").await;
    set(&nets[1], "relay_only").await;
    wait_path(&a, "b", "relay").await;
    wait_path(&b, "a", "relay").await;
    eventually("relay only reported", async || {
        let ab = reported(ida, idb).await;
        (ab["policy"] != json!("relay_only")
            || ab["relay_reason"] != json!("policy_relay_only")
            || ab["direct"] != json!(false))
        .then(|| format!("{ab}"))
    })
    .await;
    // traffic still flows, through the relay
    assert!(reaches(&a, &mut b).await);
    assert!(reaches(&b, &mut a).await);
    // a peer probing for a direct path gets no answer and teaches nothing
    assert!(!probe_answered(&b, &a).await);
    sleep(Duration::from_secs(3)).await;
    assert!(path_of(&a, "b").unwrap().starts_with("relay"));
    assert!(path_of(&b, "a").unwrap().starts_with("relay"));

    // relay only lifted: direct preferred and automatic leave automatic
    set(&nets[1], "automatic").await;
    wait_path(&a, "b", "direct").await;
    wait_path(&b, "a", "direct").await;
    eventually("automatic reported", async || {
        let ab = reported(ida, idb).await;
        (ab["policy"] != json!("automatic") || ab["direct"] != json!(true)).then(|| format!("{ab}"))
    })
    .await;
    // both direct preferred
    set(&nets[1], "direct_preferred").await;
    eventually("direct preferred reported", async || {
        let ab = reported(ida, idb).await;
        (ab["policy"] != json!("direct_preferred")).then(|| format!("{ab}"))
    })
    .await;
    assert!(probe_answered(&b, &a).await);

    // the API refuses unknown policies and unknown networks, and audits
    let (s, _) = testing::admin_call(
        &ctl,
        "PUT",
        &format!("/api/networks/{}/path-policy", nets[0]),
        Some(&cookie),
        Some(json!({ "policy": "sometimes" })),
    )
    .await;
    assert_eq!(s, 400);
    let (s, _) = testing::admin_call(
        &ctl,
        "PUT",
        "/api/networks/no-such-network/path-policy",
        Some(&cookie),
        Some(json!({ "policy": "relay_only" })),
    )
    .await;
    assert_eq!(s, 404);
    let (_, log) =
        testing::admin_call(&ctl, "GET", "/api/audit?limit=50", Some(&cookie), None).await;
    let n = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == json!("network.path_policy"))
        .count();
    assert_eq!(n, 4);
    // the mesh view shows each network's policy
    let (_, mesh) = testing::admin_call(&ctl, "GET", "/api/paths", Some(&cookie), None).await;
    let pol: Vec<&str> = mesh["networks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["policy"].as_str().unwrap())
        .collect();
    assert_eq!(pol, ["direct_preferred", "direct_preferred"], "{mesh}");
    ctl.abort();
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
    let mut a = join(&ctl, "a", &k, false).await;
    let mut b = join(&ctl, "b", &k, false).await;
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
        for net in [&oa["net"], &oc["net"]] {
            let mut net = net.clone();
            // the round trip to the relay is measured, and small here
            let rtt = net
                .as_object_mut()
                .and_then(|n| n.remove("relay_rtt_us"))
                .and_then(|v| v.as_u64());
            if net != want_net || rtt.is_none_or(|v| v > 1_000_000) {
                return Some(format!("net {net}, relay {rtt:?}"));
            }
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
            json!({"pairs":3,"direct":1,"relay":2,"mixed":0,"offline":0,"unknown":0,"direct_ratio":1.0/3.0});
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
        if bc["state"] != json!("relay") || bc["relay_rtt_us"].as_u64().is_none() {
            return Some(format!("b-c {bc}"));
        }
        if ab.get("relay_rtt_us").is_some() {
            return Some(format!("a-b is direct {ab}"));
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
    // the history adds up what was seen, per pair and in total
    let at = unix_now();
    testing::sample_paths(&ctl.app, at).await;
    testing::sample_paths(&ctl.app, at).await;
    let get = async |p: String| testing::admin_call(&ctl, "GET", &p, Some(&cookie), None).await;
    let (s, h) = get(format!("/api/paths/history/{idb}/{ida}")).await;
    assert_eq!(s, 200, "{h}");
    let hour = &h["hours"][0];
    assert_eq!((&hour["direct"], &hour["relay"]), (&json!(2), &json!(0)));
    assert!(hour["rtt_us"].as_u64().is_some(), "{h}");
    let (_, h) = get(format!("/api/paths/history/{ida}/{idc}?hours=336")).await;
    assert_eq!(h["direct_ratio"], json!(0.0), "{h}");
    let (_, h) = get("/api/paths/history".into()).await;
    assert_eq!(h["direct_ratio"], json!(2.0 / 6.0), "{h}");
    assert_eq!(get("/api/paths/history?hours=999".into()).await.0, 400);
    // two weeks later it is gone
    testing::sample_paths(&ctl.app, at + 15 * 86_400).await;
    let (_, h) = get("/api/paths/history".into()).await;
    assert_eq!(h["hours"], json!([]), "{h}");

    // a connection test from the console: both devices probe each other
    let test = async |x: uuid::Uuid, y: uuid::Uuid| {
        let body = Some(json!({ "a": x, "b": y }));
        testing::admin_call(&ctl, "POST", "/api/paths/tests", Some(&cookie), body).await
    };
    let (s, ab) = test(ida, idb).await;
    assert_eq!((s, &ab["running"]), (200, &json!(true)), "{ab}");
    assert_eq!(test(idb, ida).await.0, 409, "already being tested");
    let (s, ac) = test(ida, idc).await;
    assert_eq!(s, 200, "{ac}");
    let finished = async |t: &Value| {
        let path = format!("/api/paths/tests/{}", t["id"].as_str().unwrap());
        for _ in 0..60 {
            let (s, r) = get(path.clone()).await;
            assert_eq!(s, 200, "{r}");
            if r["running"] == json!(false) {
                return r;
            }
            sleep(Duration::from_millis(500)).await;
        }
        panic!("the test never finished");
    };
    // b's system answers pings; a's does not, as behind its own firewall
    let system = async {
        while let Some(mut p) = b.h.to_os.recv().await {
            if p[9] == 1 && p[20] == 8 {
                let (src, dst) = p[12..20].split_at_mut(4);
                src.swap_with_slice(dst);
                p[20] = 0;
                b.h.from_os.send(p).await.unwrap();
            }
        }
    };
    let r = tokio::select! {
        r = finished(&ab) => r,
        _ = system => panic!("b stopped"),
    };
    assert_eq!(r["verdict"], json!("direct"), "{r}");
    let ping = |side: &str, field: &str| r[side]["result"]["ping"][field].as_u64().unwrap();
    assert!(ping("a", "answered") >= 3, "{r}");
    assert!(ping("b", "sent") >= 3 && ping("b", "answered") == 0, "{r}");
    while let Ok(p) = a.h.to_os.try_recv() {
        assert_ne!(p[20], 0, "the answers are the test's, not the system's");
    }
    for side in ["a", "b"] {
        let t = &r[side]["result"];
        assert_eq!(r[side]["progress"], json!("done"), "{r}");
        // the relay answers too, although traffic goes directly
        assert!(t["relay"]["answered"].as_u64().unwrap() >= 3, "{r}");
        assert_eq!(t["addresses"][0]["kind"], json!("local"), "{r}");
        assert!(
            t["addresses"][0]["probes"]["rtt_us"].as_u64().is_some(),
            "{r}"
        );
    }
    let shown = r.to_string();
    assert!(!shown.contains("127.0.0.1"), "no address is shown: {shown}");
    let r = finished(&ac).await;
    assert_eq!(r["verdict"], json!("relay"), "{r}");
    let (ta, tc) = (&r["a"]["result"], &r["b"]["result"]);
    assert!(ta["relay"]["answered"].as_u64().unwrap() >= 3, "{r}");
    assert_eq!(ta["addresses"][0]["probes"]["answered"], json!(0), "{r}");
    assert_eq!(tc["relay_reason"], json!("local_relay_only"), "{r}");
    assert_eq!(tc["addresses"], json!([]), "{r}");
    // the test changed nothing about the paths
    wait_path(&a, "b", "direct").await;
    wait_path(&a, "c", "relay").await;
    assert_eq!(test(ida, ida).await.0, 400);
    assert_eq!(test(ida, uuid::Uuid::new_v4()).await.0, 404);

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
        (pc["online"] != json!(false)
            || pc["state"] != json!("offline")
            || pc["relay_reason"] != json!("peer_offline"))
        .then(|| format!("{pc}"))
    })
    .await;
    // one end is enough for a test, none is not
    let (s, r) = test(ida, idc).await;
    assert_eq!((s, &r["b"]["progress"]), (200, &json!("offline")), "{r}");
    a.control.abort();
    b.control.abort();
    eventually("nobody left to test", async || {
        let (s, r) = test(ida, idb).await;
        (s != 409 || !r.to_string().contains("Neither device")).then(|| format!("{s} {r}"))
    })
    .await;
    ctl.abort();
}

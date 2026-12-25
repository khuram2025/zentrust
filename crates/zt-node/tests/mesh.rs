//! End-to-end tests: a real controller (PostgreSQL, TLS, signed maps) with
//! its embedded edge, and nodes with in-memory TUN devices, all on loopback.
//! They cover enrolment, policy enforcement at both ends, the direct and
//! relay paths, revocation, and failing closed when a map expires. NAT
//! behaviour is tested separately by `lab/nat-lab.sh`, which needs root.
//!
//! Needs `ZT_TEST_DATABASE_URL`; see `zt_controller::testing`.

use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::time::{sleep, timeout};
use zt_controller::testing;
use zt_node::control::{self, Enrolment};
use zt_node::keys::DeviceKeys;
use zt_node::node::{self, NodeConfig, NodeHandle};
use zt_node::{MeshState, Update};
use zt_wire::control::EnrolMethod;

struct TestNode {
    identity: [u8; 32],
    h: NodeHandle,
    enr: Enrolment,
}

impl TestNode {
    fn ip(&self) -> Ipv4Addr {
        self.enr.overlay_ip
    }
}

fn logs() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

async fn join(ctl: &zt_controller::Running, name: &str, key: &str, relay_only: bool) -> TestNode {
    join_with(ctl, name, key, relay_only, vec![]).await
}

async fn join_with(
    ctl: &zt_controller::Running,
    name: &str,
    key: &str,
    relay_only: bool,
    routes: Vec<zt_policy::Ipv4Net>,
) -> TestNode {
    join_full(ctl, name, key, relay_only, routes, None, None).await
}

async fn join_full(
    ctl: &zt_controller::Running,
    name: &str,
    key: &str,
    relay_only: bool,
    routes: Vec<zt_policy::Ipv4Net>,
    updater: Option<zt_node::updater::UpdaterConfig>,
    exit_node: Option<&str>,
) -> TestNode {
    join_opts(
        ctl,
        name,
        key,
        relay_only,
        routes,
        updater,
        exit_node,
        false,
        Default::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn join_opts(
    ctl: &zt_controller::Running,
    name: &str,
    key: &str,
    relay_only: bool,
    routes: Vec<zt_policy::Ipv4Net>,
    updater: Option<zt_node::updater::UpdaterConfig>,
    exit_node: Option<&str>,
    edge_udp_blocked: bool,
    plan: zt_node::routed::Routes,
) -> TestNode {
    join_profile(
        ctl,
        name,
        key,
        relay_only,
        routes,
        updater,
        exit_node,
        edge_udp_blocked,
        plan,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn join_profile(
    ctl: &zt_controller::Running,
    name: &str,
    key: &str,
    relay_only: bool,
    routes: Vec<zt_policy::Ipv4Net>,
    updater: Option<zt_node::updater::UpdaterConfig>,
    exit_node: Option<&str>,
    edge_udp_blocked: bool,
    plan: zt_node::routed::Routes,
    primary: Option<String>,
) -> TestNode {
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
    let h = node::spawn_profile(
        NodeConfig {
            name: name.into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            wg_secret: keys.wg_secret,
            disco_secret: keys.disco_secret,
            advertise_local: true,
            relay_only,
            edge_udp_blocked,
            status_file: None,
            lock_file: None,
            exit_node: exit_node.map(str::to_string),
            port_mapping: zt_node::portmap::PortMapping::Off,
            lockdown: Vec::new(),
        },
        plan,
        primary,
    )
    .await
    .unwrap();
    let reach = std::sync::Arc::new(zt_node::reach::Reach::enrolled());
    tokio::spawn(control::relay_stream(
        enr.clone(),
        keys.identity_secret,
        h.want_stream.clone(),
        h.stream.clone(),
        reach.clone(),
    ));
    tokio::spawn(control::run_with_flows(
        enr.clone(),
        keys.identity_secret,
        h.candidates.clone(),
        h.links.clone(),
        h.flows.clone(),
        h.control.clone(),
        None,
        routes,
        updater,
        reach,
    ));
    TestNode {
        h,
        enr,
        identity: keys.identity_secret,
    }
}

/// An ICMP echo request from `src` to `dst`.
fn ping(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20] = 8;
    p[24..26].copy_from_slice(&7u16.to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

/// Return traffic must be an echo reply (type 0), never a new request.
fn ping_reply(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = ping(src, dst, payload);
    p[20] = 0;
    p
}

/// A TCP SYN from `src` to `dst:port`.
fn syn(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p[32] = 0x50;
    p[33] = 0x02;
    p
}

async fn wait_status(h: &NodeHandle, what: &str, f: impl Fn(&zt_node::Status) -> bool) {
    let mut st = h.status.clone();
    timeout(Duration::from_secs(15), async {
        loop {
            if f(&st.borrow_and_update()) {
                return;
            }
            st.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never saw {what}: {:?}", h.status.borrow()));
}

/// Waits until the path to `peer` is `prefix` and a post-quantum key is
/// agreed with it (no tunnel carries traffic before that).
async fn wait_path(n: &TestNode, peer: &str, prefix: &str) {
    wait_status(&n.h, &format!("{peer} via {prefix}, post-quantum"), |s| {
        s.peers
            .iter()
            .any(|p| p.name == peer && p.path.starts_with(prefix) && p.post_quantum)
    })
    .await;
}

async fn delivered(to: &mut TestNode, pkt: &[u8]) {
    let got = timeout(Duration::from_secs(10), to.h.to_os.recv())
        .await
        .expect("packet not delivered")
        .unwrap();
    assert_eq!(got, pkt);
}

async fn not_delivered(to: &mut TestNode) {
    assert!(
        timeout(Duration::from_millis(800), to.h.to_os.recv())
            .await
            .is_err(),
        "packet should have been dropped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_decides_who_talks_and_on_what() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let client_key = testing::setup_key(&ctl.app, &["client"], true).await;
    let db_key = testing::setup_key(&ctl.app, &["db"], false).await;
    let other_key = testing::setup_key(&ctl.app, &["other"], false).await;
    testing::add_rule(
        &ctl.app,
        &["tag:client"],
        &["tag:db"],
        &["tcp:5432", "icmp"],
    )
    .await;

    let mut a = join(&ctl, "a", &client_key, false).await;
    let mut b = join(&ctl, "b", &db_key, false).await;
    let mut c = join(&ctl, "c", &other_key, false).await;
    wait_path(&a, "b", "direct").await;
    wait_path(&b, "a", "direct").await;
    wait_status(&c.h, "c up with no peers", |s| s.state == MeshState::Up).await;
    assert!(c.h.status.borrow().peers.is_empty(), "c may reach nobody");
    assert_eq!(a.h.status.borrow().peers.len(), 1, "a sees only b");

    // a may ping b, and b's reply comes back
    let p = ping(a.ip(), b.ip(), b"hi");
    a.h.from_os.send(p.clone()).await.unwrap();
    delivered(&mut b, &p).await;
    let r = ping_reply(b.ip(), a.ip(), b"reply");
    b.h.from_os.send(r.clone()).await.unwrap();
    delivered(&mut a, &r).await;

    // a may open 5432 but not 22
    let ok = syn(a.ip(), b.ip(), 5432);
    a.h.from_os.send(ok.clone()).await.unwrap();
    delivered(&mut b, &ok).await;
    a.h.from_os.send(syn(a.ip(), b.ip(), 22)).await.unwrap();
    not_delivered(&mut b).await;

    // b may not open anything towards a, including a reverse ping.
    b.h.from_os.send(ping(b.ip(), a.ip(), b"hi")).await.unwrap();
    not_delivered(&mut a).await;
    b.h.from_os.send(syn(b.ip(), a.ip(), 5432)).await.unwrap();
    not_delivered(&mut a).await;

    // c reaches nobody, and nobody reaches c
    c.h.from_os.send(ping(c.ip(), b.ip(), b"x")).await.unwrap();
    not_delivered(&mut b).await;
    a.h.from_os.send(ping(a.ip(), c.ip(), b"x")).await.unwrap();
    not_delivered(&mut c).await;
    assert!(a.h.status.borrow().filtered_packets >= 1);
    ctl.abort();
}

/// Clients report what their filter decided; the controller counts it per
/// rule and logs what a logging rule decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn filter_decisions_reach_counters_and_the_flow_log() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let pool = ctl.app.db.clone();
    // report every 10 seconds (the shortest interval)
    sqlx::query("INSERT INTO settings (key, value) VALUES ('firewall', $1)")
        .bind(serde_json::json!({ "report_interval_secs": 10 }))
        .execute(&pool)
        .await
        .unwrap();
    let client_key = testing::setup_key(&ctl.app, &["client"], false).await;
    let db_key = testing::setup_key(&ctl.app, &["db"], false).await;
    let rule = testing::add_rule(&ctl.app, &["tag:client"], &["tag:db"], &["tcp:5432"]).await;
    sqlx::query("UPDATE rules SET log = true WHERE id = $1")
        .bind(rule)
        .execute(&pool)
        .await
        .unwrap();
    let a = join(&ctl, "a", &client_key, false).await;
    let mut b = join(&ctl, "b", &db_key, false).await;
    wait_path(&a, "b", "direct").await;
    wait_path(&b, "a", "direct").await;
    let ok = syn(a.ip(), b.ip(), 5432);
    a.h.from_os.send(ok.clone()).await.unwrap();
    delivered(&mut b, &ok).await;
    a.h.from_os.send(syn(a.ip(), b.ip(), 22)).await.unwrap();
    not_delivered(&mut b).await;

    let hits = async |id: uuid::Uuid| -> i64 {
        sqlx::query_scalar("SELECT coalesce(max(hits), 0) FROM rule_hits WHERE rule_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while hits(rule).await < 1 || hits(uuid::Uuid::nil()).await < 1 {
        assert!(
            std::time::Instant::now() < deadline,
            "no report arrived: rule {} default deny {}",
            hits(rule).await,
            hits(uuid::Uuid::nil()).await
        );
        sleep(Duration::from_millis(500)).await;
    }
    // both ends saw the connection; the destination's report counts only
    // until the controller knows the source reports too, so in the first
    // interval it may count twice, never more
    assert!((1..=2).contains(&hits(rule).await));
    let logged: (String, i32, String) =
        sqlx::query_as("SELECT action, port, decided_by FROM flow_log WHERE rule_id = $1")
            .bind(rule)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(logged, ("allow".to_string(), 5432, "rule".to_string()));
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_switches_when_only_the_other_edge_responds() {
    let Some(database_url) = testing::fresh_database().await else {
        return;
    };
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let primary = first.local_addr().unwrap();
    let standby = second.local_addr().unwrap();
    let ctl = zt_controller::start(zt_controller::Config {
        database_url,
        state_dir: testing::temp_dir("relay-switchover"),
        device_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        edge_listen: None,
        edges: vec![primary, standby],
        device_url: String::new(),
        names: vec!["localhost".into()],
        console_dir: None,
        overlay_net: "100.64.0.0/10".parse().unwrap(),
        tpm: None,
        release_keys: vec![],
        appliance_dir: zt_controller::testing::temp_dir("appliance"),
    })
    .await
    .unwrap();
    let verifier = zt_wire::control::public_key(&ctl.app.keys.map_key);
    let first_task = tokio::spawn(zt_edge::serve_udp(first, verifier));
    let key = testing::setup_key(&ctl.app, &["switchover"], true).await;
    testing::add_rule(
        &ctl.app,
        &["tag:switchover"],
        &["tag:switchover"],
        &["icmp"],
    )
    .await;
    let mut a = join(&ctl, "left", &key, true).await;
    let mut b = join(&ctl, "right", &key, true).await;
    wait_path(&a, "right", "relay").await;
    eventually("primary delivers", async || reaches_node(&a, &mut b).await).await;
    assert_eq!(a.h.status.borrow().relay_selected, Some(primary));
    let second_task = tokio::spawn(zt_edge::serve_udp(second, verifier));
    // Both relays are live. A redundant datagram must arrive only once.
    sleep(Duration::from_secs(5)).await;
    assert!(reaches_node(&a, &mut b).await);
    assert!(
        timeout(Duration::from_millis(250), b.h.to_os.recv())
            .await
            .is_err()
    );
    first_task.abort();
    let _ = first_task.await;
    // No retry loop or wait for probes before sending the next packet.
    assert!(reaches_node(&a, &mut b).await);
    assert!(reaches_node(&b, &mut a).await);
    eventually("both use the responding relay", async || {
        [&a, &b]
            .iter()
            .all(|node| node.h.status.borrow().relay_selected == Some(standby))
    })
    .await;
    eventually("standby delivers", async || reaches_node(&a, &mut b).await).await;
    eventually("standby delivers replies", async || {
        reaches_node(&b, &mut a).await
    })
    .await;
    second_task.abort();
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_carries_traffic_when_direct_is_impossible() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    testing::add_rule(&ctl.app, &["tag:lab"], &["tag:lab"], &["any"]).await;
    let mut a = join(&ctl, "a", &k, true).await;
    let mut b = join(&ctl, "b", &k, true).await;
    wait_path(&a, "b", "relay").await;
    sleep(Duration::from_millis(500)).await; // relay registration
    let p = ping(a.ip(), b.ip(), b"via relay");
    a.h.from_os.send(p.clone()).await.unwrap();
    delivered(&mut b, &p).await;
    let r = ping(b.ip(), a.ip(), b"back");
    b.h.from_os.send(r.clone()).await.unwrap();
    delivered(&mut a, &r).await;
    ctl.abort();
}

/// A device whose network blocks UDP entirely still joins: after the edge
/// stays silent it relays over TLS to the controller's device listener, and
/// talks to a device on the UDP relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_over_tls_when_udp_is_blocked() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    testing::add_rule(&ctl.app, &["tag:lab"], &["tag:lab"], &["any"]).await;
    let mut a = join(&ctl, "a", &k, true).await;
    let mut b = join_opts(
        &ctl,
        "b",
        &k,
        true,
        vec![],
        None,
        None,
        true,
        Default::default(),
    )
    .await;
    let t0 = std::time::Instant::now();
    let mut st = b.h.status.clone();
    timeout(Duration::from_secs(60), async {
        loop {
            if st.borrow_and_update().relay_transport.as_deref() == Some("tcp") {
                break;
            }
            st.changed().await.unwrap();
        }
    })
    .await
    .expect("b switches to the relay over TLS");
    eprintln!("relay over TLS after {:?}", t0.elapsed());
    assert_eq!(a.h.status.borrow().relay_transport.as_deref(), Some("udp"));
    wait_path(&a, "b", "relay").await;
    sleep(Duration::from_millis(500)).await; // registration over the stream
    let p = ping(a.ip(), b.ip(), b"udp to tls");
    let ok = timeout(Duration::from_secs(20), async {
        loop {
            a.h.from_os.send(p.clone()).await.unwrap();
            if let Ok(Some(got)) = timeout(Duration::from_secs(1), b.h.to_os.recv()).await
                && got == p
            {
                break;
            }
        }
    })
    .await;
    assert!(ok.is_ok(), "a reaches b over the relay");
    let r = ping(b.ip(), a.ip(), b"tls to udp");
    b.h.from_os.send(r.clone()).await.unwrap();
    delivered(&mut a, &r).await;
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spoofed_sources_and_unknown_destinations_are_dropped() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    testing::add_rule(&ctl.app, &["tag:lab"], &["tag:lab"], &["any"]).await;
    let a = join(&ctl, "a", &k, false).await;
    let mut b = join(&ctl, "b", &k, false).await;
    wait_path(&a, "b", "direct").await;
    let p = ping(a.ip(), b.ip(), b"warm up");
    a.h.from_os.send(p.clone()).await.unwrap();
    delivered(&mut b, &p).await;
    a.h.from_os
        .send(ping("100.64.9.9".parse().unwrap(), b.ip(), b"forged"))
        .await
        .unwrap();
    not_delivered(&mut b).await;
    a.h.from_os
        .send(ping(a.ip(), "100.64.0.250".parse().unwrap(), b"stray"))
        .await
        .unwrap();
    not_delivered(&mut b).await;
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_cuts_access_within_seconds() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    testing::add_rule(&ctl.app, &["tag:lab"], &["tag:lab"], &["any"]).await;
    let mut a = join(&ctl, "a", &k, false).await;
    let b = join(&ctl, "b", &k, false).await;
    wait_path(&a, "b", "direct").await;
    let t = std::time::Instant::now();
    testing::set_device_state(&ctl.app, b.enr.device_id, "revoked").await;
    wait_status(&b.h, "b revoked", |s| s.state == MeshState::Revoked).await;
    wait_status(&a.h, "b gone from a", |s| s.peers.is_empty()).await;
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "took {:?}",
        t.elapsed()
    );
    a.h.from_os.send(ping(a.ip(), b.ip(), b"x")).await.unwrap();
    assert!(
        timeout(Duration::from_millis(500), a.h.to_os.recv())
            .await
            .is_err()
    );
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_devices_get_no_peers_until_approved() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    testing::add_rule(&ctl.app, &["tag:lab"], &["tag:lab"], &["any"]).await;
    let a = join(&ctl, "a", &k, false).await;
    let b = join(&ctl, "b", &k, false).await;
    wait_path(&a, "b", "direct").await;
    testing::set_device_state(&ctl.app, b.enr.device_id, "pending").await;
    wait_status(&a.h, "b hidden while pending", |s| s.peers.is_empty()).await;
    testing::set_device_state(&ctl.app, b.enr.device_id, "approved").await;
    wait_path(&a, "b", "direct").await;
    ctl.abort();
}

#[tokio::test]
async fn expired_map_fails_closed() {
    let keys = DeviceKeys::generate();
    let h = node::spawn(NodeConfig {
        name: "x".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: false,
        relay_only: true,
        edge_udp_blocked: false,
        status_file: None,
        lock_file: None,
        exit_node: None,
        port_mapping: zt_node::portmap::PortMapping::Off,
        lockdown: Vec::new(),
    })
    .await
    .unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let peer = zt_wire::control::MapPeer {
        id: uuid::Uuid::from_u128(2),
        name: "p".into(),
        wg_key: zt_wire::Key32([9; 32]),
        disco_key: zt_wire::Key32([8; 32]),
        network_sources: Default::default(),
        overlay_ip: "100.64.0.2".parse().unwrap(),
        allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
        outbound: vec![],
        inbound: vec![],
        lock_sig: None,
        path_policy: Default::default(),
    };
    let map = zt_wire::control::NetworkMap {
        serial: 1,
        issued_at: now,
        expires_at: now + 2,
        device_id: uuid::Uuid::from_u128(1),
        overlay_ip: "100.64.0.1".parse().unwrap(),
        overlay_net: "100.64.0.0/10".parse().unwrap(),
        peers: vec![peer],
        edges: vec!["127.0.0.1:9".parse().unwrap()],
        relay_token: zt_wire::control::RelayToken::issue(
            &signer,
            &zt_wire::Key32([0; 32]),
            now + 2,
        ),
        posture: vec![],
        networks: Default::default(),
        split_dns: Default::default(),
        adapters: Default::default(),
        route_scopes: Default::default(),
        controller_endpoints: vec![],
        posture_interval_secs: 300,
        dns: None,
        update: None,
        lock: vec![],
        lockdown: None,
        health: vec![zt_wire::control::NetworkHealth {
            network_id: "0123456789abcdef".into(),
            status: "at_risk".into(),
            consequence: "warn".into(),
            checks: vec![zt_wire::control::HealthCheck {
                name: "patch".into(),
                severity: "warning".into(),
                outcome: "fail".into(),
                failing_since: Some(now),
                grace_until: Some(now + 600),
            }],
        }],
        flows: None,
        route_checks: None,
        access_until: None,
        verification: None,
    };
    let health = map.health.clone();
    h.control.send(Update::Map(Box::new(map))).await.unwrap();
    wait_status(&h, "map applied", |s| {
        s.state == MeshState::Up && s.peers.len() == 1 && s.health == health
    })
    .await;
    wait_status(&h, "map expired", |s| {
        s.state == MeshState::MapExpired && s.peers.is_empty()
    })
    .await;
}

#[tokio::test]
async fn required_lockdown_is_reported_only_once_in_force() {
    let keys = DeviceKeys::generate();
    let h = node::spawn(NodeConfig {
        name: "x".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: false,
        relay_only: true,
        edge_udp_blocked: false,
        status_file: None,
        lock_file: None,
        exit_node: None,
        port_mapping: zt_node::portmap::PortMapping::Off,
        lockdown: Vec::new(),
    })
    .await
    .unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let required = zt_wire::control::Lockdown {
        lan: true,
        kill_switch: true,
    };
    let map = zt_wire::control::NetworkMap {
        serial: 1,
        issued_at: now,
        expires_at: now + 300,
        device_id: uuid::Uuid::from_u128(1),
        overlay_ip: "100.64.0.1".parse().unwrap(),
        overlay_net: "100.64.0.0/10".parse().unwrap(),
        peers: vec![],
        edges: vec!["127.0.0.1:9".parse().unwrap()],
        relay_token: zt_wire::control::RelayToken::issue(
            &signer,
            &zt_wire::Key32([0; 32]),
            now + 300,
        ),
        posture: vec![],
        networks: Default::default(),
        split_dns: Default::default(),
        adapters: Default::default(),
        route_scopes: Default::default(),
        controller_endpoints: vec![],
        posture_interval_secs: 300,
        dns: None,
        update: None,
        lock: vec![],
        lockdown: Some(required.clone()),
        health: vec![],
        flows: None,
        route_checks: None,
        access_until: None,
        verification: None,
    };
    h.control
        .send(Update::Map(Box::new(map.clone())))
        .await
        .unwrap();
    wait_status(&h, "map applied", |s| s.state == MeshState::Up).await;
    // the requirement reaches the binary at once...
    assert_eq!(*h.map_lockdown.borrow(), Some(required));
    assert!(h.status.borrow().connect_session.is_none());
    // ...but the status claims nothing until the binary has it in place
    // (the status is published every second)
    sleep(Duration::from_millis(2500)).await;
    assert!(
        h.status.borrow().lockdown.is_empty(),
        "{:?}",
        h.status.borrow().lockdown
    );
    h.lockdown_in_force.send_replace(vec!["lan".into()]);
    wait_status(&h, "the LAN lockdown in force", |s| s.lockdown == ["lan"]).await;
    h.lockdown_in_force
        .send_replace(vec!["lan".into(), "kill-switch".into()]);
    wait_status(&h, "both in force", |s| {
        s.lockdown == ["lan", "kill-switch"]
    })
    .await;
    let id = uuid::Uuid::from_u128(42);
    h.control
        .send(Update::ConnectMap(id, Box::new(map)))
        .await
        .unwrap();
    wait_status(&h, "live map", |s| s.connect_session == Some(id)).await;
    assert_eq!(h.status.borrow().connect_routes, Some(vec![]));
    h.control.send(Update::ConnectLost).await.unwrap();
    wait_status(&h, "cached only", |s| s.connect_session.is_none()).await;
    assert!(h.status.borrow().connect_routes.is_none());
    assert_eq!(h.status.borrow().map_serial, Some(1));
}

// ---- zero trust controls ----------------------------------------------------

async fn sql(ctl: &zt_controller::Running, q: &str) {
    sqlx::query(sqlx::AssertSqlSafe(q.to_string()))
        .execute(&ctl.app.db)
        .await
        .unwrap_or_else(|e| panic!("{q}: {e}"));
    ctl.app.hub.mark_dirty();
}

fn unix_now() -> i64 {
    zt_controller::util::now()
}

async fn reaches(from: &TestNode, to: &mut TestNode, dst: Ipv4Addr) -> bool {
    // drain anything queued
    while to.h.to_os.try_recv().is_ok() {}
    let p = ping(from.ip(), dst, b"probe");
    from.h.from_os.send(p.clone()).await.unwrap();
    matches!(
        timeout(Duration::from_millis(1500), to.h.to_os.recv()).await,
        Ok(Some(got)) if got == p
    )
}

async fn reaches_node(from: &TestNode, to: &mut TestNode) -> bool {
    let ip = to.ip();
    reaches(from, to, ip).await
}

async fn eventually(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
        if f().await {
            return;
        }
        sleep(Duration::from_millis(300)).await;
    }
    panic!("never saw: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn time_limited_grant_ends_even_without_the_controller() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    let rule = testing::add_rule(&ctl.app, &["tag:lab"], &["tag:lab"], &["icmp"]).await;
    // long enough for the path to come up on a slow runner (Windows debug
    // builds take several seconds)
    let until = unix_now() + 15;
    sql(
        &ctl,
        &format!("UPDATE rules SET valid_until = {until} WHERE id = '{rule}'"),
    )
    .await;
    let a = join(&ctl, "a", &k, false).await;
    let mut b = join(&ctl, "b", &k, false).await;
    wait_path(&a, "b", "direct").await;
    assert!(
        reaches_node(&a, &mut b).await,
        "allowed while the rule runs"
    );
    // the controller goes away; the device still holds a valid map
    ctl.abort();
    while unix_now() <= until {
        sleep(Duration::from_millis(200)).await;
    }
    sleep(Duration::from_millis(500)).await;
    assert_eq!(a.h.status.borrow().state, MeshState::Up);
    assert!(
        !reaches_node(&a, &mut b).await,
        "the grant ended on the device itself"
    );
}

/// A device whose access ends loses its peers and its peers lose it, while it
/// stays enrolled and connected; renewing brings everything back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_that_ended_comes_back_when_renewed() {
    logs();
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
    let mut b = join(&ctl, "b", &k, false).await;
    wait_path(&a, "b", "direct").await;
    let id = b.enr.device_id;
    // the end passes while everything is connected
    let until = unix_now() + 6;
    sql(
        &ctl,
        &format!("UPDATE devices SET access_until = {until} WHERE id = '{id}'"),
    )
    .await;
    wait_status(&b.h, "b knows the end", |s| {
        s.access_until == Some(until as u64)
    })
    .await;
    assert_eq!(b.h.status.borrow().state, MeshState::Up);
    wait_status(&b.h, "b's access ended", |s| {
        s.state == MeshState::AccessEnded && s.peers.is_empty()
    })
    .await;
    wait_status(&a.h, "b gone from a", |s| s.peers.is_empty()).await;
    assert!(!reaches_node(&a, &mut b).await);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(b.h.status.borrow().state, MeshState::AccessEnded);
    let (s, r) = testing::admin_call(
        &ctl,
        "PUT",
        &format!("/api/devices/{id}/access"),
        Some(&cookie),
        Some(serde_json::json!({ "unlimited": false })),
    )
    .await;
    assert_eq!(s, 200, "{r}");
    wait_status(&b.h, "b is back", |s| {
        s.state == MeshState::Up && s.access_until > Some(until as u64)
    })
    .await;
    wait_path(&a, "b", "direct").await;
    eventually("a reaches b again", async || reaches_node(&a, &mut b).await).await;
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn just_in_time_grant_opens_and_closes_access() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let uid = zt_controller::create_user(&db, "dev", "correct horse 123", None)
        .await
        .unwrap();
    let ck = testing::setup_key(&ctl.app, &["client"], true).await;
    let dk = testing::setup_key(&ctl.app, &["db"], true).await;
    let rule = testing::add_rule(&ctl.app, &["tag:client"], &["tag:db"], &["icmp"]).await;
    sql(
        &ctl,
        &format!("UPDATE rules SET requestable = TRUE WHERE id = '{rule}'"),
    )
    .await;
    let a = join(&ctl, "a", &ck, false).await;
    let mut b = join(&ctl, "b", &dk, false).await;
    let a_id = a.enr.device_id;
    sql(
        &ctl,
        &format!("UPDATE devices SET user_id = '{uid}' WHERE id = '{a_id}'"),
    )
    .await;
    wait_status(&a.h, "a up", |s| s.state == MeshState::Up).await;
    sleep(Duration::from_secs(1)).await;
    assert!(
        a.h.status.borrow().peers.is_empty(),
        "requestable grants nothing yet"
    );
    let req = uuid::Uuid::new_v4();
    sql(&ctl, &format!(
        "INSERT INTO access_requests (id, rule_id, user_id, reason, minutes, state, created_at, expires_at) VALUES ('{req}', '{rule}', '{uid}', 'test', 10, 'approved', 0, {})",
        unix_now() + 600
    ))
    .await;
    wait_path(&a, "b", "direct").await;
    assert!(reaches_node(&a, &mut b).await);
    sql(
        &ctl,
        &format!("UPDATE access_requests SET state = 'cancelled' WHERE id = '{req}'"),
    )
    .await;
    wait_status(&a.h, "grant withdrawn", |s| s.peers.is_empty()).await;
    assert!(!reaches_node(&a, &mut b).await);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn posture_gates_access_and_failing_required_checks_quarantine() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let marker = testing::temp_dir("posture").join("compliant");
    std::fs::write(&marker, b"yes").unwrap();
    // JSON-encoded: a Windows path has backslashes
    let spec = serde_json::json!({ "kind": "file", "path": marker }).to_string();
    sql(&ctl, &format!(
        "INSERT INTO posture_checks (name, spec, required, created_at) VALUES ('marker', '{}', FALSE, 0)",
        spec.replace('\'', "''")
    ))
    .await;
    let ck = testing::setup_key(&ctl.app, &["client"], true).await;
    let dk = testing::setup_key(&ctl.app, &["db"], true).await;
    let pk = testing::setup_key(&ctl.app, &["patch"], true).await;
    let r = testing::add_rule(&ctl.app, &["tag:client"], &["tag:db"], &["icmp"]).await;
    sql(
        &ctl,
        &format!("UPDATE rules SET require_posture = '{{marker}}' WHERE id = '{r}'"),
    )
    .await;
    let fix = testing::add_rule(&ctl.app, &["tag:client"], &["tag:patch"], &["icmp"]).await;
    sql(
        &ctl,
        &format!("UPDATE rules SET remediation = TRUE WHERE id = '{fix}'"),
    )
    .await;
    let a = join(&ctl, "a", &ck, false).await;
    let mut b = join(&ctl, "b", &dk, false).await;
    let mut p = join(&ctl, "p", &pk, false).await;
    // a reports the marker and gets the database
    wait_path(&a, "b", "direct").await;
    assert!(reaches_node(&a, &mut b).await);
    // a required check that a fails quarantines it: only remediation remains
    sql(&ctl, "INSERT INTO posture_checks (name, spec, required, created_at) VALUES ('edr', '{\"kind\":\"process\",\"names\":[\"no-such-edr-agent\"]}', TRUE, 0)").await;
    wait_status(&a.h, "a quarantined", |s| {
        s.peers.len() == 1 && s.peers[0].name == "p"
    })
    .await;
    assert!(!reaches_node(&a, &mut b).await);
    wait_path(&a, "p", "direct").await;
    assert!(reaches_node(&a, &mut p).await, "remediation still works");
    let row: (serde_json::Value,) = sqlx::query_as("SELECT posture FROM devices WHERE id = $1")
        .bind(a.enr.device_id)
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    assert!(row.0.to_string().contains("no-such-edr-agent"), "{}", row.0);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_membership_is_scoped_and_withdraws_the_adapter() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let uid = zt_controller::create_user(
        &db,
        "network-user",
        &format!("Lab-{}-A1", uuid::Uuid::new_v4()),
        None,
    )
    .await
    .unwrap();
    let k = testing::setup_key(&ctl.app, &["client"], true).await;
    let a = join(&ctl, "managed", &k, false).await;
    let b = join(&ctl, "unmanaged", &k, false).await;
    let id = "ac1234567890fade";
    sql(&ctl,&format!("INSERT INTO mesh_networks(id,name,pool,created_at,auto_join) VALUES ('{id}','Branch','10.173.26.0/24',0,true)")).await;
    wait_status(&a.h, "online", |s| s.state == MeshState::Up).await;
    assert!(
        !control::join_network(&b.enr, &b.identity, id)
            .await
            .unwrap()
    );
    sql(
        &ctl,
        &format!(
            "UPDATE devices SET user_id='{uid}' WHERE id='{}'",
            a.enr.device_id
        ),
    )
    .await;
    assert!(
        control::join_network(&a.enr, &a.identity, id)
            .await
            .unwrap()
    );
    wait_status(&a.h, "dedicated adapter", |s| s.adapters.contains_key(id)).await;
    assert!(a.h.status.borrow().peers.is_empty());
    assert!(b.h.status.borrow().adapters.is_empty());
    sql(
        &ctl,
        &format!("DELETE FROM mesh_members WHERE network_id='{id}'"),
    )
    .await;
    wait_status(&a.h, "adapter removed", |s| !s.adapters.contains_key(id)).await;
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_reaches_networks_behind_it() {
    gateway_round_trip(false, false).await;
}

#[tokio::test]
async fn routed_gateway_uses_approved_member_address() {
    gateway_round_trip(true, false).await;
}

#[tokio::test]
async fn member_only_gateway_returns_to_the_correct_interface() {
    gateway_round_trip(true, true).await;
}

async fn gateway_round_trip(routed: bool, native: bool) {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let ck = testing::setup_key(&ctl.app, &["client"], true).await;
    let gk = testing::setup_key(&ctl.app, &["gw"], true).await;
    let id = "f0123456789abcde";
    sql(
        &ctl,
        &format!("INSERT INTO mesh_networks(id,name,created_at) VALUES ('{id}','Lab',0)"),
    )
    .await;
    testing::add_rule(
        &ctl.app,
        &["network:f0123456789abcde"],
        &["net:10.9.0.0/24"],
        &["icmp"],
    )
    .await;
    let lan: zt_policy::Ipv4Net = "10.9.0.0/24".parse().unwrap();
    let mut a = join_profile(
        &ctl,
        "a",
        &ck,
        false,
        vec![],
        None,
        None,
        false,
        Default::default(),
        native.then(|| id.to_string()),
    )
    .await;
    let plan = if routed {
        sql(
            &ctl,
            &format!("UPDATE mesh_networks SET pool='10.201.0.0/24' WHERE id='{id}'"),
        )
        .await;
        zt_node::routed::Routes::parse(
            r#"{"10.9.0.0/24":["f0123456789abcde","10.201.0.0/24"]}"#,
            &[lan],
            "100.64.0.0/10".parse().unwrap(),
        )
        .unwrap()
    } else {
        Default::default()
    };
    let mut gw = join_opts(&ctl, "gw", &gk, false, vec![lan], None, None, false, plan).await;
    let host: Ipv4Addr = "10.9.0.5".parse().unwrap();
    wait_status(&gw.h, "gw up", |s| s.state == MeshState::Up).await;
    sleep(Duration::from_secs(1)).await;
    assert!(
        a.h.status.borrow().peers.is_empty(),
        "route not approved yet"
    );
    assert!(control::join_network(&a.enr, &[9; 32], id).await.is_err());
    assert!(
        !control::join_network(&a.enr, &a.identity, id)
            .await
            .unwrap()
    );
    let gw_id = gw.enr.device_id;
    if routed {
        sql(&ctl,&format!("INSERT INTO settings(key,value) VALUES ('appliance_routes',jsonb_build_object('{gw_id}',jsonb_build_object('10.9.0.0/24','{id}'::text)))")).await;
        sql(
            &ctl,
            &format!("UPDATE mesh_members SET address='10.201.0.8' WHERE network_id='{id}'"),
        )
        .await;
    }
    sql(
        &ctl,
        &format!("UPDATE devices SET approved_routes = '{{10.9.0.0/24}}' WHERE id = '{gw_id}'"),
    )
    .await;
    sleep(Duration::from_secs(1)).await;
    assert!(
        a.h.status.borrow().peers.is_empty(),
        "pending member must not receive routes"
    );
    sql(
        &ctl,
        &format!(
            "UPDATE mesh_members SET approved=true WHERE network_id='{id}' AND device_id='{}'",
            a.enr.device_id
        ),
    )
    .await;
    assert!(
        control::join_network(&a.enr, &a.identity, id)
            .await
            .unwrap()
    );
    wait_path(&a, "gw", "direct").await;
    wait_status(&a.h, "membership displayed", |s| {
        s.networks.get(id).is_some_and(|v| v == "Lab")
    })
    .await;
    assert!(gw.h.status.borrow().networks.is_empty());
    assert_eq!(
        *a.h.routes.borrow(),
        vec![lan],
        "a routes the LAN into the mesh"
    );
    // a reaches a host behind the gateway, and the host's reply comes back
    if routed {
        let member: Ipv4Addr = "10.201.0.8".parse().unwrap();
        let source = if native { member } else { a.ip() };
        if native {
            assert_eq!(a.h.membership.borrow().prefixes(id), vec![lan]);
            a.h.from_os
                .send(ping(a.ip(), host, b"spoof"))
                .await
                .unwrap();
            not_delivered(&mut gw).await;
        }
        eventually("member IP on LAN",async || {
            a.h.from_os.send(ping(source,host,b"probe")).await.unwrap();
            matches!(timeout(Duration::from_secs(1),gw.h.to_os.recv()).await, Ok(Some(p)) if p[12..16]==member.octets() && p[16..20]==host.octets())
        }).await;
        gw.h.from_os
            .send(ping_reply(host, member, b"probe"))
            .await
            .unwrap();
        let p = timeout(Duration::from_secs(2), a.h.to_os.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p[12..16], host.octets());
        assert_eq!(p[16..20], source.octets());
        sql(
            &ctl,
            &format!("DELETE FROM mesh_members WHERE network_id='{id}'"),
        )
        .await;
        wait_status(&a.h, "membership removed", |s| !s.networks.contains_key(id)).await;
        a.h.from_os
            .send(ping(source, host, b"probe"))
            .await
            .unwrap();
        not_delivered(&mut gw).await;
        ctl.abort();
        return;
    }
    eventually("ping through the gateway", async || {
        reaches(&a, &mut gw, host).await
    })
    .await;
    let reply = ping_reply(host, a.ip(), b"probe");
    gw.h.from_os.send(reply.clone()).await.unwrap();
    delivered(&mut a, &reply).await;
    // other networks and other ports stay closed
    assert!(!reaches(&a, &mut gw, "10.9.1.5".parse().unwrap()).await);
    a.h.from_os.send(syn(a.ip(), host, 22)).await.unwrap();
    not_delivered(&mut gw).await;
    // the gateway's own address is not part of the grant
    assert!(!reaches_node(&a, &mut gw).await);
    ctl.abort();
}

/// A gateway that is connected but no longer reaches the network behind it
/// says so itself, and clients move to the other gateway.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_that_lost_its_network_is_left() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let ck = testing::setup_key(&ctl.app, &["client"], true).await;
    let gk = testing::setup_key(&ctl.app, &["gw"], true).await;
    testing::add_rule(&ctl.app, &["tag:client"], &["net:192.0.2.0/24"], &["icmp"]).await;
    let lan: zt_policy::Ipv4Net = "192.0.2.0/24".parse().unwrap();
    let local: zt_policy::Ipv4Net = "127.0.0.0/8".parse().unwrap();
    let a = join(&ctl, "a", &ck, false).await;
    let mut first = join_with(&ctl, "first", &gk, false, vec![lan, local]).await;
    let mut second = join_with(&ctl, "second", &gk, false, vec![lan]).await;
    let id = first.enr.device_id;
    for gw in [&first, &second] {
        wait_status(&gw.h, "gateway up", |s| s.state == MeshState::Up).await;
    }
    sql(
        &ctl,
        "UPDATE devices SET approved_routes = advertised_routes",
    )
    .await;
    sql(
        &ctl,
        &format!("INSERT INTO route_settings (gateway_id, prefix, priority, updated_at) VALUES ('{id}', '{lan}', 1, 0)"),
    )
    .await;
    wait_path(&a, "first", "direct").await;
    let host: Ipv4Addr = "192.0.2.77".parse().unwrap();
    eventually("the preferred gateway serves", async || {
        reaches(&a, &mut first, host).await
    })
    .await;
    // one target answers; the other address is reserved for documentation,
    // so nothing ever answers there
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    sql(
        &ctl,
        &format!(
            "INSERT INTO route_settings (gateway_id, prefix, check_target, check_port, updated_at) VALUES ('{id}', '{local}', '127.0.0.1', {port}, 0)"
        ),
    )
    .await;
    sql(
        &ctl,
        "UPDATE route_settings SET check_target = '192.0.2.1', check_port = 9 WHERE priority = 1",
    )
    .await;
    wait_path(&a, "second", "direct").await;
    eventually("the other gateway serves", async || {
        reaches(&a, &mut second, host).await
    })
    .await;
    assert!(!reaches(&a, &mut first, host).await);
    let found = ctl.app.route_checks.current();
    let state = |net: zt_policy::Ipv4Net| {
        found[&(id, net.to_string())]
            .verdict
            .as_ref()
            .map(|v| v.down)
    };
    assert_eq!((state(lan), state(local)), (Some(true), Some(false)));
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_gateway_carries_internet_traffic_only_for_who_chose_it() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let ck = testing::setup_key(&ctl.app, &["client"], true).await;
    let xk = testing::setup_key(&ctl.app, &["exit"], true).await;
    testing::add_rule(&ctl.app, &["tag:client"], &["net:0.0.0.0/0"], &["icmp"]).await;
    let any: zt_policy::Ipv4Net = "0.0.0.0/0".parse().unwrap();
    let mut a = join_full(&ctl, "a", &ck, false, vec![], None, Some("x")).await;
    let b = join(&ctl, "b", &ck, false).await;
    let mut x = join_with(&ctl, "x", &xk, false, vec![any]).await;
    wait_status(&x.h, "x up", |s| s.state == MeshState::Up).await;
    let x_id = x.enr.device_id;
    sql(
        &ctl,
        &format!("UPDATE devices SET approved_routes = '{{0.0.0.0/0}}' WHERE id = '{x_id}'"),
    )
    .await;
    wait_path(&a, "x", "direct").await;
    wait_path(&b, "x", "direct").await;
    wait_status(&a.h, "a uses x as exit", |s| {
        s.exit_via.as_deref() == Some("x")
    })
    .await;
    // the default route is not handed to the OS as an ordinary route:
    // exit routing is set up separately, so the tunnel's own traffic
    // keeps using the physical network
    assert!(!a.h.routes.borrow().contains(&any));
    let internet: Ipv4Addr = "8.8.8.8".parse().unwrap();
    eventually("ping through the exit", async || {
        reaches(&a, &mut x, internet).await
    })
    .await;
    let reply = ping_reply(internet, a.ip(), b"probe");
    x.h.from_os.send(reply.clone()).await.unwrap();
    delivered(&mut a, &reply).await;
    // b did not choose an exit: its internet traffic stays off the mesh
    assert_eq!(b.h.status.borrow().exit_via, None);
    assert!(!reaches(&b, &mut x, internet).await);
    // the internet grant opens neither the gateway's own address nor the
    // private networks around it
    assert!(!reaches_node(&a, &mut x).await);
    assert!(!reaches(&a, &mut x, "192.168.1.10".parse().unwrap()).await);
    // and the gateway cannot pass off private sources as internet replies
    x.h.from_os
        .send(ping("10.0.0.9".parse().unwrap(), a.ip(), b"spoof"))
        .await
        .unwrap();
    not_delivered(&mut a).await;
    ctl.abort();
}

fn dns_query(src: Ipv4Addr, name: &str) -> Vec<u8> {
    let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let total = 28 + q.len();
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&zt_wire::control::DNS_IP.octets());
    p.extend_from_slice(&5353u16.to_be_bytes());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&((8 + q.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&q);
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mesh_dns_answers_peer_names_only() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let ck = testing::setup_key(&ctl.app, &["client"], true).await;
    let dk = testing::setup_key(&ctl.app, &["db"], true).await;
    testing::add_rule(&ctl.app, &["tag:client"], &["tag:db"], &["icmp"]).await;
    let mut a = join(&ctl, "laptop", &ck, false).await;
    let b = join(&ctl, "Billing DB", &dk, false).await;
    let hk = testing::setup_key(&ctl.app, &["other"], true).await;
    let _c = join(&ctl, "hidden", &hk, false).await;
    wait_path(&a, "Billing DB", "direct").await;
    wait_status(&a.h, "dns domain", |_| a.h.dns_domain.borrow().is_some()).await;
    a.h.from_os
        .send(dns_query(a.ip(), "billing-db.zt.internal"))
        .await
        .unwrap();
    let r = timeout(Duration::from_secs(5), a.h.to_os.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&r[r.len() - 4..], &b.ip().octets(), "A record for the peer");
    a.h.from_os
        .send(dns_query(a.ip(), "hidden.zt.internal"))
        .await
        .unwrap();
    let r = timeout(Duration::from_secs(5), a.h.to_os.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r[28 + 3] & 0x0f,
        3,
        "a device a cannot reach does not exist"
    );
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_enrolment_by_code() {
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let uid = zt_controller::create_user(&db, "dev", "correct horse 123", None)
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, uid).await;
    let keys = DeviceKeys::generate();
    let url = format!("https://localhost:{}", ctl.device_addr.port());
    let (code_tx, mut code_rx) = tokio::sync::mpsc::unbounded_channel();
    let pin = ctl.app.keys.pin.clone();
    let enrolment = tokio::spawn(async move {
        control::enrol(
            &url,
            &pin,
            &keys,
            "laptop",
            "linux test",
            EnrolMethod::Browser,
            |p| {
                let _ = code_tx.send(p.code.clone());
            },
        )
        .await
    });
    let code = timeout(Duration::from_secs(10), code_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code.len(), 9, "{code}");
    // a wrong code finds nothing; the right one shows the device
    let (s, _) =
        testing::admin_call(&ctl, "GET", "/api/me/enrol/AAAA-AAAA", Some(&cookie), None).await;
    assert_eq!(s, 404);
    let typed = code.to_lowercase().replace('-', "");
    let (s, d) = testing::admin_call(
        &ctl,
        "GET",
        &format!("/api/me/enrol/{typed}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!((s, d["name"].as_str()), (200, Some("laptop")), "{d}");
    // without a session nothing happens
    let (s, _) = testing::admin_call(
        &ctl,
        "POST",
        &format!("/api/me/enrol/{code}/approve"),
        None,
        None,
    )
    .await;
    assert_eq!(s, 401);
    let (s, r) = testing::admin_call(
        &ctl,
        "POST",
        &format!("/api/me/enrol/{code}/approve"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(s, 200, "{r}");
    let enr = timeout(Duration::from_secs(10), enrolment)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(enr.overlay_ip.to_string(), r["ip"].as_str().unwrap());
    let owner: Option<uuid::Uuid> = sqlx::query_scalar("SELECT user_id FROM devices WHERE id = $1")
        .bind(enr.device_id)
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    assert_eq!(
        owner,
        Some(uid),
        "the device belongs to the user who entered the code"
    );
    let end: Option<i64> = sqlx::query_scalar("SELECT access_until FROM devices WHERE id = $1")
        .bind(enr.device_id)
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    assert!(
        end.is_some_and(|t| (t - unix_now() - 180 * 86_400).abs() < 60),
        "its access ends unless it is renewed: {end:?}"
    );
    // the code cannot be used twice
    let (s, _) = testing::admin_call(
        &ctl,
        "POST",
        &format!("/api/me/enrol/{code}/approve"),
        Some(&cookie),
        None,
    )
    .await;
    assert!(s == 404 || s == 410, "{s}");
    ctl.abort();
}

/// A device that enrolls with a network's setup key is a member at once; with
/// the network's addresses used up it is enrolled and waits to be let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_networks_setup_key_joins_its_network() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    // a /29 holds six devices
    let (s, net) = testing::admin_call(
        &ctl,
        "POST",
        "/api/networks",
        Some(&cookie),
        Some(serde_json::json!({ "name": "Kiosks", "pool": "10.61.7.0/29" })),
    )
    .await;
    assert_eq!(s, 200, "{net}");
    let net = net["id"].as_str().unwrap();
    let (s, k) = testing::admin_call(
        &ctl,
        "POST",
        "/api/setup-keys",
        Some(&cookie),
        Some(serde_json::json!({ "name": "kiosks", "reusable": true, "expires_in_hours": 1, "network_id": net })),
    )
    .await;
    assert_eq!(s, 200, "{k}");
    let url = format!("https://localhost:{}", ctl.device_addr.port());
    let mut enrolled = Vec::new();
    for n in 0..7 {
        let key = k["key"].as_str().unwrap().to_string();
        let r = control::enrol(
            &url,
            &ctl.app.keys.pin,
            &DeviceKeys::generate(),
            &format!("kiosk-{n}"),
            "test",
            EnrolMethod::SetupKey { key },
            |_| {},
        )
        .await
        .expect("enrolment");
        enrolled.push(r.device_id);
    }
    let rows: Vec<(uuid::Uuid, bool, Option<String>)> = sqlx::query_as(
        "SELECT device_id, approved, address FROM mesh_members WHERE network_id = $1",
    )
    .bind(net)
    .fetch_all(&ctl.app.db)
    .await
    .unwrap();
    assert_eq!(rows.len(), 7);
    for (device, approved, address) in rows {
        let last = device == enrolled[6];
        assert_eq!((approved, address.is_some()), (!last, !last));
    }
    ctl.abort();
}

// A child process isolates the managed service flag from the other tests.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn portal_update_roundtrip() {
    if std::env::var("ZT_CONNECT_UPDATES").as_deref() != Ok("1") {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "portal_update_roundtrip"])
            .env("ZT_CONNECT_UPDATES", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let key = testing::setup_key(&ctl.app, &["lab"], true).await;
    let keys = DeviceKeys::generate();
    let enr = control::enrol(
        &format!("https://localhost:{}", ctl.device_addr.port()),
        &ctl.app.keys.pin,
        &keys,
        "portal",
        "windows",
        EnrolMethod::SetupKey { key },
        |_| {},
    )
    .await
    .unwrap();
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let reader = zt_controller::create_user(&db, "viewer", "correct horse 123", Some("auditor"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let view = testing::session_cookie(&ctl.app, reader).await;
    let path = format!("/api/updates/portal/{}", enr.device_id);
    let id = enr.device_id;
    let profile = testing::temp_dir("portal");
    let (_c, candidates) = tokio::sync::watch::channel(vec![]);
    let (_l, links) = tokio::sync::watch::channel(Default::default());
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let task = tokio::spawn(control::run(
        enr,
        keys.identity_secret,
        candidates,
        links,
        tx,
        Some(profile.join("map.json")),
        vec![],
        None,
    ));
    timeout(Duration::from_secs(10), async {
        // the state of the control channel is reported before the first map
        while !matches!(rx.recv().await.unwrap(), node::Update::Map(_)) {}
    })
    .await
    .unwrap();
    let (code, list) = testing::admin_call(&ctl, "GET", "/api/updates", Some(&cookie), None).await;
    assert_eq!(code, 200);
    assert_eq!(list["accepts_updates"], false);
    assert_eq!(list["clients"][0]["connection"]["enabled"], true);
    let (code, net) = testing::admin_call(
        &ctl,
        "POST",
        "/api/networks",
        Some(&cookie),
        Some(serde_json::json!({"name":"Test split DNS"})),
    )
    .await;
    assert_eq!(code, 200);
    let net = net["id"].as_str().unwrap();
    let dns = format!("/api/networks/{net}/dns");
    let rule = serde_json::json!([{"domain":"Lab.Test.","server":"10.10.0.53"}]);
    assert_eq!(
        testing::admin_call(&ctl, "PUT", &dns, Some(&view), Some(rule.clone()))
            .await
            .0,
        403
    );
    assert_eq!(
        testing::admin_call(&ctl, "PUT", &dns, Some(&cookie), Some(rule))
            .await
            .0,
        204
    );
    let member = format!("/api/networks/{net}/members/{id}");
    for (method, present) in [("PUT", true), ("DELETE", false)] {
        assert_eq!(
            testing::admin_call(&ctl, method, &member, Some(&cookie), None)
                .await
                .0,
            204
        );
        timeout(Duration::from_secs(12), async {
            loop {
                if let Update::Map(m) = rx.recv().await.unwrap()
                    && m.networks.contains_key(net) == present
                {
                    assert_eq!(m.split_dns.contains_key(net), present);
                    if present {
                        assert_eq!(m.split_dns[net]["lab.test"].to_string(), "10.10.0.53");
                    }
                    break;
                }
            }
        })
        .await
        .unwrap();
    }
    assert_eq!(
        testing::admin_call(
            &ctl,
            "PUT",
            &dns,
            Some(&cookie),
            Some(serde_json::json!([]))
        )
        .await
        .0,
        204
    );
    assert_eq!(
        testing::admin_call(&ctl, "POST", &path, Some(&view), None)
            .await
            .0,
        403
    );
    let (code, result) = testing::admin_call(&ctl, "POST", &path, Some(&cookie), None).await;
    assert_eq!(code, 200);
    let file = profile.join("portal-update.request");
    eventually("portal check delivered", || async { file.is_file() }).await;
    let msg: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(msg["request"], result["request"]);
    assert_eq!(msg.as_object().unwrap().len(), 2);
    assert_eq!(
        testing::admin_call(&ctl, "POST", &path, Some(&cookie), None)
            .await
            .0,
        409
    );
    let response =
        serde_json::json!({"request":result["request"],"type":"portal_result","status":"current"});
    std::fs::write(profile.join("portal-update.status"), response.to_string()).unwrap();
    eventually("client status visible", || async {
        let (_, v) = testing::admin_call(&ctl, "GET", "/api/updates", Some(&cookie), None).await;
        v["clients"][0]["connection"]["last"]["status"] == "current"
    })
    .await;
    testing::set_device_state(&ctl.app, id, "revoked").await;
    assert_eq!(
        testing::admin_call(&ctl, "POST", &path, Some(&cookie), None)
            .await
            .0,
        404
    );
    task.abort();
    std::fs::remove_dir_all(profile).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_feed_requires_approved_device_and_known_file() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    let profile = testing::temp_dir("connect-profile");
    let keys = DeviceKeys::load_or_create(&profile.join("node.key")).unwrap();
    let enr = control::enrol(
        &format!("https://localhost:{}", ctl.device_addr.port()),
        &ctl.app.keys.pin,
        &keys,
        "connect",
        "windows",
        EnrolMethod::SetupKey { key: k },
        |_| {},
    )
    .await
    .unwrap();
    enr.save(&profile).unwrap();
    let dir = ctl.app.cfg.state_dir.join("connect-stable");
    std::fs::create_dir_all(&dir).unwrap();
    let get = |file| {
        std::process::Command::new(env!("CARGO_BIN_EXE_zt-node"))
            .arg("--state-dir")
            .arg(&profile)
            .arg("connect-feed")
            .arg(file)
            .output()
            .unwrap()
    };
    assert!(!get("release.json").status.success());
    for (file, size) in [
        ("release.json", 209),
        ("release.sig", 384),
        ("agent.msi", 4_000_000),
    ] {
        let payload: Vec<_> = (0..size).map(|i| (i % 256) as u8).collect();
        std::fs::write(dir.join(file), &payload).unwrap();
        let result = get(file);
        assert!(result.status.success());
        assert!(result.stdout == payload);
    }
    std::fs::write(dir.join("release.json"), vec![0; 8193]).unwrap();
    assert!(!get("release.json").status.success());
    std::fs::write(dir.join("other"), b"not served").unwrap();
    assert!(
        control::get_bytes(
            &enr.controller,
            &enr.pin,
            &keys.identity_secret,
            "/v1/connect-feed/other",
            1024
        )
        .await
        .is_err()
    );
    sqlx::query("UPDATE devices SET state = 'revoked' WHERE id = $1")
        .bind(enr.device_id)
        .execute(&ctl.app.db)
        .await
        .unwrap();
    assert!(!get("agent.msi").status.success());
    std::fs::remove_dir_all(profile).unwrap();
}

/// The administrator offers a signed client release; the device downloads it
/// over its pinned channel, checks it against the release key built into it
/// and stages it for the root update unit. Releases the device's keys do
/// not trust never reach it, and a file changed on the controller is
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_client_update_is_offered_and_staged() {
    use sha2::Digest;
    use zt_wire::update::{Kind, Manifest, SignedManifest, hex, this_platform};
    logs();
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let k = testing::setup_key(&ctl.app, &["lab"], true).await;
    let release = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let trusted = vec![zt_wire::control::public_key(&release)];
    let staging = testing::temp_dir("updates");
    let a = join_full(
        &ctl,
        "laptop",
        &k,
        false,
        vec![],
        Some(zt_node::updater::UpdaterConfig {
            dir: staging.clone(),
            keys: trusted.clone(),
            current: env!("CARGO_PKG_VERSION").into(),
            install_now: false,
        }),
        None,
    )
    .await;
    // wait until the controller knows the device's platform
    let id = a.enr.device_id;
    eventually("device reports its platform", || async {
        sqlx::query_scalar::<_, String>("SELECT platform FROM devices WHERE id = $1")
            .bind(id)
            .fetch_one(&ctl.app.db)
            .await
            .unwrap()
            == this_platform()
    })
    .await;

    // the client only installs its own platform's installer kind
    let kind = zt_wire::update::kind_for(&this_platform()).expect("a supported platform");
    let ext = match kind {
        Kind::Deb => "deb",
        Kind::Msi => "msi",
        Kind::Pkg => "pkg",
        Kind::Rpm => "rpm",
    };
    let package = format!("pretend this is zentrust-node_9.0.0.{ext}").into_bytes();
    let manifest = |version: &str| Manifest {
        product: "zt-node".into(),
        platform: this_platform(),
        version: version.into(),
        kind,
        file_name: format!("zentrust-node.{ext}"),
        sha256: hex(&sha2::Sha256::digest(&package)),
        size: package.len() as u64,
        released_at: 0,
    };
    // the controller refuses releases its keys do not trust
    let rogue = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let forged = SignedManifest::sign(&manifest("9.0.0"), &rogue);
    assert!(
        zt_controller::updates::add(
            &ctl.app.db,
            &ctl.app.cfg.state_dir,
            &trusted,
            &forged,
            &package
        )
        .await
        .is_err()
    );
    let signed = SignedManifest::sign(&manifest("9.0.0"), &release);
    let m = zt_controller::updates::add(
        &ctl.app.db,
        &ctl.app.cfg.state_dir,
        &trusted,
        &signed,
        &package,
    )
    .await
    .unwrap();
    // added but not offered: nothing happens
    sleep(Duration::from_secs(2)).await;
    assert!(!staging.join("pending").exists());
    sqlx::query("UPDATE updates SET offered = TRUE WHERE sha256 = $1")
        .bind(&m.sha256)
        .execute(&ctl.app.db)
        .await
        .unwrap();
    ctl.app.hub.mark_dirty();
    eventually("update staged", || async {
        staging.join("pending").exists()
    })
    .await;
    let staged = staging.join(format!("zentrust-{}.{ext}", m.sha256));
    assert_eq!(std::fs::read(&staged).unwrap(), package);

    // a file altered on the controller is refused by the device
    std::fs::remove_file(staging.join("pending")).unwrap();
    std::fs::remove_file(&staged).unwrap();
    std::fs::write(
        zt_controller::updates::dir(&ctl.app.cfg.state_dir).join(&m.sha256),
        b"tampered on the controller",
    )
    .unwrap();
    // withdraw and offer again, so the device is sent the offer once more
    for offered in [false, true] {
        sqlx::query("UPDATE updates SET offered = $2 WHERE sha256 = $1")
            .bind(&m.sha256)
            .bind(offered)
            .execute(&ctl.app.db)
            .await
            .unwrap();
        ctl.app.hub.mark_dirty();
        sleep(Duration::from_millis(1500)).await;
    }
    sleep(Duration::from_secs(2)).await;
    assert!(!staging.join("pending").exists(), "tampered file staged");
}

// ---- network lock -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_lock_keeps_out_devices_no_lock_key_signed() {
    use zt_wire::lock::{LockState, LockUpdate, sign_device};
    logs();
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

    // an administrator turns the lock on with a key the controller never sees
    let lock_key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let lock_pub = zt_wire::control::public_key(&lock_key);
    let genesis = LockUpdate::sign(
        LockState {
            version: 1,
            keys: vec![lock_pub],
        },
        &lock_key,
    );
    let call = |m: &'static str, p: &'static str, body: Option<serde_json::Value>| {
        let (ctl, cookie) = (&ctl, cookie.clone());
        async move { testing::admin_call(ctl, m, p, Some(&cookie), body).await }
    };
    let (s, _) = call(
        "POST",
        "/api/lock/updates",
        Some(serde_json::to_value(&genesis).unwrap()),
    )
    .await;
    assert_eq!(s, 204);
    // nobody is signed yet, so the devices drop each other
    wait_status(&a.h, "a enforces the lock", |s| {
        s.lock.as_ref().is_some_and(|l| l.enabled()) && s.peers.is_empty()
    })
    .await;

    // the administrator signs both devices from the lock file
    let (s, lock) = call("GET", "/api/lock", None).await;
    assert_eq!(s, 200);
    assert_eq!(lock["devices"].as_array().unwrap().len(), 2);
    let sigs: Vec<serde_json::Value> = lock["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            let wg = zt_wire::Key32::from_base64(d["wg_key"].as_str().unwrap()).unwrap();
            let disco = zt_wire::Key32::from_base64(d["disco_key"].as_str().unwrap()).unwrap();
            serde_json::json!({ "device_id": d["id"], "signature": sign_device(&lock_key, &wg, &disco) })
        })
        .collect();
    let (s, _) = call(
        "POST",
        "/api/lock/signatures",
        Some(serde_json::json!(sigs)),
    )
    .await;
    assert_eq!(s, 200);
    wait_path(&a, "b", "direct").await;
    assert!(reaches_node(&a, &mut b).await, "signed devices talk");

    // a device the controller admits on its own stays invisible
    let c = join(&ctl, "c", &k, false).await;
    wait_status(&c.h, "c took the lock state", |s| s.lock.is_some()).await;
    sleep(Duration::from_secs(2)).await;
    assert!(a.h.status.borrow().peers.iter().all(|p| p.name != "c"));
    // c may list a and b (they are signed), but neither accepts c

    // a signature made with a key the lock does not trust is refused
    let rogue = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let (_, lock) = call("GET", "/api/lock", None).await;
    let cdev = lock["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "c")
        .unwrap()
        .clone();
    let wg = zt_wire::Key32::from_base64(cdev["wg_key"].as_str().unwrap()).unwrap();
    let disco = zt_wire::Key32::from_base64(cdev["disco_key"].as_str().unwrap()).unwrap();
    let (s, _) = call(
        "POST",
        "/api/lock/signatures",
        Some(serde_json::json!([{ "device_id": cdev["id"], "signature": sign_device(&rogue, &wg, &disco) }])),
    )
    .await;
    assert_eq!(s, 400);
    // and a compromised controller writing one into its database gains
    // nothing: devices check signatures themselves
    sql(
        &ctl,
        &format!(
            "UPDATE devices SET lock_sig = '{}' WHERE name = 'c'",
            serde_json::to_string(&sign_device(&rogue, &wg, &disco)).unwrap()
        ),
    )
    .await;
    // nor does replacing the lock with its own genesis
    sql(&ctl, "DELETE FROM lock_updates").await;
    let evil = LockUpdate::sign(
        LockState {
            version: 1,
            keys: vec![zt_wire::control::public_key(&rogue)],
        },
        &rogue,
    );
    sql(
        &ctl,
        &format!(
            "INSERT INTO lock_updates (version, body, created_at) VALUES (1, '{}', 0)",
            serde_json::to_string(&evil).unwrap()
        ),
    )
    .await;
    ctl.app.hub.mark_dirty();
    sleep(Duration::from_secs(2)).await;
    assert!(
        a.h.status.borrow().peers.iter().all(|p| p.name != "c"),
        "c still kept out"
    );
    assert_eq!(
        a.h.status.borrow().lock.as_ref().unwrap().keys,
        vec![lock_pub]
    );
    c.h.from_os.send(ping(c.ip(), a.ip(), b"x")).await.unwrap();
    not_delivered(&mut a).await;
    ctl.abort();
}

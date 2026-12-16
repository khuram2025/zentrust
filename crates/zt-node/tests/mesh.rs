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
    let keys = DeviceKeys::generate();
    let url = format!("https://localhost:{}", ctl.device_addr.port());
    let enr = control::enrol(
        &url,
        &ctl.app.keys.pin,
        &keys,
        name,
        "test",
        EnrolMethod::SetupKey { key: key.into() },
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
        status_file: None,
    })
    .await
    .unwrap();
    tokio::spawn(control::run(
        enr.clone(),
        keys.identity_secret,
        h.candidates.clone(),
        h.control.clone(),
        None,
    ));
    TestNode { h, enr }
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

async fn wait_path(n: &TestNode, peer: &str, prefix: &str) {
    wait_status(&n.h, &format!("{peer} via {prefix}"), |s| {
        s.peers
            .iter()
            .any(|p| p.name == peer && p.path.starts_with(prefix))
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
    let r = ping(b.ip(), a.ip(), b"reply");
    b.h.from_os.send(r.clone()).await.unwrap();
    delivered(&mut a, &r).await;

    // a may open 5432 but not 22
    let ok = syn(a.ip(), b.ip(), 5432);
    a.h.from_os.send(ok.clone()).await.unwrap();
    delivered(&mut b, &ok).await;
    a.h.from_os.send(syn(a.ip(), b.ip(), 22)).await.unwrap();
    not_delivered(&mut b).await;

    // b may not open anything towards a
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
        status_file: None,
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
        overlay_ip: "100.64.0.2".parse().unwrap(),
        allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
        outbound: vec![],
        inbound: vec![],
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
    };
    h.control.send(Update::Map(Box::new(map))).await.unwrap();
    wait_status(&h, "map applied", |s| {
        s.state == MeshState::Up && s.peers.len() == 1
    })
    .await;
    wait_status(&h, "map expired", |s| {
        s.state == MeshState::MapExpired && s.peers.is_empty()
    })
    .await;
}

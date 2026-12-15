//! End-to-end tests of two nodes and an edge on loopback, with in-memory TUN
//! devices. They cover the direct path, the relay path, and the rule that a
//! peer can only send from its own overlay address. NAT behaviour is tested
//! separately by `lab/nat-lab.sh`, which needs root.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};
use zt_node::keys::DeviceKeys;
use zt_node::node::{self, NodeConfig, NodeHandle};

async fn edge() -> (SocketAddr, SocketAddr) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addrs = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
    tokio::spawn(zt_edge::serve(udp, tcp));
    addrs
}

async fn node(
    name: &str,
    ip: &str,
    edge: (SocketAddr, SocketAddr),
    relay_only: bool,
) -> NodeHandle {
    let keys = DeviceKeys::generate();
    node::spawn(NodeConfig {
        name: name.into(),
        overlay_ip: ip.parse().unwrap(),
        listen: "127.0.0.1:0".parse().unwrap(),
        edge_udp: edge.0,
        edge_tcp: edge.1,
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: true,
        relay_only,
        status_file: None,
    })
    .await
    .unwrap()
}

/// A minimal IPv4 packet (ICMP echo request) from `src` to `dst`.
fn ip_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20] = 8;
    p[28..].copy_from_slice(payload);
    p
}

async fn wait_for_path(h: &NodeHandle, peer: &str, prefix: &str) {
    let mut st = h.status.clone();
    timeout(Duration::from_secs(15), async {
        loop {
            if st
                .borrow_and_update()
                .peers
                .iter()
                .any(|p| p.name == peer && p.path.starts_with(prefix))
            {
                return;
            }
            st.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{peer} never reached path {prefix}: {:?}",
            h.status.borrow()
        )
    });
}

async fn exchange(a: &mut NodeHandle, b: &mut NodeHandle, a_ip: &str, b_ip: &str) {
    let (a_ip, b_ip): (Ipv4Addr, Ipv4Addr) = (a_ip.parse().unwrap(), b_ip.parse().unwrap());
    let ping = ip_packet(a_ip, b_ip, b"hello from a");
    a.from_os.send(ping.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(10), b.to_os.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, ping);
    let pong = ip_packet(b_ip, a_ip, b"hello from b");
    b.from_os.send(pong.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(10), a.to_os.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, pong);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_path_carries_traffic() {
    let e = edge().await;
    let mut a = node("a", "100.64.0.1", e, false).await;
    let mut b = node("b", "100.64.0.2", e, false).await;
    wait_for_path(&a, "b", "direct").await;
    wait_for_path(&b, "a", "direct").await;
    exchange(&mut a, &mut b, "100.64.0.1", "100.64.0.2").await;
    // Status reports a completed WireGuard handshake.
    sleep(Duration::from_millis(1200)).await;
    let st = a.status.borrow().clone();
    assert!(st.peers[0].handshake_age_secs.is_some(), "{st:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_path_carries_traffic() {
    let e = edge().await;
    let mut a = node("a", "100.64.0.1", e, true).await;
    let mut b = node("b", "100.64.0.2", e, true).await;
    wait_for_path(&a, "b", "relay").await;
    // Relay registration happens on the first tick; give it a moment.
    sleep(Duration::from_millis(500)).await;
    exchange(&mut a, &mut b, "100.64.0.1", "100.64.0.2").await;
    assert_eq!(a.status.borrow().peers[0].path, "relay");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spoofed_source_address_is_dropped() {
    let e = edge().await;
    let mut a = node("a", "100.64.0.1", e, false).await;
    let mut b = node("b", "100.64.0.2", e, false).await;
    wait_for_path(&a, "b", "direct").await;
    exchange(&mut a, &mut b, "100.64.0.1", "100.64.0.2").await;
    let forged = ip_packet(
        "100.64.0.99".parse().unwrap(),
        "100.64.0.2".parse().unwrap(),
        b"x",
    );
    a.from_os.send(forged).await.unwrap();
    assert!(
        timeout(Duration::from_secs(1), b.to_os.recv())
            .await
            .is_err(),
        "b must not deliver a packet whose source a does not own"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_destination_is_not_sent() {
    let e = edge().await;
    let a = node("a", "100.64.0.1", e, false).await;
    let mut b = node("b", "100.64.0.2", e, false).await;
    wait_for_path(&a, "b", "direct").await;
    let stray = ip_packet(
        "100.64.0.1".parse().unwrap(),
        "100.64.0.50".parse().unwrap(),
        b"x",
    );
    a.from_os.send(stray).await.unwrap();
    assert!(
        timeout(Duration::from_secs(1), b.to_os.recv())
            .await
            .is_err()
    );
}

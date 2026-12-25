//! Node runtime.
//!
//! One task owns the shared UDP socket and all per-peer state. It multiplexes
//! WireGuard, STUN, sealed discovery and relay frames on that socket (see
//! `zt_wire::classify`). What the node may do comes from the signed network
//! map: the peers it may talk to, the packet filter for each, the edges and
//! the relay token. The map arrives as an [`Update`] from the control client
//! (see `crate::control`), which has already checked its signature. Packets to
//! and from the operating system arrive over channels, so the same runtime
//! drives a real TUN device in the binary and an in-memory one in tests.
//!
//! The node fails closed: with no map, an expired map, or after revocation it
//! has no peers and drops every packet.

use crate::path::{Path, PathManager};
use anyhow::{Context, Result};
use bytes::BytesMut;
use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_noise::{Tunn, TunnResult};
use gotatun_packet::{Packet, WgKind};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use uuid::Uuid;
use zt_policy::Ipv4Net;
use zt_policy::filter::{PacketFilter, PeerAcl};
use zt_wire::control::{DNS_IP, MapPeer, NetworkMap, PeerEndpoints};
use zt_wire::disco::{DiscoKey, DiscoMsg};
use zt_wire::lock::{LockState, device_allowed};
use zt_wire::pq;
use zt_wire::{Datagram, Key32, classify, frame_kind, relay};

/// MTU of the overlay interface. 1280 leaves room for WireGuard (60 bytes)
/// plus the relay header (37 bytes) inside a 1500-byte path, and is the IPv6
/// minimum.
pub const OVERLAY_MTU: u16 = 1280;
/// Starts the name of every network's virtual adapter; 12 hexadecimal digits
/// of the network id follow.
pub const ADAPTER_PREFIX: &str = "zt-";
const TICK: Duration = Duration::from_millis(200);
const STUN_EVERY: Duration = Duration::from_secs(2);
// Keep a warm second path when the signed map supplies multiple relays.
const MULTI_EDGE_PROBE: Duration = Duration::from_secs(2);
const RELAY_REGISTER_EVERY: Duration = Duration::from_secs(10);
const STATUS_EVERY: Duration = Duration::from_secs(1);
/// How often the node looks for changed local interface addresses (a new
/// Wi-Fi network, a cable plugged in, a VPN or DHCP renewal).
const LOCAL_CHECK_EVERY: Duration = Duration::from_secs(3);
/// A tick this late means something held up the packet loop: worth a line in
/// the log, at most this often.
const HELD_UP: Duration = Duration::from_millis(250);
const HELD_UP_LOG_EVERY: Duration = Duration::from_secs(10);
/// No STUN answer from the edge for this long means UDP to it is blocked:
/// relay over the controller's TLS listener instead (see [`StreamEvent`]).
const UDP_SILENT: Duration = Duration::from_secs(6);
const KEEPALIVE_SECS: u16 = 25;
/// A new post-quantum pre-shared key with each peer this often.
const PQ_REKEY: Duration = Duration::from_secs(300);
/// Resend an unanswered key exchange after this long.
const PQ_RETRY: Duration = Duration::from_secs(1);
/// No WireGuard handshake for this long (sessions renew every two
/// minutes): the peer may have lost the key, so agree a new one.
const PQ_STALE: Duration = Duration::from_secs(150);
/// A connection test sends a probe each second for this long, then waits a
/// little for the last answers.
const TEST_PROBES: Duration = Duration::from_millis(4900);
const TEST_WAIT: Duration = Duration::from_millis(1000);
/// Most connection tests at once.
const MAX_TESTS: usize = 16;

/// Node configuration.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// Device name, for status.
    pub name: String,
    /// Local UDP address to bind (port 0 picks one).
    pub listen: SocketAddr,
    /// WireGuard static secret.
    pub wg_secret: [u8; 32],
    /// Discovery secret.
    pub disco_secret: [u8; 32],
    /// Advertise local interface addresses as candidates.
    pub advertise_local: bool,
    /// Never attempt a direct path. Diagnostic and test knob.
    pub relay_only: bool,
    /// Drop all UDP to and from the edge, as a firewall that blocks UDP
    /// would. Test knob for the relay over TLS.
    pub edge_udp_blocked: bool,
    /// Write status JSON here every second.
    pub status_file: Option<PathBuf>,
    /// Where the trusted network lock state is kept. Without it the lock
    /// state lives only in memory (tests).
    pub lock_file: Option<PathBuf>,
    /// Send internet traffic through this peer (an exit gateway). Without
    /// it, 0.0.0.0/0 routes in the map are ignored.
    pub exit_node: Option<String>,
    /// Ask the local router to forward a public port to this node.
    pub port_mapping: crate::portmap::PortMapping,
    /// Protections the binary has in force at start (`"lan"`,
    /// `"kill-switch"`), shown in the status until it reports otherwise
    /// through [`NodeHandle::lockdown_in_force`]. See [`crate::lockdown`].
    pub lockdown: Vec<String>,
}

/// Status of one peer, as reported in the status file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerStatus {
    /// Peer name.
    pub name: String,
    /// Peer overlay address.
    pub overlay_ip: Ipv4Addr,
    /// `"relay"` or `"direct <addr>"`.
    pub path: String,
    /// Seconds since the last completed WireGuard handshake.
    pub handshake_age_secs: Option<u64>,
    /// Last measured round trip on the selected direct peer path, in microseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_rtt_us: Option<u64>,
    /// Bytes sent to this peer (WireGuard layer).
    pub tx_bytes: usize,
    /// Bytes received from this peer (WireGuard layer).
    pub rx_bytes: usize,
    /// A post-quantum pre-shared key is agreed with this peer.
    #[serde(default)]
    pub post_quantum: bool,
    /// Why traffic goes through the relay, while it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_reason: Option<zt_wire::control::RelayReason>,
}

/// Where the node stands with the controller.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MeshState {
    /// No network map yet.
    #[default]
    WaitingForMap,
    /// Enrolled; an administrator has not approved the device yet.
    PendingApproval,
    /// Holding a valid map.
    Up,
    /// The map expired without a new one. No traffic flows.
    MapExpired,
    /// The device's access ended. It has no peers until it is renewed.
    AccessEnded,
    /// The device was revoked.
    Revoked,
}

/// Node status.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    /// Device name.
    pub name: String,
    /// Mesh state.
    pub state: MeshState,
    /// Overlay address from the map.
    pub overlay_ip: Option<Ipv4Addr>,
    /// Memberships from the current controller-signed map.
    #[serde(default)]
    pub networks: std::collections::BTreeMap<String, String>,
    /// Domain suffixes and IPv4 resolvers for approved networks only.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub split_dns: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Ipv4Addr>>,
    /// Assigned virtual interfaces from the signed map.
    #[serde(default)]
    pub adapters: std::collections::BTreeMap<String, (Ipv4Addr, Ipv4Net)>,
    /// Best responding signed relay, or the first candidate during startup.
    #[serde(default)]
    pub relay_selected: Option<SocketAddr>,
    /// Round trip to that relay over UDP, in microseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_rtt_us: Option<u64>,
    /// Windows Connect session for which a live, verified map was received.
    /// A cached map never acknowledges a network change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_session: Option<Uuid>,
    /// How this device reaches the controller. Peer paths are in `peers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<crate::reach::ControlStatus>,
    /// Expected gateway routes, after filtering grants and network locks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_routes: Option<Vec<String>>,
    /// Expected Windows routes per adapter in membership mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_routes: Option<std::collections::BTreeMap<String, Vec<Ipv4Net>>>,
    /// Serial of the map in use.
    pub map_serial: Option<u64>,
    /// When the map in use expires (Unix seconds).
    pub map_expires_at: Option<u64>,
    /// When this device's access ends unless it is renewed (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<zt_wire::control::Verification>,
    /// Packets dropped by the filter since start.
    pub filtered_packets: u64,
    /// WireGuard public key (base64).
    pub wg_key: String,
    /// Local socket address.
    pub local_addr: Option<SocketAddr>,
    /// Public address as STUN reported it.
    pub reflexive: Option<SocketAddr>,
    /// Port the local router forwards to this node, such as
    /// `"pcp 203.0.113.11:41641"`.
    #[serde(default)]
    pub port_mapping: Option<String>,
    /// Peers, sorted by name.
    pub peers: Vec<PeerStatus>,
    /// The network lock this device enforces, if any.
    #[serde(default)]
    pub lock: Option<zt_wire::lock::LockState>,
    /// The exit gateway internet traffic goes through, when it is in the
    /// map and policy allows it.
    #[serde(default)]
    pub exit_via: Option<String>,
    /// How relayed traffic travels: `"udp"`, or `"tcp"` (TLS to the
    /// controller) when UDP to the edge is blocked.
    #[serde(default)]
    pub relay_transport: Option<String>,
    /// Protections in force: `"lan"` (LAN lockdown) and `"kill-switch"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lockdown: Vec<String>,
    /// Health per network from the current signed map, with grace warnings:
    /// a check with `grace_until` fails now and will count against the
    /// device from then on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health: Vec<zt_wire::control::NetworkHealth>,
}

/// A running node.
pub struct NodeHandle {
    /// Send IP packets that the OS wants to transmit into the mesh.
    pub from_os: mpsc::Sender<Vec<u8>>,
    /// Decrypted IP packets for the OS.
    pub to_os: mpsc::Receiver<Vec<u8>>,
    /// Latest status.
    pub status: watch::Receiver<Status>,
    /// This node's candidate addresses, for the control client to publish.
    pub candidates: watch::Receiver<Vec<SocketAddr>>,
    /// Latest authenticated path observations for the control stream.
    pub links: watch::Receiver<zt_wire::control::LinkReport>,
    /// Connections seen since the last report, for controllers that ask.
    pub flows: crate::flows::Shared,
    /// Updates from the controller.
    pub control: mpsc::Sender<Update>,
    /// Networks outside the overlay that peers route for this device. The
    /// binary points operating system routes at the tunnel for these.
    pub routes: watch::Receiver<Vec<Ipv4Net>>,
    /// Per-interface route ownership for an explicitly selected profile.
    pub membership: watch::Receiver<crate::membership::Plan>,
    /// The virtual adapters the latest map grants: network id, address and
    /// network. The binary opens and closes them.
    pub adapters: watch::Receiver<std::collections::BTreeMap<String, crate::deliver::Lease>>,
    /// Mesh DNS domain while the map has one.
    pub dns_domain: watch::Receiver<Option<String>>,
    /// Lockdown the administrator requires, from the latest map: `None`
    /// until the first map arrives, then what that map asks for (all
    /// false when it asks for nothing).
    pub map_lockdown: watch::Receiver<Option<zt_wire::control::Lockdown>>,
    /// The binary reports here which protections are actually in force
    /// once it has put them in place (or taken them away); the status shows
    /// these, never a requirement that is not applied yet.
    pub lockdown_in_force: watch::Sender<Vec<String>>,
    /// True while UDP to the edge is blocked and the relay should be
    /// reached over a stream (TLS to the controller) instead.
    pub want_stream: watch::Receiver<bool>,
    /// The stream relay connection reports to the runtime here.
    pub stream: mpsc::Sender<StreamEvent>,
    /// Runtime task.
    pub task: JoinHandle<Result<()>>,
}

impl NodeHandle {
    /// Stops the node.
    pub fn abort(&self) {
        self.task.abort();
    }
}

/// The relay over a stream (a WebSocket on the controller's TLS listener),
/// for networks that block UDP. Frames are the same as on the UDP relay.
#[derive(Debug)]
pub enum StreamEvent {
    /// Connected: frames for the relay go into this sender.
    Up(mpsc::Sender<Vec<u8>>),
    /// A frame from the relay.
    Frame(Vec<u8>),
    /// Disconnected.
    Down,
}

/// What the control client passes to the runtime. Maps have been verified.
#[derive(Clone, Debug)]
pub enum Update {
    /// A verified network map.
    Map(Box<NetworkMap>),
    /// A freshly verified map from the current Windows Connect session.
    ConnectMap(Uuid, Box<NetworkMap>),
    /// The controller channel dropped. Keep valid policy, clear readiness.
    ConnectLost,
    /// How the controller is reached now. Changes no policy.
    Control(Box<crate::reach::ControlStatus>),
    /// Peer candidate addresses.
    Endpoints(Vec<PeerEndpoints>),
    /// Test the connection to a peer and send what it found, with the
    /// request; nothing for a device that is no peer.
    TestPath(Uuid, Uuid, mpsc::Sender<Tested>),
    /// The device awaits approval.
    Pending,
    /// The device was revoked.
    Revoked,
}

/// A finished connection test and the request it answers.
pub type Tested = (Uuid, Option<zt_wire::control::PathTest>);

/// A connection test that runs.
struct Test {
    request: Uuid,
    peer: Key32,
    started: Instant,
    /// When the next probe through the relay is due.
    next: Instant,
    relay: zt_wire::control::ProbeTally,
    pending: Vec<([u8; 12], Instant)>,
    ping: zt_wire::control::ProbeTally,
    /// Source and destination of the pings; none when no rule allows them.
    ping_between: Option<(Ipv4Addr, Ipv4Addr)>,
    ping_id: [u8; 2],
    /// Identifier and sequence number of the pings under way.
    pinged: Vec<([u8; 4], Instant)>,
    reply: mpsc::Sender<Tested>,
}

/// Counts `pkt` when it answers a ping of a test of this peer. The system
/// did not ask for it, so it does not get it.
fn answers_ping(tests: &mut [Test], peer: &Key32, pkt: &[u8], now: Instant) -> bool {
    tests.iter_mut().filter(|t| t.peer == *peer).any(|t| {
        let Some((_, target)) = t.ping_between else {
            return false;
        };
        let found = t
            .pinged
            .iter()
            .position(|(id, _)| crate::probe::is_reply(pkt, target, *id));
        found.is_some_and(|i| {
            let (_, sent) = t.pinged.swap_remove(i);
            t.ping.answer(now.saturating_duration_since(sent));
            true
        })
    })
}

struct Peer {
    info: MapPeer,
    tunn: Tunn,
    path: PathManager,
    last_path: Path,
    pq: PqState,
}

/// Post-quantum pre-shared key exchange with one peer (see `zt_wire::pq`).
#[derive(Default)]
struct PqState {
    /// Our exchange in flight and when we last sent it.
    pending: Option<(pq::Initiator, Instant)>,
    /// When the current key was agreed.
    agreed: Option<Instant>,
    /// Our last reply as responder, resent if the init is retransmitted.
    last_reply: Option<([u8; 8], DiscoMsg)>,
}

/// Whether the map says that this device's access has ended.
fn access_ended(m: &NetworkMap) -> bool {
    m.access_until.is_some_and(|t| t <= unix_now())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Runtime {
    cfg: NodeConfig,
    routed: crate::routed::Routes,
    returns: HashMap<Ipv4Addr, Ipv4Addr>,
    sock: Arc<UdpSocket>,
    wg_secret: StaticSecret,
    wg_public: Key32,
    disco: DiscoKey,
    index_table: IndexTable,
    rate_limiter: Arc<RateLimiter>,
    peers: HashMap<Key32, Peer>,
    tests: Vec<Test>,
    by_id: HashMap<Uuid, Key32>,
    /// Overlay routes, longest prefix first.
    routes: Vec<(Ipv4Net, Key32)>,
    by_addr: HashMap<SocketAddr, Key32>,
    filter: PacketFilter<Key32>,
    filtered: u64,
    map: Option<NetworkMap>,
    control: Option<crate::reach::ControlStatus>,
    connect_session: Option<Uuid>,
    state: MeshState,
    to_os: mpsc::Sender<Vec<u8>>,
    reflexive: Option<SocketAddr>,
    /// The router port mapping, while there is one.
    mapped: Option<crate::portmap::Mapping>,
    mapped_rx: Option<watch::Receiver<Option<crate::portmap::Mapping>>>,
    /// Keeps the mapping alive; ends with the node.
    _portmap: Option<AbortOnDrop>,
    probes: HashMap<SocketAddr, ([u8; 12], Instant)>,
    replies: HashMap<SocketAddr, (Instant, Duration)>,
    /// Re-run STUN at the next tick (a direct path just failed, so our
    /// public address may have changed).
    stun_soon: bool,
    register_soon: bool,
    links_tx: watch::Sender<zt_wire::control::LinkReport>,
    /// Recent STUN answers by relay address: when, and the public address
    /// the relay saw. Every relay's answer counts here, for the NAT type.
    stun_answers: HashMap<SocketAddr, (Instant, SocketAddr)>,
    /// The router port mapping task runs, and whether it has answered.
    portmap_on: bool,
    portmap_answered: bool,
    cand_tx: watch::Sender<Vec<SocketAddr>>,
    status_tx: watch::Sender<Status>,
    routes_tx: watch::Sender<Vec<Ipv4Net>>,
    primary: Option<String>,
    membership: watch::Sender<crate::membership::Plan>,
    adapters_tx: watch::Sender<std::collections::BTreeMap<String, crate::deliver::Lease>>,
    dns_tx: watch::Sender<Option<String>>,
    lockdown_tx: watch::Sender<Option<zt_wire::control::Lockdown>>,
    lockdown_in_force: watch::Receiver<Vec<String>>,
    /// Earliest time a grant in the current map ends (Unix seconds).
    next_grant_end: Option<u64>,
    /// The network lock state this device trusts.
    lock: Option<LockState>,
    /// The stream relay, while connected.
    stream_tx: Option<mpsc::Sender<Vec<u8>>>,
    want_stream: watch::Sender<bool>,
    /// When the edge last answered STUN (or the node started).
    udp_heard: Instant,
    /// Local interface candidates as last published.
    local_cands: Vec<SocketAddr>,
    /// The same as the system lists them now.
    local_rx: Option<watch::Receiver<Vec<SocketAddr>>>,
    status_file: Option<StatusFile>,
    /// Last `bypass` generation applied to the socket.
    bypass_seen: u64,
    /// Connections for the controller's flow log, while its map asks.
    flows: crate::flows::Shared,
}

/// Starts a node and returns its handle.
pub async fn spawn(cfg: NodeConfig) -> Result<NodeHandle> {
    spawn_gateway(cfg, Default::default()).await
}

/// Start the managed gateway with its locally validated subnet scopes.
pub async fn spawn_gateway(cfg: NodeConfig, routed: crate::routed::Routes) -> Result<NodeHandle> {
    spawn_profile(cfg, routed, None).await
}
/// Start a service profile. A primary network is opt-in, never inferred
/// from membership order or a global controller setting.
pub async fn spawn_profile(
    cfg: NodeConfig,
    routed: crate::routed::Routes,
    primary: Option<String>,
) -> Result<NodeHandle> {
    let (membership, plan) = watch::channel(Default::default());
    let sock = UdpSocket::bind(cfg.listen)
        .await
        .with_context(|| format!("binding UDP {}", cfg.listen))?;
    // Keep our own packets on the physical network when an exit gateway
    // takes the default route (a mark on Linux, which needs CAP_NET_ADMIN;
    // the physical interface on Windows). See `bypass`.
    crate::bypass::exclude(socket2::SockRef::from(&sock), None);
    let sock = Arc::new(sock);
    let wg_secret = StaticSecret::from(cfg.wg_secret);
    let wg_public = Key32(PublicKey::from(&wg_secret).to_bytes());
    let disco = DiscoKey::from_secret_bytes(cfg.disco_secret);
    let lock: Option<LockState> = cfg
        .lock_file
        .as_ref()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok());
    if let Some(l) = &lock {
        info!(
            version = l.version,
            enabled = l.enabled(),
            "network lock state loaded"
        );
    }
    let local_addr = sock.local_addr()?;

    let first_local = local_candidates(cfg.advertise_local, local_addr);
    let local_rx = watch_local_candidates(cfg.advertise_local, local_addr, first_local.clone());
    let (links_tx, links) = watch::channel(zt_wire::control::LinkReport::default());
    let (cand_tx, cand_rx) = watch::channel(first_local.clone());
    let (map_tx, map_rx) = watch::channel(None);
    let portmap = if cfg.relay_only {
        None
    } else {
        crate::portmap::spawn(cfg.port_mapping, local_addr.port(), map_tx)
    };
    let (status_tx, status_rx) = watch::channel(Status {
        name: cfg.name.clone(),
        wg_key: wg_public.to_base64(),
        local_addr: Some(local_addr),
        lockdown: cfg.lockdown.clone(),
        ..Status::default()
    });
    let (from_os_tx, from_os_rx) = mpsc::channel(1024);
    let (to_os_tx, to_os_rx) = mpsc::channel(1024);
    let (ctl_tx, ctl_rx) = mpsc::channel(16);
    let (routes_tx, routes_rx) = watch::channel(Vec::new());
    let (adapters_tx, adapters_rx) = watch::channel(Default::default());
    let (dns_tx, dns_rx) = watch::channel(None);
    let (lockdown_tx, lockdown_rx) = watch::channel(None);
    let (in_force_tx, in_force_rx) = watch::channel(cfg.lockdown.clone());
    let (want_stream_tx, want_stream_rx) = watch::channel(false);
    let (stream_ev_tx, stream_ev_rx) = mpsc::channel(1024);
    let flows = crate::flows::Shared::default();

    let portmap_on = portmap.is_some();
    let rt = Runtime {
        rate_limiter: Arc::new(RateLimiter::new(&PublicKey::from(wg_public.0), 100)),
        index_table: IndexTable::from_os_rng(),
        status_file: cfg.status_file.clone().map(StatusFile::new),
        cfg,
        routed,
        returns: HashMap::new(),
        sock,
        wg_secret,
        wg_public,
        disco,
        peers: HashMap::new(),
        tests: Vec::new(),
        by_id: HashMap::new(),
        routes: Vec::new(),
        by_addr: HashMap::new(),
        filter: PacketFilter::new(),
        filtered: 0,
        map: None,
        connect_session: None,
        control: None,
        state: MeshState::WaitingForMap,
        to_os: to_os_tx,
        reflexive: None,
        mapped: None,
        mapped_rx: portmap.is_some().then_some(map_rx),
        _portmap: portmap.map(AbortOnDrop),
        probes: HashMap::new(),
        replies: HashMap::new(),
        stun_soon: false,
        register_soon: false,
        links_tx,
        stun_answers: HashMap::new(),
        portmap_on,
        portmap_answered: false,
        cand_tx,
        status_tx,
        routes_tx,
        primary,
        membership,
        adapters_tx,
        dns_tx,
        lockdown_tx,
        lockdown_in_force: in_force_rx,
        next_grant_end: None,
        lock,
        stream_tx: None,
        want_stream: want_stream_tx,
        udp_heard: Instant::now(),
        local_cands: first_local,
        local_rx,
        bypass_seen: 0,
        flows: flows.clone(),
    };
    let task = tokio::spawn(rt.run(from_os_rx, ctl_rx, stream_ev_rx));
    info!(%local_addr, key = %wg_public.short(), "node started");
    Ok(NodeHandle {
        from_os: from_os_tx,
        to_os: to_os_rx,
        status: status_rx,
        links,
        flows,
        candidates: cand_rx,
        control: ctl_tx,
        routes: routes_rx,
        membership: plan,
        adapters: adapters_rx,
        dns_domain: dns_rx,
        map_lockdown: lockdown_rx,
        lockdown_in_force: in_force_tx,
        want_stream: want_stream_rx,
        stream: stream_ev_tx,
        task,
    })
}

/// Stops the port mapping task when the node ends. The task removes the
/// mapping first when it sees its channel close, so it is aborted only
/// after a grace period.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        let h = self.0.abort_handle();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                h.abort();
            });
        } else {
            h.abort();
        }
    }
}

/// Waits for a new value; never returns without a receiver. `None` once the
/// sender is gone.
async fn next_value<T: Clone>(rx: &mut Option<watch::Receiver<T>>) -> Option<T> {
    match rx {
        Some(r) => match r.changed().await {
            Ok(()) => Some(r.borrow_and_update().clone()),
            Err(_) => None,
        },
        None => std::future::pending().await,
    }
}

fn local_candidates(advertise: bool, local: SocketAddr) -> Vec<SocketAddr> {
    if !advertise {
        return Vec::new();
    }
    if !local.ip().is_unspecified() {
        return vec![local];
    }
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .iter()
        .filter(|i| carries_peers(&i.name, i.ip()))
        .map(|i| SocketAddr::new(i.ip(), local.port()))
        .collect()
}

/// Keeps the local candidates current without holding up the packet loop:
/// listing the interfaces takes the system a while, on Windows most of all.
/// `None` when they cannot change.
fn watch_local_candidates(
    advertise: bool,
    local: SocketAddr,
    first: Vec<SocketAddr>,
) -> Option<watch::Receiver<Vec<SocketAddr>>> {
    if !advertise || !local.ip().is_unspecified() {
        return None;
    }
    let (tx, rx) = watch::channel(first);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tx.closed() => return,
                _ = tokio::time::sleep(LOCAL_CHECK_EVERY) => {}
            }
            let listed = tokio::task::spawn_blocking(move || local_candidates(true, local)).await;
            if let Ok(now) = listed {
                tx.send_if_modified(|v| {
                    let changed = *v != now;
                    *v = now;
                    changed
                });
            }
        }
    });
    Some(rx)
}

/// Whether peers may be offered this interface address. Never one of a
/// ZenTrust adapter, this node's or that of another ZenTrust client on the
/// computer: a path to it would run inside a tunnel, and look direct.
fn carries_peers(interface: &str, ip: IpAddr) -> bool {
    let virtual_adapter = interface
        .strip_prefix(ADAPTER_PREFIX)
        .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    ip.is_ipv4() && !ip.is_loopback() && !is_overlay(ip) && !virtual_adapter
}

/// 100.64.0.0/10, the overlay range. Never advertised as an underlay path.
fn is_overlay(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
}

fn random_tx() -> [u8; 12] {
    let mut tx = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx);
    tx
}

// A recently responsive relay may still have our registration when it
// recovers. Keep it eligible for the redundant copy while waiting for
// its next probe response. Never rank it above a fresh candidate.
fn standby_rank(age: Duration, rtt: Duration) -> Option<(bool, Duration)> {
    let stale = age >= MULTI_EDGE_PROBE + Duration::from_secs(2);
    (age < Duration::from_secs(30)).then_some((stale, if stale { age } else { rtt }))
}

impl Runtime {
    async fn run(
        mut self,
        mut from_os: mpsc::Receiver<Vec<u8>>,
        mut ctl: mpsc::Receiver<Update>,
        mut stream: mpsc::Receiver<StreamEvent>,
    ) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let start = Instant::now();
        let mut last_stun = start - STUN_EVERY;
        let mut last_register = start - RELAY_REGISTER_EVERY;
        let mut last_status = start - STATUS_EVERY;
        let mut last_held_up: Option<Instant> = None;
        let mut mapped_rx = self.mapped_rx.take();
        let mut local_rx = self.local_rx.take();
        loop {
            tokio::select! {
                m = next_value(&mut mapped_rx) => match m {
                    Some(m) => {
                        self.portmap_answered = true;
                        if self.mapped != m {
                            self.mapped = m;
                            self.refresh_candidates();
                        }
                    }
                    None => mapped_rx = None,
                },
                l = next_value(&mut local_rx) => match l {
                    Some(l) => self.on_local_addresses(l),
                    None => local_rx = None,
                },
                r = self.sock.recv_from(&mut buf) => {
                    match r {
                        Ok((n, from)) => {
                            let dgram = buf[..n].to_vec();
                            self.on_datagram(&dgram, from).await;
                        }
                        // ICMP errors surface here on some platforms; keep going.
                        Err(e) => debug!(error = %e, "udp recv error"),
                    }
                }
                Some(pkt) = from_os.recv() => self.on_os_packet(pkt).await,
                Some(u) = ctl.recv() => self.on_update(u),
                Some(ev) = stream.recv() => self.on_stream(ev).await,
                due = tick.tick() => {
                    let now = Instant::now();
                    let late = due.elapsed();
                    if late >= HELD_UP && last_held_up.is_none_or(|t| now.duration_since(t) >= HELD_UP_LOG_EVERY) {
                        last_held_up = Some(now);
                        warn!(ms = late.as_millis() as u64, "the packet loop was held up");
                    }
                    crate::bypass::refresh(socket2::SockRef::from(&*self.sock), &mut self.bypass_seen);
                    self.check_expiry();
                    if let Some(edge) = self.edge() {
                        if self.stun_soon || now.duration_since(last_stun) >= self.probe_interval() {
                            self.stun_soon = false;
                            last_stun = now;
                            let edges=self.edges();
                            for candidate in edges{self.send_stun(candidate).await;}
                        }
                        if self.register_soon || now.duration_since(last_register) >= RELAY_REGISTER_EVERY {
                            self.register_soon = false;
                            last_register = now;
                            if let Some(m) = &self.map {
                                let frame = relay::encode_register(&self.wg_public, &m.relay_token);
                                for candidate in self.edges() {
                                    if candidate!=edge||self.stream_tx.is_some(){ self.send_raw(&frame,candidate).await; }
                                }
                                self.send_relay(&frame, edge).await;
                            }
                        }
                        // UDP to the edge silent: ask for the stream relay
                        let timeout = UDP_SILENT.min(self.probe_interval() * 3);
                        let silent = now.duration_since(self.udp_heard) >= timeout;
                        if *self.want_stream.borrow() != silent {
                            info!(udp_blocked = silent, "relay transport {}", if silent { "tcp" } else { "udp" });
                            self.want_stream.send_replace(silent);
                        }
                    }
                    self.on_tick(now).await;
                    self.run_tests(now).await;
                    if now.duration_since(last_status) >= STATUS_EVERY {
                        last_status = now;
                        self.publish_status(now);
                    }
                }
            }
        }
    }

    /// Sends a relay frame: over the stream relay when it is up, else over
    /// UDP to the edge.
    async fn send_relay(&mut self, frame: &[u8], edge: SocketAddr) {
        if let Some(tx) = &self.stream_tx {
            if tx.try_send(frame.to_vec()).is_ok() {
                return;
            }
            debug!("stream relay busy; frame dropped");
            return;
        }
        self.send_raw(frame, edge).await;
    }

    async fn on_stream(&mut self, ev: StreamEvent) {
        match ev {
            StreamEvent::Up(tx) => {
                info!("relay over TLS to the controller is up");
                self.stream_tx = Some(tx);
                self.register_soon = true;
            }
            StreamEvent::Down => {
                if self.stream_tx.take().is_some() {
                    info!("relay over TLS to the controller is down");
                    // back on UDP: register there again right away
                    self.register_soon = true;
                }
            }
            StreamEvent::Frame(f) => {
                if let Some(edge) = self.edge() {
                    self.on_relay_deliver(&f, edge, Instant::now()).await;
                }
            }
        }
    }

    async fn send_raw(&self, bytes: &[u8], to: SocketAddr) {
        if self.cfg.edge_udp_blocked && self.is_edge(to) {
            return;
        }
        if let Err(e) = self.sock.send_to(bytes, to).await {
            debug!(%to, error = %e, "udp send failed");
        }
    }

    // Register with every configured relay so either peer can fail over independently.
    fn edges(&self) -> Vec<SocketAddr> {
        self.map
            .as_ref()
            .map(|m| m.edges.iter().take(16).copied().collect())
            .unwrap_or_default()
    }
    fn is_edge(&self, addr: SocketAddr) -> bool {
        self.map
            .as_ref()
            .is_some_and(|m| m.edges.iter().take(16).any(|e| *e == addr))
    }
    fn probe_interval(&self) -> Duration {
        if self.map.as_ref().is_some_and(|m| m.edges.len() > 1) {
            MULTI_EDGE_PROBE
        } else {
            STUN_EVERY
        }
    }

    fn fresh_rtt(&self, addr: &SocketAddr, now: Instant) -> Option<Duration> {
        let (at, rtt) = self.replies.get(addr)?;
        let max_age = self.probe_interval() + Duration::from_secs(2);
        (now.saturating_duration_since(*at) < max_age).then_some(*rtt)
    }

    fn edge(&self) -> Option<SocketAddr> {
        let now = Instant::now();
        let edges = &self.map.as_ref()?.edges;
        edges
            .iter()
            .take(16)
            .min_by_key(|e| self.fresh_rtt(e, now).unwrap_or(Duration::MAX))
            .copied()
    }

    // A relay can respond to STUN but be unable to deliver to this peer.
    // Mirror one sealed frame to at most one other recently responsive, signed candidate.
    // WireGuard's replay window admits one copy. No extra direct traffic,
    // stream frames, or relay registrations are sent through this path.
    async fn forward_relay(&mut self, frame: &[u8], primary: SocketAddr) {
        self.send_relay(frame, primary).await;
        if self.stream_tx.is_some() {
            return;
        }
        let now = Instant::now();
        let standby = self.map.as_ref().and_then(|m| {
            m.edges
                .iter()
                .take(16)
                .filter(|&&e| e != primary)
                .filter_map(|e| {
                    let (at, rtt) = self.replies.get(e)?;
                    let rank = standby_rank(now.saturating_duration_since(*at), *rtt)?;
                    Some((rank, *e))
                })
                .min()
        });
        if let Some((_, addr)) = standby {
            self.send_raw(frame, addr).await;
        }
    }

    async fn send_stun(&mut self, edge: SocketAddr) {
        let tx = random_tx();
        self.probes.insert(edge, (tx, Instant::now()));
        self.send_raw(&zt_stun::encode_binding_request(&tx), edge)
            .await;
    }

    /// Sends a WireGuard message to a peer over its current path.
    async fn send_wg(&mut self, key: &Key32, msg: WgKind, now: Instant) {
        let Some(peer) = self.peers.get_mut(key) else {
            return;
        };
        let path = peer.path.path(now);
        let pkt: Packet = msg.into();
        match path {
            Path::Direct(addr) => self.send_raw(pkt.as_ref(), addr).await,
            Path::Relay => {
                if let Some(edge) = self.edge() {
                    let frame = relay::encode_forward(key, pkt.as_ref());
                    self.forward_relay(&frame, edge).await
                }
            }
        }
    }

    async fn on_datagram(&mut self, dgram: &[u8], from: SocketAddr) {
        if self.cfg.edge_udp_blocked && self.is_edge(from) {
            return;
        }
        let now = Instant::now();
        match classify(dgram) {
            Datagram::Stun => {
                if !self.is_edge(from) {
                    return;
                }
                if let Some((tx, mapped)) = zt_stun::decode_binding_response(dgram)
                    && let Some((expected, sent)) = self.probes.get(&from).copied()
                    && tx == expected
                {
                    self.probes.remove(&from);
                    if self.fresh_rtt(&from, now).is_none() {
                        self.register_soon = true;
                    }
                    self.replies
                        .insert(from, (now, now.saturating_duration_since(sent)));
                    self.stun_answers.insert(from, (now, mapped));
                    self.udp_heard = now;
                    if self.edge() != Some(from) {
                        return;
                    }
                    if self.reflexive != Some(mapped) {
                        info!(%mapped, "reflexive address");
                        self.reflexive = Some(mapped);
                        self.refresh_candidates();
                    }
                }
            }
            Datagram::Frame(frame_kind::DISCO) => self.on_disco(dgram, from, now, None).await,
            Datagram::Frame(frame_kind::RELAY_DELIVER) => {
                if !self.is_edge(from) {
                    return;
                }
                self.on_relay_deliver(dgram, from, now).await;
            }
            Datagram::WireGuard => {
                if let Some(key) = self.by_addr.get(&from).copied() {
                    self.on_wireguard(key, dgram, from, now).await;
                } else {
                    debug!(%from, "wireguard from unvalidated address dropped");
                }
            }
            _ => debug!(%from, "unknown datagram dropped"),
        }
    }

    /// A frame the relay delivered (over UDP from the edge, or over the
    /// stream relay); `edge` stands in for the sender's address.
    async fn on_relay_deliver(&mut self, dgram: &[u8], edge: SocketAddr, now: Instant) {
        if let Some((src, payload)) = relay::decode_deliver(dgram)
            && self.peers.contains_key(&src)
        {
            let payload = payload.to_vec();
            match classify(&payload) {
                Datagram::WireGuard => self.on_wireguard(src, &payload, edge, now).await,
                Datagram::Frame(frame_kind::DISCO) => {
                    self.on_disco(&payload, edge, now, Some(src)).await
                }
                _ => {}
            }
        }
    }

    /// A sealed discovery frame, directly from `from` or, with `relayed`,
    /// delivered by the relay on behalf of that peer.
    async fn on_disco(
        &mut self,
        dgram: &[u8],
        from: SocketAddr,
        now: Instant,
        relayed: Option<Key32>,
    ) {
        let Some(sender) = DiscoKey::sender(dgram) else {
            return;
        };
        let Some((key, _)) = self.peers.iter().find(|(_, p)| p.info.disco_key == sender) else {
            return;
        };
        let key = *key;
        if relayed.is_some_and(|src| src != key) {
            return; // the relay vouches for a different sender
        }
        let Some(msg) = self.disco.open(&sender, dgram) else {
            debug!(%from, "disco authentication failed");
            return;
        };
        let path_probe = matches!(msg, DiscoMsg::Ping { .. } | DiscoMsg::Pong { .. });
        // Under a relay-only policy the peer's probes get no answer and
        // teach no address, so the peer cannot pull traffic onto a direct
        // path, whatever its own client does.
        let relay_only_peer = self
            .peers
            .get(&key)
            .is_some_and(|p| p.path.policy() == zt_wire::control::PathPolicy::RelayOnly);
        if path_probe && relayed.is_some() {
            // Part of a connection test. It is answered the way it came and
            // teaches no address, so it never moves the path.
            match msg {
                DiscoMsg::Ping { tx } => {
                    let pong = DiscoMsg::Pong { tx, observed: from };
                    self.relay_disco(&key, &sender, &pong).await;
                }
                DiscoMsg::Pong { tx, .. } => {
                    for t in self.tests.iter_mut().filter(|t| t.peer == key) {
                        if let Some(i) = t.pending.iter().position(|(x, _)| *x == tx) {
                            let (_, sent) = t.pending.swap_remove(i);
                            t.relay.answer(now.saturating_duration_since(sent));
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        if path_probe && (self.cfg.relay_only || relay_only_peer) {
            return;
        }
        match msg {
            DiscoMsg::PqInit { id, ek } => self.on_pq_init(key, id, &ek, now).await,
            DiscoMsg::PqReply { id, ct } => self.on_pq_reply(key, id, &ct, now).await,
            DiscoMsg::Ping { tx } => {
                let pong = DiscoMsg::Pong { tx, observed: from };
                if let Some(sealed) = self.disco.seal(&sender, &pong) {
                    self.send_raw(&sealed, from).await;
                }
                if let Some(p) = self.peers.get_mut(&key) {
                    p.path.on_ping_from(from, now);
                }
                self.by_addr.insert(from, key);
            }
            DiscoMsg::Pong { tx, .. } => {
                if let Some(p) = self.peers.get_mut(&key)
                    && p.path.on_pong(tx, from, now)
                {
                    self.by_addr.insert(from, key);
                }
            }
        }
    }

    /// Sends a sealed discovery message to a peer over its current path.
    async fn send_disco(&mut self, key: &Key32, msg: &DiscoMsg, now: Instant) {
        let Some(peer) = self.peers.get_mut(key) else {
            return;
        };
        let path = peer.path.path(now);
        let Some(sealed) = self.disco.seal(&peer.info.disco_key, msg) else {
            return;
        };
        match path {
            Path::Direct(addr) => self.send_raw(&sealed, addr).await,
            Path::Relay => {
                if let Some(edge) = self.edge() {
                    self.forward_relay(&relay::encode_forward(key, &sealed), edge)
                        .await;
                }
            }
        }
    }

    /// Sends a sealed discovery message to a peer through the relay,
    /// whatever its current path.
    async fn relay_disco(&mut self, key: &Key32, disco: &Key32, msg: &DiscoMsg) {
        if let Some(edge) = self.edge()
            && let Some(sealed) = self.disco.seal(disco, msg)
        {
            self.forward_relay(&relay::encode_forward(key, &sealed), edge)
                .await;
        }
    }

    fn start_test(&mut self, request: Uuid, peer: Uuid, reply: mpsc::Sender<Tested>) {
        let now = Instant::now();
        let key = self.by_id.get(&peer).copied();
        let Some((key, p)) = key.and_then(|k| Some((k, self.peers.get_mut(&k)?))) else {
            let _ = reply.try_send((request, None));
            return;
        };
        if self.tests.len() >= MAX_TESTS || self.tests.iter().any(|t| t.peer == key) {
            let _ = reply.try_send((request, None));
            return;
        }
        info!(peer = %p.info.name, "testing the connection for the controller");
        p.path.start_test(now, now + TEST_PROBES);
        let ping_between = self.ping_between(&key);
        self.tests.push(Test {
            request,
            peer: key,
            started: now,
            next: now,
            relay: Default::default(),
            pending: Vec::new(),
            ping: Default::default(),
            ping_between,
            ping_id: rand::random(),
            pinged: Vec::new(),
            reply,
        });
    }

    /// This device's address and the peer's for a ping: the mesh addresses,
    /// or those in a network of both, whichever the rules allow.
    fn ping_between(&self, key: &Key32) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let map = self.map.as_ref()?;
        let info = &self.peers.get(key)?.info;
        let in_networks = map.adapters.values().flat_map(|(ours, pool)| {
            info.allowed_ips
                .iter()
                .filter(|n| n.prefix_len() == 32 && pool.contains(n.addr()))
                .map(|n| (*ours, n.addr()))
        });
        std::iter::once((map.overlay_ip, info.overlay_ip))
            .chain(in_networks)
            .find(|(src, dst)| {
                self.filter
                    .permits(key, &crate::probe::echo_packet(*src, *dst, [0; 4]))
            })
    }

    /// Sends the relay probes and pings of running tests and reports finished
    /// ones.
    async fn run_tests(&mut self, now: Instant) {
        if self.tests.is_empty() {
            return;
        }
        let ctx = self.reason_context(self.net_report(now).nat);
        for mut t in std::mem::take(&mut self.tests) {
            let Some(p) = self.peers.get_mut(&t.peer) else {
                // policy took the peer away while the test ran
                let _ = t.reply.try_send((t.request, None));
                continue;
            };
            if now.saturating_duration_since(t.started) >= TEST_PROBES + TEST_WAIT {
                let addresses = p.path.finish_test();
                let result = zt_wire::control::PathTest {
                    direct: matches!(p.path.path(now), Path::Direct(_)),
                    relay_reason: p.path.relay_reason(now, ctx),
                    relay: t.relay,
                    addresses,
                    ping: Some(t.ping),
                };
                let _ = t.reply.try_send((t.request, Some(result)));
                continue;
            }
            if now >= t.next && now.saturating_duration_since(t.started) < TEST_PROBES {
                let (disco, tx) = (p.info.disco_key, random_tx());
                t.next = now + Duration::from_secs(1);
                if let Some((src, dst)) = t.ping_between {
                    // one identifier for the test, so it is one flow
                    let id = [t.ping_id[0], t.ping_id[1], 0, t.ping.sent as u8];
                    let pkt = crate::probe::echo_packet(src, dst, id);
                    if self.filter.outbound(&t.peer, &pkt, now).is_ok() {
                        t.ping.sent += 1;
                        t.pinged.push((id, now));
                        self.send_ip(&t.peer, &pkt, now).await;
                    }
                }
                if self.edge().is_some() {
                    t.relay.sent += 1;
                    t.pending.push((tx, now));
                    self.relay_disco(&t.peer, &disco, &DiscoMsg::Ping { tx })
                        .await;
                }
            }
            self.tests.push(t);
        }
    }

    /// What decides why a peer is on the relay, beyond its own probes.
    fn reason_context(&self, nat: zt_wire::control::NatType) -> crate::path::ReasonContext {
        crate::path::ReasonContext {
            local_relay_only: self.cfg.relay_only,
            udp_blocked: self.stream_tx.is_some() || *self.want_stream.borrow(),
            nat,
        }
    }

    async fn on_pq_init(&mut self, key: Key32, id: [u8; 8], ek: &[u8; pq::EK_LEN], now: Instant) {
        let me = self.wg_public;
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        if pq::initiates(&me, &key) {
            // We lead the exchanges with this peer. It starts one only when
            // it has no key (it restarted, or dropped us for a while): lead
            // a fresh exchange now, which it answers instead.
            if p.pq.pending.is_none() {
                let (init, msg) = pq::Initiator::start();
                p.pq.pending = Some((init, now));
                self.send_disco(&key, &msg, now).await;
            }
            return;
        }
        p.pq.pending = None;
        let reply = match &p.pq.last_reply {
            Some((last, reply)) if *last == id => reply.clone(),
            _ => {
                let Some((reply, psk)) = pq::respond(id, ek, &me, &key) else {
                    debug!(peer = %p.info.name, "invalid post-quantum key share");
                    return;
                };
                p.tunn
                    .set_preshared_key(Some(gotatun_noise::PresharedKey::new(psk)));
                if p.pq.agreed.is_none() {
                    info!(peer = %p.info.name, "post-quantum key agreed");
                }
                p.pq.agreed = Some(now);
                p.pq.last_reply = Some((id, reply.clone()));
                reply
            }
        };
        self.send_disco(&key, &reply, now).await;
    }

    async fn on_pq_reply(&mut self, key: Key32, id: [u8; 8], ct: &[u8; pq::CT_LEN], now: Instant) {
        let me = self.wg_public;
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        let Some((init, _)) = p.pq.pending.take_if(|(i, _)| i.id == id) else {
            return; // stale or unknown exchange
        };
        let psk = init.finish(ct, &me, &key);
        p.tunn
            .set_preshared_key(Some(gotatun_noise::PresharedKey::new(psk)));
        let first = p.pq.agreed.is_none();
        if first {
            info!(peer = %p.info.name, "post-quantum key agreed");
        }
        p.pq.agreed = Some(now);
        // The follower set the key when it answered, so both hold it now.
        // For the first key, or when the peer seems to have lost its key,
        // handshake at once instead of waiting for WireGuard's retry timer
        // (earlier attempts used the placeholder key and failed).
        let live = p.tunn.stats().0.is_some_and(|age| age < PQ_STALE);
        if (first || !live)
            && let Some(init) = p.tunn.format_handshake_initiation(true)
        {
            self.send_wg(&key, init.into(), now).await;
        }
    }

    /// Starts, resends or renews the key exchange with a peer when due.
    fn pq_due(&mut self, key: &Key32, now: Instant) -> Option<DiscoMsg> {
        let lead = pq::initiates(&self.wg_public, key);
        let p = self.peers.get_mut(key)?;
        if let Some((init, sent)) = &mut p.pq.pending {
            if now.duration_since(*sent) < PQ_RETRY {
                return None;
            }
            *sent = now;
            return Some(init.message());
        }
        let stale = || p.tunn.stats().0.is_none_or(|age| age > PQ_STALE);
        let start = match p.pq.agreed {
            // the follower only starts one when it has no key (after a
            // restart); the leader's exchange wins any overlap
            None => true,
            Some(at) => {
                lead && (now.duration_since(at) >= PQ_REKEY
                    || (now.duration_since(at) >= PQ_RETRY * 15 && stale()))
            }
        };
        if !start {
            return None;
        }
        let (init, msg) = pq::Initiator::start();
        p.pq.pending = Some((init, now));
        Some(msg)
    }

    async fn on_wireguard(&mut self, key: Key32, bytes: &[u8], from: SocketAddr, now: Instant) {
        // Checks the handshake MAC and applies the handshake rate limit
        // (WireGuard section 5.4.7). Under load this answers with a cookie.
        let wg = match self
            .rate_limiter
            .verify_packet(from, Packet::from_bytes(BytesMut::from(bytes)))
        {
            Ok(wg) => wg,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                self.send_wg(&key, cookie, now).await;
                return;
            }
            Err(_) => {
                debug!(peer = %key.short(), "wireguard message rejected");
                return;
            }
        };
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let res = peer.tunn.handle_incoming_packet(wg);
        // An exit gateway owns public addresses only, and only for the
        // device that chose it.
        let exit = self.cfg.exit_node.as_deref() == Some(peer.info.name.as_str());
        let owns = |ip: Ipv4Addr| {
            peer.info
                .allowed_ips
                .iter()
                .any(|n| n.covers(ip) && (n.prefix_len() != 0 || exit))
        };
        let queued: Vec<WgKind> = peer.tunn.get_queued_packets(|| OVERLAY_MTU).collect();
        match res {
            TunnResult::WriteToNetwork(msg) => self.send_wg(&key, msg, now).await,
            TunnResult::WriteToTunnel(pkt) => {
                let bytes: &[u8] = pkt.as_ref();
                if bytes.is_empty() {
                    // keepalive
                } else if let Some(ip) = strip_padding(bytes)
                    && ipv4_src(ip).is_some_and(owns)
                {
                    match self.filter.inbound(&key, ip, now) {
                        Ok(()) if answers_ping(&mut self.tests, &key, ip, now) => {}
                        Ok(()) => {
                            let mut packet = ip.to_vec();
                            if !self
                                .routed
                                .route_from_peer(&peer.info, &self.returns, &mut packet)
                            {
                                self.filtered += 1;
                                return;
                            }
                            if self.primary.is_some()
                                && !self.membership.borrow().inbound(&mut packet)
                            {
                                self.filtered += 1;
                                return;
                            }
                            let _ = self.to_os.send(packet).await;
                        }
                        Err(why) => {
                            self.filtered += 1;
                            debug!(peer = %key.short(), ?why, "inbound packet filtered");
                        }
                    }
                } else {
                    warn!(peer = %key.short(), "dropped packet with a source address the peer does not own");
                }
            }
            TunnResult::Done => tracing::trace!(peer = %key.short(), "wireguard: nothing to do"),
            TunnResult::Err(e) => debug!(peer = %key.short(), error = ?e, "wireguard"),
        }
        for msg in queued {
            self.send_wg(&key, msg, now).await;
        }
    }

    async fn on_os_packet(&mut self, mut pkt: Vec<u8>) {
        if self.is_own_transport(&pkt) {
            self.filtered += 1;
            debug!("a packet of the tunnel itself was routed into the tunnel; dropped");
            return;
        }
        if (self.primary.is_some() && !self.membership.borrow().outbound(&mut pkt))
            || !self.routed.to_peer(&self.returns, &mut pkt)
        {
            self.filtered += 1;
            return;
        }
        let Some(dst) = ipv4_dst(&pkt) else {
            return; // no IPv6 in the overlay yet
        };
        if dst == DNS_IP {
            if let Some(reply) = self
                .map
                .as_ref()
                .and_then(|m| m.dns.as_ref())
                .and_then(|cfg| crate::dns::handle_packet(&pkt, cfg))
            {
                let _ = self.to_os.send(reply).await;
            }
            return;
        }
        let Some(key) = self.route(dst) else {
            // no peer for this destination: drop. A mesh address that is no
            // peer is policy at work (a deny or no allow), so report it.
            self.count_unrouted(&pkt);
            return;
        };
        let now = Instant::now();
        if let Err(why) = self.filter.outbound(&key, &pkt, now) {
            self.filtered += 1;
            debug!(peer = %key.short(), ?why, "outbound packet filtered");
            return;
        }
        self.send_ip(&key, &pkt, now).await;
    }

    /// Sends an IP packet the filter let through to a peer.
    async fn send_ip(&mut self, key: &Key32, pkt: &[u8], now: Instant) {
        let Some(peer) = self.peers.get_mut(key) else {
            return;
        };
        let out = peer
            .tunn
            .handle_outgoing_packet(Packet::from_bytes(BytesMut::from(pkt)), || OVERLAY_MTU);
        if let Some(msg) = out {
            self.send_wg(key, msg, now).await;
        }
    }

    /// Whether a packet from the system is one this node sent itself to carry
    /// the mesh. A route through the mesh can cover a peer's own address, for
    /// example that of another gateway on the network both serve, once the
    /// port to that network is down. Carrying it would wrap every packet
    /// again and again. Without it that path stops answering, and another
    /// address or the relay takes over.
    fn is_own_transport(&self, pkt: &[u8]) -> bool {
        let Some(map) = &self.map else { return false };
        let port = self.sock.local_addr().map_or(0, |a| a.port());
        sent_from(pkt, port).is_some_and(|src| {
            src == map.overlay_ip
                || map.adapters.values().any(|(ip, _)| *ip == src)
                || self.local_cands.iter().any(|a| a.ip() == IpAddr::V4(src))
        })
    }

    /// Counts a packet towards a mesh address (the overlay or a network
    /// pool) that no peer serves, while the controller wants reports.
    fn count_unrouted(&mut self, pkt: &[u8]) {
        let Some(map) = self.map.as_ref().filter(|m| m.flows.is_some()) else {
            return;
        };
        let Some((proto, src, dst, port)) = zt_policy::filter::describe(pkt) else {
            return;
        };
        let mesh = map.overlay_net.contains(dst)
            || map.adapters.values().any(|(_, pool)| pool.contains(dst));
        if !mesh {
            return;
        }
        let seen = crate::flows::Seen {
            outbound: true,
            peer: None,
            src,
            dst,
            proto: crate::flows::proto_number(proto),
            port,
            allowed: false,
        };
        self.flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(seen, unix_now());
    }

    /// Moves the filter's flow events into the report tally.
    fn collect_flows(&mut self) {
        let (events, lost) = self.filter.take_events();
        if events.is_empty() && lost == 0 {
            return;
        }
        let now = unix_now();
        let mut t = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        t.add_lost(lost);
        for e in events {
            t.add(
                crate::flows::Seen {
                    outbound: e.outbound,
                    peer: self.peers.get(&e.peer).map(|p| p.info.id),
                    src: e.src,
                    dst: e.dst,
                    proto: crate::flows::proto_number(e.proto),
                    port: e.port,
                    allowed: e.allowed,
                },
                now,
            );
        }
    }

    fn route(&self, dst: Ipv4Addr) -> Option<Key32> {
        self.routes
            .iter()
            .find(|(net, _)| net.covers(dst))
            .map(|(_, k)| *k)
    }

    fn clear_peers(&mut self) {
        self.connect_session = None;
        self.returns.clear();
        self.peers.clear();
        self.by_id.clear();
        self.routes.clear();
        self.by_addr.clear();
        self.filter.set_acls(HashMap::new());
        self.next_grant_end = None;
        self.routes_tx.send_replace(Vec::new());
        self.membership.send_replace(Default::default());
        self.dns_tx.send_replace(None);
    }

    fn check_expiry(&mut self) {
        if let Some(m) = &self.map
            && m.expires_at <= unix_now()
        {
            warn!("network map expired without a new one; dropping all peers");
            self.map = None;
            self.clear_peers();
            self.state = MeshState::MapExpired;
            return;
        }
        if self.state == MeshState::Up && self.map.as_ref().is_some_and(access_ended) {
            warn!("this device's access ended; dropping all peers until it is renewed");
            self.clear_peers();
            self.state = MeshState::AccessEnded;
        }
        if self.next_grant_end.is_some_and(|t| t <= unix_now())
            && let Some(m) = self.map.clone()
        {
            info!("a time-limited grant ended; applying the map without it");
            self.apply_map(m);
        }
    }

    fn on_update(&mut self, u: Update) {
        match u {
            Update::Map(map) => {
                self.connect_session = None;
                self.apply_map(*map);
            }
            Update::ConnectMap(id, map) => {
                self.apply_map(*map);
                self.connect_session = Some(id);
                self.publish_status(Instant::now());
            }
            Update::ConnectLost => {
                self.connect_session = None;
                self.publish_status(Instant::now());
            }
            Update::Control(c) => {
                let look =
                    |c: &crate::reach::ControlStatus| (c.connected, c.path, c.fallback, c.recovery);
                let news = self.control.as_ref().map(look) != Some(look(&c));
                self.control = Some(*c);
                if news {
                    self.publish_status(Instant::now());
                }
            }
            Update::Endpoints(eps) => {
                if self.cfg.relay_only {
                    return;
                }
                for ep in eps {
                    let Some(key) = self.by_id.get(&ep.id) else {
                        continue;
                    };
                    let pools = self
                        .map
                        .iter()
                        .flat_map(|m| m.adapters.values())
                        .map(|(_, n)| *n);
                    let usable = usable(&ep.candidates, &self.sock, pools);
                    if let Some(p) = self.peers.get_mut(key) {
                        p.path.set_advertised(&usable);
                    }
                }
            }
            Update::TestPath(request, peer, reply) => self.start_test(request, peer, reply),
            Update::Pending => {
                self.connect_session = None;
                // also said about a device whose access ended, after its map
                if self.state != MeshState::AccessEnded {
                    info!("waiting for an administrator to approve this device");
                    self.state = MeshState::PendingApproval;
                }
            }
            Update::Revoked => {
                warn!("this device was revoked; dropping all peers");
                self.map = None;
                self.clear_peers();
                self.state = MeshState::Revoked;
                // the process exits right after this; publish now so the
                // status file and `zt-node status` do not show stale peers
                self.publish_status(Instant::now());
                if let Some(file) = &self.status_file {
                    file.finish();
                }
            }
        }
    }

    /// Takes any newer lock state the map's chain proves. The controller
    /// cannot roll the lock back or replace it: only updates signed by keys
    /// this device already trusts count.
    fn update_lock(&mut self, map: &NetworkMap) {
        match zt_wire::lock::apply(self.lock.as_ref(), &map.lock) {
            Ok(next) if next != self.lock => {
                if let Some(s) = &next {
                    info!(
                        version = s.version,
                        keys = s.keys.len(),
                        enabled = s.enabled(),
                        "network lock state accepted"
                    );
                    if let Some(p) = &self.cfg.lock_file
                        && let Err(e) = write_private(p, &serde_json::to_vec(s).unwrap_or_default())
                    {
                        warn!(error = %e, "could not save the network lock state");
                    }
                }
                self.lock = next;
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "network lock chain refused; keeping the trusted state"),
        }
    }

    fn apply_map(&mut self, map: NetworkMap) {
        // events under the old peers keep their peer ids
        self.collect_flows();
        self.update_lock(&map);
        let edge_changed = self.map.as_ref().map(|m| &m.edges) != Some(&map.edges);
        let mut keep: HashMap<Key32, Peer> = std::mem::take(&mut self.peers);
        self.by_id.clear();
        self.routes.clear();
        let mut acls = HashMap::new();
        let now_s = unix_now();
        let mut next_end: Option<u64> = None;
        let mut live =
            |grants: &[zt_wire::control::Access]| -> Vec<(Ipv4Net, Vec<zt_policy::Port>)> {
                grants
                    .iter()
                    .filter(|g| match g.until {
                        Some(t) if t <= now_s => false,
                        Some(t) => {
                            next_end = Some(next_end.map_or(t, |n| n.min(t)));
                            true
                        }
                        None => true,
                    })
                    .map(|g| (g.net, g.ports.clone()))
                    .collect()
            };
        self.returns.clear();
        let mut extra_routes: Vec<Ipv4Net> = Vec::new();
        for info in &map.peers {
            if info.wg_key == self.wg_public {
                continue;
            }
            if let Some(lock) = &self.lock
                && !device_allowed(lock, &info.wg_key, &info.disco_key, info.lock_sig.as_ref())
            {
                warn!(peer = %info.name, "peer not signed by a network lock key; ignored");
                continue;
            }
            let mut peer = match keep.remove(&info.wg_key) {
                Some(mut p) => {
                    p.info = info.clone();
                    p
                }
                None => {
                    info!(peer = %info.name, ip = %info.overlay_ip, "peer added");
                    Peer {
                        info: info.clone(),
                        // a key the peer does not know until the
                        // post-quantum exchange agrees a real one: no
                        // session ever rests on X25519 alone
                        tunn: Tunn::new(
                            self.wg_secret.clone(),
                            PublicKey::from(info.wg_key.0),
                            Some(gotatun_noise::PresharedKey::new(pq::placeholder())),
                            Some(KEEPALIVE_SECS),
                            self.index_table.clone(),
                            self.rate_limiter.clone(),
                        ),
                        path: PathManager::new(),
                        last_path: Path::Relay,
                        pq: PqState::default(),
                    }
                }
            };
            if peer.path.set_policy(info.path_policy) {
                info!(peer = %info.name, policy = info.path_policy.as_str(), "path policy");
            }
            if info.path_policy == zt_wire::control::PathPolicy::RelayOnly {
                // forget every direct address of this peer: WireGuard from
                // them is no longer accepted, and nothing is sent to them
                self.by_addr.retain(|_, k| *k != info.wg_key);
            }
            for net in &info.allowed_ips {
                if net.prefix_len() == 0 {
                    // an exit gateway: used only when chosen by name
                    if self.cfg.exit_node.as_deref() == Some(info.name.as_str()) {
                        self.routes.push((*net, info.wg_key));
                    }
                    continue;
                }
                self.routes.push((*net, info.wg_key));
                if !map.overlay_net.overlaps(net)
                    && !map.adapters.values().any(|(_, pool)| pool.overlaps(net))
                {
                    extra_routes.push(*net);
                }
            }
            acls.insert(
                info.wg_key,
                PeerAcl {
                    outbound: live(&info.outbound),
                    inbound: live(&info.inbound),
                },
            );
            self.routed.register(info, &mut self.returns);
            self.by_id.insert(info.id, info.wg_key);
            self.peers.insert(info.wg_key, peer);
        }
        for (k, p) in keep {
            info!(peer = %p.info.name, "peer removed");
            self.by_addr.retain(|_, v| *v != k);
        }
        self.routes
            .sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
        self.filter.set_acls(acls);
        self.filter.record_flows(map.flows.is_some());
        self.next_grant_end = next_end;
        extra_routes.sort();
        extra_routes.dedup();
        if let Some(primary) = &self.primary {
            let plan = crate::membership::Plan::build(primary, &map, &extra_routes);
            self.membership.send_if_modified(|old| {
                if old == &plan {
                    return false;
                }
                *old = plan;
                true
            });
        }
        self.routes_tx.send_if_modified(|r| {
            let changed = *r != extra_routes;
            *r = extra_routes;
            changed
        });
        let domain = map.dns.as_ref().map(|d| d.domain.clone());
        self.dns_tx.send_if_modified(|d| {
            let changed = *d != domain;
            *d = domain;
            changed
        });
        let required = Some(map.lockdown.clone().unwrap_or_default());
        self.lockdown_tx.send_if_modified(|l| {
            let changed = *l != required;
            *l = required;
            changed
        });
        info!(
            serial = map.serial,
            peers = self.peers.len(),
            "network map applied"
        );
        self.state = if access_ended(&map) {
            info!("this device's access ended; renew it in the console");
            MeshState::AccessEnded
        } else {
            MeshState::Up
        };
        self.map = Some(map);
        if edge_changed {
            self.probes.clear();
            self.replies.clear();
            self.stun_answers.clear();
            self.stun_soon = true;
            self.register_soon = true;
        }
    }

    async fn on_tick(&mut self, now: Instant) {
        let keys: Vec<Key32> = self.peers.keys().copied().collect();
        for key in keys {
            let mut out = Vec::new();
            let mut pings = Vec::new();
            if let Some(p) = self.peers.get_mut(&key) {
                match p.tunn.update_timers() {
                    Ok(Some(msg)) => out.push(msg),
                    Ok(None) => {}
                    Err(e) => debug!(peer = %p.info.name, error = ?e, "wireguard timers"),
                }
                if !self.cfg.relay_only {
                    pings = p.path.due_pings(now, random_tx);
                }
                let path = p.path.path(now);
                if path != p.last_path {
                    info!(peer = %p.info.name, from = %p.last_path, to = %path, "path changed");
                    if path == Path::Relay {
                        self.stun_soon = true;
                    }
                    p.last_path = path;
                    // an exchange sent over the old path may be lost: resend now
                    if let Some((_, sent)) = &mut p.pq.pending
                        && let Some(t) = now.checked_sub(PQ_RETRY)
                    {
                        *sent = t;
                    }
                }
            }
            for msg in out {
                self.send_wg(&key, msg, now).await;
            }
            if let Some(msg) = self.pq_due(&key, now) {
                self.send_disco(&key, &msg, now).await;
            }
            let Some(peer_disco) = self.peers.get(&key).map(|p| p.info.disco_key) else {
                continue;
            };
            for (addr, tx) in pings {
                if let Some(sealed) = self.disco.seal(&peer_disco, &DiscoMsg::Ping { tx }) {
                    self.send_raw(&sealed, addr).await;
                }
            }
        }
    }

    /// The protections in force, as the binary last reported them.
    fn lockdown_status(&self) -> Vec<String> {
        self.lockdown_in_force.borrow().clone()
    }

    /// Notices a changed set of local interface addresses: publishes the new
    /// candidates at once and asks STUN again, since the public address
    /// usually changes with the network. Peers then probe the new
    /// addresses; paths over the old ones expire on their own.
    fn on_local_addresses(&mut self, now_local: Vec<SocketAddr>) {
        if now_local != self.local_cands {
            info!(old = ?self.local_cands, new = ?now_local, "local addresses changed");
            self.local_cands = now_local;
            self.refresh_candidates();
            self.stun_soon = true;
            self.register_soon = true;
        }
    }

    fn refresh_candidates(&mut self) {
        let mut c = self.local_cands.clone();
        if let Some(r) = self.reflexive
            && !c.contains(&r)
        {
            c.push(r);
        }
        if let Some(m) = &self.mapped {
            let a = crate::portmap::candidate(m);
            if !c.contains(&a) {
                c.push(a);
            }
        }
        self.cand_tx.send_replace(c);
    }

    /// This node's network situation, from recent STUN answers of every
    /// relay and the port mapping task. No addresses leave in it.
    fn net_report(&self, now: Instant) -> zt_wire::control::NetReport {
        use zt_wire::control::{IpFamily, PortMapState};
        let fresh = self.probe_interval() * 2 + Duration::from_secs(2);
        let answers: Vec<(SocketAddr, SocketAddr)> = self
            .stun_answers
            .iter()
            .filter(|(_, (at, _))| now.saturating_duration_since(*at) < fresh)
            .map(|(relay, (_, mapped))| (*relay, *mapped))
            .collect();
        let mut local = self.local_cands.clone();
        if let Ok(l) = self.sock.local_addr()
            && !l.ip().is_unspecified()
            && !local.contains(&l)
        {
            local.push(l);
        }
        let (nat, nat_evidence) = crate::path::classify_nat(&local, &answers);
        let port_mapping = match (&self.mapped, self.portmap_on, self.portmap_answered) {
            (Some(m), _, _) => match m.protocol {
                "pcp" => PortMapState::Pcp,
                "nat-pmp" => PortMapState::NatPmp,
                "upnp" => PortMapState::Upnp,
                _ => PortMapState::Unknown,
            },
            (None, false, _) => PortMapState::None,
            (None, true, false) => PortMapState::Pending,
            (None, true, true) => PortMapState::Failed,
        };
        zt_wire::control::NetReport {
            nat,
            nat_evidence,
            port_mapping,
            public_family: self.reflexive.map(|r| {
                if r.is_ipv4() {
                    IpFamily::Ipv4
                } else {
                    IpFamily::Ipv6
                }
            }),
            relay_rtt_us: self
                .edge()
                .filter(|_| self.stream_tx.is_none())
                .and_then(|e| self.fresh_rtt(&e, now))
                .map(|d| d.as_micros() as u64),
        }
    }

    fn publish_status(&mut self, now: Instant) {
        self.collect_flows();
        let net = self.net_report(now);
        let ctx = self.reason_context(net.nat);
        let local_relay_only = self.cfg.relay_only;
        let mut links = Vec::with_capacity(self.peers.len().min(1024));
        let mut peers: Vec<PeerStatus> = self
            .peers
            .values_mut()
            .map(|p| {
                let (hs, tx, rx, _, _) = p.tunn.stats();
                let path = p.path.path(now);
                let direct_rtt_us = match path {
                    Path::Direct(_) => p.path.selected_rtt().map(|v| v.as_micros() as u64),
                    _ => None,
                };
                let relay_reason = p.path.relay_reason(now, ctx);
                if links.len() < 1024 {
                    let policy = if local_relay_only {
                        zt_wire::control::PathPolicy::RelayOnly
                    } else {
                        p.path.policy()
                    };
                    links.push(zt_wire::control::LinkSample {
                        peer: p.info.id,
                        direct: matches!(path, Path::Direct(_)),
                        rtt_us: p.path.selected_rtt().map(|v| v.as_micros() as u64),
                        handshake_secs: hs.map(|d| d.as_secs()),
                        tx: tx as u64,
                        rx: rx as u64,
                        relay_reason,
                        policy: Some(policy),
                    });
                }
                PeerStatus {
                    name: p.info.name.clone(),
                    overlay_ip: p.info.overlay_ip,
                    path: path.to_string(),
                    handshake_age_secs: hs.map(|d| d.as_secs()),
                    direct_rtt_us,
                    tx_bytes: tx,
                    rx_bytes: rx,
                    post_quantum: p.pq.agreed.is_some(),
                    relay_reason,
                }
            })
            .collect();
        self.links_tx.send_replace(zt_wire::control::LinkReport {
            samples: links,
            net: Some(net),
        });
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        let status = Status {
            name: self.cfg.name.clone(),
            state: self.state,
            overlay_ip: self.map.as_ref().map(|m| m.overlay_ip),
            adapters: if self.primary.is_some() {
                // Publish only validated leases. The delivery task also closes
                // existing adapters on loss of the primary or on conflicts.
                self.membership.borrow().leases.clone()
            } else {
                self.map
                    .as_ref()
                    .map(|m| m.adapters.clone())
                    .unwrap_or_default()
            },
            relay_selected: self.edge(),
            relay_rtt_us: net.relay_rtt_us,
            networks: self
                .map
                .as_ref()
                .map(|m| m.networks.clone())
                .unwrap_or_default(),
            split_dns: self
                .map
                .as_ref()
                .map(|m| m.split_dns.clone())
                .unwrap_or_default(),
            connect_session: self.connect_session,
            control: self.control.clone(),
            interface_routes: self
                .primary
                .as_ref()
                .map(|_| self.membership.borrow().by_interface()),
            connect_routes: self.connect_session.map(|_| {
                self.routes_tx
                    .borrow()
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            }),
            map_serial: self.map.as_ref().map(|m| m.serial),
            map_expires_at: self.map.as_ref().map(|m| m.expires_at),
            access_until: self.map.as_ref().and_then(|m| m.access_until),
            verification: self.map.as_ref().and_then(|m| m.verification.clone()),
            filtered_packets: self.filtered,
            wg_key: self.wg_public.to_base64(),
            local_addr: self.sock.local_addr().ok(),
            reflexive: self.reflexive,
            port_mapping: self
                .mapped
                .as_ref()
                .map(|m| format!("{} {}", m.protocol, m.external)),
            peers,
            lock: self.lock.clone(),
            exit_via: self
                .routes
                .iter()
                .find(|(n, _)| n.prefix_len() == 0)
                .and_then(|(_, k)| self.peers.get(k))
                .map(|p| p.info.name.clone()),
            relay_transport: self.edge().map(|_| {
                if self.stream_tx.is_some() {
                    "tcp"
                } else {
                    "udp"
                }
                .to_string()
            }),
            lockdown: self.lockdown_status(),
            health: self
                .map
                .as_ref()
                .map(|m| m.health.clone())
                .unwrap_or_default(),
        };
        self.adapters_tx.send_if_modified(|a| {
            let changed = *a != status.adapters;
            a.clone_from(&status.adapters);
            changed
        });
        if let Some(file) = &self.status_file {
            file.save(status.clone());
        }
        self.status_tx.send_replace(status);
    }
}

/// Candidates the local socket can reach: of its address family, and not
/// inside the mesh, where an older peer still offers its virtual adapters.
fn usable(
    cands: &[SocketAddr],
    sock: &UdpSocket,
    pools: impl Iterator<Item = Ipv4Net>,
) -> Vec<SocketAddr> {
    let v4 = sock.local_addr().map(|a| a.is_ipv4()).unwrap_or(true);
    let pools: Vec<Ipv4Net> = pools.collect();
    cands
        .iter()
        .filter(|a| a.is_ipv4() == v4)
        .filter(|a| !matches!(a.ip(), IpAddr::V4(ip) if pools.iter().any(|n| n.contains(ip))))
        .copied()
        .collect()
}

/// The source address of an IPv4 UDP packet sent from `port`.
fn sent_from(pkt: &[u8], port: u16) -> Option<Ipv4Addr> {
    let header = usize::from(pkt.first()? & 15) * 4;
    let first_fragment = u16::from_be_bytes([*pkt.get(6)?, *pkt.get(7)?]) & 0x1fff == 0;
    let udp = pkt[0] >> 4 == 4 && header >= 20 && *pkt.get(9)? == 17 && first_fragment;
    let src: [u8; 4] = pkt.get(12..16)?.try_into().ok()?;
    (udp && pkt.get(header..header + 2)? == port.to_be_bytes()).then(|| src.into())
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(&tmp)?, bytes)?;
    std::fs::rename(tmp, path)
}

/// The status file, written beside the packet loop: a disk that is slow, or a
/// virus scanner looking at the file, must not hold up traffic.
struct StatusFile {
    path: Arc<PathBuf>,
    /// The status to write next. A newer one replaces it.
    next: Arc<Mutex<Option<Status>>>,
    writing: Arc<Mutex<()>>,
}

impl StatusFile {
    fn new(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
            next: Arc::default(),
            writing: Arc::default(),
        }
    }

    /// Has `status` written soon.
    fn save(&self, status: Status) {
        *lock(&self.next) = Some(status);
        let (path, next, writing) = (self.path.clone(), self.next.clone(), self.writing.clone());
        tokio::task::spawn_blocking(move || {
            // whoever writes now takes this status too, or the next save does
            if let Ok(_turn) = writing.try_lock() {
                write_next(&path, &next);
            }
        });
    }

    /// Waits until the last saved status is in the file.
    fn finish(&self) {
        let _turn = lock(&self.writing);
        write_next(&self.path, &self.next);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn write_next(path: &std::path::Path, next: &Mutex<Option<Status>>) {
    loop {
        let Some(status) = lock(next).take() else {
            return;
        };
        let tmp = path.with_extension("json.tmp");
        if let Ok(json) = serde_json::to_vec_pretty(&status)
            && std::fs::write(&tmp, json).is_ok()
        {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

/// WireGuard pads plaintext to a multiple of 16 bytes. The IPv4 total length
/// field says where the packet really ends. Returns `None` for a length the
/// buffer cannot hold.
fn strip_padding(p: &[u8]) -> Option<&[u8]> {
    if p.len() < 20 {
        return None;
    }
    let total = u16::from_be_bytes([p[2], p[3]]) as usize;
    (20..=p.len()).contains(&total).then(|| &p[..total])
}

fn ipv4_src(p: &[u8]) -> Option<Ipv4Addr> {
    (p.len() >= 20 && p[0] >> 4 == 4).then(|| Ipv4Addr::new(p[12], p[13], p[14], p[15]))
}

fn ipv4_dst(p: &[u8]) -> Option<Ipv4Addr> {
    (p.len() >= 20 && p[0] >> 4 == 4).then(|| Ipv4Addr::new(p[16], p[17], p[18], p[19]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_range_is_excluded() {
        assert!(is_overlay("100.64.0.1".parse().unwrap()));
        assert!(is_overlay("100.127.255.254".parse().unwrap()));
        assert!(!is_overlay("100.128.0.1".parse().unwrap()));
        assert!(!is_overlay("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn addresses_inside_a_tunnel_are_never_offered_to_peers() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(carries_peers("Ethernet 2", ip("192.168.50.20")));
        assert!(
            carries_peers("zt-lab", ip("192.168.50.20")),
            "someone's own name"
        );
        // the adapter of a network, of this client or of another one here
        assert!(!carries_peers("zt-0123456789ab", ip("10.20.0.5")));
        assert!(!carries_peers("zt0", ip("100.64.0.5")));
        assert!(!carries_peers("lo", ip("127.0.0.1")));
        assert!(!carries_peers("Ethernet 2", ip("fe80::1")));
    }

    #[tokio::test]
    async fn addresses_inside_a_network_pool_are_never_tried() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let all = [
            a("192.168.50.20:41641"),
            a("10.20.0.5:41641"),
            a("[fd00::1]:41641"),
        ];
        let pool: Ipv4Net = "10.20.0.0/24".parse().unwrap();
        assert_eq!(usable(&all, &sock, [pool].into_iter()), [all[0]]);
        assert_eq!(usable(&all, &sock, std::iter::empty()), all[..2]);
    }

    /// The disk or a virus scanner may hold the file for long; saving must
    /// return at once, and the newest status must win in the end.
    #[tokio::test]
    async fn a_slow_status_file_holds_up_nothing() {
        let dir = std::env::temp_dir().join(format!("zt-status-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("status.json");
        let file = StatusFile::new(path.clone());
        let status = |n: u64| Status {
            filtered_packets: n,
            ..Status::default()
        };
        let slow = lock(&file.writing);
        let begun = Instant::now();
        for n in 0..100 {
            file.save(status(n));
        }
        assert!(
            begun.elapsed() < Duration::from_millis(500),
            "{:?}",
            begun.elapsed()
        );
        assert!(!path.exists());
        drop(slow);
        file.finish();
        let saved: Status = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.filtered_packets, 99);
        file.save(status(100));
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let now: Option<Status> = std::fs::read(&path)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok());
                if now.is_some_and(|s| s.filtered_packets == 100) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the status was never written");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recovering_standby_remains_eligible_but_never_beats_a_live_relay() {
        let live = standby_rank(Duration::from_secs(1), Duration::from_millis(14)).unwrap();
        let fast = standby_rank(Duration::from_secs(1), Duration::from_millis(1)).unwrap();
        let recovering = standby_rank(Duration::from_secs(20), Duration::ZERO).unwrap();
        assert!(fast < live && live < recovering);
        assert_eq!(standby_rank(Duration::from_secs(30), Duration::ZERO), None);
    }

    #[test]
    fn ipv4_header_fields() {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&[100, 64, 0, 1]);
        p[16..20].copy_from_slice(&[100, 64, 0, 2]);
        assert_eq!(ipv4_src(&p), Some("100.64.0.1".parse().unwrap()));
        assert_eq!(ipv4_dst(&p), Some("100.64.0.2".parse().unwrap()));
        p[0] = 0x60;
        assert_eq!(ipv4_dst(&p), None);
    }

    #[test]
    fn udp_source_ports() {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = 17;
        p[12..16].copy_from_slice(&[100, 64, 0, 1]);
        p[20..22].copy_from_slice(&41641u16.to_be_bytes());
        let ours: Ipv4Addr = "100.64.0.1".parse().unwrap();
        assert_eq!(sent_from(&p, 41641), Some(ours));
        assert_eq!(sent_from(&p, 41642), None);
        for (at, value) in [(9, 6), (0, 0x65), (0, 0x41), (7, 1)] {
            let mut other = p.clone();
            other[at] = value; // TCP, IPv6, a bad header, a later fragment
            assert_eq!(sent_from(&other, 41641), None, "{at}");
        }
        assert_eq!(sent_from(&p[..21], 41641), None);
        assert_eq!(sent_from(&[], 41641), None);
    }

    #[test]
    fn padding_is_stripped_and_bad_lengths_rejected() {
        let mut p = vec![0u8; 48];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(strip_padding(&p).map(<[u8]>::len), Some(40));
        p[2..4].copy_from_slice(&49u16.to_be_bytes());
        assert_eq!(strip_padding(&p), None);
        p[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(strip_padding(&p), None);
    }
}

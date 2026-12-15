//! Node runtime.
//!
//! One task owns the shared UDP socket and all per-peer state. It multiplexes
//! WireGuard, STUN, sealed discovery and relay frames on that socket (see
//! `zt_wire::classify`). A second task keeps the signalling connection to the
//! coordinator open. Packets to and from the operating system arrive over
//! channels, so the same runtime drives a real TUN device in the binary and an
//! in-memory one in tests.

use crate::path::{Path, PathManager};
use anyhow::{Context, Result};
use bytes::BytesMut;
use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_noise::{Tunn, TunnResult};
use gotatun_packet::{Packet, WgKind};
use rand::RngCore;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zt_wire::disco::{DiscoKey, DiscoMsg};
use zt_wire::signal::{ClientMsg, NodeInfo, ServerMsg};
use zt_wire::{Datagram, Key32, classify, frame_kind, relay};

/// MTU of the overlay interface. 1280 leaves room for WireGuard (60 bytes)
/// plus the relay header (37 bytes) inside a 1500-byte path, and is the IPv6
/// minimum.
pub const OVERLAY_MTU: u16 = 1280;
const TICK: Duration = Duration::from_millis(200);
const STUN_EVERY: Duration = Duration::from_secs(10);
const RELAY_REGISTER_EVERY: Duration = Duration::from_secs(10);
const STATUS_EVERY: Duration = Duration::from_secs(1);
const KEEPALIVE_SECS: u16 = 25;

/// Node configuration.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// Device name shown to peers and in status.
    pub name: String,
    /// This node's overlay address.
    pub overlay_ip: Ipv4Addr,
    /// Local UDP address to bind (port 0 picks one).
    pub listen: SocketAddr,
    /// Edge UDP address (STUN and relay).
    pub edge_udp: SocketAddr,
    /// Edge TCP address (signalling).
    pub edge_tcp: SocketAddr,
    /// WireGuard static secret.
    pub wg_secret: [u8; 32],
    /// Discovery secret.
    pub disco_secret: [u8; 32],
    /// Advertise local interface addresses as candidates.
    pub advertise_local: bool,
    /// Never attempt a direct path. Diagnostic and test knob.
    pub relay_only: bool,
    /// Write status JSON here every second.
    pub status_file: Option<PathBuf>,
}

/// Status of one peer, as reported in the status file.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PeerStatus {
    /// Peer name.
    pub name: String,
    /// Peer overlay address.
    pub overlay_ip: Ipv4Addr,
    /// `"relay"` or `"direct <addr>"`.
    pub path: String,
    /// Seconds since the last completed WireGuard handshake.
    pub handshake_age_secs: Option<u64>,
    /// Bytes sent to this peer (WireGuard layer).
    pub tx_bytes: usize,
    /// Bytes received from this peer (WireGuard layer).
    pub rx_bytes: usize,
}

/// Node status.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Status {
    /// Device name.
    pub name: String,
    /// WireGuard public key (base64).
    pub wg_key: String,
    /// Local socket address.
    pub local_addr: Option<SocketAddr>,
    /// Public address as STUN reported it.
    pub reflexive: Option<SocketAddr>,
    /// Peers, sorted by name.
    pub peers: Vec<PeerStatus>,
}

/// A running node.
pub struct NodeHandle {
    /// Send IP packets that the OS wants to transmit into the mesh.
    pub from_os: mpsc::Sender<Vec<u8>>,
    /// Decrypted IP packets for the OS.
    pub to_os: mpsc::Receiver<Vec<u8>>,
    /// Latest status.
    pub status: watch::Receiver<Status>,
    /// Runtime task.
    pub task: JoinHandle<Result<()>>,
}

impl NodeHandle {
    /// Stops the node.
    pub fn abort(&self) {
        self.task.abort();
    }
}

struct Peer {
    info: NodeInfo,
    tunn: Tunn,
    path: PathManager,
    last_path: Path,
}

struct Runtime {
    cfg: NodeConfig,
    sock: Arc<UdpSocket>,
    wg_secret: StaticSecret,
    wg_public: Key32,
    disco: DiscoKey,
    index_table: IndexTable,
    rate_limiter: Arc<RateLimiter>,
    peers: HashMap<Key32, Peer>,
    by_ip: HashMap<Ipv4Addr, Key32>,
    by_addr: HashMap<SocketAddr, Key32>,
    to_os: mpsc::Sender<Vec<u8>>,
    reflexive: Option<SocketAddr>,
    stun_tx: Option<[u8; 12]>,
    /// Re-run STUN at the next tick (a direct path just failed, so our
    /// public address may have changed).
    stun_soon: bool,
    info_tx: watch::Sender<NodeInfo>,
    status_tx: watch::Sender<Status>,
}

/// Starts a node and returns its handle.
pub async fn spawn(cfg: NodeConfig) -> Result<NodeHandle> {
    let sock = UdpSocket::bind(cfg.listen)
        .await
        .with_context(|| format!("binding UDP {}", cfg.listen))?;
    let sock = Arc::new(sock);
    let wg_secret = StaticSecret::from(cfg.wg_secret);
    let wg_public = Key32(PublicKey::from(&wg_secret).to_bytes());
    let disco = DiscoKey::from_secret_bytes(cfg.disco_secret);
    let local_addr = sock.local_addr()?;

    let info = NodeInfo {
        name: cfg.name.clone(),
        wg_key: wg_public,
        disco_key: disco.public(),
        overlay_ip: cfg.overlay_ip,
        candidates: local_candidates(&cfg, local_addr),
    };
    let (info_tx, info_rx) = watch::channel(info);
    let (status_tx, status_rx) = watch::channel(Status {
        name: cfg.name.clone(),
        wg_key: wg_public.to_base64(),
        local_addr: Some(local_addr),
        ..Status::default()
    });
    let (from_os_tx, from_os_rx) = mpsc::channel(1024);
    let (to_os_tx, to_os_rx) = mpsc::channel(1024);
    let (sig_tx, sig_rx) = mpsc::channel(16);

    tokio::spawn(signalling_loop(cfg.edge_tcp, info_rx, sig_tx));

    let rt = Runtime {
        rate_limiter: Arc::new(RateLimiter::new(&PublicKey::from(wg_public.0), 100)),
        index_table: IndexTable::from_os_rng(),
        cfg,
        sock,
        wg_secret,
        wg_public,
        disco,
        peers: HashMap::new(),
        by_ip: HashMap::new(),
        by_addr: HashMap::new(),
        to_os: to_os_tx,
        reflexive: None,
        stun_tx: None,
        stun_soon: false,
        info_tx,
        status_tx,
    };
    let task = tokio::spawn(rt.run(from_os_rx, sig_rx));
    info!(%local_addr, key = %wg_public.short(), "node started");
    Ok(NodeHandle {
        from_os: from_os_tx,
        to_os: to_os_rx,
        status: status_rx,
        task,
    })
}

fn local_candidates(cfg: &NodeConfig, local: SocketAddr) -> Vec<SocketAddr> {
    if !cfg.advertise_local {
        return Vec::new();
    }
    if !local.ip().is_unspecified() {
        return vec![local];
    }
    let mut out = Vec::new();
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        let ip = iface.ip();
        if ip.is_loopback() || !ip.is_ipv4() || is_overlay(ip) {
            continue;
        }
        out.push(SocketAddr::new(ip, local.port()));
    }
    out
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

impl Runtime {
    async fn run(
        mut self,
        mut from_os: mpsc::Receiver<Vec<u8>>,
        mut sig_rx: mpsc::Receiver<ServerMsg>,
    ) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let start = Instant::now();
        let mut last_stun = start - STUN_EVERY;
        let mut last_register = start - RELAY_REGISTER_EVERY;
        let mut last_status = start - STATUS_EVERY;
        loop {
            tokio::select! {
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
                Some(msg) = sig_rx.recv() => self.on_signal(msg),
                _ = tick.tick() => {
                    let now = Instant::now();
                    if self.stun_soon || now.duration_since(last_stun) >= STUN_EVERY {
                        self.stun_soon = false;
                        last_stun = now;
                        self.send_stun().await;
                    }
                    if now.duration_since(last_register) >= RELAY_REGISTER_EVERY {
                        last_register = now;
                        self.send_raw(&relay::encode_register(&self.wg_public), self.cfg.edge_udp).await;
                    }
                    self.on_tick(now).await;
                    if now.duration_since(last_status) >= STATUS_EVERY {
                        last_status = now;
                        self.publish_status(now);
                    }
                }
            }
        }
    }

    async fn send_raw(&self, bytes: &[u8], to: SocketAddr) {
        if let Err(e) = self.sock.send_to(bytes, to).await {
            debug!(%to, error = %e, "udp send failed");
        }
    }

    async fn send_stun(&mut self) {
        let tx = random_tx();
        self.stun_tx = Some(tx);
        self.send_raw(&zt_stun::encode_binding_request(&tx), self.cfg.edge_udp)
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
                let frame = relay::encode_forward(key, pkt.as_ref());
                self.send_raw(&frame, self.cfg.edge_udp).await
            }
        }
    }

    async fn on_datagram(&mut self, dgram: &[u8], from: SocketAddr) {
        let now = Instant::now();
        match classify(dgram) {
            Datagram::Stun => {
                if from != self.cfg.edge_udp {
                    return;
                }
                if let Some((tx, mapped)) = zt_stun::decode_binding_response(dgram)
                    && Some(tx) == self.stun_tx
                {
                    self.stun_tx = None;
                    if self.reflexive != Some(mapped) {
                        info!(%mapped, "reflexive address");
                        self.reflexive = Some(mapped);
                        self.refresh_candidates();
                    }
                }
            }
            Datagram::Frame(frame_kind::DISCO) => self.on_disco(dgram, from, now).await,
            Datagram::Frame(frame_kind::RELAY_DELIVER) => {
                if from != self.cfg.edge_udp {
                    return;
                }
                if let Some((src, payload)) = relay::decode_deliver(dgram)
                    && classify(payload) == Datagram::WireGuard
                    && self.peers.contains_key(&src)
                {
                    let payload = payload.to_vec();
                    self.on_wireguard(src, &payload, from, now).await;
                }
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

    async fn on_disco(&mut self, dgram: &[u8], from: SocketAddr, now: Instant) {
        if self.cfg.relay_only {
            return;
        }
        let Some(sender) = DiscoKey::sender(dgram) else {
            return;
        };
        let Some((key, _)) = self.peers.iter().find(|(_, p)| p.info.disco_key == sender) else {
            return;
        };
        let key = *key;
        let Some(msg) = self.disco.open(&sender, dgram) else {
            debug!(%from, "disco authentication failed");
            return;
        };
        match msg {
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
        let overlay_ip = peer.info.overlay_ip;
        let queued: Vec<WgKind> = peer.tunn.get_queued_packets(|| OVERLAY_MTU).collect();
        match res {
            TunnResult::WriteToNetwork(msg) => self.send_wg(&key, msg, now).await,
            TunnResult::WriteToTunnel(pkt) => {
                let bytes: &[u8] = pkt.as_ref();
                if bytes.is_empty() {
                    // keepalive
                } else if ipv4_src(bytes) == Some(overlay_ip)
                    && let Some(ip) = strip_padding(bytes)
                {
                    let _ = self.to_os.send(ip.to_vec()).await;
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

    async fn on_os_packet(&mut self, pkt: Vec<u8>) {
        let Some(dst) = ipv4_dst(&pkt) else {
            return; // IPv6 overlay is Phase 1
        };
        let Some(key) = self.by_ip.get(&dst).copied() else {
            return; // no policy allows this destination: drop
        };
        let now = Instant::now();
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let out = peer
            .tunn
            .handle_outgoing_packet(Packet::from_bytes(BytesMut::from(&pkt[..])), || OVERLAY_MTU);
        if let Some(msg) = out {
            self.send_wg(&key, msg, now).await;
        }
    }

    fn on_signal(&mut self, msg: ServerMsg) {
        let ServerMsg::Peers { peers } = msg;
        let mut seen = Vec::new();
        for info in peers {
            if info.wg_key == self.wg_public {
                continue;
            }
            seen.push(info.wg_key);
            match self.peers.get_mut(&info.wg_key) {
                Some(p) => {
                    if !self.cfg.relay_only {
                        p.path.set_advertised(&usable(&info.candidates, &self.sock));
                    }
                    if p.info.overlay_ip != info.overlay_ip {
                        self.by_ip.remove(&p.info.overlay_ip);
                        self.by_ip.insert(info.overlay_ip, info.wg_key);
                    }
                    p.info = info;
                }
                None => {
                    info!(peer = %info.name, ip = %info.overlay_ip, "peer added");
                    let tunn = Tunn::new(
                        self.wg_secret.clone(),
                        PublicKey::from(info.wg_key.0),
                        None,
                        Some(KEEPALIVE_SECS),
                        self.index_table.clone(),
                        self.rate_limiter.clone(),
                    );
                    let mut path = PathManager::new();
                    if !self.cfg.relay_only {
                        path.set_advertised(&usable(&info.candidates, &self.sock));
                    }
                    self.by_ip.insert(info.overlay_ip, info.wg_key);
                    self.peers.insert(
                        info.wg_key,
                        Peer {
                            info,
                            tunn,
                            path,
                            last_path: Path::Relay,
                        },
                    );
                }
            }
        }
        let removed: Vec<Key32> = self
            .peers
            .keys()
            .filter(|k| !seen.contains(k))
            .copied()
            .collect();
        for k in removed {
            if let Some(p) = self.peers.remove(&k) {
                info!(peer = %p.info.name, "peer removed");
                self.by_ip.remove(&p.info.overlay_ip);
                self.by_addr.retain(|_, v| *v != k);
            }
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
                }
            }
            for msg in out {
                self.send_wg(&key, msg, now).await;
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

    fn refresh_candidates(&mut self) {
        let local = self.sock.local_addr().ok();
        let mut c = local
            .map(|l| local_candidates(&self.cfg, l))
            .unwrap_or_default();
        if let Some(r) = self.reflexive
            && !c.contains(&r)
        {
            c.push(r);
        }
        self.info_tx.send_modify(|i| i.candidates = c);
    }

    fn publish_status(&mut self, now: Instant) {
        let mut peers: Vec<PeerStatus> = self
            .peers
            .values_mut()
            .map(|p| {
                let (hs, tx, rx, _, _) = p.tunn.stats();
                PeerStatus {
                    name: p.info.name.clone(),
                    overlay_ip: p.info.overlay_ip,
                    path: p.path.path(now).to_string(),
                    handshake_age_secs: hs.map(|d| d.as_secs()),
                    tx_bytes: tx,
                    rx_bytes: rx,
                }
            })
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        let status = Status {
            name: self.cfg.name.clone(),
            wg_key: self.wg_public.to_base64(),
            local_addr: self.sock.local_addr().ok(),
            reflexive: self.reflexive,
            peers,
        };
        if let Some(path) = &self.cfg.status_file {
            write_status_file(path, &status);
        }
        self.status_tx.send_replace(status);
    }
}

/// Candidates the local socket can reach (same address family).
fn usable(cands: &[SocketAddr], sock: &UdpSocket) -> Vec<SocketAddr> {
    let v4 = sock.local_addr().map(|a| a.is_ipv4()).unwrap_or(true);
    cands
        .iter()
        .filter(|a| a.is_ipv4() == v4)
        .copied()
        .collect()
}

fn write_status_file(path: &std::path::Path, status: &Status) {
    let tmp = path.with_extension("json.tmp");
    let Ok(json) = serde_json::to_vec_pretty(status) else {
        return;
    };
    if std::fs::write(&tmp, json).is_ok() {
        let _ = std::fs::rename(&tmp, path);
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

/// Keeps the signalling connection open, re-sending `Hello` after every
/// reconnect and `Candidates` whenever they change.
async fn signalling_loop(
    edge: SocketAddr,
    mut info: watch::Receiver<NodeInfo>,
    out: mpsc::Sender<ServerMsg>,
) {
    loop {
        if let Err(e) = signalling_session(edge, &mut info, &out).await {
            warn!(%edge, error = %e, "signalling disconnected; retrying in 2s");
        }
        if out.is_closed() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn signalling_session(
    edge: SocketAddr,
    info: &mut watch::Receiver<NodeInfo>,
    out: &mpsc::Sender<ServerMsg>,
) -> Result<()> {
    let stream = TcpStream::connect(edge).await?;
    stream.set_nodelay(true)?;
    let (r, mut w) = stream.into_split();
    let hello = ClientMsg::Hello {
        node: info.borrow_and_update().clone(),
    };
    write_line(&mut w, &hello).await?;
    let mut lines = BufReader::new(r).lines();
    loop {
        tokio::select! {
            line = lines.next_line() => {
                let Some(line) = line? else { anyhow::bail!("closed by coordinator") };
                match serde_json::from_str::<ServerMsg>(&line) {
                    Ok(msg) => { if out.send(msg).await.is_err() { return Ok(()); } }
                    Err(e) => warn!(error = %e, "bad signalling message"),
                }
            }
            changed = info.changed() => {
                changed?;
                let msg = ClientMsg::Candidates { candidates: info.borrow_and_update().candidates.clone() };
                write_line(&mut w, &msg).await?;
            }
        }
    }
}

async fn write_line(w: &mut tokio::net::tcp::OwnedWriteHalf, msg: &ClientMsg) -> Result<()> {
    let mut s = serde_json::to_vec(msg)?;
    s.push(b'\n');
    w.write_all(&s).await?;
    Ok(())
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

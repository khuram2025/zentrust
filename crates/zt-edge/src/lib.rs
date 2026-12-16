//! Edge service: STUN responder, relay, and Phase 0 signalling.
//!
//! The relay forwards opaque WireGuard ciphertext between registered nodes. It
//! holds no keys and cannot read or alter traffic without WireGuard noticing.
//! The signalling service shares every node's description with every other
//! node; in Phase 1 the controller replaces it with policy-filtered, signed
//! network maps over mutually authenticated TLS.

use anyhow::Result;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, broadcast};
use tracing::{debug, info, warn};
use zt_wire::signal::{ClientMsg, NodeInfo, ServerMsg};
use zt_wire::{Datagram, Key32, classify, frame_kind, relay};

/// A relay registration expires if not refreshed for this long.
pub const REGISTRATION_TTL: Duration = Duration::from_secs(45);

#[derive(Default)]
struct RelayTable {
    by_key: HashMap<Key32, (SocketAddr, Instant)>,
    by_addr: HashMap<SocketAddr, Key32>,
}

impl RelayTable {
    fn register(&mut self, key: Key32, addr: SocketAddr, now: Instant) {
        if let Some((old, _)) = self.by_key.insert(key, (addr, now))
            && old != addr
        {
            self.by_addr.remove(&old);
            info!(key = %key.short(), %old, new = %addr, "relay registration moved");
        }
        self.by_addr.insert(addr, key);
    }

    fn lookup(&self, key: &Key32, now: Instant) -> Option<SocketAddr> {
        self.by_key
            .get(key)
            .filter(|(_, t)| now.saturating_duration_since(*t) < REGISTRATION_TTL)
            .map(|(a, _)| *a)
    }

    fn expire(&mut self, now: Instant) {
        self.by_key
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < REGISTRATION_TTL);
        let live = &self.by_key;
        self.by_addr
            .retain(|a, k| live.get(k).is_some_and(|(x, _)| x == a));
    }
}

/// Serves STUN and relay frames on `udp` until an error occurs.
pub async fn serve_udp(udp: UdpSocket) -> Result<()> {
    let mut table = RelayTable::default();
    let mut buf = vec![0u8; 65536];
    let mut last_expire = Instant::now();
    loop {
        let (n, from) = udp.recv_from(&mut buf).await?;
        let now = Instant::now();
        if now.duration_since(last_expire) > Duration::from_secs(5) {
            table.expire(now);
            last_expire = now;
        }
        let d = &buf[..n];
        match classify(d) {
            Datagram::Stun => {
                if let Some(tx) = zt_stun::decode_binding_request(d) {
                    let resp = zt_stun::encode_binding_response(&tx, from);
                    let _ = udp.send_to(&resp, from).await;
                }
            }
            Datagram::Frame(frame_kind::RELAY_REGISTER) => {
                if let Some(key) = relay::decode_register(d) {
                    table.register(key, from, now);
                }
            }
            Datagram::Frame(frame_kind::RELAY_FORWARD) => {
                let Some((dst, payload)) = relay::decode_forward(d) else {
                    continue;
                };
                // The source is whoever registered from this address, so a
                // sender cannot claim another node's identity.
                let Some(src) = table.by_addr.get(&from).copied() else {
                    debug!(%from, "forward from unregistered address dropped");
                    continue;
                };
                if classify(payload) != Datagram::WireGuard {
                    continue;
                }
                match table.lookup(&dst, now) {
                    Some(to) => {
                        let frame = relay::encode_deliver(&src, payload);
                        if let Err(e) = udp.send_to(&frame, to).await {
                            debug!(%to, error = %e, "relay send failed");
                        }
                    }
                    None => debug!(dst = %dst.short(), "forward to unregistered node dropped"),
                }
            }
            _ => {}
        }
    }
}

struct Coordinator {
    nodes: HashMap<Key32, (u64, NodeInfo)>,
    next_conn: u64,
}

/// Serves Phase 0 signalling on `tcp` until an error occurs.
pub async fn serve_tcp(tcp: TcpListener) -> Result<()> {
    let coord = Arc::new(Mutex::new(Coordinator {
        nodes: HashMap::new(),
        next_conn: 0,
    }));
    let (changed, _) = broadcast::channel::<()>(64);
    loop {
        let (stream, peer) = tcp.accept().await?;
        let coord = coord.clone();
        let changed = changed.clone();
        tokio::spawn(async move {
            if let Err(e) = session(stream, coord, changed).await {
                debug!(%peer, error = %e, "signalling session ended");
            }
        });
    }
}

async fn session(
    stream: TcpStream,
    coord: Arc<Mutex<Coordinator>>,
    changed: broadcast::Sender<()>,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    let Some(first) = lines.next_line().await? else {
        return Ok(());
    };
    let ClientMsg::Hello { node } = serde_json::from_str(&first)? else {
        anyhow::bail!("expected hello");
    };
    let key = node.wg_key;
    let conn = {
        let mut c = coord.lock().await;
        c.next_conn += 1;
        let id = c.next_conn;
        info!(name = %node.name, key = %key.short(), ip = %node.overlay_ip, "node joined");
        c.nodes.insert(key, (id, node));
        id
    };
    let mut rx = changed.subscribe();
    let _ = changed.send(());
    let result: Result<()> = async {
        send_peers(&mut w, &coord, &key).await?;
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    let Some(line) = line? else { return Ok(()) };
                    match serde_json::from_str::<ClientMsg>(&line)? {
                        ClientMsg::Candidates { candidates } => {
                            if let Some((_, n)) = coord.lock().await.nodes.get_mut(&key) {
                                n.candidates = candidates;
                            }
                            let _ = changed.send(());
                        }
                        ClientMsg::Hello { .. } => anyhow::bail!("duplicate hello"),
                    }
                }
                r = rx.recv() => {
                    match r {
                        Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {
                            send_peers(&mut w, &coord, &key).await?;
                        }
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    }
                }
            }
        }
    }
    .await;
    {
        let mut c = coord.lock().await;
        if c.nodes.get(&key).is_some_and(|(id, _)| *id == conn)
            && let Some((_, n)) = c.nodes.remove(&key)
        {
            info!(name = %n.name, "node left");
        }
    }
    let _ = changed.send(());
    if let Err(e) = &result {
        warn!(key = %key.short(), error = %e, "signalling session error");
    }
    result
}

async fn send_peers(
    w: &mut tokio::net::tcp::OwnedWriteHalf,
    coord: &Mutex<Coordinator>,
    me: &Key32,
) -> Result<()> {
    let peers: Vec<NodeInfo> = coord
        .lock()
        .await
        .nodes
        .iter()
        .filter(|(k, _)| *k != me)
        .map(|(_, (_, n))| n.clone())
        .collect();
    let mut s = serde_json::to_vec(&ServerMsg::Peers { peers })?;
    s.push(b'\n');
    w.write_all(&s).await?;
    Ok(())
}

/// Runs the UDP and TCP services together.
pub async fn serve(udp: UdpSocket, tcp: TcpListener) -> Result<()> {
    tokio::select! {
        r = serve_udp(udp) => r,
        r = serve_tcp(tcp) => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_table_moves_and_expires() {
        let t0 = Instant::now();
        let k = Key32([1; 32]);
        let (a, b): (SocketAddr, SocketAddr) = (
            "203.0.113.11:1".parse().unwrap(),
            "203.0.113.11:2".parse().unwrap(),
        );
        let mut t = RelayTable::default();
        t.register(k, a, t0);
        assert_eq!(t.lookup(&k, t0), Some(a));
        t.register(k, b, t0);
        assert_eq!(t.lookup(&k, t0), Some(b));
        assert!(
            !t.by_addr.contains_key(&a),
            "old address no longer speaks for the key"
        );
        assert_eq!(t.lookup(&k, t0 + REGISTRATION_TTL), None);
        t.expire(t0 + REGISTRATION_TTL);
        assert!(t.by_addr.is_empty() && t.by_key.is_empty());
    }
}

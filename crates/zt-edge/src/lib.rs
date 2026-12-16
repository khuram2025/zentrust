//! Edge service: STUN responder and relay.
//!
//! The relay forwards opaque WireGuard ciphertext (and sealed discovery
//! frames) between registered nodes. It
//! holds no keys and no policy, and cannot read or alter traffic without
//! WireGuard noticing. A node may register only with a relay token that the
//! controller signed for its WireGuard key, so the relay serves enrolled
//! devices only. The edge needs nothing but the controller's public map key,
//! which is why it can run alone in a DMZ.

use anyhow::Result;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tracing::{debug, info};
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Serves STUN and relay frames on `udp` until an error occurs. Relay
/// registrations must carry a token signed by `map_key`.
pub async fn serve_udp(udp: UdpSocket, map_key: Key32) -> Result<()> {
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
                let Some((key, token)) = relay::decode_register(d) else {
                    continue;
                };
                match token.verify(&map_key, &key, unix_now()) {
                    Ok(()) => table.register(key, from, now),
                    Err(e) => {
                        debug!(%from, key = %key.short(), error = %e, "relay registration refused")
                    }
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
                // WireGuard, or sealed discovery frames, which carry the
                // post-quantum key exchange when there is no direct path.
                // Both are opaque to the relay.
                if !matches!(
                    classify(payload),
                    Datagram::WireGuard | Datagram::Frame(frame_kind::DISCO)
                ) {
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

/// Waits for Ctrl-C, or SIGTERM (systemd stopping the service).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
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

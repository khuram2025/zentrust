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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info};
use zt_wire::{Datagram, Key32, classify, frame_kind, relay};

/// A relay registration expires if not refreshed for this long.
pub const REGISTRATION_TTL: Duration = Duration::from_secs(45);

/// Frames queued for one stream client before newer ones are dropped (the
/// payload is WireGuard, which tolerates loss).
pub const STREAM_QUEUE: usize = 256;

/// Where a registered node receives relayed frames.
#[derive(Clone, Debug)]
enum Dest {
    /// A UDP source address.
    Udp(SocketAddr),
    /// A stream connection (TLS over TCP, for networks that block UDP),
    /// by connection id.
    Stream(u64, mpsc::Sender<Vec<u8>>),
}

impl Dest {
    fn same(&self, other: &Dest) -> bool {
        match (self, other) {
            (Dest::Udp(a), Dest::Udp(b)) => a == b,
            (Dest::Stream(a, _), Dest::Stream(b, _)) => a == b,
            _ => false,
        }
    }
}

#[derive(Default)]
struct RelayTable {
    by_key: HashMap<Key32, (Dest, Instant)>,
    by_addr: HashMap<SocketAddr, Key32>,
}

impl RelayTable {
    fn register(&mut self, key: Key32, dest: Dest, now: Instant) {
        if let Some((old, _)) = self.by_key.insert(key, (dest.clone(), now))
            && !old.same(&dest)
        {
            if let Dest::Udp(a) = old {
                self.by_addr.remove(&a);
            }
            info!(key = %key.short(), "relay registration moved");
        }
        if let Dest::Udp(a) = dest {
            self.by_addr.insert(a, key);
        }
    }

    fn lookup(&self, key: &Key32, now: Instant) -> Option<Dest> {
        self.by_key
            .get(key)
            .filter(|(_, t)| now.saturating_duration_since(*t) < REGISTRATION_TTL)
            .map(|(d, _)| d.clone())
    }

    /// Drops the registration of `key` if it still points at stream `id`.
    fn drop_stream(&mut self, key: &Key32, id: u64) {
        if matches!(self.by_key.get(key), Some((Dest::Stream(x, _), _)) if *x == id) {
            self.by_key.remove(key);
        }
    }

    fn expire(&mut self, now: Instant) {
        self.by_key
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < REGISTRATION_TTL);
        let live = &self.by_key;
        self.by_addr.retain(|a, k| {
            live.get(k)
                .is_some_and(|(d, _)| matches!(d, Dest::Udp(x) if x == a))
        });
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The relay: one registration table shared by the UDP socket and by stream
/// clients, so a node behind a UDP-blocking firewall (on a stream) and a
/// node on UDP can reach each other.
pub struct Relay {
    map_key: Key32,
    table: Mutex<RelayTable>,
    udp: OnceLock<Arc<UdpSocket>>,
    next_stream: AtomicU64,
}

/// One stream client (for example a WebSocket over the controller's TLS
/// listener). Frames for it arrive on the receiver returned with it.
pub struct StreamClient {
    id: u64,
    key: Option<Key32>,
    tx: mpsc::Sender<Vec<u8>>,
}

impl Relay {
    /// A relay that accepts registrations signed by `map_key`.
    pub fn new(map_key: Key32) -> Arc<Self> {
        Arc::new(Relay {
            map_key,
            table: Mutex::new(RelayTable::default()),
            udp: OnceLock::new(),
            next_stream: AtomicU64::new(1),
        })
    }

    fn table(&self) -> std::sync::MutexGuard<'_, RelayTable> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Delivers `payload` from `src` to `dst`, wherever it is registered.
    async fn deliver(&self, src: &Key32, dst: &Key32, payload: &[u8], now: Instant) {
        let dest = self.table().lookup(dst, now);
        let frame = relay::encode_deliver(src, payload);
        match dest {
            Some(Dest::Udp(to)) => {
                if let Some(udp) = self.udp.get()
                    && let Err(e) = udp.send_to(&frame, to).await
                {
                    debug!(%to, error = %e, "relay send failed");
                }
            }
            Some(Dest::Stream(id, tx)) => {
                if tx.try_send(frame).is_err() {
                    debug!(stream = id, "stream client busy or gone; frame dropped");
                }
            }
            None => debug!(dst = %dst.short(), "forward to unregistered node dropped"),
        }
    }

    /// Serves STUN and relay frames on `udp` until an error occurs.
    pub async fn serve_udp(self: Arc<Self>, udp: UdpSocket) -> Result<()> {
        let udp = Arc::new(udp);
        let _ = self.udp.set(udp.clone());
        let mut buf = vec![0u8; 65536];
        // Limit unauthenticated binding replies and signature verification cost.
        // Forwarded frames from registered peers do not consume this budget.
        let mut admission = HashMap::new();
        let mut requests = 0u32;
        let mut window = Instant::now();
        let mut last_expire = Instant::now();
        loop {
            let (n, from) = udp.recv_from(&mut buf).await?;
            let now = Instant::now();
            if now.duration_since(last_expire) > Duration::from_secs(5) {
                self.table().expire(now);
                last_expire = now;
            }
            let d = &buf[..n];
            let kind = classify(d);
            if matches!(
                kind,
                Datagram::Stun | Datagram::Frame(frame_kind::RELAY_REGISTER)
            ) {
                if now.duration_since(window) >= Duration::from_secs(1) {
                    window = now;
                    requests = 0;
                    admission.clear();
                }
                if requests >= 2000 {
                    continue;
                }
                if !admission.contains_key(&from.ip()) && admission.len() >= 2000 {
                    continue;
                }
                let count = admission.entry(from.ip()).or_insert(0u32);
                if *count >= 128 {
                    continue;
                }
                *count += 1;
                requests += 1;
            }
            match kind {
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
                    match token.verify(&self.map_key, &key, unix_now()) {
                        Ok(()) => self.table().register(key, Dest::Udp(from), now),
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
                    let Some(src) = self.table().by_addr.get(&from).copied() else {
                        debug!(%from, "forward from unregistered address dropped");
                        continue;
                    };
                    if relayable(payload) {
                        self.deliver(&src, &dst, payload, now).await;
                    }
                }
                _ => {}
            }
        }
    }

    /// A new stream client. Frames for it arrive on the returned receiver;
    /// frames from it go to [`Relay::stream_frame`].
    pub fn open_stream(&self) -> (StreamClient, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        let id = self.next_stream.fetch_add(1, Ordering::Relaxed);
        (StreamClient { id, key: None, tx }, rx)
    }

    /// Handles one frame from a stream client. `only_key`, when given, is the
    /// only WireGuard key this client may register (the controller passes
    /// the key of the device that authenticated the connection).
    pub async fn stream_frame(&self, c: &mut StreamClient, frame: &[u8], only_key: Option<&Key32>) {
        let now = Instant::now();
        match classify(frame) {
            Datagram::Frame(frame_kind::RELAY_REGISTER) => {
                let Some((key, token)) = relay::decode_register(frame) else {
                    return;
                };
                if only_key.is_some_and(|k| *k != key) {
                    debug!(key = %key.short(), "stream registration for another device's key refused");
                    return;
                }
                if c.key.is_some_and(|k| k != key) {
                    debug!("a stream registers one key only");
                    return;
                }
                match token.verify(&self.map_key, &key, unix_now()) {
                    Ok(()) => {
                        c.key = Some(key);
                        self.table()
                            .register(key, Dest::Stream(c.id, c.tx.clone()), now);
                    }
                    Err(e) => debug!(key = %key.short(), error = %e, "relay registration refused"),
                }
            }
            Datagram::Frame(frame_kind::RELAY_FORWARD) => {
                let (Some(src), Some((dst, payload))) = (c.key, relay::decode_forward(frame))
                else {
                    return;
                };
                if relayable(payload) {
                    self.deliver(&src, &dst, payload, now).await;
                }
            }
            _ => {}
        }
    }

    /// The stream client is gone.
    pub fn close_stream(&self, c: &StreamClient) {
        if let Some(k) = c.key {
            self.table().drop_stream(&k, c.id);
        }
    }
}

/// WireGuard, or sealed discovery frames, which carry the post-quantum key
/// exchange when there is no direct path. Both are opaque to the relay.
fn relayable(payload: &[u8]) -> bool {
    matches!(
        classify(payload),
        Datagram::WireGuard | Datagram::Frame(frame_kind::DISCO)
    )
}

/// Serves STUN and relay frames on `udp` until an error occurs. Relay
/// registrations must carry a token signed by `map_key`.
pub async fn serve_udp(udp: UdpSocket, map_key: Key32) -> Result<()> {
    Relay::new(map_key).serve_udp(udp).await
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
        let udp_of = |d: Option<Dest>| match d {
            Some(Dest::Udp(a)) => Some(a),
            _ => None,
        };
        t.register(k, Dest::Udp(a), t0);
        assert_eq!(udp_of(t.lookup(&k, t0)), Some(a));
        t.register(k, Dest::Udp(b), t0);
        assert_eq!(udp_of(t.lookup(&k, t0)), Some(b));
        assert!(
            !t.by_addr.contains_key(&a),
            "old address no longer speaks for the key"
        );
        assert!(t.lookup(&k, t0 + REGISTRATION_TTL).is_none());
        t.expire(t0 + REGISTRATION_TTL);
        assert!(t.by_addr.is_empty() && t.by_key.is_empty());
    }

    fn token_for(sk: &ed25519_dalek::SigningKey, k: &Key32) -> zt_wire::control::RelayToken {
        zt_wire::control::RelayToken::issue(sk, k, unix_now() + 600)
    }

    /// A node on a stream (UDP blocked) and a node on UDP reach each other
    /// through one relay; a stream cannot register a key it was not given.
    #[tokio::test]
    async fn stream_and_udp_clients_reach_each_other() {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let map_key = Key32(sk.verifying_key().to_bytes());
        let relay = Relay::new(map_key);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let edge = udp.local_addr().unwrap();
        tokio::spawn(relay.clone().serve_udp(udp));

        let (ka, kb) = (Key32([0xa; 32]), Key32([0xb; 32]));
        // a: UDP
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.send_to(&relay::encode_register(&ka, &token_for(&sk, &ka)), edge)
            .await
            .unwrap();
        // b: stream, bound to its own key
        let (mut b, mut b_rx) = relay.open_stream();
        let wrong = Key32([0xc; 32]);
        relay
            .stream_frame(
                &mut b,
                &relay::encode_register(&wrong, &token_for(&sk, &wrong)),
                Some(&kb),
            )
            .await;
        assert!(
            b.key.is_none(),
            "registration for a key the connection was not given"
        );
        relay
            .stream_frame(
                &mut b,
                &relay::encode_register(&kb, &token_for(&sk, &kb)),
                Some(&kb),
            )
            .await;
        assert_eq!(b.key, Some(kb));
        tokio::time::sleep(Duration::from_millis(50)).await;

        // a WireGuard handshake initiation is type 1, 148 bytes
        let mut wg = vec![0u8; 148];
        wg[0] = 1;
        a.send_to(&relay::encode_forward(&kb, &wg), edge)
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let (src, payload) = relay::decode_deliver(&got).unwrap();
        assert_eq!((src, payload), (ka, &wg[..]));

        relay
            .stream_frame(&mut b, &relay::encode_forward(&ka, &wg), Some(&kb))
            .await;
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (src, payload) = relay::decode_deliver(&buf[..n]).unwrap();
        assert_eq!((src, payload), (kb, &wg[..]));

        // non-WireGuard payloads are not relayed
        relay
            .stream_frame(&mut b, &relay::encode_forward(&ka, b"hello"), Some(&kb))
            .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), a.recv_from(&mut buf))
                .await
                .is_err()
        );

        // closing the stream drops its registration
        relay.close_stream(&b);
        assert!(relay.table().lookup(&kb, Instant::now()).is_none());
    }
}

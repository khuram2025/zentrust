//! Per-peer path selection, written as a sans-IO state machine.
//!
//! The node feeds in events (a ping arrived, a pong arrived, time passed) and
//! asks which pings to send and which path to use. Nothing here touches a
//! socket or reads the clock, so every timing rule is unit-tested with
//! simulated time.
//!
//! Rules:
//! - Traffic starts on the relay. A direct address is used only after an
//!   authenticated pong proves the round trip works, and only while the last
//!   pong is younger than [`PATH_TRUST`].
//! - While no direct path is trusted, every candidate is pinged every
//!   [`PING_SEARCHING`]. Pinging from both sides at once is what opens holes
//!   in both NATs.
//! - Once direct, the active address is pinged every [`PING_ACTIVE`] and the
//!   others every [`PING_BACKGROUND`], so a better path is still found.
//! - A pong counts only if it echoes a transaction id that was sent to that
//!   same address less than [`PING_TIMEOUT`] ago.
//! - An address a ping arrived from is learned as a candidate (peer
//!   reflexive). This finds paths through NATs whose public port differs from
//!   what STUN reported.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Ping interval while no direct path is trusted.
pub const PING_SEARCHING: Duration = Duration::from_secs(1);
/// Ping interval for the active direct path.
pub const PING_ACTIVE: Duration = Duration::from_secs(2);
/// Ping interval for non-active candidates while a direct path is in use.
pub const PING_BACKGROUND: Duration = Duration::from_secs(15);
/// How long a pong keeps a direct path trusted.
pub const PATH_TRUST: Duration = Duration::from_millis(6500);
/// How long to wait for a pong before forgetting the ping.
pub const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a learned (peer-reflexive) candidate lives without new pings.
pub const LEARNED_TTL: Duration = Duration::from_secs(60);

/// Where traffic for a peer goes right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    /// Straight to the peer at this address.
    Direct(SocketAddr),
    /// Through the relay.
    Relay,
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Path::Direct(a) => write!(f, "direct {a}"),
            Path::Relay => f.write_str("relay"),
        }
    }
}

#[derive(Debug, Default)]
struct Candidate {
    advertised: bool,
    learned_at: Option<Instant>,
    last_ping: Option<Instant>,
    last_pong: Option<Instant>,
    rtt: Option<Duration>,
    pending: Vec<([u8; 12], Instant)>,
}

impl Candidate {
    fn trusted(&self, now: Instant) -> bool {
        self.last_pong
            .is_some_and(|t| now.saturating_duration_since(t) < PATH_TRUST)
    }
}

/// Path state for one peer.
#[derive(Debug, Default)]
pub struct PathManager {
    cands: BTreeMap<SocketAddr, Candidate>,
    best: Option<SocketAddr>,
}

impl PathManager {
    /// Creates an empty manager: the path is the relay.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the peer's advertised candidates. Learned candidates stay.
    pub fn set_advertised(&mut self, addrs: &[SocketAddr]) {
        for c in self.cands.values_mut() {
            c.advertised = false;
        }
        for a in addrs {
            self.cands.entry(*a).or_default().advertised = true;
        }
        self.cands
            .retain(|_, c| c.advertised || c.learned_at.is_some());
        if self.best.is_some_and(|b| !self.cands.contains_key(&b)) {
            self.best = None;
        }
    }

    /// An authenticated ping arrived from `from`: learn it as a candidate.
    pub fn on_ping_from(&mut self, from: SocketAddr, now: Instant) {
        let c = self.cands.entry(from).or_default();
        let fresh = c.learned_at.is_none() && !c.advertised;
        c.learned_at = Some(now);
        if fresh {
            c.last_ping = None; // probe a newly learned address straight away
        }
    }

    /// Returns the pings due at `now`, recording them as pending. `new_tx`
    /// supplies fresh random transaction ids.
    pub fn due_pings(
        &mut self,
        now: Instant,
        mut new_tx: impl FnMut() -> [u8; 12],
    ) -> Vec<(SocketAddr, [u8; 12])> {
        self.expire(now);
        let active = match self.path(now) {
            Path::Direct(a) => Some(a),
            Path::Relay => None,
        };
        let mut out = Vec::new();
        for (addr, c) in &mut self.cands {
            let interval = match active {
                None => PING_SEARCHING,
                Some(a) if a == *addr => PING_ACTIVE,
                Some(_) => PING_BACKGROUND,
            };
            let due = c
                .last_ping
                .is_none_or(|t| now.saturating_duration_since(t) >= interval);
            if due {
                let tx = new_tx();
                c.last_ping = Some(now);
                c.pending.push((tx, now));
                out.push((*addr, tx));
            }
        }
        out
    }

    /// An authenticated pong for `tx` arrived from `from`. Returns true if it
    /// matched a ping we sent to that address.
    pub fn on_pong(&mut self, tx: [u8; 12], from: SocketAddr, now: Instant) -> bool {
        let Some(c) = self.cands.get_mut(&from) else {
            return false;
        };
        let Some(i) = c.pending.iter().position(|(t, _)| *t == tx) else {
            return false;
        };
        let (_, sent) = c.pending.swap_remove(i);
        let rtt = now.saturating_duration_since(sent);
        if rtt >= PING_TIMEOUT {
            return false;
        }
        c.last_pong = Some(now);
        c.rtt = Some(rtt);
        self.reselect(now);
        true
    }

    /// The path to use at `now`.
    pub fn path(&mut self, now: Instant) -> Path {
        self.reselect(now);
        match self.best {
            Some(a) => Path::Direct(a),
            None => Path::Relay,
        }
    }

    /// RTT of the selected trusted direct candidate, after path selection.
    pub fn selected_rtt(&self) -> Option<Duration> {
        self.cands.get(&self.best?)?.rtt
    }

    /// Whether `addr` is a known candidate of this peer.
    pub fn knows(&self, addr: &SocketAddr) -> bool {
        self.cands.contains_key(addr)
    }

    fn reselect(&mut self, now: Instant) {
        let current = self
            .best
            .and_then(|b| self.cands.get(&b).map(|c| (b, c)))
            .filter(|(_, c)| c.trusted(now))
            .map(|(b, c)| (b, c.rtt.unwrap_or(Duration::MAX)));
        let candidate = self
            .cands
            .iter()
            .filter(|(_, c)| c.trusted(now))
            .min_by_key(|(_, c)| c.rtt.unwrap_or(Duration::MAX))
            .map(|(a, c)| (*a, c.rtt.unwrap_or(Duration::MAX)));
        self.best = match (current, candidate) {
            // Hysteresis: only move off a working path for a clearly better one.
            (Some((cur, cur_rtt)), Some((new, new_rtt))) if new != cur => {
                if new_rtt * 3 < cur_rtt * 2 {
                    Some(new)
                } else {
                    Some(cur)
                }
            }
            (Some((cur, _)), _) => Some(cur),
            (None, Some((new, _))) => Some(new),
            (None, None) => None,
        };
    }

    fn expire(&mut self, now: Instant) {
        for c in self.cands.values_mut() {
            c.pending
                .retain(|(_, sent)| now.saturating_duration_since(*sent) < PING_TIMEOUT);
        }
        self.cands.retain(|_, c| {
            c.advertised
                || c.learned_at
                    .is_some_and(|t| now.saturating_duration_since(t) < LEARNED_TTL)
        });
        if self.best.is_some_and(|b| !self.cands.contains_key(&b)) {
            self.best = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn txs() -> impl FnMut() -> [u8; 12] {
        let mut n = 0u8;
        move || {
            n += 1;
            [n; 12]
        }
    }

    #[test]
    fn starts_on_relay_and_upgrades_after_pong() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let a = addr("203.0.113.11:41641");
        pm.set_advertised(&[a]);
        assert_eq!(pm.path(t0), Path::Relay);
        let pings = pm.due_pings(t0, txs());
        assert_eq!(pings.len(), 1);
        assert!(pm.on_pong(pings[0].1, a, t0 + Duration::from_millis(20)));
        assert_eq!(pm.path(t0 + Duration::from_millis(20)), Path::Direct(a));
    }

    #[test]
    fn pong_must_match_tx_and_address() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let (a, b) = (addr("203.0.113.11:1"), addr("203.0.113.12:1"));
        pm.set_advertised(&[a, b]);
        let pings = pm.due_pings(t0, txs());
        let tx_a = pings.iter().find(|(x, _)| *x == a).unwrap().1;
        assert!(!pm.on_pong([99; 12], a, t0), "unknown tx");
        assert!(!pm.on_pong(tx_a, b, t0), "tx sent to a, pong from b");
        assert!(
            !pm.on_pong(tx_a, addr("198.51.100.1:1"), t0),
            "unknown address"
        );
        assert!(pm.on_pong(tx_a, a, t0));
        assert!(!pm.on_pong(tx_a, a, t0), "replayed pong");
    }

    #[test]
    fn late_pong_is_rejected() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let a = addr("203.0.113.11:1");
        pm.set_advertised(&[a]);
        let tx = pm.due_pings(t0, txs())[0].1;
        assert!(!pm.on_pong(tx, a, t0 + PING_TIMEOUT));
        assert_eq!(pm.path(t0 + PING_TIMEOUT), Path::Relay);
    }

    #[test]
    fn falls_back_to_relay_when_pongs_stop() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let a = addr("203.0.113.11:1");
        pm.set_advertised(&[a]);
        let tx = pm.due_pings(t0, txs())[0].1;
        assert!(pm.on_pong(tx, a, t0));
        assert_eq!(
            pm.path(t0 + PATH_TRUST - Duration::from_millis(1)),
            Path::Direct(a)
        );
        assert_eq!(pm.path(t0 + PATH_TRUST), Path::Relay);
    }

    #[test]
    fn ping_cadence_depends_on_state() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let (a, b) = (addr("203.0.113.11:1"), addr("10.0.2.2:1"));
        pm.set_advertised(&[a, b]);
        let mut tx = txs();
        assert_eq!(pm.due_pings(t0, &mut tx).len(), 2);
        assert!(
            pm.due_pings(t0 + Duration::from_millis(500), &mut tx)
                .is_empty()
        );
        let t1 = t0 + PING_SEARCHING;
        let p = pm.due_pings(t1, &mut tx);
        assert_eq!(p.len(), 2, "searching: everyone every second");
        let tx_a = p.iter().find(|(x, _)| *x == a).unwrap().1;
        assert!(pm.on_pong(tx_a, a, t1));
        // Direct now: a is pinged on the active cadence, b only in background.
        let t2 = t1 + PING_ACTIVE;
        let p = pm.due_pings(t2, &mut tx);
        assert_eq!(p.iter().map(|(x, _)| *x).collect::<Vec<_>>(), vec![a]);
    }

    #[test]
    fn learns_peer_reflexive_address_and_prefers_lower_rtt_with_hysteresis() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let srflx = addr("203.0.113.12:41641");
        let prflx = addr("203.0.113.12:50000");
        pm.set_advertised(&[srflx]);
        let mut tx = txs();
        let p = pm.due_pings(t0, &mut tx);
        assert!(pm.on_pong(p[0].1, srflx, t0 + Duration::from_millis(30)));
        pm.on_ping_from(prflx, t0 + Duration::from_millis(40));
        assert!(pm.knows(&prflx));
        let p = pm.due_pings(t0 + Duration::from_millis(40), &mut tx);
        assert_eq!(p.len(), 1, "newly learned address is probed at once");
        // 25ms is not clearly better than 30ms: stay.
        assert!(pm.on_pong(p[0].1, prflx, t0 + Duration::from_millis(65)));
        assert_eq!(pm.path(t0 + Duration::from_millis(65)), Path::Direct(srflx));
        // Learned candidates expire without fresh pings.
        let late = t0 + LEARNED_TTL + Duration::from_secs(1);
        pm.due_pings(late, &mut tx);
        assert!(!pm.knows(&prflx));
        assert!(pm.knows(&srflx), "advertised candidates do not expire");
    }

    #[test]
    fn readvertising_drops_stale_candidates() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let (a, b) = (addr("203.0.113.11:1"), addr("203.0.113.99:1"));
        pm.set_advertised(&[a]);
        let tx = pm.due_pings(t0, txs())[0].1;
        assert!(pm.on_pong(tx, a, t0));
        pm.set_advertised(&[b]);
        assert!(!pm.knows(&a));
        assert_eq!(pm.path(t0), Path::Relay);
    }
}

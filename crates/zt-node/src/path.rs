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
//!
//! The administrator's [`PathPolicy`] for the pair changes this:
//! - [`PathPolicy::RelayOnly`]: no candidates are kept or learned, no pings
//!   are due, pongs never count and the path is always the relay. The node
//!   also drops the peer's direct discovery frames and direct addresses (see
//!   `node.rs`), so the peer cannot pull traffic onto a direct path.
//! - [`PathPolicy::DirectPreferred`]: learned candidates live
//!   [`LEARNED_TTL_PREFERRED`] instead of [`LEARNED_TTL`], and non-active
//!   candidates are pinged every [`PING_BACKGROUND_PREFERRED`] instead of
//!   [`PING_BACKGROUND`] while a direct path is in use.
//! - [`PathPolicy::Automatic`]: the rules above, unchanged.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use zt_wire::control::{AddressKind, AddressTest, NatType, PathPolicy, ProbeTally, RelayReason};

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
/// [`LEARNED_TTL`] under [`PathPolicy::DirectPreferred`].
pub const LEARNED_TTL_PREFERRED: Duration = Duration::from_secs(300);
/// [`PING_BACKGROUND`] under [`PathPolicy::DirectPreferred`].
pub const PING_BACKGROUND_PREFERRED: Duration = Duration::from_secs(5);
/// Unanswered probing shorter than this is reported as
/// [`RelayReason::Probing`], longer as no response.
pub const PROBE_GRACE: Duration = Duration::from_secs(10);
/// A direct path that stopped answering less than this long ago is reported
/// as [`RelayReason::DirectLost`].
pub const DIRECT_LOST_WINDOW: Duration = Duration::from_secs(30);

/// What the node knows beyond one peer's probes, for [`PathManager::relay_reason`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ReasonContext {
    /// The node was started relay only.
    pub local_relay_only: bool,
    /// UDP to the relay is blocked; relayed traffic goes over TLS.
    pub udp_blocked: bool,
    /// This node's NAT type.
    pub nat: NatType,
}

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
    /// Counts probes while a connection test runs.
    tally: Option<ProbeTally>,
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
    policy: PathPolicy,
    /// When the current unanswered search started (first ping sent while
    /// no direct path was trusted). Reset by a direct path and by new
    /// candidates.
    searching_since: Option<Instant>,
    /// When the last direct path stopped being trusted.
    lost_at: Option<Instant>,
    /// A connection test sends probes to every address from the first until
    /// the second moment.
    test: Option<(Instant, Instant)>,
}

impl PathManager {
    /// Creates an empty manager: the path is the relay.
    pub fn new() -> Self {
        Self::default()
    }

    /// The policy in force for this peer.
    pub fn policy(&self) -> PathPolicy {
        self.policy
    }

    /// Applies the administrator's policy for this pair. Moving to relay
    /// only forgets every candidate and any direct path at once. Returns
    /// true when the policy changed.
    pub fn set_policy(&mut self, policy: PathPolicy) -> bool {
        let changed = self.policy != policy;
        self.policy = policy;
        if policy == PathPolicy::RelayOnly {
            self.cands.clear();
            self.best = None;
            self.searching_since = None;
            self.lost_at = None;
        }
        changed
    }

    fn relay_only(&self) -> bool {
        self.policy == PathPolicy::RelayOnly
    }

    fn learned_ttl(&self) -> Duration {
        match self.policy {
            PathPolicy::DirectPreferred => LEARNED_TTL_PREFERRED,
            _ => LEARNED_TTL,
        }
    }

    /// Replaces the peer's advertised candidates. Learned candidates stay.
    /// Under relay only nothing is kept.
    pub fn set_advertised(&mut self, addrs: &[SocketAddr]) {
        if self.relay_only() {
            return;
        }
        for c in self.cands.values_mut() {
            c.advertised = false;
        }
        for a in addrs {
            let c = self.cands.entry(*a).or_default();
            if !c.advertised && c.learned_at.is_none() {
                // a new address: its probing starts now
                self.searching_since = None;
            }
            c.advertised = true;
        }
        self.cands
            .retain(|_, c| c.advertised || c.learned_at.is_some());
        if self.best.is_some_and(|b| !self.cands.contains_key(&b)) {
            self.best = None;
        }
    }

    /// An authenticated ping arrived from `from`: learn it as a candidate.
    /// Ignored under relay only.
    pub fn on_ping_from(&mut self, from: SocketAddr, now: Instant) {
        if self.relay_only() {
            return;
        }
        let c = self.cands.entry(from).or_default();
        let fresh = c.learned_at.is_none() && !c.advertised;
        c.learned_at = Some(now);
        if fresh {
            c.last_ping = None; // probe a newly learned address straight away
            self.searching_since = None;
        }
    }

    /// Starts a connection test: until `end` every address is pinged as
    /// often as while searching, and probes are counted.
    pub fn start_test(&mut self, now: Instant, end: Instant) {
        self.test = Some((now, end));
        for c in self.cands.values_mut() {
            c.tally = Some(ProbeTally::default());
            c.last_ping = None;
        }
    }

    /// Ends the test and returns what became of the probes, by address.
    pub fn finish_test(&mut self) -> Vec<AddressTest> {
        self.test = None;
        let mut out: Vec<AddressTest> = self
            .cands
            .iter_mut()
            .filter_map(|(a, c)| {
                let probes = c.tally.take().filter(|t| t.sent > 0)?;
                let kind = if is_local(a.ip()) {
                    AddressKind::Local
                } else if c.advertised {
                    AddressKind::Public
                } else {
                    AddressKind::Learned
                };
                Some(AddressTest { kind, probes })
            })
            .collect();
        out.sort_by_key(|t| t.kind);
        out
    }

    /// Returns the pings due at `now`, recording them as pending. `new_tx`
    /// supplies fresh random transaction ids. None under relay only.
    pub fn due_pings(
        &mut self,
        now: Instant,
        mut new_tx: impl FnMut() -> [u8; 12],
    ) -> Vec<(SocketAddr, [u8; 12])> {
        if self.relay_only() {
            return Vec::new();
        }
        self.expire(now);
        let active = match self.path(now) {
            Path::Direct(a) => Some(a),
            Path::Relay => None,
        };
        let background = match self.policy {
            PathPolicy::DirectPreferred => PING_BACKGROUND_PREFERRED,
            _ => PING_BACKGROUND,
        };
        let testing = self.test.is_some_and(|(_, end)| now < end);
        let mut out = Vec::new();
        for (addr, c) in &mut self.cands {
            let interval = match active {
                _ if testing => PING_SEARCHING,
                None => PING_SEARCHING,
                Some(a) if a == *addr => PING_ACTIVE,
                Some(_) => background,
            };
            let due = c
                .last_ping
                .is_none_or(|t| now.saturating_duration_since(t) >= interval);
            if due {
                let tx = new_tx();
                c.last_ping = Some(now);
                c.pending.push((tx, now));
                if testing {
                    c.tally.get_or_insert_default().sent += 1;
                }
                out.push((*addr, tx));
            }
        }
        if active.is_none() && !out.is_empty() && self.searching_since.is_none() {
            self.searching_since = Some(now);
        }
        out
    }

    /// An authenticated pong for `tx` arrived from `from`. Returns true if it
    /// matched a ping we sent to that address. Never under relay only.
    pub fn on_pong(&mut self, tx: [u8; 12], from: SocketAddr, now: Instant) -> bool {
        if self.relay_only() {
            return false;
        }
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
        if let (Some(t), Some((started, end))) = (&mut c.tally, self.test)
            && (started..end).contains(&sent)
        {
            t.answer(rtt);
        }
        self.reselect(now);
        true
    }

    /// The path to use at `now`. Always the relay under relay only.
    pub fn path(&mut self, now: Instant) -> Path {
        if self.relay_only() {
            return Path::Relay;
        }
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

    /// Why the peer is on the relay at `now`, or `None` while direct. The
    /// first matching reason wins: local relay only, the policy, blocked
    /// UDP, no candidates, a recently lost direct path, recent probing,
    /// then unanswered probing (symmetric NAT suspected when this side's
    /// NAT is endpoint dependent).
    pub fn relay_reason(&mut self, now: Instant, ctx: ReasonContext) -> Option<RelayReason> {
        if ctx.local_relay_only {
            return Some(RelayReason::LocalRelayOnly);
        }
        if self.relay_only() {
            return Some(RelayReason::PolicyRelayOnly);
        }
        if matches!(self.path(now), Path::Direct(_)) {
            return None;
        }
        if ctx.udp_blocked {
            return Some(RelayReason::UdpBlocked);
        }
        if self.cands.is_empty() {
            return Some(RelayReason::NoCandidates);
        }
        if self
            .lost_at
            .is_some_and(|t| now.saturating_duration_since(t) < DIRECT_LOST_WINDOW)
        {
            return Some(RelayReason::DirectLost);
        }
        match self.searching_since {
            Some(t) if now.saturating_duration_since(t) >= PROBE_GRACE => {
                Some(if ctx.nat == NatType::EndpointDependent {
                    RelayReason::SymmetricNatSuspected
                } else {
                    RelayReason::NoResponse
                })
            }
            _ => Some(RelayReason::Probing),
        }
    }

    fn reselect(&mut self, now: Instant) {
        let had = self.best.is_some();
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
        self.note_transition(had, now);
    }

    fn note_transition(&mut self, had: bool, now: Instant) {
        match (had, self.best.is_some()) {
            (true, false) => {
                self.lost_at = Some(now);
                self.searching_since = None;
            }
            (_, true) => {
                self.lost_at = None;
                self.searching_since = None;
            }
            (false, false) => {}
        }
    }

    fn expire(&mut self, now: Instant) {
        let had = self.best.is_some();
        let ttl = self.learned_ttl();
        for c in self.cands.values_mut() {
            c.pending
                .retain(|(_, sent)| now.saturating_duration_since(*sent) < PING_TIMEOUT);
        }
        self.cands.retain(|_, c| {
            c.advertised
                || c.learned_at
                    .is_some_and(|t| now.saturating_duration_since(t) < ttl)
        });
        if self.best.is_some_and(|b| !self.cands.contains_key(&b)) {
            self.best = None;
        }
        self.note_transition(had, now);
    }
}

/// Whether an address only works on a local network.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local() || v.is_unicast_link_local(),
    }
}

/// The NAT type that STUN answers show, and how many relays at distinct
/// addresses gave them. `answers` holds (relay address, mapped address) for
/// recent answers; `local` holds this node's own socket addresses.
///
/// Mapping behaviour can only be told apart by comparing the public address
/// one socket gets towards different destinations:
/// - a mapped address equal to one of our own: no NAT;
/// - relays at two or more addresses and one mapped address: endpoint
///   independent; several mapped addresses: endpoint dependent;
/// - one relay address answering on several ports with differing mapped
///   addresses: endpoint dependent;
/// - anything else: unknown. Nothing is guessed from a single answer.
pub fn classify_nat(local: &[SocketAddr], answers: &[(SocketAddr, SocketAddr)]) -> (NatType, u8) {
    // A mapping is only comparable within one address family. Classify each
    // and keep the one with more evidence (IPv4 on a tie).
    let family = |v4: bool| -> Vec<(SocketAddr, SocketAddr)> {
        answers
            .iter()
            .filter(|(r, m)| r.is_ipv4() == v4 && m.is_ipv4() == v4)
            .copied()
            .collect()
    };
    let v4 = classify_family(local, &family(true));
    let v6 = classify_family(local, &family(false));
    if v6.1 > v4.1 { v6 } else { v4 }
}

fn classify_family(local: &[SocketAddr], answers: &[(SocketAddr, SocketAddr)]) -> (NatType, u8) {
    let mut relay_ips: Vec<IpAddr> = answers.iter().map(|(r, _)| r.ip()).collect();
    relay_ips.sort();
    relay_ips.dedup();
    let evidence = relay_ips.len().min(u8::MAX as usize) as u8;
    if answers.is_empty() {
        return (NatType::Unknown, 0);
    }
    if answers.iter().any(|(_, m)| local.contains(m)) {
        return (NatType::NoNat, evidence);
    }
    let mut mapped: Vec<SocketAddr> = answers.iter().map(|(_, m)| *m).collect();
    mapped.sort();
    mapped.dedup();
    let nat = if mapped.len() > 1 {
        NatType::EndpointDependent
    } else if relay_ips.len() >= 2 {
        NatType::EndpointIndependent
    } else {
        NatType::Unknown
    };
    (nat, evidence)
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
    fn a_test_counts_probes_to_every_address() {
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let mut pm = PathManager::new();
        let mut tx = txs();
        let (lan, public) = (addr("192.168.7.9:41641"), addr("203.0.113.11:41641"));
        pm.set_advertised(&[lan, public]);
        let old = pm.due_pings(t0, &mut tx);
        pm.start_test(t0 + s / 2, t0 + s * 5);
        // an answer to a probe from before the test is not counted
        assert!(pm.on_pong(old[0].1, old[0].0, t0 + s / 2));
        for i in 1..=6 {
            let now = t0 + s * i;
            let pings = pm.due_pings(now, &mut tx);
            // direct or not, every address is probed each second of the test
            assert_eq!(pings.len() == 2, i < 5, "second {i}");
            for (a, t) in pings.iter().filter(|(a, _)| *a == lan) {
                assert!(pm.on_pong(*t, *a, now + Duration::from_millis(3)));
            }
        }
        let r = pm.finish_test();
        assert_eq!(
            (r[0].kind, r[1].kind),
            (AddressKind::Local, AddressKind::Public)
        );
        assert_eq!((r[0].probes.sent, r[0].probes.answered), (4, 4));
        assert_eq!(r[0].probes.rtt_us, Some(3000));
        assert_eq!((r[1].probes.sent, r[1].probes.answered), (4, 0));
        assert!(pm.finish_test().is_empty());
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

    fn ctx() -> ReasonContext {
        ReasonContext::default()
    }

    #[test]
    fn relay_reasons_follow_the_probe_history() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        assert_eq!(pm.relay_reason(t0, ctx()), Some(RelayReason::NoCandidates));
        let a = addr("203.0.113.11:1");
        pm.set_advertised(&[a]);
        let mut tx = txs();
        let ping = pm.due_pings(t0, &mut tx)[0].1;
        assert_eq!(pm.relay_reason(t0, ctx()), Some(RelayReason::Probing));
        let quiet = t0 + PROBE_GRACE;
        pm.due_pings(quiet, &mut tx);
        assert_eq!(pm.relay_reason(quiet, ctx()), Some(RelayReason::NoResponse));
        let symmetric = ReasonContext {
            nat: NatType::EndpointDependent,
            ..ctx()
        };
        assert_eq!(
            pm.relay_reason(quiet, symmetric),
            Some(RelayReason::SymmetricNatSuspected)
        );
        // a new candidate restarts the grace period
        pm.set_advertised(&[a, addr("203.0.113.12:1")]);
        pm.due_pings(quiet, &mut tx);
        assert_eq!(pm.relay_reason(quiet, ctx()), Some(RelayReason::Probing));
        // direct: no reason
        let t1 = quiet + Duration::from_secs(1);
        let p = pm.due_pings(t1, &mut tx);
        let pa = p.iter().find(|(x, _)| *x == a).unwrap().1;
        assert!(!pm.on_pong(ping, a, t1), "timed out");
        assert!(pm.on_pong(pa, a, t1));
        assert_eq!(pm.relay_reason(t1, ctx()), None);
        // UDP blocked does not hide a working direct path
        let blocked = ReasonContext {
            udp_blocked: true,
            ..ctx()
        };
        assert_eq!(pm.relay_reason(t1, blocked), None);
        // pongs stop: lost, then probing, then no response
        let lost = t1 + PATH_TRUST;
        assert_eq!(pm.relay_reason(lost, ctx()), Some(RelayReason::DirectLost));
        let later = lost + DIRECT_LOST_WINDOW;
        pm.due_pings(later, &mut tx);
        assert_eq!(pm.relay_reason(later, ctx()), Some(RelayReason::Probing));
        assert_eq!(
            pm.relay_reason(later, blocked),
            Some(RelayReason::UdpBlocked)
        );
        let end = later + PROBE_GRACE;
        pm.due_pings(end, &mut tx);
        assert_eq!(pm.relay_reason(end, ctx()), Some(RelayReason::NoResponse));
        // local relay only and policy come first
        let local = ReasonContext {
            local_relay_only: true,
            ..ctx()
        };
        assert_eq!(
            pm.relay_reason(end, local),
            Some(RelayReason::LocalRelayOnly)
        );
        pm.set_policy(PathPolicy::RelayOnly);
        assert_eq!(
            pm.relay_reason(end, ctx()),
            Some(RelayReason::PolicyRelayOnly)
        );
    }

    #[test]
    fn relay_only_forgets_and_refuses_every_direct_path() {
        let t0 = Instant::now();
        let mut pm = PathManager::new();
        let a = addr("203.0.113.11:1");
        pm.set_advertised(&[a]);
        let mut tx = txs();
        let ping = pm.due_pings(t0, &mut tx)[0].1;
        assert!(pm.on_pong(ping, a, t0));
        assert_eq!(pm.path(t0), Path::Direct(a));
        assert!(pm.set_policy(PathPolicy::RelayOnly));
        assert!(!pm.set_policy(PathPolicy::RelayOnly), "unchanged");
        assert_eq!(
            pm.path(t0),
            Path::Relay,
            "the direct path is dropped at once"
        );
        assert!(!pm.knows(&a));
        // nothing the peer or the controller sends brings a direct path back
        pm.set_advertised(&[a]);
        pm.on_ping_from(addr("198.51.100.7:9"), t0);
        assert!(!pm.knows(&a) && !pm.knows(&addr("198.51.100.7:9")));
        for s in 0..30 {
            let t = t0 + Duration::from_secs(s);
            assert!(pm.due_pings(t, &mut tx).is_empty(), "no probing");
            assert!(!pm.on_pong(ping, a, t), "no pong counts");
            assert_eq!(pm.path(t), Path::Relay);
        }
        assert_eq!(pm.selected_rtt(), None);
        // back to automatic: probing starts from fresh advertisements
        assert!(pm.set_policy(PathPolicy::Automatic));
        pm.set_advertised(&[a]);
        let t = t0 + Duration::from_secs(31);
        let p = pm.due_pings(t, &mut tx);
        assert_eq!(p.len(), 1);
        assert!(pm.on_pong(p[0].1, a, t));
        assert_eq!(pm.path(t), Path::Direct(a));
    }

    #[test]
    fn direct_preferred_keeps_learned_paths_and_probes_alternatives_more() {
        let t0 = Instant::now();
        let a = addr("203.0.113.11:1");
        let b = addr("203.0.113.12:1");
        let learned = addr("203.0.113.13:7");
        let run = |policy: PathPolicy| {
            let mut pm = PathManager::new();
            pm.set_policy(policy);
            pm.set_advertised(&[a, b]);
            let mut tx = txs();
            let p = pm.due_pings(t0, &mut tx);
            let pa = p.iter().find(|(x, _)| *x == a).unwrap().1;
            assert!(pm.on_pong(pa, a, t0));
            pm.on_ping_from(learned, t0);
            // keep a trusted with pongs; count pings to b over 30 s
            let mut to_b = 0;
            let mut t = t0;
            while t < t0 + Duration::from_secs(30) {
                t += Duration::from_secs(1);
                for (x, id) in pm.due_pings(t, &mut tx) {
                    if x == a {
                        assert!(pm.on_pong(id, a, t));
                    }
                    if x == b {
                        to_b += 1;
                    }
                }
            }
            let kept = {
                let late = t0 + LEARNED_TTL + Duration::from_secs(1);
                pm.due_pings(late, &mut tx);
                pm.knows(&learned)
            };
            (to_b, kept)
        };
        let (auto_b, auto_kept) = run(PathPolicy::Automatic);
        let (pref_b, pref_kept) = run(PathPolicy::DirectPreferred);
        assert_eq!(auto_b, 2, "every {PING_BACKGROUND:?}");
        assert_eq!(pref_b, 6, "every {PING_BACKGROUND_PREFERRED:?}");
        assert!(!auto_kept, "learned address expires after {LEARNED_TTL:?}");
        assert!(pref_kept, "kept for {LEARNED_TTL_PREFERRED:?}");
    }

    #[test]
    fn nat_type_needs_answers_from_different_relays() {
        let r1 = addr("192.0.2.1:3478");
        let r1b = addr("192.0.2.1:3479");
        let r2 = addr("198.51.100.1:3478");
        let pub1 = addr("203.0.113.5:40000");
        let pub2 = addr("203.0.113.5:40001");
        let local = [addr("10.0.0.5:41641")];
        assert_eq!(classify_nat(&local, &[]), (NatType::Unknown, 0));
        assert_eq!(classify_nat(&local, &[(r1, pub1)]), (NatType::Unknown, 1));
        assert_eq!(
            classify_nat(&local, &[(r1, pub1), (r2, pub1)]),
            (NatType::EndpointIndependent, 2)
        );
        assert_eq!(
            classify_nat(&local, &[(r1, pub1), (r2, pub2)]),
            (NatType::EndpointDependent, 2)
        );
        // one relay address, two ports
        assert_eq!(
            classify_nat(&local, &[(r1, pub1), (r1b, pub2)]),
            (NatType::EndpointDependent, 1)
        );
        assert_eq!(
            classify_nat(&local, &[(r1, pub1), (r1b, pub1)]),
            (NatType::Unknown, 1),
            "same address from one relay host cannot rule out address-dependent mapping"
        );
        assert_eq!(classify_nat(&[pub1], &[(r1, pub1)]), (NatType::NoNat, 1));
        // an answer in the other family is not compared
        let v6 = addr("[2001:db8::1]:3478");
        let v6m = addr("[2001:db8::5]:40000");
        assert_eq!(
            classify_nat(&local, &[(r1, pub1), (v6, v6m)]),
            (NatType::Unknown, 1)
        );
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

//! Choosing how to reach the controller.
//!
//! A Windows Connect profile is enrolled with a loopback address, behind
//! which `ZenTrust.AgentLink.exe` carries the encrypted connection to a
//! gateway in the cloud. That works from anywhere, but it is a detour for a
//! device on the controller's own network and it needs the internet.
//!
//! The controller therefore names the addresses of its device API in the
//! signed map. This module tries them first and keeps the gateway for when
//! none answers:
//!
//! * An address counts only while the map that named it is valid, and only
//!   if it is of the kind it claims to be. Nothing is learned from the
//!   network, from a gateway or by scanning.
//! * A path is used after the same TLS 1.3 handshake as always: pinned
//!   controller key, device certificate. The device shows its certificate
//!   after it has verified the controller, so an impostor learns nothing.
//! * Each path gets its own handshake. No byte of one connection is ever
//!   sent again on another.
//! * After a direct path broke, the device returns to it only when several
//!   checks in a row succeed, and waits longer each time it breaks early.
//! * A working connection is left only for one on which the controller
//!   already accepted the control channel.
//!
//! This is about the control channel only. Traffic between devices takes
//! its own paths ([`crate::path`]) and does not depend on this choice.

use crate::control::{self, Enrolment};
use anyhow::{Result, anyhow, bail};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_rustls::client::TlsStream;
use tracing::{debug, info};
use zt_policy::Ipv4Net;
use zt_tls::rustls::{self, pki_types::ServerName};
use zt_wire::control::{
    ControlPath, ControlReport, ControllerEndpoint, EndpointKind, FallbackReason,
    MAX_CONTROLLER_ENDPOINTS, NetworkMap,
};

type Tls = TlsStream<TcpStream>;

/// How long things may take and how often they are tried.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// The gateway is not asked before direct paths had this long.
    pub head_start: Duration,
    /// An approved public address waits this long for a private one.
    pub wan_delay: Duration,
    /// Longest connection attempt or check on a direct path.
    pub direct: Duration,
    /// Time between checks of a better path.
    pub check_every: Duration,
    /// All devices learn of a new or withdrawn address at once. Each acts on
    /// it at some moment within this time.
    pub spread: Duration,
    /// Checks in a row that must succeed before the device moves to it.
    pub sustain: u8,
    /// A direct connection that lasted this long was a good one.
    pub stable: Duration,
    /// First and longest wait after a failed attempt.
    pub hold: (Duration, Duration),
    /// The same after a direct connection that broke early.
    pub unstable_hold: (Duration, Duration),
    /// The same after something else answered there.
    pub identity_hold: (Duration, Duration),
    /// Keepalive on a direct connection, and how long it may stay silent.
    pub direct_pace: (Duration, Duration),
    /// The same through a gateway.
    pub gateway_pace: (Duration, Duration),
}

impl Default for Timing {
    fn default() -> Self {
        let s = Duration::from_secs;
        Self {
            head_start: Duration::from_millis(800),
            wan_delay: Duration::from_millis(250),
            direct: s(3),
            check_every: s(10),
            spread: s(3),
            sustain: 3,
            stable: s(120),
            hold: (s(15), s(120)),
            unstable_hold: (s(30), s(900)),
            identity_hold: (s(300), s(3600)),
            direct_pace: (s(4), s(13)),
            gateway_pace: (s(6), s(20)),
        }
    }
}

/// Keepalive at the enrolled address. The controller pings every 25
/// seconds; a silent connection is dead after 70.
const ENROLLED_PACE: (Duration, Duration) = (Duration::from_secs(25), Duration::from_secs(70));

/// The way a connection goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// To an address from the signed map.
    Direct(ControllerEndpoint),
    /// To the address the device was enrolled with.
    Home,
}

/// A verified connection and the way it goes.
pub(crate) struct Opened {
    pub tls: Tls,
    pub route: Route,
}

/// The connection for a session.
pub(crate) enum Link {
    Tls(Box<Tls>),
    /// The controller has already accepted a control channel on it.
    Channel(Box<control::Ws>),
}

/// How a session that ended with an error had done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Loss {
    /// It never worked, or it did not go directly.
    Plain,
    /// A direct one that worked. Another path is worth trying at once.
    Direct,
}

/// Why a working connection is given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Move {
    /// A better path proved itself.
    Better,
    /// The address in use is no longer in a valid map.
    Withdrawn,
    /// The map that named the address is no longer valid.
    Expired,
}

/// Checks of a direct path while the device uses another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recovery {
    /// Checks in a row that succeeded.
    pub passed: u8,
    /// How many are needed.
    pub needed: u8,
}

/// The control channel as shown in the status. Peer paths are separate
/// ([`crate::PeerStatus`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlStatus {
    /// The controller answered on the present connection. A connection that
    /// was only opened does not count.
    pub connected: bool,
    /// The path of the present connection, or of the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<ControlPath>,
    /// The controller's address on a direct path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<SocketAddr>,
    /// The gateway's host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// Since when it is connected this way (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// When the controller last answered (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<u64>,
    /// Round trip to the controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    /// Why the path is not a direct one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<FallbackReason>,
    /// When a direct path was last tried (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_checked_at: Option<u64>,
    /// A direct path answers again and is proving itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<Recovery>,
}

impl ControlStatus {
    pub(crate) fn report(&self) -> Option<ControlReport> {
        Some(ControlReport {
            path: self.path.filter(|_| self.connected)?,
            gateway: self.gateway.clone(),
            rtt_us: self.rtt_us,
            since: self.since,
            fallback: self.fallback,
        })
    }
}

/// What the newest valid map says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Known {
    endpoints: Vec<ControllerEndpoint>,
    until: u64,
    /// Addresses of the mesh's own interfaces.
    mesh: Vec<Ipv4Net>,
}

/// What the device remembers about one address until its network changes.
#[derive(Clone, Copy, Debug, Default)]
struct Track {
    /// Not tried before then.
    held: Option<Instant>,
    /// Failed attempts in a row.
    fails: u32,
    /// Connections in a row that broke early.
    broke: u32,
    /// Why it is not in use.
    why: Option<FallbackReason>,
    /// It failed before: one good check is not enough.
    doubt: bool,
}

/// The connection of the present session.
#[derive(Clone, Copy, Debug)]
struct Live {
    route: Route,
    /// Local port, by which the bridge names the gateway.
    port: u16,
    /// When the controller first answered.
    answered: Option<Instant>,
    /// A working connection was left for this one.
    moved: bool,
}

/// A control channel opened to move to.
struct Ready {
    to: ControllerEndpoint,
    channel: Box<control::Ws>,
    at: Instant,
}

#[derive(Default)]
struct Memory {
    tracks: HashMap<SocketAddr, Track>,
    ready: Option<Ready>,
    live: Option<Live>,
}

/// Chooses paths to one controller and remembers how they did.
pub struct Reach {
    timing: Timing,
    /// The enrolled address is the bridge to a gateway.
    bridge: bool,
    /// The way of the session that the controller answered on.
    route: watch::Sender<Option<Route>>,
    /// Accept loopback addresses in a map. Tests only.
    loopback: bool,
    /// Where the bridge publishes which gateway carries which connection.
    streams: Option<PathBuf>,
    known: watch::Sender<Known>,
    memory: Mutex<Memory>,
    status: watch::Sender<ControlStatus>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `first`, doubled for each time before, at most `most`.
fn backoff((first, most): (Duration, Duration), count: u32) -> Duration {
    first.saturating_mul(1 << count.min(10)).min(most)
}

impl Reach {
    fn new(bridge: bool, timing: Timing) -> Self {
        Self {
            timing,
            bridge,
            route: watch::Sender::default(),
            loopback: false,
            streams: None,
            known: watch::Sender::default(),
            memory: Mutex::default(),
            status: watch::Sender::default(),
        }
    }

    /// Only the enrolled address, as clients outside Windows Connect use it.
    pub fn enrolled() -> Self {
        Self::new(false, Timing::default())
    }

    /// The enrolled address is a bridge to a gateway: prefer direct paths.
    pub fn bridged(timing: Timing) -> Self {
        Self::new(true, timing)
    }

    /// For this enrolment: Windows Connect says that it started this process
    /// with a bridge, and a bridge listens on loopback.
    pub fn for_enrolment(enr: &Enrolment, state_dir: &std::path::Path) -> Self {
        let connect = cfg!(windows) && std::env::var("ZT_CONNECT_SYNC").as_deref() == Ok("1");
        let local = control::parse_url(&enr.controller)
            .ok()
            .and_then(|(h, _)| h.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        if connect && local {
            let mut r = Self::bridged(Timing::default());
            r.streams = Some(state_dir.join("Gateway").join("streams.json"));
            r
        } else {
            Self::enrolled()
        }
    }

    /// Accepts loopback addresses in signed maps. Tests run on loopback.
    #[doc(hidden)]
    pub fn allow_loopback(mut self) -> Self {
        self.loopback = true;
        self
    }

    /// Follows the state of the control channel.
    pub fn status(&self) -> watch::Receiver<ControlStatus> {
        self.status.subscribe()
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes the addresses from a map whose signature was verified.
    pub(crate) fn learn(&self, map: &NetworkMap) {
        let mesh: Vec<Ipv4Net> = std::iter::once(map.overlay_net)
            .chain(map.adapters.values().map(|(_, net)| *net))
            .collect();
        let mut endpoints: Vec<ControllerEndpoint> = Vec::new();
        for e in &map.controller_endpoints {
            let ok = e.is_safe()
                || (self.loopback && e.addr.ip().is_loopback() && e.kind != EndpointKind::Unknown);
            if ok && !inside(&mesh, e.addr.ip()) && !endpoints.iter().any(|x| x.addr == e.addr) {
                endpoints.push(*e);
            }
        }
        endpoints.truncate(MAX_CONTROLLER_ENDPOINTS);
        // stable: within a kind the controller's order counts
        endpoints.sort_by_key(|e| e.kind);
        let next = Known {
            endpoints,
            until: map.expires_at,
            mesh,
        };
        self.known.send_if_modified(|k| {
            let changed = *k != next;
            if changed {
                *k = next;
            }
            changed
        });
    }

    /// The controller no longer lets this device have maps.
    pub(crate) fn forget(&self) {
        self.known.send_replace(Known::default());
    }

    /// The device moved to another network: what failed before may work now.
    pub(crate) fn network_changed(&self) {
        let mut m = self.memory();
        m.tracks.clear();
        m.ready = None;
        drop(m);
        self.lost();
    }

    /// Keepalive interval on this way, and how long it may stay silent.
    pub(crate) fn pace(&self, route: Route) -> (Duration, Duration) {
        match route {
            Route::Direct(_) => self.timing.direct_pace,
            Route::Home if self.bridge => self.timing.gateway_pace,
            Route::Home => ENROLLED_PACE,
        }
    }

    /// A session that lasted this long was a good one.
    pub(crate) fn good(&self) -> Duration {
        self.timing.stable
    }

    /// Longest wait before the next attempt when no path works.
    pub(crate) fn longest_wait(&self) -> Duration {
        Duration::from_secs(if self.bridge { 8 } else { 30 })
    }

    /// For the controller, which shows it to administrators.
    pub(crate) fn report(&self) -> Option<ControlReport> {
        self.status.borrow().report()
    }

    /// Why no direct path is in use.
    fn reason(&self) -> Option<FallbackReason> {
        if !self.bridge {
            return None;
        }
        let known = self.known.borrow();
        if known.endpoints.is_empty() || known.until <= unix_now() {
            return Some(FallbackReason::NoAddress);
        }
        let m = self.memory();
        known
            .endpoints
            .iter()
            .find_map(|e| m.tracks.get(&e.addr).and_then(|t| t.why))
    }

    /// Changes the status and tells those who follow it.
    fn tell(&self, change: impl FnOnce(&mut ControlStatus)) {
        let reason = self.reason();
        self.status.send_if_modified(|s| {
            let before = s.clone();
            change(s);
            let direct = matches!(s.path, Some(ControlPath::Lan | ControlPath::Wan));
            s.fallback = reason.filter(|_| !(s.connected && direct));
            *s != before
        });
    }

    /// Something arrived from the controller on this way.
    pub(crate) fn answered(&self, route: Route, rtt: Option<Duration>) {
        let (first, port) = {
            let mut m = self.memory();
            let Some(live) = m.live.as_mut().filter(|l| l.route == route) else {
                return;
            };
            let first = live.answered.is_none();
            live.answered.get_or_insert_with(Instant::now);
            let port = live.port;
            if let (true, Route::Direct(e)) = (first, route)
                && let Some(t) = m.tracks.get_mut(&e.addr)
            {
                t.fails = 0;
                t.held = None;
            }
            (first, port)
        };
        let named = self.status.borrow().gateway.is_some();
        let carrier = (route == Route::Home && self.bridge && (first || !named))
            .then(|| self.carrier(port))
            .flatten();
        let now = unix_now();
        self.tell(|s| {
            if first {
                *s = ControlStatus {
                    connected: true,
                    since: Some(now),
                    direct_checked_at: s.direct_checked_at,
                    ..Default::default()
                };
                (s.path, s.remote) = match route {
                    Route::Direct(e) => (Some(path_of(e.kind)), Some(e.addr)),
                    Route::Home if self.bridge => (Some(ControlPath::Gateway), None),
                    Route::Home => (Some(ControlPath::Enrolled), None),
                };
            }
            match carrier {
                Some(Carrier::Gateway(host)) => s.gateway = Some(host),
                // the bridge itself found the controller without a gateway
                Some(Carrier::Direct(kind)) => s.path = Some(path_of(kind)),
                None => {}
            }
            s.answered_at = Some(now);
            if let Some(new) = rtt.and_then(|d| u64::try_from(d.as_micros()).ok()) {
                s.rtt_us = Some(s.rtt_us.map_or(new, |old| (old * 3 + new) / 4));
            }
        });
        self.route.send_if_modified(|r| {
            let changed = *r != Some(route);
            *r = Some(route);
            changed
        });
    }

    /// What carries the connection from this local port, as the bridge says.
    fn carrier(&self, port: u16) -> Option<Carrier> {
        let raw = std::fs::read(self.streams.as_ref()?).ok()?;
        let all: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        Carrier::parse(all.get(port.to_string())?.as_str()?)
    }

    /// A session ended with an error.
    pub(crate) fn broke(&self, route: Route, error: &anyhow::Error) -> Loss {
        let Route::Direct(e) = route else {
            return Loss::Plain;
        };
        let why = classify(error);
        let mut m = self.memory();
        let lived = m
            .live
            .filter(|l| l.route == route)
            // checks succeeded and then the session did not: as bad as one
            // that broke, and a working connection was given up for it
            .and_then(|l| l.answered.or(l.moved.then(Instant::now)))
            .map(|t| t.elapsed());
        let Some(lived) = lived else {
            drop(m);
            self.failed(&e, why);
            return Loss::Plain;
        };
        let t = m.tracks.entry(e.addr).or_default();
        t.doubt = true;
        if lived < self.timing.stable {
            t.held = Some(Instant::now() + backoff(self.timing.unstable_hold, t.broke));
            t.broke += 1;
            t.why = Some(FallbackReason::Unstable);
        } else {
            t.broke = 0;
            t.held = None;
            t.why = Some(why);
        }
        info!(address = %e.addr, ?why, lived = lived.as_secs(), "direct path to the controller lost");
        Loss::Direct
    }

    /// No session: neither shown as connected nor followed by others.
    pub(crate) fn lost(&self) {
        self.memory().live = None;
        self.route.send_if_modified(|r| r.take().is_some());
        self.tell(|s| {
            s.connected = false;
            s.rtt_us = None;
            s.recovery = None;
        });
    }

    /// The way of the session from now on, for [`Self::left`].
    pub(crate) fn follow(&self) -> watch::Receiver<Option<Route>> {
        self.route.subscribe()
    }

    /// Returns when a connection on `used` should go: the session has moved
    /// to another way since `session` was made, or the address in use is no
    /// longer in a valid map. While there is no session nothing moves. One
    /// that could not use the way of the session stays where it works.
    pub(crate) async fn left(&self, used: Route, mut session: watch::Receiver<Option<Route>>) {
        let mut known = self.known.subscribe();
        loop {
            let left = known.borrow_and_update().until.saturating_sub(unix_now());
            if let Route::Direct(e) = used
                && !self.valid(&e)
            {
                return;
            }
            tokio::select! {
                Ok(()) = session.changed() => {
                    if session.borrow_and_update().is_some_and(|r| r != used) {
                        return;
                    }
                }
                Ok(()) = known.changed() => {}
                () = sleep(Duration::from_secs(left.clamp(1, 60))) => {}
            }
        }
    }

    /// Addresses that may be used now: to try at once, and those that failed
    /// lately, for when nothing else works.
    fn candidates(&self) -> (Vec<ControllerEndpoint>, Vec<ControllerEndpoint>) {
        let known = self.known.borrow().clone();
        if !self.bridge || known.until <= unix_now() {
            return Default::default();
        }
        let m = self.memory();
        let now = Instant::now();
        let mut out = (Vec::new(), Vec::new());
        for e in known.endpoints {
            match m.tracks.get(&e.addr) {
                Some(t) if t.held.is_some_and(|h| h > now) => {
                    if t.why != Some(FallbackReason::WrongIdentity) {
                        out.1.push(e);
                    }
                }
                _ => out.0.push(e),
            }
        }
        out
    }

    fn valid(&self, e: &ControllerEndpoint) -> bool {
        let k = self.known.borrow();
        k.until > unix_now() && k.endpoints.contains(e)
    }

    fn failed(&self, e: &ControllerEndpoint, why: FallbackReason) {
        let range = match why {
            FallbackReason::WrongIdentity => self.timing.identity_hold,
            _ => self.timing.hold,
        };
        let mut m = self.memory();
        let t = m.tracks.entry(e.addr).or_default();
        t.held = Some(Instant::now() + backoff(range, t.fails));
        t.fails += 1;
        t.why = Some(why);
        t.doubt = true;
        drop(m);
        debug!(address = %e.addr, ?why, "no direct path to the controller");
    }

    /// One verified connection to `e`, or why there is none.
    async fn direct(
        &self,
        e: &ControllerEndpoint,
        enr: &Enrolment,
        identity: &[u8; 32],
    ) -> Result<Tls, FallbackReason> {
        let open = async {
            let tcp = control::dial(e.addr).await?;
            // A route of the mesh itself must not carry the control channel
            // that maintains it.
            if inside(&self.known.borrow().mesh, tcp.local_addr()?.ip()) {
                bail!(InsideTunnel);
            }
            let name = ServerName::IpAddress(e.addr.ip().into());
            anyhow::Ok(control::secure(tcp, name, &enr.pin, identity).await?)
        };
        match timeout(self.timing.direct, open).await {
            Ok(Ok(tls)) => Ok(tls),
            Ok(Err(e)) => Err(classify(&e)),
            Err(_) => Err(FallbackReason::TimedOut),
        }
    }

    /// A connection for something other than the session: the way the session
    /// goes if that is a direct one, else the enrolled address.
    pub(crate) async fn open(&self, enr: &Enrolment, identity: &[u8; 32]) -> Result<Opened> {
        let route = *self.route.borrow();
        if let Some(Route::Direct(e)) = route
            && self.valid(&e)
            && let Ok(tls) = self.direct(&e, enr, identity).await
        {
            return Ok(Opened {
                tls,
                route: Route::Direct(e),
            });
        }
        self.home(enr, identity).await
    }

    async fn home(&self, enr: &Enrolment, identity: &[u8; 32]) -> Result<Opened> {
        let tls = control::tls_connect(&enr.controller, &enr.pin, identity).await?;
        Ok(Opened {
            tls,
            route: Route::Home,
        })
    }

    /// Opens the best path that works and makes it the present one.
    pub(crate) async fn connect(
        &self,
        enr: &Enrolment,
        identity: &[u8; 32],
    ) -> Result<(Link, Route)> {
        let (link, route, port, moved) = match self.take_ready() {
            Some(r) => {
                let port = r.channel.get_ref().get_ref().0.local_addr()?.port();
                (Link::Channel(r.channel), Route::Direct(r.to), port, true)
            }
            None => {
                let o = self.choose(enr, identity).await?;
                let port = o.tls.get_ref().0.local_addr()?.port();
                (Link::Tls(Box::new(o.tls)), o.route, port, false)
            }
        };
        self.memory().live = Some(Live {
            route,
            port,
            answered: None,
            moved,
        });
        Ok((link, route))
    }

    /// Tries private addresses, shortly after them public ones, and the
    /// gateway when these had a fair chance. The first verified connection
    /// wins; on the others nothing but a handshake was sent.
    async fn choose(&self, enr: &Enrolment, identity: &[u8; 32]) -> Result<Opened> {
        let (open, held) = self.candidates();
        if open.is_empty() && held.is_empty() {
            return self.home(enr, identity).await;
        }
        let attempt = |e: ControllerEndpoint, wait: Duration| -> BoxFuture<'_, _> {
            Box::pin(async move {
                sleep(wait).await;
                (e, self.direct(&e, enr, identity).await)
            })
        };
        let private = open.iter().any(|e| e.kind == EndpointKind::Lan);
        let mut tries: FuturesUnordered<_> = open
            .iter()
            .map(|e| {
                let later = private && e.kind != EndpointKind::Lan;
                attempt(
                    *e,
                    if later {
                        self.timing.wan_delay
                    } else {
                        Duration::ZERO
                    },
                )
            })
            .collect();
        // Addresses that failed lately are for when the gateway fails too.
        let mut rest = held;
        let mut home = std::pin::pin!(self.home(enr, identity));
        let mut started = false;
        let mut failed = None;
        let mut head = std::pin::pin!(sleep(self.timing.head_start));
        let mut again = std::pin::pin!(sleep(self.timing.head_start + self.timing.direct));
        loop {
            started |= tries.is_empty();
            if tries.is_empty() && failed.is_some() {
                if rest.is_empty() {
                    break;
                }
                tries.extend(rest.drain(..).map(|e| attempt(e, Duration::ZERO)));
            }
            tokio::select! {
                Some((e, result)) = tries.next() => match result {
                    Ok(tls) => return Ok(Opened { tls, route: Route::Direct(e) }),
                    Err(why) => {
                        self.failed(&e, why);
                        again.as_mut().reset(Instant::now() + self.timing.direct);
                    }
                },
                result = &mut home, if started && failed.is_none() => match result {
                    Ok(opened) => return Ok(opened),
                    Err(e) => failed = Some(e),
                },
                () = &mut head, if !started => started = true,
                // the gateway takes long: a direct path may be back
                () = &mut again, if started && failed.is_none() && tries.is_empty() => {
                    let (open, held) = self.candidates();
                    rest.clear();
                    tries.extend(open.into_iter().chain(held).map(|e| attempt(e, Duration::ZERO)));
                    again.as_mut().reset(Instant::now() + self.timing.direct);
                }
            }
        }
        Err(failed.unwrap_or_else(|| anyhow!("no path to the controller")))
    }

    /// The connection opened to move to, if it is still fresh.
    fn take_ready(&self) -> Option<Ready> {
        let ready = self.memory().ready.take()?;
        (self.valid(&ready.to) && ready.at.elapsed() < self.timing.direct).then_some(ready)
    }

    fn some_of_spread(&self) -> Duration {
        self.timing.spread.mul_f64(rand::random())
    }

    /// Whether the controller itself answers at `e`, not only its TLS.
    async fn check(
        &self,
        e: &ControllerEndpoint,
        enr: &Enrolment,
        identity: &[u8; 32],
    ) -> Result<(), FallbackReason> {
        let tls = self.direct(e, enr, identity).await?;
        match timeout(
            self.timing.direct,
            control::health(tls, &e.addr.to_string()),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(classify(&e)),
            Err(_) => Err(FallbackReason::TimedOut),
        }
    }

    /// Runs beside a session on `now` and returns when the device should
    /// leave it: its address is no longer in a valid map, or a better path
    /// proved itself. The connection for that is ready then.
    pub(crate) async fn supervise(&self, enr: &Enrolment, identity: &[u8; 32], now: Route) -> Move {
        if !self.bridge {
            return std::future::pending().await;
        }
        let better = |e: &ControllerEndpoint| match now {
            Route::Direct(used) => e.kind < used.kind,
            Route::Home => true,
        };
        let mut known = self.known.subscribe();
        let mut passed: HashMap<SocketAddr, u8> = HashMap::new();
        let mut next = Instant::now() + self.timing.check_every;
        let (mut gone, mut soon) = (None, None);
        loop {
            let left = known.borrow_and_update().until.saturating_sub(unix_now());
            if let Route::Direct(e) = now
                && !self.valid(&e)
            {
                if left == 0 {
                    return Move::Expired;
                }
                let at = *gone.get_or_insert_with(|| Instant::now() + self.some_of_spread());
                tokio::select! {
                    Ok(()) = known.changed() => continue,
                    () = sleep_until(at) => return Move::Withdrawn,
                }
            }
            gone = None;
            let mut wanted = self.candidates().0;
            wanted.retain(better);
            passed.retain(|a, _| wanted.iter().any(|e| e.addr == *a));
            // an address that never failed here needs no waiting
            let fresh = |e: &ControllerEndpoint| !passed.contains_key(&e.addr) && !self.doubted(e);
            if wanted.iter().any(fresh) {
                let at = *soon.get_or_insert_with(|| Instant::now() + self.some_of_spread());
                next = next.min(at);
            } else {
                soon = None;
            }
            // what was proving itself may no longer be offered
            if passed.is_empty() {
                self.tell(|s| s.recovery = None);
            }
            tokio::select! {
                changed = known.changed() => {
                    if changed.is_err() {
                        return std::future::pending().await;
                    }
                    self.tell(|_| {});
                    continue;
                }
                // looks at the clock again at least once a minute: it can be
                // set, and the machine can sleep
                () = sleep(Duration::from_secs(left.clamp(1, 60))) => continue,
                () = sleep_until(next) => {}
            }
            next = Instant::now() + self.timing.check_every;
            if wanted.is_empty() {
                continue;
            }
            let checks = wanted
                .iter()
                .map(|e| async move { (*e, self.check(e, enr, identity).await) });
            for (e, result) in futures_util::future::join_all(checks).await {
                match result {
                    Ok(()) => *passed.entry(e.addr).or_default() += 1,
                    Err(why) => {
                        passed.remove(&e.addr);
                        self.failed(&e, why);
                    }
                }
            }
            // The best address that answers. A lesser one waits for it.
            let best = wanted
                .iter()
                .find_map(|e| passed.get(&e.addr).map(|n| (*e, *n)));
            let needed = match best {
                Some((e, _)) if self.doubted(&e) => self.timing.sustain,
                _ => 1,
            };
            self.tell(|s| {
                s.direct_checked_at = Some(unix_now());
                s.recovery = best.map(|(_, passed)| Recovery { passed, needed });
            });
            let Some((e, _)) = best.filter(|(_, n)| *n >= needed) else {
                continue;
            };
            // The controller accepts the channel before the present one is
            // left. It starts with the first message, which only the new
            // session sends.
            let channel = async {
                let tls = self.direct(&e, enr, identity).await?;
                control::channel(tls, &enr.controller, self.timing.direct)
                    .await
                    .map_err(|e| classify(&e))
            };
            match channel.await {
                Ok(ws) => {
                    self.memory().ready = Some(Ready {
                        to: e,
                        channel: Box::new(ws),
                        at: Instant::now(),
                    });
                    return Move::Better;
                }
                Err(why) => {
                    passed.remove(&e.addr);
                    self.failed(&e, why);
                }
            }
        }
    }

    /// Tries every address the newest map names once, for `netcheck`.
    pub(crate) async fn probe(
        &self,
        enr: &Enrolment,
        identity: &[u8; 32],
    ) -> Vec<(ControllerEndpoint, Result<Duration, FallbackReason>)> {
        let endpoints = self.known.borrow().endpoints.clone();
        let checks = endpoints.into_iter().map(|e| async move {
            let start = Instant::now();
            let result = self.check(&e, enr, identity).await;
            (e, result.map(|()| start.elapsed()))
        });
        futures_util::future::join_all(checks).await
    }

    fn doubted(&self, e: &ControllerEndpoint) -> bool {
        self.memory().tracks.get(&e.addr).is_some_and(|t| t.doubt)
    }
}

/// What carries a connection behind the bridge.
#[derive(Debug, PartialEq, Eq)]
enum Carrier {
    /// The host name of a gateway.
    Gateway(String),
    /// A plain connection of the bridge to an address of the controller.
    Direct(EndpointKind),
}

impl Carrier {
    fn parse(s: &str) -> Option<Self> {
        if let Some(ip) = s.strip_prefix("direct/") {
            let public = zt_wire::control::is_public(ip.parse().ok()?);
            return Some(Self::Direct(if public {
                EndpointKind::Wan
            } else {
                EndpointKind::Lan
            }));
        }
        let ok = (1..=253).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
        ok.then(|| Self::Gateway(s.to_ascii_lowercase()))
    }
}

fn inside(nets: &[Ipv4Net], ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => nets.iter().any(|n| n.contains(ip)),
        IpAddr::V6(_) => false,
    }
}

fn path_of(kind: EndpointKind) -> ControlPath {
    match kind {
        EndpointKind::Lan => ControlPath::Lan,
        EndpointKind::Wan => ControlPath::Wan,
        EndpointKind::Unknown => ControlPath::Unknown,
    }
}

/// The address is reached through the mesh.
#[derive(Debug)]
struct InsideTunnel;
impl std::fmt::Display for InsideTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the address is reached through the mesh itself")
    }
}
impl std::error::Error for InsideTunnel {}

/// What an error says about the path.
fn classify(error: &anyhow::Error) -> FallbackReason {
    use std::io::ErrorKind as K;
    if error.is::<InsideTunnel>() {
        return FallbackReason::InsideTunnel;
    }
    for cause in error.chain() {
        let Some(io) = cause.downcast_ref::<std::io::Error>() else {
            continue;
        };
        // Whatever answers there cannot prove that it is the controller:
        // another key, another protocol or something that alters the bytes.
        if io.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
            return FallbackReason::WrongIdentity;
        }
        return match io.kind() {
            K::ConnectionRefused => FallbackReason::Refused,
            K::HostUnreachable | K::NetworkUnreachable | K::AddrNotAvailable => {
                FallbackReason::Unreachable
            }
            K::TimedOut => FallbackReason::TimedOut,
            _ => FallbackReason::Failed,
        };
    }
    FallbackReason::Failed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(kind: EndpointKind, addr: &str) -> ControllerEndpoint {
        ControllerEndpoint {
            kind,
            addr: addr.parse().unwrap(),
        }
    }

    fn known(r: &Reach, endpoints: Vec<ControllerEndpoint>, until: u64) {
        r.known.send_replace(Known {
            endpoints,
            until,
            mesh: vec!["100.64.0.0/10".parse().unwrap()],
        });
    }

    fn map(endpoints: Vec<ControllerEndpoint>) -> NetworkMap {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let until = unix_now() + 300;
        let token = zt_wire::control::RelayToken::issue(&signer, &zt_wire::Key32([0; 32]), until);
        let mut m: NetworkMap = serde_json::from_value(serde_json::json!({
            "serial": 1, "issued_at": 1, "expires_at": until,
            "device_id": uuid::Uuid::from_u128(1),
            "overlay_ip": "100.64.0.1", "overlay_net": "100.64.0.0/10",
            "peers": [], "edges": [], "relay_token": token,
        }))
        .unwrap();
        m.adapters.insert(
            "0123456789abcdef".into(),
            (
                "10.77.1.2".parse().unwrap(),
                "10.77.1.0/24".parse().unwrap(),
            ),
        );
        m.controller_endpoints = endpoints;
        m
    }

    #[tokio::test]
    async fn only_safe_addresses_outside_the_mesh_are_learnt() {
        let good = [
            at(EndpointKind::Lan, "192.168.1.95:8443"),
            at(EndpointKind::Wan, "8.8.4.4:8443"),
        ];
        let mut all = vec![
            at(EndpointKind::Lan, "127.0.0.1:8443"),
            at(EndpointKind::Lan, "8.8.4.4:22"),
            at(EndpointKind::Wan, "192.168.1.1:80"),
            at(EndpointKind::Wan, "169.254.169.254:80"),
            at(EndpointKind::Unknown, "192.168.1.95:8443"),
            // reached through the mesh, which this connection maintains
            at(EndpointKind::Lan, "10.77.1.9:8443"),
        ];
        all.extend([good[1], good[0], good[0]]);
        let r = Reach::bridged(Timing::default());
        r.learn(&map(all.clone()));
        assert_eq!(r.candidates().0, good, "private before public, once each");
        // a client that does not come through a bridge keeps its address
        let e = Reach::enrolled();
        e.learn(&map(all));
        assert_eq!(e.candidates(), (vec![], vec![]));
        r.forget();
        assert_eq!(r.candidates(), (vec![], vec![]));
        assert_eq!(r.reason(), Some(FallbackReason::NoAddress));
    }

    #[tokio::test(start_paused = true)]
    async fn failures_wait_longer_each_time_and_a_new_network_forgets_them() {
        let r = Reach::bridged(Timing::default());
        let e = at(EndpointKind::Lan, "192.168.1.95:8443");
        known(&r, vec![e], u64::MAX);
        for secs in [15, 30, 60, 120, 120] {
            r.failed(&e, FallbackReason::Refused);
            tokio::time::advance(Duration::from_secs(secs - 1)).await;
            // still there for when nothing else works
            assert_eq!(r.candidates(), (vec![], vec![e]));
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(r.candidates(), (vec![e], vec![]));
        }
        assert_eq!(r.reason(), Some(FallbackReason::Refused));
        // something else at the address is not even a last resort
        r.failed(&e, FallbackReason::WrongIdentity);
        assert_eq!(r.candidates(), (vec![], vec![]));
        r.network_changed();
        assert_eq!(r.candidates(), (vec![e], vec![]));
        assert_eq!(r.reason(), None);
        // time over: the same as never named
        known(&r, vec![e], 1);
        assert_eq!(r.candidates(), (vec![], vec![]));
        assert!(!r.valid(&e));
    }

    #[tokio::test(start_paused = true)]
    async fn a_direct_path_that_keeps_breaking_is_used_less_and_less() {
        let r = Reach::bridged(Timing::default());
        let e = at(EndpointKind::Lan, "192.168.1.95:8443");
        known(&r, vec![e], u64::MAX);
        let session = |lived: u64| {
            r.memory().live = Some(Live {
                route: Route::Direct(e),
                port: 1,
                answered: None,
                moved: false,
            });
            r.answered(Route::Direct(e), None);
            Duration::from_secs(lived)
        };
        let gone = anyhow!("closed");
        for secs in [30, 60, 120, 240, 480, 900, 900] {
            tokio::time::advance(session(5)).await;
            assert_eq!(r.broke(Route::Direct(e), &gone), Loss::Direct);
            r.lost();
            assert_eq!(r.reason(), Some(FallbackReason::Unstable));
            tokio::time::advance(Duration::from_secs(secs - 1)).await;
            assert_eq!(r.candidates().0, vec![]);
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(r.candidates().0, vec![e]);
        }
        // one that lasted may be used again at once, after it proved itself
        tokio::time::advance(session(600)).await;
        assert_eq!(r.broke(Route::Direct(e), &gone), Loss::Direct);
        assert_eq!(r.candidates().0, vec![e]);
        assert!(r.doubted(&e));
        // one on which the controller never answered did not work at all
        r.lost();
        assert_eq!(r.broke(Route::Direct(e), &gone), Loss::Plain);
        assert_eq!(r.candidates().0, vec![]);
        // unless a working connection was given up for it: that is as bad
        // as one that broke early
        r.network_changed();
        for secs in [30, 60, 120] {
            r.memory().live = Some(Live {
                route: Route::Direct(e),
                port: 1,
                answered: None,
                moved: true,
            });
            assert_eq!(r.broke(Route::Direct(e), &gone), Loss::Direct);
            r.lost();
            tokio::time::advance(Duration::from_secs(secs - 1)).await;
            assert_eq!(r.candidates().0, vec![]);
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(r.candidates().0, vec![e]);
        }
    }

    #[test]
    fn the_bridge_names_what_carries_a_connection() {
        let gw = |s: &str| Some(Carrier::Gateway(s.into()));
        assert_eq!(Carrier::parse("GW-Example.net"), gw("gw-example.net"));
        assert_eq!(
            Carrier::parse("direct/8.8.4.4"),
            Some(Carrier::Direct(EndpointKind::Wan))
        );
        assert_eq!(
            Carrier::parse("direct/10.0.0.5"),
            Some(Carrier::Direct(EndpointKind::Lan))
        );
        for bad in ["", "a b", "<b>", "gw/x", "direct/", "direct/host", "gw\n"] {
            assert_eq!(Carrier::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Carrier::parse(&"a".repeat(254)), None);
    }

    #[test]
    fn errors_say_what_is_wrong_with_the_path() {
        use std::io::{Error, ErrorKind};
        let of = |e: Error| classify(&anyhow::Error::from(e).context("connecting"));
        assert_eq!(
            of(ErrorKind::ConnectionRefused.into()),
            FallbackReason::Refused
        );
        assert_eq!(
            of(ErrorKind::HostUnreachable.into()),
            FallbackReason::Unreachable
        );
        assert_eq!(of(ErrorKind::TimedOut.into()), FallbackReason::TimedOut);
        assert_eq!(
            of(ErrorKind::ConnectionReset.into()),
            FallbackReason::Failed
        );
        let tls = rustls::Error::General("another key".into());
        assert_eq!(
            of(Error::new(ErrorKind::InvalidData, tls)),
            FallbackReason::WrongIdentity
        );
        assert_eq!(classify(&InsideTunnel.into()), FallbackReason::InsideTunnel);
    }
}

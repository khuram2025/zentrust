//! Connected devices and the network maps they hold.
//!
//! Any change that can affect policy marks the hub dirty. A background task
//! then recompiles policy from the database and sends each connected device a
//! new signed map if its content changed or its current map is getting old.
//! Candidate address changes skip the map and go straight to the peers that
//! hold the device in their map.

use crate::App;
use crate::policy;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Notify, mpsc};
use tracing::{debug, info, warn};
use uuid::Uuid;
use zt_policy::Ipv4Net;
use zt_wire::control::{
    ControllerMsg, DnsConfig, MapPeer, NetworkMap, PeerEndpoints, RelayToken, SignedMap,
};

#[derive(Default)]
struct Observation {
    at: i64,
    samples: Vec<zt_wire::control::LinkSample>,
    net: Option<zt_wire::control::NetReport>,
    control: Option<zt_wire::control::ControlReport>,
    pending: Option<(Uuid, i64)>,
    completed: Option<(Uuid, i64)>,
}

struct Conn {
    connect_updates: bool,
    /// The client runs connection tests.
    path_tests: bool,
    portal: Option<(Uuid, i64, Option<zt_wire::control::PortalStatus>)>,
    observation: Observation,
    conn_id: u64,
    remote: Option<std::net::IpAddr>,
    tx: mpsc::Sender<ControllerMsg>,
    candidates: Vec<SocketAddr>,
    peers: BTreeSet<Uuid>,
    content: Option<[u8; 32]>,
    expires_at: u64,
    told_pending: bool,
    /// When the control channel last delivered anything (Unix seconds).
    heard: i64,
}

/// Connected devices.
pub struct Hub {
    conns: Mutex<HashMap<Uuid, Conn>>,
    /// Held for a whole recompute. Each round records what its own snapshot
    /// showed (access changes, health transitions, gateway hold-downs), so
    /// two rounds must not overlap or an older snapshot could be recorded
    /// after a newer one.
    round: Mutex<()>,
    dirty: Notify,
    next_conn: AtomicU64,
    serial: AtomicU64,
    /// Increases with every change that can affect policy or what the
    /// console shows about it; cached read models compare it.
    generation: AtomicU64,
    /// The compiled security snapshot that console viewers share.
    pub(crate) security: crate::security::Cache,
    /// Live updates for console viewers.
    pub events: crate::events::Bus,
}

impl App {
    /// Attach one connection snapshot to all policy, preview and display
    /// paths. The legacy devices.last_addr column can contain an address
    /// from a past session, restart or restore and is never evidence.
    pub async fn live_snapshot(&self) -> sqlx::Result<crate::db::Snapshot> {
        let mut snap = crate::db::snapshot(&self.db).await?;
        let conns = self.hub.conns.lock().await;
        snap.control_peers = conns
            .iter()
            .map(|(&id, c)| {
                (
                    id,
                    crate::signals::ControlPeer {
                        remote: c.remote,
                        heard: c.heard,
                    },
                )
            })
            .collect();
        Ok(snap)
    }
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Hub {
    pub(crate) async fn enable_connect_updates(&self, id: Uuid, conn: u64) {
        if let Some(c) = self
            .conns
            .lock()
            .await
            .get_mut(&id)
            .filter(|c| c.conn_id == conn)
        {
            c.connect_updates = true;
        }
    }

    /// The connected client said it can run connection tests.
    pub(crate) async fn enable_path_tests(&self, id: Uuid, conn: u64) {
        if let Some(c) = self
            .conns
            .lock()
            .await
            .get_mut(&id)
            .filter(|c| c.conn_id == conn)
        {
            c.path_tests = true;
        }
    }

    /// Asks a device to test its connection to a peer of its map.
    pub(crate) async fn request_path_test(
        &self,
        id: Uuid,
        peer: Uuid,
        request: Uuid,
    ) -> crate::path_tests::Progress {
        use crate::path_tests::Progress;
        let conns = self.conns.lock().await;
        match conns.get(&id).filter(|c| c.content.is_some()) {
            None => Progress::Offline,
            Some(c) if !c.path_tests => Progress::Unsupported,
            Some(c) if !c.peers.contains(&peer) => Progress::NoAnswer,
            Some(c) => match c.tx.try_send(ControllerMsg::TestPath { request, peer }) {
                Ok(()) => Progress::Running,
                Err(_) => Progress::NoAnswer,
            },
        }
    }

    pub(crate) async fn portal_clients(&self) -> BTreeMap<Uuid, serde_json::Value> {
        self.conns.lock().await.iter().map(|(id,c)| {
            let request = c.portal.map(|(request, at, status)| serde_json::json!({
                "request": request, "at": at, "status": status
            }));
            (*id,serde_json::json!({"enabled":c.connect_updates && c.content.is_some(), "last":request}))
        }).collect()
    }

    pub(crate) async fn request_portal_update(&self, id: Uuid) -> Option<Uuid> {
        let mut conns = self.conns.lock().await;
        let c = conns.get_mut(&id)?;
        let now = crate::util::now();
        if !c.connect_updates
            || c.content.is_none()
            || c.portal.is_some_and(|(_, at, _)| now - at < 60)
        {
            return None;
        }
        let request = Uuid::new_v4();
        c.tx.try_send(ControllerMsg::PortalUpdate { request })
            .ok()?;
        c.portal = Some((request, now, None));
        Some(request)
    }

    pub(crate) async fn portal_result(
        &self,
        id: Uuid,
        conn: u64,
        request: Uuid,
        status: zt_wire::control::PortalStatus,
    ) -> bool {
        let mut conns = self.conns.lock().await;
        let Some(c) = conns
            .get_mut(&id)
            .filter(|c| c.conn_id == conn && c.content.is_some())
        else {
            return false;
        };
        let Some((expected, at, last)) = &mut c.portal else {
            return false;
        };
        if request != *expected
            || crate::util::now() - *at > 300
            || *last == Some(status)
            || !matches!(
                last,
                None | Some(
                    zt_wire::control::PortalStatus::Checking
                        | zt_wire::control::PortalStatus::Installing
                )
            )
        {
            return false;
        }
        *last = Some(status);
        true
    }

    pub(crate) async fn observe(
        &self,
        id: Uuid,
        conn: u64,
        mut samples: Vec<zt_wire::control::LinkSample>,
        net: Option<zt_wire::control::NetReport>,
    ) {
        let mut all = self.conns.lock().await;
        if let Some(c) = all
            .get_mut(&id)
            .filter(|c| c.conn_id == conn && c.content.is_some())
        {
            let now = crate::util::now();
            if now - c.observation.at < 2 {
                return;
            }
            let mut seen = BTreeSet::new();
            samples.truncate(1024);
            samples.retain(|s| c.peers.contains(&s.peer) && seen.insert(s.peer));
            let before: HashMap<Uuid, bool> = c
                .observation
                .samples
                .iter()
                .map(|s| (s.peer, s.direct))
                .collect();
            for s in &samples {
                if before.get(&s.peer).is_some_and(|d| *d != s.direct) {
                    self.events.publish(crate::events::Event::PathChanged {
                        device: id,
                        peer: s.peer,
                        direct: s.direct,
                    });
                }
            }
            c.observation.samples = samples;
            c.observation.net = net;
            c.observation.at = now;
        }
    }

    /// What the device says about its control channel. Text from a device is
    /// kept only if it can be a host name.
    pub(crate) async fn observe_control(
        &self,
        id: Uuid,
        conn: u64,
        control: Option<zt_wire::control::ControlReport>,
    ) {
        let control = control.map(|mut c| {
            c.gateway = c.gateway.filter(|g| {
                (1..=253).contains(&g.len())
                    && g.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
                    })
            });
            c
        });
        if let Some(c) = self
            .conns
            .lock()
            .await
            .get_mut(&id)
            .filter(|c| c.conn_id == conn)
        {
            c.observation.control = control;
        }
    }

    /// How each connected device reaches this controller: the path by the
    /// address its connection came from, and what the device adds to that.
    /// There is one connection per device, so counting them counts devices.
    pub(crate) async fn control_paths(&self) -> BTreeMap<Uuid, serde_json::Value> {
        let all = self.conns.lock().await;
        all.iter()
            .map(|(id, c)| {
                (
                    *id,
                    serde_json::json!({
                        "path": crate::direct::path_of(c.remote),
                        "address": c.remote.map(|ip| ip.to_canonical())
                            .filter(|ip| !ip.is_loopback()),
                        "heard": c.heard,
                        "reported": c.observation.control,
                    }),
                )
            })
            .collect()
    }

    pub(crate) async fn observations(&self) -> BTreeMap<Uuid, serde_json::Value> {
        let all = self.conns.lock().await;
        all.iter().map(|(id,c)|{
            let o=&c.observation;
            let links=o.samples.iter().filter(|s|c.peers.contains(&s.peer)).collect::<Vec<_>>();
            (*id,serde_json::json!({"at":o.at,"links":links,"net":o.net,"pending":o.pending,"completed":o.completed}))
        }).collect()
    }

    /// What each connected device last reported about its paths: when,
    /// its samples for peers its current map holds, and its own network.
    pub(crate) async fn link_reports(&self) -> BTreeMap<Uuid, crate::paths::Reported> {
        let all = self.conns.lock().await;
        all.iter()
            .filter(|(_, c)| c.observation.at > 0)
            .map(|(id, c)| {
                let o = &c.observation;
                (
                    *id,
                    crate::paths::Reported {
                        at: o.at,
                        samples: o
                            .samples
                            .iter()
                            .filter(|s| c.peers.contains(&s.peer))
                            .map(|s| (s.peer, s.clone()))
                            .collect(),
                        net: o.net,
                    },
                )
            })
            .collect()
    }

    pub(crate) async fn request_check(&self, id: Uuid) -> Option<Uuid> {
        let mut all = self.conns.lock().await;
        let c = all.get_mut(&id)?;
        let now = crate::util::now();
        let o = &mut c.observation;
        if c.content.is_none()
            || o.pending.is_some_and(|(_, at)| now - at < 90)
            || o.completed.is_some_and(|(_, at)| now - at < 10)
        {
            return None;
        }
        let request = Uuid::new_v4();
        c.tx.try_send(ControllerMsg::Recheck { request }).ok()?;
        o.pending = Some((request, now));
        Some(request)
    }

    pub(crate) async fn expected(&self, id: Uuid, conn: u64, request: Uuid) -> bool {
        self.conns.lock().await.get(&id).is_some_and(|c| {
            c.conn_id == conn && c.observation.pending.is_some_and(|(r, _)| r == request)
        })
    }

    pub(crate) async fn checked(&self, id: Uuid, conn: u64, request: Uuid) {
        if let Some(c) = self.conns.lock().await.get_mut(&id).filter(|c| {
            c.conn_id == conn && c.observation.pending.is_some_and(|(r, _)| r == request)
        }) {
            c.observation.pending = None;
            c.observation.completed = Some((request, crate::util::now()));
        }
    }

    pub fn new() -> Self {
        // Serials start from the clock so they keep increasing across
        // controller restarts.
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(1);
        Self {
            conns: Mutex::new(HashMap::new()),
            round: Mutex::new(()),
            dirty: Notify::new(),
            next_conn: AtomicU64::new(1),
            serial: AtomicU64::new(micros),
            generation: AtomicU64::new(1),
            security: crate::security::Cache::default(),
            events: crate::events::Bus::default(),
        }
    }

    /// Something that can change maps happened.
    pub fn mark_dirty(&self) {
        self.invalidate();
        self.dirty.notify_one();
    }

    /// Cached read models are stale; maps are not affected.
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// The current generation of policy inputs (see [Hub::invalidate]).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// How many times the security snapshot was compiled for the console.
    pub fn security_builds(&self) -> u64 {
        self.security.builds()
    }

    /// Whether a connected device last said it is on `net` itself, by one of
    /// the addresses it can be reached at.
    pub(crate) async fn is_on(&self, id: Uuid, net: Ipv4Net) -> bool {
        self.conns.lock().await.get(&id).is_some_and(|c| {
            c.candidates
                .iter()
                .any(|a| matches!(a.ip(), std::net::IpAddr::V4(ip) if net.covers(ip)))
        })
    }

    /// Number of connected devices.
    pub async fn connected(&self) -> Vec<Uuid> {
        self.conns.lock().await.keys().copied().collect()
    }

    /// Registers a connection. A previous connection of the same device is
    /// replaced (its channel closes).
    pub async fn register(
        &self,
        id: Uuid,
        tx: mpsc::Sender<ControllerMsg>,
        candidates: Vec<SocketAddr>,
    ) -> u64 {
        self.register_socket(id, tx, candidates, None).await
    }

    /// The address is from the accepted TLS socket, never the client's
    /// hello, candidate list, forwarded headers or discovery record.
    pub async fn register_socket(
        &self,
        id: Uuid,
        tx: mpsc::Sender<ControllerMsg>,
        candidates: Vec<SocketAddr>,
        remote: Option<std::net::IpAddr>,
    ) -> u64 {
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let mut conns = self.conns.lock().await;
        // peers that already hold this device learn where it is now
        let msg = ControllerMsg::Endpoints {
            peers: vec![PeerEndpoints {
                id,
                candidates: candidates.clone(),
            }],
        };
        for (other, c) in conns.iter() {
            if *other != id && c.peers.contains(&id) {
                let _ = c.tx.try_send(msg.clone());
            }
        }
        conns.insert(
            id,
            Conn {
                connect_updates: false,
                path_tests: false,
                portal: None,
                conn_id,
                remote,
                tx,
                candidates,
                peers: BTreeSet::new(),
                content: None,
                expires_at: 0,
                observation: Observation::default(),
                told_pending: false,
                heard: crate::util::now(),
            },
        );
        drop(conns);
        self.events
            .publish(crate::events::Event::DeviceOnline { device: id });
        self.mark_dirty();
        conn_id
    }

    /// The device's control channel delivered a message (a pong counts).
    pub(crate) async fn heard(&self, id: Uuid, conn: u64) {
        if let Some(c) = self
            .conns
            .lock()
            .await
            .get_mut(&id)
            .filter(|c| c.conn_id == conn)
        {
            let now = crate::util::now();
            if now.saturating_sub(c.heard) >= crate::signals::SOURCE_TTL || now < c.heard {
                self.mark_dirty();
            }
            c.heard = now;
        }
    }

    /// Removes a connection if it is still the current one for the device.
    pub async fn unregister(&self, id: Uuid, conn_id: u64) {
        let mut conns = self.conns.lock().await;
        if conns.get(&id).is_some_and(|c| c.conn_id == conn_id) {
            conns.remove(&id);
            // peers keep the device's last candidates; they age out on the
            // peers themselves. Recompute so that routes served by this
            // device move to a connected gateway, if there is one.
            drop(conns);
            self.events
                .publish(crate::events::Event::DeviceOffline { device: id });
            self.mark_dirty();
        }
    }

    /// New candidate addresses from a device: forward to the devices that
    /// hold it as a peer.
    pub async fn update_candidates(&self, id: Uuid, candidates: Vec<SocketAddr>) {
        let mut conns = self.conns.lock().await;
        match conns.get_mut(&id) {
            Some(c) if c.candidates != candidates => c.candidates = candidates.clone(),
            _ => return,
        }
        let msg = ControllerMsg::Endpoints {
            peers: vec![PeerEndpoints { id, candidates }],
        };
        for (other, c) in conns.iter() {
            if *other != id && c.peers.contains(&id) && c.tx.try_send(msg.clone()).is_err() {
                debug!(device = %other, "endpoint update dropped: device is slow");
            }
        }
    }

    fn next_serial(&self) -> u64 {
        self.serial.fetch_add(1, Ordering::Relaxed) + 1
    }
}

/// Runs the recompute loop until the process exits. Besides changes, it
/// wakes when a schedule, validity period or just-in-time grant starts or
/// ends, and at least once a minute.
pub async fn run(app: Arc<App>) {
    let mut wait = Duration::from_secs(60);
    loop {
        tokio::select! {
            _ = app.hub.dirty.notified() => {
                // let a burst of changes settle into one recompute
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            _ = tokio::time::sleep(wait) => {}
        }
        let started = std::time::Instant::now();
        let result = recompute(&app).await;
        let m = &app.metrics;
        m.recompute_micros
            .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        crate::metrics::Metrics::inc(&m.recomputes);
        match result {
            Ok(next) => {
                m.last_recompute.store(unix_now() as i64, Ordering::Relaxed);
                let now = unix_now() as i64;
                wait = match next {
                    Some(t) if t > now => Duration::from_secs((t - now) as u64 + 1),
                    Some(_) => Duration::from_secs(1),
                    None => Duration::from_secs(60),
                }
                .min(Duration::from_secs(60));
            }
            Err(e) => {
                crate::metrics::Metrics::inc(&m.recompute_errors);
                warn!(error = %e, "policy recompute failed");
                tokio::time::sleep(Duration::from_secs(1)).await;
                app.hub.mark_dirty();
            }
        }
    }
}

/// Recompiles policy and pushes maps where needed. Returns the next time
/// policy changes by itself.
pub async fn recompute(app: &App) -> anyhow::Result<Option<i64>> {
    let _round = app.hub.round.lock().await;
    // Connections registered after this point may belong to devices the
    // snapshot below does not show yet; they are left for the next round,
    // which their registration has already requested.
    let first_unseen = app.hub.next_conn.load(Ordering::Relaxed);
    if let Err(e) = crate::route_auto::apply(app).await {
        warn!(error = %e.message, "could not approve routes of trusted tags");
    }
    let mut snap = app.live_snapshot().await?;
    let settings = crate::db::settings(&app.db).await?;
    let now = unix_now();
    let heard: BTreeMap<Uuid, i64> = app
        .hub
        .conns
        .lock()
        .await
        .iter()
        .map(|(id, c)| (*id, c.heard))
        .collect();
    let online: BTreeSet<Uuid> = heard.keys().copied().collect();
    let proofs =
        crate::verification::challenges(app, &snap, &online, &settings.console_url).await?;
    // gateway health decides which gateway carries each route
    let health_change = crate::routing::track(app, &mut snap, &heard, now as i64);
    let inputs = policy::build(&snap, settings.posture_interval_secs, &online, now as i64);
    let views = crate::fabric::views(&snap, &inputs);
    // flow reports are attributed to the policy clients enforce now
    app.firewall.remember(crate::firewall::Compiled::new(
        &snap,
        &inputs.rules,
        &inputs.devices,
        &views,
    ));
    let flows = crate::firewall::settings(&app.db).await?.reporting();
    let by_admin = inputs
        .quarantine
        .keys()
        .filter(|id| snap.devices.get(*id).is_some_and(|d| d.quarantined))
        .count() as u64;
    let m = &app.metrics;
    m.quarantined_by_admin.store(by_admin, Ordering::Relaxed);
    m.quarantined_by_posture
        .store(inputs.quarantine.len() as u64 - by_admin, Ordering::Relaxed);
    let labels = policy::dns_labels(&snap.devices);
    let ttl = settings.map_ttl_secs.max(60);
    let offers = crate::updates::offered(&app.db).await?;
    let lock_chain = crate::lock::chain(&app.db).await?;
    let path_policies = crate::paths::policies(&app.db).await?;
    let direct = crate::direct::endpoints(app).await?.unwrap_or_default();

    let lockdowns: HashMap<Uuid, zt_wire::control::Lockdown> = inputs
        .devices
        .iter()
        .filter_map(|d| Some((d.id, policy::lockdown_for(&settings, d)?)))
        .collect();
    let mut conns = app.hub.conns.lock().await;
    let mut gone = Vec::new();
    let candidates: HashMap<Uuid, Vec<SocketAddr>> = conns
        .iter()
        .map(|(id, c)| (*id, c.candidates.clone()))
        .collect();
    for (id, conn) in conns.iter_mut() {
        if conn.conn_id >= first_unseen {
            continue;
        }
        let Some(dev) = snap.devices.get(id) else {
            info!(device = %id, "device no longer exists; closing its channel");
            let _ = conn.tx.try_send(ControllerMsg::Revoked);
            gone.push(*id);
            continue;
        };
        match dev.state.as_str() {
            // one whose access ended gets a map without peers, so that its
            // client drops what it had
            "approved" | crate::db::ENDED => {}
            "pending" => {
                if !conn.told_pending {
                    conn.told_pending = true;
                    let _ = conn.tx.try_send(ControllerMsg::Pending);
                }
                continue;
            }
            _ => {
                info!(device = %dev.name, state = %dev.state, "device revoked; closing its channel");
                let _ = conn.tx.try_send(ControllerMsg::Revoked);
                gone.push(*id);
                continue;
            }
        }
        let view = views.get(id).cloned().unwrap_or_default();
        let mut peers = Vec::new();
        for (pid, acc) in &view.peers {
            let Some(p) = snap.devices.get(pid) else {
                continue;
            };
            let mut allowed_ips = vec![Ipv4Net::host(p.ip())];
            allowed_ips.extend(acc.routed_nets(p.ip()));
            // One-way grants also need an authenticated source for replies.
            if let Some(local) = snap.adapters.get(id)
                && let Some(remote) = snap.adapters.get(pid)
            {
                for (network, (ip, _)) in remote {
                    if let Some((ours, _)) = local.get(network)
                        && acc.inbound.iter().any(|g| g.net == Ipv4Net::host(*ours))
                    {
                        allowed_ips.push(Ipv4Net::host(*ip));
                    }
                }
            }
            allowed_ips.sort();
            allowed_ips.dedup();
            peers.push(MapPeer {
                id: p.id,
                name: p.name.clone(),
                wg_key: p.wg(),
                disco_key: p.disco(),
                overlay_ip: p.ip(),
                network_sources: snap
                    .appliance_routes
                    .get(id)
                    .into_iter()
                    .flat_map(|routes| routes.iter())
                    .filter_map(|(prefix, scope)| {
                        let net = prefix.parse::<Ipv4Net>().ok()?;
                        if scope.is_empty() || !acc.inbound.iter().any(|g| g.net.overlaps(&net)) {
                            return None;
                        }
                        let (addr, pool) = snap.adapters.get(pid)?.get(scope)?;
                        pool.contains(*addr).then(|| (scope.clone(), *addr))
                    })
                    .collect(),
                allowed_ips,
                outbound: acc.outbound.clone(),
                inbound: acc.inbound.clone(),
                lock_sig: p
                    .lock_sig
                    .clone()
                    .and_then(|v| serde_json::from_value(v).ok()),
                path_policy: crate::paths::pair_policy(&path_policies, &snap.networks, *id, p.id),
            });
        }
        // Publish only routes already assigned to this recipient by the policy
        // compiler. Never infer scope from the address of the gateway.
        let mut route_scopes = std::collections::BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        if snap.adapters.contains_key(id)
            && zt_wire::update::compare_versions(&dev.client_version, "0.0.63")
                .is_some_and(|v| !v.is_lt())
        {
            for peer in &peers {
                for net in &peer.allowed_ips {
                    if net.prefix_len() == 0
                        || net.overlaps(&app.cfg.overlay_net)
                        || snap.adapters[id]
                            .values()
                            .any(|(_, pool)| pool.overlaps(net))
                        || !peer.outbound.iter().any(|g| g.net.overlaps(net))
                    {
                        continue;
                    }
                    if let Some(scope) = crate::fabric::scope_of(&snap, peer.id, &net.to_string())
                        && (scope.is_empty() || snap.adapters[id].contains_key(scope))
                        && route_scopes.insert(*net, scope.to_owned()).is_some()
                    {
                        ambiguous.insert(*net);
                    }
                }
            }
            route_scopes.retain(|net, _| !ambiguous.contains(net));
        }
        let split_dns = if conn.connect_updates && !inputs.quarantine.contains_key(id) {
            snap.networks
                .get(id)
                .into_iter()
                .flat_map(|nets| nets.keys())
                .filter_map(|net| snap.split_dns.get(net).map(|r| (net.clone(), r.clone())))
                .collect()
        } else {
            Default::default()
        };
        let posture = policy::checks_for(&snap, dev);
        let health = inputs
            .health
            .get(id)
            .map(|h| crate::health::wire(h))
            .unwrap_or_default();
        let update = crate::updates::pick(&offers, &dev.platform, &dev.client_version);
        let dns = settings.dns_enabled.then(|| DnsConfig {
            domain: settings.dns_domain.clone(),
            records: policy::dns_records(
                &labels,
                &snap,
                *id,
                view.peers.keys().copied(),
                &settings.dns_domain,
            ),
        });
        let route_checks = crate::route_checks::for_map(&snap, dev);
        let controller_endpoints = if dev.state == "approved"
            && zt_wire::update::compare_versions(&dev.client_version, crate::direct::SINCE)
                .is_some_and(|v| !v.is_lt())
        {
            direct.clone()
        } else {
            Vec::new()
        };
        // Everything that goes into the map below must be in this hash, or a
        // change to it waits until the current map is half expired.
        let content = {
            let mut h = Sha256::new();
            h.update(
                serde_json::to_vec(&(
                    &peers,
                    dev.ip(),
                    &app.cfg.edges,
                    snap.networks.get(id),
                    (snap.adapters.get(id), &route_scopes),
                    &posture,
                    settings.posture_interval_secs,
                    &dns,
                    &split_dns,
                    &update,
                    lock_chain.len(),
                    lockdowns.get(id),
                    &health,
                    (&flows, &route_checks),
                    (dev.access_until, &dev.state, proofs.get(id)),
                    &controller_endpoints,
                ))
                .unwrap_or_default(),
            );
            let d: [u8; 32] = h.finalize().into();
            d
        };
        let fresh = conn.content == Some(content) && conn.expires_at > now + ttl / 2;
        if fresh {
            continue;
        }
        let mut expires_at = now + ttl;
        if snap.verification.enabled() {
            for peer in view.peers.keys().chain(std::iter::once(id)) {
                if let Some(until) = snap
                    .verification
                    .decisions
                    .get(peer)
                    .and_then(|d| d.until)
                    .filter(|v| *v > now as i64)
                {
                    expires_at = expires_at.min(until as u64)
                }
            }
        }
        let map = NetworkMap {
            serial: app.hub.next_serial(),
            issued_at: now,
            expires_at,
            device_id: *id,
            overlay_ip: dev.ip(),
            overlay_net: app.cfg.overlay_net,
            peers,
            edges: app.cfg.edges.clone(),
            relay_token: RelayToken::issue(&app.keys.map_key, &dev.wg(), expires_at),
            adapters: snap.adapters.get(id).cloned().unwrap_or_default(),
            route_scopes,
            networks: snap.networks.get(id).cloned().unwrap_or_default(),
            posture,
            posture_interval_secs: settings.posture_interval_secs,
            dns,
            split_dns,
            update,
            lock: lock_chain.clone(),
            lockdown: lockdowns.get(id).cloned(),
            health,
            flows: flows.clone(),
            route_checks,
            access_until: dev.access_until.and_then(|t| u64::try_from(t).ok()),
            verification: proofs.get(id).cloned(),
            controller_endpoints,
        };
        let peer_ids: BTreeSet<Uuid> = map.peers.iter().map(|p| p.id).collect();
        let endpoints = ControllerMsg::Endpoints {
            peers: peer_ids
                .iter()
                .map(|p| PeerEndpoints {
                    id: *p,
                    candidates: candidates.get(p).cloned().unwrap_or_default(),
                })
                .collect(),
        };
        let signed = SignedMap::sign(&map, &app.keys.map_key);
        if conn
            .tx
            .try_send(ControllerMsg::Map { map: signed })
            .and_then(|_| conn.tx.try_send(endpoints))
            .is_err()
        {
            warn!(device = %id, "map not delivered: device is slow; it will get one on reconnect");
            crate::metrics::Metrics::inc(&m.maps_undelivered);
            gone.push(*id);
            continue;
        }
        if dev.state == crate::db::ENDED {
            // clients that do not know about ending access show that they
            // wait for an administrator
            let _ = conn.tx.try_send(ControllerMsg::Pending);
        }
        info!(device = %dev.name, peers = peer_ids.len(), serial = map.serial, "map sent");
        crate::metrics::Metrics::inc(&m.maps_sent);
        conn.content = Some(content);
        conn.expires_at = expires_at;
        conn.peers = peer_ids;
        conn.told_pending = false;
    }
    if !gone.is_empty() {
        // these devices are offline now
        app.hub.invalidate();
    }
    for id in gone {
        if conns.remove(&id).is_some() {
            app.hub
                .events
                .publish(crate::events::Event::DeviceOffline { device: id });
        }
    }
    drop(conns);
    // Logging must never hold the connection lock or delay map delivery.
    match crate::security::record(&app.db, &snap, &views, &inputs.quarantine).await {
        Ok(changes) => {
            for (device, action) in changes {
                app.hub.events.publish(match action {
                    "access.quarantined" => crate::events::Event::HealthChanged {
                        device,
                        quarantined: true,
                    },
                    "access.released" => crate::events::Event::HealthChanged {
                        device,
                        quarantined: false,
                    },
                    _ => crate::events::Event::PolicyChanged { device },
                });
            }
        }
        Err(e) => warn!(error=%e,"could not record access changes"),
    }
    if let Err(e) = crate::health::record(&app.db, &snap, &inputs.health, now as i64).await {
        warn!(error=%e,"could not record health changes");
    }
    Ok(match (inputs.next_change, health_change) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Event;
    use zt_wire::control::LinkSample;

    fn sample(peer: Uuid, direct: bool) -> LinkSample {
        LinkSample {
            peer,
            direct,
            rtt_us: None,
            handshake_secs: None,
            tx: 0,
            rx: 0,
            relay_reason: None,
            policy: None,
        }
    }

    #[tokio::test]
    async fn connections_and_path_changes_become_events() {
        let hub = Hub::new();
        let mut rx = hub.events.subscribe();
        let (a, p) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let (tx, _keep) = mpsc::channel(4);
        let g = hub.generation();
        let conn = hub.register(a, tx, vec![]).await;
        assert_eq!(rx.try_recv().unwrap(), Event::DeviceOnline { device: a });
        assert!(
            hub.generation() > g,
            "a connection invalidates the snapshot"
        );
        {
            let mut all = hub.conns.lock().await;
            let c = all.get_mut(&a).unwrap();
            c.content = Some([0; 32]);
            c.peers.insert(p);
        }
        // reports are taken at most every two seconds
        async fn age(hub: &Hub, a: Uuid) {
            hub.conns.lock().await.get_mut(&a).unwrap().observation.at -= 3;
        }
        hub.observe(a, conn, vec![sample(p, false)], None).await;
        assert!(rx.try_recv().is_err(), "a first report is no change");
        age(&hub, a).await;
        hub.observe(a, conn, vec![sample(p, false)], None).await;
        assert!(rx.try_recv().is_err(), "the same path is no change");
        age(&hub, a).await;
        hub.observe(a, conn, vec![sample(p, true)], None).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            Event::PathChanged {
                device: a,
                peer: p,
                direct: true
            }
        );
        // a stale connection going away is not the device going offline
        hub.unregister(a, conn + 1).await;
        assert!(rx.try_recv().is_err());
        hub.unregister(a, conn).await;
        assert_eq!(rx.try_recv().unwrap(), Event::DeviceOffline { device: a });
    }
}

//! Talking to the controller: enrolment and the live control channel.
//!
//! Every connection is TLS 1.3 to a controller whose public key the device
//! pinned at enrolment, with the device's identity certificate as the client
//! certificate. Network maps are checked against the pinned map key before
//! the runtime sees them, and the last good map is cached on disk so the
//! device keeps working through a controller outage until the map expires.

use crate::node::Update;
use anyhow::{Context, Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};
use uuid::Uuid;
use zt_policy::Ipv4Net;
use zt_tls::rustls::pki_types::ServerName;
use zt_wire::Key32;
use zt_wire::control::{
    ControllerMsg, DeviceMsg, DeviceState, EnrolMethod, EnrolPending, EnrolRequest, EnrolResponse,
    NetworkMap, PROTOCOL_VERSION, PostureCheck, SignedMap,
};

/// What a device remembers about its enrolment. Not secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrolment {
    /// `https://host:port` of the controller's device API.
    pub controller: String,
    /// Pin of the controller's TLS key.
    pub pin: String,
    /// Assigned device id.
    pub device_id: Uuid,
    /// Assigned overlay address.
    pub overlay_ip: Ipv4Addr,
    /// Overlay prefix.
    pub overlay_net: Ipv4Net,
    /// Pinned map signing key.
    pub map_key: Key32,
    /// Device name.
    pub name: String,
}

impl Enrolment {
    /// Reads `enrolment.json` from the state directory.
    pub fn load(dir: &Path) -> Result<Self> {
        let p = dir.join("enrolment.json");
        let s =
            std::fs::read(&p).with_context(|| format!("reading {} (enrol first)", p.display()))?;
        Ok(serde_json::from_slice(&s)?)
    }

    /// Writes `enrolment.json`.
    pub fn save(&self, dir: &Path) -> Result<()> {
        write_atomic(
            &dir.join("enrolment.json"),
            &serde_json::to_vec_pretty(self)?,
        )
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Splits `https://host[:port]` into host and port.
pub fn parse_url(url: &str) -> Result<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("controller URL must start with https://"))?;
    let rest = rest.trim_end_matches('/');
    if rest.contains('/') || rest.is_empty() {
        bail!("controller URL must be https://host[:port]");
    }
    if let Some(v6) = rest.strip_prefix('[') {
        let (h, p) = v6
            .split_once(']')
            .ok_or_else(|| anyhow!("bad IPv6 address"))?;
        let port = match p.strip_prefix(':') {
            Some(p) => p.parse()?,
            None => 443,
        };
        return Ok((h.to_string(), port));
    }
    match rest.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse().context("bad port")?)),
        None => Ok((rest.to_string(), 443)),
    }
}

/// Connects to the controller, keeping the connection on the physical
/// network when an exit gateway takes the default route (see `bypass`).
async fn connect_marked(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::other(format!("{host} has no address"));
    for addr in tokio::net::lookup_host((host, port)).await? {
        let s = if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        crate::bypass::exclude(socket2::SockRef::from(&s), Some(addr.ip()));
        match s.connect(addr).await {
            Ok(t) => return Ok(t),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub(crate) async fn tls_connect(
    url: &str,
    pin: &str,
    identity: &[u8; 32],
) -> Result<TlsStream<TcpStream>> {
    let (host, port) = parse_url(url)?;
    let cfg = zt_tls::device_client_config(pin, identity).map_err(|e| anyhow!("{e}"))?;
    let tcp = tokio::time::timeout(Duration::from_secs(10), connect_marked(&host, port))
        .await
        .map_err(|_| anyhow!("connecting to {host}:{port} timed out"))?
        .with_context(|| format!("connecting to {host}:{port}"))?;
    tcp.set_nodelay(true)?;
    let name = ServerName::try_from(host.clone()).map_err(|_| anyhow!("bad host name {host}"))?;
    let tls = tokio::time::timeout(
        Duration::from_secs(10),
        TlsConnector::from(Arc::new(cfg)).connect(name, tcp),
    )
    .await
    .map_err(|_| anyhow!("TLS handshake timed out"))?
    .context("TLS handshake (is the pin right?)")?;
    Ok(tls)
}

/// Request membership using the enrolled device identity, never the network ID alone.
pub async fn join_network(enr: &Enrolment, identity: &[u8; 32], network: &str) -> Result<bool> {
    redeem(enr, identity, network, None).await
}

/// Resolve only through trusted device listeners installed by the organization.
/// Nothing in a user-supplied ID or invitation can change the destination or pin.
pub async fn resolve(identity: &[u8; 32], network: &str) -> Result<(String, String)> {
    let directory = option_env!("ZT_NETWORK_DIRECTORY").unwrap_or("[]");
    let entries: Vec<(String, String)> = serde_json::from_str(directory)?;
    for (url, pin) in entries.into_iter().take(16) {
        let payload = serde_json::to_vec(&serde_json::json!({"network_id":network}))?;
        let request = post_json(&url, &pin, identity, "/v1/discover", payload);
        if let Ok(Ok((200, raw))) = tokio::time::timeout(Duration::from_secs(6), request).await
            && serde_json::from_slice::<serde_json::Value>(&raw)?["network_id"] == network
        {
            return Ok((url, pin));
        }
    }
    bail!("No trusted controller accepted this network ID. Check discovery settings.")
}

/// Submit an optional single-use invitation to the already pinned controller.
pub async fn redeem(
    enr: &Enrolment,
    identity: &[u8; 32],
    network: &str,
    invitation: Option<&str>,
) -> Result<bool> {
    let body =
        serde_json::to_vec(&serde_json::json!({"network_id":network,"invitation":invitation}))?;
    let (status, bytes) = post_json(
        &enr.controller,
        &enr.pin,
        identity,
        "/v1/networks/join",
        body,
    )
    .await?;
    if status != 200 {
        bail!("{}", error_of(status, &bytes))
    }
    Ok(serde_json::from_slice::<serde_json::Value>(&bytes)?["approved"] == true)
}

/// Report machine software independently so inventory cannot delay control traffic.
#[cfg(windows)]
pub async fn report_inventory(enr: Enrolment, identity: [u8; 32]) {
    // MSI starts the service before publishing its own uninstall record.
    let mut first = true;
    loop {
        let mut installing = false;
        let ok =
            if let Ok(Some(data)) = tokio::task::spawn_blocking(crate::posture::inventory).await {
                installing = first
                    && !data["software"].as_array().is_some_and(|apps| {
                        apps.iter().any(|a| {
                            a["name"] == "ZenTrust" && a["version"] == env!("CARGO_PKG_VERSION")
                        })
                    });
                let report = post_json(
                    &enr.controller,
                    &enr.pin,
                    &identity,
                    "/v1/inventory",
                    data.to_string().into_bytes(),
                );
                matches!(
                    tokio::time::timeout(Duration::from_secs(30), report).await,
                    Ok(Ok((204, _)))
                )
            } else {
                false
            };
        if !ok {
            warn!("inventory report unavailable, retrying in five minutes");
        }
        first = false;
        tokio::time::sleep(Duration::from_secs(if installing {
            30
        } else if ok {
            3600
        } else {
            300
        }))
        .await;
    }
}

async fn post_json(
    url: &str,
    pin: &str,
    identity: &[u8; 32],
    path: &str,
    body: Vec<u8>,
) -> Result<(u16, Bytes)> {
    let (host, port) = parse_url(url)?;
    let tls = tls_connect(url, pin, identity).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    let http = hyper::Request::post(path)
        .header(hyper::header::HOST, format!("{host}:{port}"))
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))?;
    let res = sender.send_request(http).await?;
    let status = res.status().as_u16();
    Ok((status, res.into_body().collect().await?.to_bytes()))
}

/// Downloads `path` over the pinned, device-authenticated connection,
/// refusing bodies larger than `max` bytes.
pub async fn get_bytes(
    url: &str,
    pin: &str,
    identity: &[u8; 32],
    path: &str,
    max: u64,
) -> Result<Vec<u8>> {
    let (host, port) = parse_url(url)?;
    let tls = tls_connect(url, pin, identity).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    let http = hyper::Request::get(path)
        .header(hyper::header::HOST, format!("{host}:{port}"))
        .body(Full::new(Bytes::new()))?;
    let res = sender.send_request(http).await?;
    let status = res.status().as_u16();
    let limit = usize::try_from(max.saturating_add(1)).unwrap_or(usize::MAX);
    let body = http_body_util::Limited::new(res.into_body(), limit)
        .collect()
        .await
        .map_err(|e| anyhow!("download failed: {e}"))?
        .to_bytes();
    if status != 200 {
        bail!("{}", error_of(status, &body));
    }
    Ok(body.to_vec())
}

fn error_of(status: u16, bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
        .unwrap_or_else(|| format!("HTTP {status}"))
}

/// Enrols this device. `name`, `os` and the keys describe it; `auth` is a
/// setup key, a user's credentials, or [`EnrolMethod::Browser`], in which
/// case `on_code` gets the code to show the user and this waits until a
/// user claims the device in the console or the code expires.
pub async fn enrol(
    url: &str,
    pin: &str,
    keys: &crate::keys::DeviceKeys,
    name: &str,
    os: &str,
    auth: EnrolMethod,
    on_code: impl Fn(&EnrolPending),
) -> Result<Enrolment> {
    use gotatun_crypto::x25519::{PublicKey, StaticSecret};
    let wg_key = Key32(PublicKey::from(&StaticSecret::from(keys.wg_secret)).to_bytes());
    let disco_key = zt_wire::disco::DiscoKey::from_secret_bytes(keys.disco_secret).public();
    let req = EnrolRequest {
        name: name.to_string(),
        os: os.to_string(),
        wg_key,
        disco_key,
        auth,
    };
    let (mut status, mut bytes) = post_json(
        url,
        pin,
        &keys.identity_secret,
        "/v1/enrol",
        serde_json::to_vec(&req)?,
    )
    .await?;
    let mut shown = None;
    while status == 202 {
        let p: EnrolPending = serde_json::from_slice(&bytes)?;
        if shown.as_ref() != Some(&p.code) {
            on_code(&p);
            shown = Some(p.code.clone());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        (status, bytes) =
            match post_json(url, pin, &keys.identity_secret, "/v1/enrol/poll", vec![]).await {
                Ok(r) => r,
                Err(e) => {
                    debug!(error = %e, "enrolment poll failed; retrying");
                    (202, bytes)
                }
            };
    }
    if !(200..300).contains(&status) {
        bail!("enrolment refused: {}", error_of(status, &bytes));
    }
    let r: EnrolResponse = serde_json::from_slice(&bytes)?;
    if r.state == DeviceState::Pending {
        info!("enrolled; an administrator must approve this device before it joins");
    }
    Ok(Enrolment {
        controller: url.to_string(),
        pin: pin.to_string(),
        device_id: r.device_id,
        overlay_ip: r.overlay_ip,
        overlay_net: r.overlay_net,
        map_key: r.map_key,
        name: name.to_string(),
    })
}

/// Why the control loop stopped for good.
#[derive(Debug)]
pub enum Stopped {
    /// The controller revoked the device.
    Revoked,
    /// The runtime went away.
    RuntimeGone,
}

// Only Connect supplies this private, inherited pipe. No local TCP listener
// or writable command file. A path change cancels even a blocked handshake
// or a long retry sleep, without restarting the packet engine.
fn connect_input() -> Option<watch::Receiver<Option<Uuid>>> {
    if !cfg!(windows) || std::env::var("ZT_CONNECT_SYNC").as_deref() != Ok("1") {
        return None;
    }
    let (tx, rx) = watch::channel(None);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            let path = Uuid::parse_str(line.trim()).ok();
            if tx.send(path).is_err() {
                break;
            }
        }
    });
    Some(rx)
}

async fn path_changed(input: &mut Option<watch::Receiver<Option<Uuid>>>) -> bool {
    match input {
        Some(rx) => rx.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

/// Keeps the control channel up, forwarding verified updates to the
/// runtime, until the device is revoked or the runtime stops. A cached map in
/// `cache` is applied first if it is still valid.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    enr: Enrolment,
    identity: [u8; 32],
    candidates: watch::Receiver<Vec<SocketAddr>>,
    links: watch::Receiver<zt_wire::control::LinkReport>,
    out: mpsc::Sender<Update>,
    cache: Option<PathBuf>,
    routes: Vec<Ipv4Net>,
    updater: Option<crate::updater::UpdaterConfig>,
) -> Stopped {
    run_with_flows(
        enr,
        identity,
        candidates,
        links,
        crate::flows::Shared::default(),
        out,
        cache,
        routes,
        updater,
    )
    .await
}

/// Like [`run`], and reports the connections in `flows` (the node's
/// [`crate::NodeHandle::flows`]) to controllers whose map asks for them.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_flows(
    enr: Enrolment,
    identity: [u8; 32],
    mut candidates: watch::Receiver<Vec<SocketAddr>>,
    links: watch::Receiver<zt_wire::control::LinkReport>,
    flows: crate::flows::Shared,
    out: mpsc::Sender<Update>,
    cache: Option<PathBuf>,
    routes: Vec<Ipv4Net>,
    updater: Option<crate::updater::UpdaterConfig>,
) -> Stopped {
    let updater = updater.map(|u| (Arc::new(u), Arc::new(tokio::sync::Mutex::new(()))));
    let mut last_serial = None;
    let mut posture = Posture::default();
    if let Some(p) = &cache
        && let Ok(bytes) = std::fs::read(p)
        && let Ok(signed) = serde_json::from_slice::<SignedMap>(&bytes)
    {
        match signed.verify(&enr.map_key, enr.device_id, None, unix_now()) {
            Ok(map) => {
                info!(
                    serial = map.serial,
                    "using cached network map until the controller answers"
                );
                last_serial = Some(map.serial);
                posture.update(&map);
                if out.send(Update::Map(Box::new(map))).await.is_err() {
                    return Stopped::RuntimeGone;
                }
            }
            Err(e) => debug!(error = %e, "cached map not usable"),
        }
    }
    let mut input = connect_input();
    let mut backoff = Duration::from_secs(1);
    loop {
        let path = input.as_mut().and_then(|rx| *rx.borrow_and_update());
        if input.is_some() && path.is_none() {
            if !path_changed(&mut input).await {
                return Stopped::RuntimeGone;
            }
            continue;
        }
        posture.due = tokio::time::Instant::now() + Duration::from_secs(1);
        let before = last_serial;
        let result = tokio::select! {
            biased;
            result = session(
                &enr, &identity, &mut candidates, &links, &out, &cache,
                &mut last_serial, &routes, &mut posture, &updater, path, &flows,
            ) => Some(result),
            _ = path_changed(&mut input) => None,
        };
        if let Some(Ok(stop)) = result {
            return stop;
        }
        if out.is_closed() || (input.is_some() && out.send(Update::ConnectLost).await.is_err()) {
            return Stopped::RuntimeGone;
        }
        if last_serial != before || result.is_none() {
            backoff = Duration::from_secs(1);
        }
        let Some(Err(e)) = result else {
            if input.as_ref().is_some_and(|rx| rx.has_changed().is_err()) {
                return Stopped::RuntimeGone;
            }
            continue;
        };
        warn!(error = %e, "control channel down; retrying in {}s", backoff.as_secs());
        let jitter = Duration::from_millis(u64::from(rand::random::<u16>()) % 500);
        tokio::select! {
            _ = tokio::time::sleep(backoff + jitter) => {
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
            open = path_changed(&mut input) => {
                if !open {return Stopped::RuntimeGone;}
                backoff = Duration::from_secs(1);
            }
        }
    }
}

/// Fetches an offered update in the background, one at a time.
fn start_update(
    enr: &Enrolment,
    identity: &[u8; 32],
    cfg: &Arc<crate::updater::UpdaterConfig>,
    busy: &Arc<tokio::sync::Mutex<()>>,
    offer: zt_wire::update::SignedManifest,
) {
    let Ok(guard) = busy.clone().try_lock_owned() else {
        return;
    };
    let (cfg, url, pin, identity) = (
        cfg.clone(),
        enr.controller.clone(),
        enr.pin.clone(),
        *identity,
    );
    tokio::spawn(async move {
        let _guard = guard;
        let download = |sha: String, size: u64| async move {
            get_bytes(&url, &pin, &identity, &format!("/v1/updates/{sha}"), size).await
        };
        if let Err(e) = crate::updater::fetch(&cfg, &offer, download).await {
            warn!(error = %e, "offered update refused");
        }
    });
}

/// The posture checks in force and when to run them next.
struct Posture {
    checks: Vec<PostureCheck>,
    interval: Duration,
    due: tokio::time::Instant,
}

impl Default for Posture {
    fn default() -> Self {
        Self {
            checks: Vec::new(),
            interval: Duration::from_secs(300),
            due: tokio::time::Instant::now(),
        }
    }
}

impl Posture {
    /// Takes the checks from a new map; runs them right away if they changed.
    fn update(&mut self, map: &NetworkMap) {
        let interval = Duration::from_secs(map.posture_interval_secs.clamp(30, 3600));
        if map.posture != self.checks || interval != self.interval {
            self.checks = map.posture.clone();
            self.interval = interval;
            self.due = tokio::time::Instant::now();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn session(
    enr: &Enrolment,
    identity: &[u8; 32],
    candidates: &mut watch::Receiver<Vec<SocketAddr>>,
    links: &watch::Receiver<zt_wire::control::LinkReport>,
    out: &mpsc::Sender<Update>,
    cache: &Option<PathBuf>,
    last_serial: &mut Option<u64>,
    routes: &[Ipv4Net],
    posture: &mut Posture,
    updater: &Option<(
        Arc<crate::updater::UpdaterConfig>,
        Arc<tokio::sync::Mutex<()>>,
    )>,
    path: Option<Uuid>,
    flows: &crate::flows::Shared,
) -> Result<Stopped> {
    let (host, port) = parse_url(&enr.controller)?;
    let tls = tls_connect(&enr.controller, &enr.pin, identity).await?;
    let url = format!("wss://{host}:{port}/v1/connect");
    let (ws, _) = tokio_tungstenite::client_async(url, tls)
        .await
        .context("control channel handshake")?;
    let (mut sink, mut stream) = ws.split();
    let connect_dir = cache
        .as_ref()
        .and_then(|p| p.parent())
        .filter(|_| cfg!(windows) && std::env::var("ZT_CONNECT_UPDATES").as_deref() == Ok("1"));
    let mut portal = None;
    let hello = DeviceMsg::Hello {
        connect_updates: connect_dir.is_some(),
        version: PROTOCOL_VERSION.into(),
        client_version: env!("CARGO_PKG_VERSION").into(),
        have_serial: *last_serial,
        candidates: candidates.borrow_and_update().clone(),
        routes: routes.to_vec(),
        platform: zt_wire::update::this_platform(),
        path_tests: true,
    };
    sink.send(Message::Text(serde_json::to_string(&hello)?.into()))
        .await?;
    info!(controller = %enr.controller, "control channel up");
    // The controller pings every 25 seconds. The deadline moves only when
    // something arrives, so other work in this loop (posture checks, new
    // candidates) cannot keep a dead connection looking alive.
    let mut observe = false;
    // connection reports, while the controller's map asks for them
    let mut flow_cfg: Option<zt_wire::control::FlowReporting> = None;
    let mut next_flows = tokio::time::Instant::now();
    // checks behind this gateway's routes, while the map asks for them; they
    // run on their own so a silent target does not hold up this loop
    let mut route_checks: Option<zt_wire::control::RouteChecks> = None;
    let mut next_checks = tokio::time::Instant::now();
    let (checked_tx, mut checked) = mpsc::channel::<Vec<zt_wire::control::RouteCheckResult>>(1);
    let (tested_tx, mut tested) = mpsc::channel::<crate::node::Tested>(16);
    let mut requested = None;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut deadline = tokio::time::Instant::now() + CONTROL_IDLE;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                bail!("controller silent for {}s", CONTROL_IDLE.as_secs());
            }
            msg = stream.next() => {
                deadline = tokio::time::Instant::now() + CONTROL_IDLE;
                let msg = match msg {
                    None => bail!("controller closed the channel"),
                    Some(m) => m?,
                };
                let text = match msg {
                    Message::Text(t) => t,
                    Message::Ping(_) | Message::Pong(_) => {
                        sink.flush().await?;
                        continue;
                    }
                    Message::Close(_) => bail!("controller closed the channel"),
                    _ => continue,
                };
                let update = match serde_json::from_str::<ControllerMsg>(&text)? {
                    ControllerMsg::PortalUpdate { request } => {
                        if let Some(dir) = connect_dir {
                            let msg = serde_json::json!({"request": request, "at": unix_now()});
                            if write_atomic(&dir.join("portal-update.request"), &serde_json::to_vec(&msg)?).is_ok() {
                                portal = Some((request, unix_now(), None));
                            } else {
                                let result = DeviceMsg::PortalResult { request, status: zt_wire::control::PortalStatus::Failed };
                                sink.send(Message::Text(serde_json::to_string(&result)?.into())).await?;
                            }
                        }
                        continue;
                    }
                    ControllerMsg::Map { map } => {
                        match map.verify(&enr.map_key, enr.device_id, *last_serial, unix_now()) {
                            Ok(m) => {
                                *last_serial = Some(m.serial);
                                posture.update(&m);
                                if flow_cfg.is_none() && m.flows.is_some() {
                                    next_flows = tokio::time::Instant::now() + flow_interval(m.flows.as_ref());
                                }
                                flow_cfg = m.flows.clone();
                                if route_checks != m.route_checks {
                                    next_checks = tokio::time::Instant::now();
                                    route_checks = m.route_checks.clone();
                                }
                                if let (Some((cfg, busy)), Some(offer)) = (updater, &m.update) {
                                    start_update(enr, identity, cfg, busy, offer.clone());
                                }
                                if let Some(p) = cache
                                    && let Err(e) = write_atomic(p, &serde_json::to_vec(&map)?)
                                {
                                    warn!(error = %e, "could not cache the network map");
                                }
                                match path {
                                    Some(id) => Update::ConnectMap(id, Box::new(m)),
                                    None => Update::Map(Box::new(m)),
                                }
                            }
                            Err(e) => {
                                warn!(error = %e, "network map rejected");
                                continue;
                            }
                        }
                    }
                    ControllerMsg::Observe => {observe=true; continue;}
                    ControllerMsg::Recheck{request} => {
                        requested=Some(request);
                        posture.due=tokio::time::Instant::now();
                        continue;
                    }
                    ControllerMsg::TestPath { request, peer } => {
                        Update::TestPath(request, peer, tested_tx.clone())
                    }
                    ControllerMsg::Endpoints { peers } => Update::Endpoints(peers),
                    ControllerMsg::Pending => Update::Pending,
                    ControllerMsg::Revoked => {
                        let _ = out.send(Update::Revoked).await;
                        if let Some(p) = cache {
                            let _ = std::fs::remove_file(p);
                        }
                        return Ok(Stopped::Revoked);
                    }
                };
                if out.send(update).await.is_err() {
                    return Ok(Stopped::RuntimeGone);
                }
            }
            _ = tick.tick(), if observe => {
                if let (Some(dir),Some((request,at,previous)))=(connect_dir,portal) {
                    if unix_now().saturating_sub(at)>300 {
                        portal=None;
                    } else if let Ok(bytes)=std::fs::read(dir.join("portal-update.status"))
                        && let Ok(result @ DeviceMsg::PortalResult{request:response,status})=serde_json::from_slice(&bytes)
                        && response==request && previous!=Some(status) {
                        sink.send(Message::Text(serde_json::to_string(&result)?.into())).await?;
                        portal=Some((request,at,Some(status)));
                    }
                }
                let msg={let l=links.borrow();DeviceMsg::Links{samples:l.samples.clone(),net:l.net}};
                sink.send(Message::Text(serde_json::to_string(&msg)?.into())).await?;
            }
            _ = tokio::time::sleep_until(posture.due), if !posture.checks.is_empty() || requested.is_some() => {
                let checks = posture.checks.clone();
                let results = tokio::task::spawn_blocking(move || crate::posture::run_all(&checks))
                    .await
                    .unwrap_or_default();
                let failed: Vec<&str> = results.iter().filter(|r| !r.ok).map(|r| r.name.as_str()).collect();
                if failed.is_empty() {
                    debug!(checks = results.len(), "posture checks pass");
                } else {
                    warn!(?failed, "posture checks fail");
                }
                // Recover promptly after a local fix without granting access until a pass.
                let delay=if failed.is_empty() {posture.interval} else {posture.interval.min(Duration::from_secs(60))};
                posture.due=tokio::time::Instant::now()+delay;
                let msg=match requested.take(){
                    Some(request)=>DeviceMsg::Rechecked{request,results},
                    None=>DeviceMsg::Posture{results},
                };
                sink.send(Message::Text(serde_json::to_string(&msg)?.into())).await?;
            }
            _ = tokio::time::sleep_until(next_flows), if flow_cfg.is_some() => {
                next_flows = tokio::time::Instant::now() + flow_interval(flow_cfg.as_ref());
                let max = flow_cfg.as_ref().map_or(0, |c| c.max_records.min(4096) as usize);
                let (records, lost) = {
                    let mut t = flows.lock().unwrap_or_else(|e| e.into_inner());
                    if t.is_empty() {
                        continue;
                    }
                    t.drain(max)
                };
                let msg = DeviceMsg::Flows { records, lost };
                sink.send(Message::Text(serde_json::to_string(&msg)?.into())).await?;
            }
            _ = tokio::time::sleep_until(next_checks), if route_checks.is_some() => {
                if let Some(cfg) = route_checks.clone() {
                    next_checks = tokio::time::Instant::now() + crate::probe::interval(&cfg);
                    // the last round still waiting to be sent: skip this one
                    if let Ok(slot) = checked_tx.clone().try_reserve_owned() {
                        let own = routes.to_vec();
                        tokio::spawn(async move {
                            slot.send(crate::probe::run(&cfg, &own).await);
                        });
                    }
                }
            }
            Some(results) = checked.recv() => {
                let failed: Vec<_> = results.iter().filter(|r| !r.ok).map(|r| r.check.prefix).collect();
                if !failed.is_empty() {
                    debug!(?failed, "targets behind these routes do not answer");
                }
                sink.send(Message::Text(serde_json::to_string(&DeviceMsg::RouteChecks { results })?.into())).await?;
            }
            Some((request, result)) = tested.recv() => {
                let msg = DeviceMsg::PathTested { request, result };
                sink.send(Message::Text(serde_json::to_string(&msg)?.into())).await?;
            }
            changed = candidates.changed() => {
                if changed.is_err() {
                    return Ok(Stopped::RuntimeGone);
                }
                let msg = DeviceMsg::Candidates { candidates: candidates.borrow_and_update().clone() };
                sink.send(Message::Text(serde_json::to_string(&msg)?.into())).await?;
            }
        }
    }
}

/// Time between connection reports: what the controller asks, within 10
/// seconds and an hour.
fn flow_interval(cfg: Option<&zt_wire::control::FlowReporting>) -> Duration {
    Duration::from_secs(cfg.map_or(60, |c| c.interval_secs).clamp(10, 3600))
}

/// How long the control channel may stay silent before it is treated as dead
/// (the controller pings every 25 seconds).
const CONTROL_IDLE: Duration = Duration::from_secs(70);
/// Keepalive on the relay over TLS, and how long it may stay silent.
const RELAY_PING: Duration = Duration::from_secs(5);
const RELAY_IDLE: Duration = Duration::from_secs(15);

/// Keeps the relay-over-TLS connection (a WebSocket to the controller's
/// device listener, `/v1/relay`) up while the runtime asks for it, that is
/// while UDP to the edge is blocked. Frames are passed through unchanged;
/// the runtime registers and forwards exactly as over UDP.
pub async fn relay_stream(
    enr: Enrolment,
    identity: [u8; 32],
    mut want: watch::Receiver<bool>,
    events: mpsc::Sender<crate::node::StreamEvent>,
) {
    use crate::node::StreamEvent;
    let mut backoff = Duration::from_secs(1);
    loop {
        // wait until the runtime wants the stream
        while !*want.borrow_and_update() {
            if want.changed().await.is_err() {
                return;
            }
        }
        let connected = tokio::time::timeout(Duration::from_secs(12), async {
            let (host, port) = parse_url(&enr.controller)?;
            let tls = tls_connect(&enr.controller, &enr.pin, &identity).await?;
            let url = format!("wss://{host}:{port}/v1/relay");
            let (ws, _) = tokio_tungstenite::client_async(url, tls)
                .await
                .context("relay stream handshake")?;
            anyhow::Ok(ws)
        })
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("relay dial timed out")));
        let ws = match connected {
            Ok(ws) => ws,
            Err(e) => {
                warn!(error = %e, "relay over TLS unavailable; retrying in {}s", backoff.as_secs());
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            }
        };
        backoff = Duration::from_secs(1);
        let (mut sink, mut stream) = ws.split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        if events.send(StreamEvent::Up(tx)).await.is_err() {
            return;
        }
        let mut ping = tokio::time::interval(RELAY_PING);
        ping.tick().await;
        // A connection that died without a FIN or RST (a NAT or firewall
        // that silently drops it) is noticed when nothing at all, not even
        // the answer to our pings, has arrived for RELAY_IDLE. The deadline
        // moves only when something is received.
        let mut deadline = tokio::time::Instant::now() + RELAY_IDLE;
        loop {
            tokio::select! {
                out = rx.recv() => {
                    let Some(f) = out else { break };
                    if sink.send(Message::Binary(f.into())).await.is_err() {
                        break;
                    }
                }
                msg = stream.next() => {
                    deadline = tokio::time::Instant::now() + RELAY_IDLE;
                    match msg {
                        Some(Ok(Message::Binary(b))) => {
                            if events.send(StreamEvent::Frame(b.to_vec())).await.is_err() {
                                return;
                            }
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                        _ => break,
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    warn!("relay over TLS silent for {}s; reconnecting", RELAY_IDLE.as_secs());
                    break;
                }
                _ = ping.tick() => {
                    if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                r = want.changed() => {
                    if r.is_err() || !*want.borrow() {
                        let _ = sink.close().await;
                        break;
                    }
                }
            }
        }
        if events.send(StreamEvent::Down).await.is_err() {
            return;
        }
        debug!("relay stream closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn path_changes_wake_retries_even_when_offline_events_coalesce() {
        let (tx, rx) = watch::channel(Some(Uuid::from_u128(1)));
        let mut input = Some(rx);
        let next = Uuid::from_u128(2);
        tx.send(None).unwrap();
        tx.send(Some(next)).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), path_changed(&mut input))
                .await
                .unwrap()
        );
        assert_eq!(*input.as_mut().unwrap().borrow_and_update(), Some(next));
        drop(tx);
        assert!(!path_changed(&mut input).await);
    }

    #[test]
    fn urls() {
        assert_eq!(
            parse_url("https://ctl.example:8443").unwrap(),
            ("ctl.example".into(), 8443)
        );
        assert_eq!(
            parse_url("https://ctl.example/").unwrap(),
            ("ctl.example".into(), 443)
        );
        assert_eq!(
            parse_url("https://10.0.0.1:8443").unwrap(),
            ("10.0.0.1".into(), 8443)
        );
        assert_eq!(
            parse_url("https://[fd00::1]:8443").unwrap(),
            ("fd00::1".into(), 8443)
        );
        assert!(parse_url("http://ctl.example").is_err());
        assert!(parse_url("https://ctl.example/x").is_err());
    }
}

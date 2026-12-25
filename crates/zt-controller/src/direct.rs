//! Where devices may reach this controller without a gateway.
//!
//! The controller tells each approved device, inside its signed map, the
//! addresses of its device API that the device may try first: the
//! appliance's own private address, and public ones an administrator
//! approved. An address is only a place to look. The device completes the
//! pinned TLS handshake there before it uses it, and keeps the gateway for
//! when none answers. Who may connect does not change: that stays with the
//! firewall and with device authentication.
//!
//! Behind a router the owner either forwards a port and approves the public
//! address, or lets the controller ask the router for one (PCP, NAT-PMP or
//! UPnP). That is off unless the owner turns it on, concerns the device API
//! only, and is announced only if the address it gives is really public. Two
//! routers in a row or a provider's shared address leave the gateway.
//!
//! Addresses come from the settings, from what the appliance itself
//! published and from its router. They never come from a device, a request
//! or a gateway.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::audit;
use crate::error::{ApiError, ApiResult};
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use zt_wire::control::{ControllerEndpoint, EndpointKind, MAX_CONTROLLER_ENDPOINTS};

/// Oldest client that uses the addresses.
pub const SINCE: &str = "0.0.65";
/// Most addresses of one kind in the settings.
const MOST: usize = 2;
/// Largest published file that is read.
const LARGEST: u64 = 16_384;

/// What the owner decided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DirectAccess {
    /// Devices may use the appliance's own private address.
    pub lan: bool,
    /// More private addresses at which the device API answers, such as one
    /// behind a site-to-site route.
    pub private: Vec<SocketAddrV4>,
    /// Approved public addresses. Empty: none.
    pub public: Vec<SocketAddrV4>,
    /// Ask the router to forward a public port to the device API.
    pub router_port: bool,
}

impl Default for DirectAccess {
    fn default() -> Self {
        Self {
            lan: true,
            private: Vec::new(),
            public: Vec::new(),
            router_port: false,
        }
    }
}

impl DirectAccess {
    /// Refuses what no device would use.
    pub fn validate(&self, overlay: &zt_policy::Ipv4Net) -> Result<(), String> {
        for (kind, list, what) in [
            (EndpointKind::Lan, &self.private, "a private IPv4 address"),
            (EndpointKind::Wan, &self.public, "a public IPv4 address"),
        ] {
            if list.len() > MOST {
                return Err(format!("give at most {MOST} addresses of each kind"));
            }
            for (i, a) in list.iter().enumerate() {
                let e = ControllerEndpoint {
                    kind,
                    addr: SocketAddr::V4(*a),
                };
                if !e.is_safe() || overlay.contains(*a.ip()) {
                    return Err(format!("{a} is not {what} with a port"));
                }
                if list[..i].contains(a) {
                    return Err(format!("{a} is listed twice"));
                }
            }
        }
        Ok(())
    }
}

/// The stored settings, or the defaults.
pub async fn settings(db: &sqlx::PgPool) -> sqlx::Result<DirectAccess> {
    let v: Option<Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'direct_access'")
            .fetch_optional(db)
            .await?;
    // A value this version cannot read must not turn anything on.
    Ok(match v {
        None => DirectAccess::default(),
        Some(v) => serde_json::from_value(v).unwrap_or(DirectAccess {
            lan: false,
            ..Default::default()
        }),
    })
}

/// `directory-state.json`, as far as it matters here.
#[derive(Clone, Debug, Default, Deserialize)]
struct Published {
    #[serde(default)]
    cloud: bool,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    until: Option<i64>,
}

/// Why devices are not told any address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Withheld {
    /// The owner turned it off and approved no other address.
    Off,
    /// This controller does not know its own address.
    NoAddress,
    /// The appliance never registered, or its registration was withdrawn.
    NotRegistered,
    /// The license ended.
    LicenseEnded,
    /// What the appliance published cannot be read.
    Unreadable,
}

/// The addresses in force at `now`, preferred first. While the internet is
/// away the last verified registration counts until the end it stated, so
/// a cloud outage stops nothing and an ended license is not extended.
fn decide(
    s: &DirectAccess,
    published: Option<&Published>,
    mapped: Option<SocketAddrV4>,
    port: u16,
    now: i64,
) -> Result<Vec<ControllerEndpoint>, Withheld> {
    if let Some(p) = published.filter(|p| p.cloud) {
        if p.status.as_deref() != Some("Active") {
            return Err(Withheld::NotRegistered);
        }
        if p.until.is_none_or(|t| t <= now) {
            return Err(Withheld::LicenseEnded);
        }
    }
    let own = published
        .filter(|_| s.lan)
        .and_then(|p| p.address.as_deref()?.trim().parse::<Ipv4Addr>().ok())
        .map(|ip| SocketAddrV4::new(ip, port));
    let at = |kind| {
        move |a: &SocketAddrV4| ControllerEndpoint {
            kind,
            addr: SocketAddr::V4(*a),
        }
    };
    let mut out: Vec<ControllerEndpoint> = own
        .iter()
        .chain(&s.private)
        .map(at(EndpointKind::Lan))
        .chain(
            s.public
                .iter()
                .chain(mapped.as_ref().filter(|_| s.router_port))
                .map(at(EndpointKind::Wan)),
        )
        .filter(ControllerEndpoint::is_safe)
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|e| seen.insert(e.addr));
    out.truncate(MAX_CONTROLLER_ENDPOINTS);
    if !out.is_empty() {
        Ok(out)
    } else if s.lan {
        Err(Withheld::NoAddress)
    } else {
        Err(Withheld::Off)
    }
}

/// What the appliance published: nothing when this is not an appliance.
async fn published(app: &App) -> Result<Option<Published>, Withheld> {
    let file = app.cfg.appliance_dir.join("directory-state.json");
    match tokio::fs::metadata(&file).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.len() <= LARGEST => {}
        _ => return Err(Withheld::Unreadable),
    }
    let raw = tokio::fs::read(&file)
        .await
        .map_err(|_| Withheld::Unreadable)?;
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|_| Withheld::Unreadable)
}

/// The addresses devices are told now.
pub async fn endpoints(app: &App) -> sqlx::Result<Result<Vec<ControllerEndpoint>, Withheld>> {
    let given = app
        .test_endpoints
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(e) = given {
        return Ok(Ok(e));
    }
    let s = settings(&app.db).await?;
    Ok(match published(app).await {
        Ok(p) => decide(
            &s,
            p.as_ref(),
            app.router_port.borrow().mapped(),
            app.device_port,
            crate::util::now(),
        ),
        Err(w) => Err(w),
    })
}

/// What came of asking the router for a port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RouterPort {
    /// The owner did not ask for it.
    #[default]
    Off,
    /// No answer yet.
    Asking,
    /// The router forwards this public address.
    Mapped { addr: SocketAddrV4 },
    /// The router forwards a port, but its own address is not public:
    /// another router or the provider translates once more.
    NotPublic,
    /// No router offers it, or it refused.
    Refused,
}

impl RouterPort {
    fn of(m: Option<&zt_portmap::Mapping>) -> Self {
        match m {
            None => Self::Refused,
            // without a public address of its own no port is held
            Some(m) if zt_wire::control::is_public(*m.external.ip()) => {
                Self::Mapped { addr: m.external }
            }
            Some(_) => Self::NotPublic,
        }
    }
    fn mapped(&self) -> Option<SocketAddrV4> {
        match self {
            Self::Mapped { addr } => Some(*addr),
            _ => None,
        }
    }
}

/// Keeps the router's port while the owner wants it. Turning it off, or a
/// setting that cannot be read, gives it back.
pub async fn run(app: Arc<App>) {
    let mut held: Option<tokio::sync::watch::Receiver<Option<zt_portmap::Mapping>>> = None;
    loop {
        let wanted = settings(&app.db).await.is_ok_and(|s| s.router_port);
        if wanted && held.is_none() {
            let (tx, rx) = tokio::sync::watch::channel(None);
            zt_portmap::spawn(
                zt_portmap::PortMapping::Auto,
                zt_portmap::Transport::Tcp,
                app.device_port,
                tx,
            );
            held = Some(rx);
            app.router_port.send_replace(RouterPort::Asking);
        } else if !wanted && held.take().is_some() {
            app.router_port.send_replace(RouterPort::Off);
            app.hub.mark_dirty();
        }
        let answer = async {
            if let Some(rx) = held.as_mut()
                && rx.changed().await.is_ok()
            {
                return RouterPort::of(rx.borrow_and_update().as_ref());
            }
            std::future::pending().await
        };
        tokio::select! {
            new = answer => {
                if app.router_port.send_replace(new) != new {
                    app.hub.mark_dirty();
                }
            }
            () = app.direct_changed.notified() => {}
            () = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
        }
    }
}

/// How a device reached the controller, by the address its connection came
/// from. The gateway connector runs on the appliance, so what it carries
/// arrives from loopback.
pub(crate) fn path_of(remote: Option<IpAddr>) -> &'static str {
    match remote.map(|ip| ip.to_canonical()) {
        None => "unknown",
        Some(ip) if ip.is_loopback() => "gateway",
        Some(IpAddr::V4(ip)) if zt_wire::control::is_public(ip) => "wan",
        Some(_) => "lan",
    }
}

pub(crate) fn routes() -> Router<Arc<App>> {
    Router::new().route("/v1/connectivity", get(read).put(write))
}

async fn view(app: &App) -> ApiResult<Json<Value>> {
    let (endpoints, withheld) = match endpoints(app).await? {
        Ok(e) => (e, None),
        Err(w) => (Vec::new(), Some(w)),
    };
    let devices = app.hub.control_paths().await;
    let count = |p: &str| devices.values().filter(|d| d["path"] == p).count();
    Ok(Json(json!({
        "settings": settings(&app.db).await?,
        "endpoints": endpoints,
        "withheld": withheld,
        "router_port": *app.router_port.borrow(),
        // each connected device counts once, whatever gateways it could use
        "clients": {
            "connected": devices.len(),
            "lan": count("lan"),
            "wan": count("wan"),
            "gateway": count("gateway"),
        },
        "devices": devices,
    })))
}

async fn read(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    view(&app).await
}

async fn write(
    State(app): State<Arc<App>>,
    s: Session,
    Json(new): Json<DirectAccess>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Admins)?;
    new.validate(&app.cfg.overlay_net).map_err(ApiError::bad)?;
    let old = settings(&app.db).await?;
    if new != old {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('direct_access', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(serde_json::to_value(&new).unwrap_or_default())
        .execute(&app.db)
        .await?;
        audit::record(
            &app.db,
            &s.actor(),
            "settings.direct_access",
            "direct_access",
            json!({ "before": old, "after": new }),
        )
        .await?;
        app.hub.mark_dirty();
        app.direct_changed.notify_one();
    }
    view(&app).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cloud(status: &str, until: i64) -> Published {
        Published {
            cloud: true,
            address: Some("192.168.1.95".into()),
            status: Some(status.into()),
            until: Some(until),
        }
    }

    fn addrs(r: Result<Vec<ControllerEndpoint>, Withheld>) -> Vec<String> {
        r.unwrap().iter().map(|e| e.addr.to_string()).collect()
    }

    #[test]
    fn the_appliance_address_comes_first_and_public_ones_need_approval() {
        let mut s = DirectAccess::default();
        let p = cloud("Active", 100);
        assert_eq!(
            addrs(decide(&s, Some(&p), None, 8443, 50)),
            ["192.168.1.95:8443"]
        );
        s.public = vec!["8.8.4.4:8443".parse().unwrap()];
        s.private = vec!["10.9.0.5:8443".parse().unwrap()];
        let e = decide(&s, Some(&p), None, 8443, 50).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].kind, EndpointKind::Lan);
        assert_eq!(e[2].kind, EndpointKind::Wan);
        s.lan = false;
        assert_eq!(
            addrs(decide(&s, Some(&p), None, 8443, 50)),
            ["10.9.0.5:8443", "8.8.4.4:8443"]
        );
    }

    #[test]
    fn an_ended_or_withdrawn_registration_publishes_nothing() {
        let s = DirectAccess::default();
        assert_eq!(
            decide(&s, Some(&cloud("Active", 100)), None, 8443, 100),
            Err(Withheld::LicenseEnded)
        );
        for status in ["Revoked", "Expired", ""] {
            assert_eq!(
                decide(&s, Some(&cloud(status, 100)), None, 8443, 50),
                Err(Withheld::NotRegistered)
            );
        }
        let mut p = cloud("Active", 100);
        p.until = None;
        assert_eq!(
            decide(&s, Some(&p), None, 8443, 50),
            Err(Withheld::LicenseEnded)
        );
    }

    #[test]
    fn unsafe_published_addresses_are_ignored() {
        let s = DirectAccess::default();
        for a in [
            "",
            "127.0.0.1",
            "8.8.4.4",
            "100.64.0.1",
            "169.254.1.1",
            "host.example",
        ] {
            let mut p = cloud("Active", 100);
            p.address = Some(a.into());
            assert_eq!(
                decide(&s, Some(&p), None, 8443, 50),
                Err(Withheld::NoAddress),
                "{a}"
            );
        }
        assert_eq!(decide(&s, None, None, 8443, 50), Err(Withheld::NoAddress));
        let off = DirectAccess {
            lan: false,
            ..Default::default()
        };
        assert_eq!(
            decide(&off, Some(&cloud("Active", 100)), None, 8443, 50),
            Err(Withheld::Off)
        );
    }

    #[test]
    fn settings_refuse_unsafe_addresses() {
        let overlay = "100.64.0.0/10".parse().unwrap();
        let with = |private: &[&str], public: &[&str]| DirectAccess {
            lan: true,
            private: private.iter().map(|a| a.parse().unwrap()).collect(),
            public: public.iter().map(|a| a.parse().unwrap()).collect(),
            router_port: false,
        };
        assert!(
            with(&["10.0.0.5:8443"], &["8.8.4.4:443"])
                .validate(&overlay)
                .is_ok()
        );
        for bad in [
            with(&["8.8.4.4:8443"], &[]),
            with(&["127.0.0.1:8443"], &[]),
            with(&["10.0.0.5:0"], &[]),
            with(&["10.0.0.5:1", "10.0.0.5:1"], &[]),
            with(&["10.0.0.5:1", "10.0.0.6:1", "10.0.0.7:1"], &[]),
            with(&[], &["192.168.1.95:8443"]),
            with(&[], &["100.64.0.9:8443"]),
            with(&[], &["169.254.169.254:80"]),
        ] {
            assert!(bad.validate(&overlay).is_err(), "{bad:?}");
        }
        let inner = "10.0.0.0/8".parse().unwrap();
        assert!(with(&["10.0.0.5:8443"], &[]).validate(&inner).is_err());
    }

    #[test]
    fn a_router_port_counts_only_when_wanted_and_public() {
        let map = |a: &str| zt_portmap::Mapping {
            external: a.parse().unwrap(),
            protocol: "pcp",
            lifetime: std::time::Duration::from_secs(7200),
        };
        let public = RouterPort::of(Some(&map("8.8.4.4:41000")));
        assert_eq!(public.mapped(), Some("8.8.4.4:41000".parse().unwrap()));
        // two routers in a row, and a provider that shares addresses
        for a in ["192.168.0.2:8443", "100.64.7.7:8443", "0.0.0.0:8443"] {
            assert_eq!(RouterPort::of(Some(&map(a))), RouterPort::NotPublic);
        }
        assert_eq!(RouterPort::of(None), RouterPort::Refused);

        let p = cloud("Active", 100);
        let mut s = DirectAccess::default();
        let told = |s: &DirectAccess| addrs(decide(s, Some(&p), public.mapped(), 8443, 50));
        assert_eq!(told(&s), ["192.168.1.95:8443"]);
        s.router_port = true;
        assert_eq!(told(&s), ["192.168.1.95:8443", "8.8.4.4:41000"]);
        // not after the license ended
        assert!(decide(&s, Some(&p), public.mapped(), 8443, 100).is_err());
    }

    #[test]
    fn a_connection_from_the_connector_is_a_gateway_client() {
        let of = |ip: &str| path_of(Some(ip.parse().unwrap()));
        assert_eq!(of("127.0.0.1"), "gateway");
        assert_eq!(of("::ffff:127.0.0.1"), "gateway");
        assert_eq!(of("192.168.1.189"), "lan");
        assert_eq!(of("8.8.4.4"), "wan");
        assert_eq!(path_of(None), "unknown");
    }
}

//! One view of every subnet route: appliance gateway routes, routes that
//! devices advertise, and exit gateways.
//!
//! Storage stays where it was (`devices.advertised_routes` and
//! `approved_routes`, the `appliance_routes` setting, the appliance's own
//! gateway file). This module adds administrator settings per route
//! (`route_settings`: priority, a network scope for device routes, a
//! rejection), gateway health with a hold-down, and read models over all of
//! it for the console.
//!
//! How a source device's gateway for a route is chosen (the compiler does
//! this with [`zt_policy::OwnerRank`], ranked by [`crate::fabric::owner_rank`]):
//!
//! 1. only gateways whose route the source may see: global, or scoped to a
//!    network the source is an approved member of;
//! 2. eligible gateways first: connected, with a recent control-channel
//!    heartbeat, not recovering within the hold-down, and reaching the
//!    target it checks behind the route ([`crate::route_checks`]); then
//!    recovering ones, then ones whose target does not answer, which still
//!    beat gateways that are not connected;
//! 3. a route scoped to one of the source's networks before a global one
//!    (the network route overrides the global one for its members);
//! 4. lower priority number first (default [`DEFAULT_ROUTE_PRIORITY`]);
//! 5. then, as before, a connected gateway, then the lowest id.
//!
//! Without settings and with healthy connections this picks exactly the
//! gateway the controller picked before.

use crate::{
    App,
    admin_api::{Perm, Session},
    audit,
    db::{self, Snapshot},
    error::{ApiError, ApiResult},
    policy,
    route_checks::{Check, Target},
    util::now,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use tracing::info;
use uuid::Uuid;
use zt_policy::{Action, DEFAULT_ROUTE_PRIORITY, Device, Ipv4Net, OwnerRank, Rule, Selector};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/routes", get(list))
        .route("/routes/settings", put(save_settings))
        .route("/networks/{id}/routes", get(network_routes))
        .route("/devices/{id}/effective-routes", get(effective_routes))
        .route("/route-approvals", get(approvals))
        .route("/route-approvals/approve", post(approve))
        .route("/route-approvals/reject", post(reject))
}

// ---- settings and health in the policy snapshot ------------------------------

/// Administrator settings for one route of one gateway.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteSetting {
    pub priority: Option<i32>,
    /// Network a device-advertised route is limited to.
    pub network: Option<String>,
    pub rejected_at: Option<i64>,
    /// What the gateway checks behind the route.
    pub check: Option<Target>,
}

/// A route of a gateway: its id and the prefix, as in `approved_routes`.
pub type Key = (Uuid, String);

/// Route settings and gateway health, part of [`Snapshot`].
#[derive(Clone, Debug, Default)]
pub struct Routing {
    /// Keyed by gateway and prefix (as in `approved_routes`).
    pub settings: BTreeMap<Key, RouteSetting>,
    /// Connected gateways that may not carry routes now, with why. Empty
    /// when no health tracking applies: then a gateway is eligible when it
    /// is connected.
    pub held: BTreeMap<Uuid, String>,
    /// What gateways found behind their routes.
    pub checks: BTreeMap<Key, Check>,
}

impl Routing {
    pub(crate) async fn load<'e, E: sqlx::PgExecutor<'e>>(db: E) -> sqlx::Result<Self> {
        type Row = (
            Uuid,
            String,
            Option<i32>,
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<i32>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT gateway_id, prefix, priority, network_id, rejected_at, check_target, check_port
               FROM route_settings",
        )
        .fetch_all(db)
        .await?;
        Ok(Self {
            settings: rows
                .into_iter()
                .map(
                    |(gw, prefix, priority, network, rejected_at, target, port)| {
                        (
                            (gw, prefix),
                            RouteSetting {
                                priority,
                                network,
                                rejected_at,
                                check: target.and_then(|t| {
                                    Some(Target {
                                        address: t.parse().ok()?,
                                        port: port.and_then(|p| p.try_into().ok()),
                                    })
                                }),
                            },
                        )
                    },
                )
                .collect(),
            held: BTreeMap::new(),
            checks: BTreeMap::new(),
        })
    }

    /// Why the target behind this route says the gateway should not carry
    /// it, if it does.
    pub fn failing(&self, gateway: Uuid, prefix: &str) -> Option<String> {
        if self.checks.is_empty() {
            return None;
        }
        self.checks.get(&(gateway, prefix.to_string()))?.failing()
    }

    fn setting(&self, gateway: Uuid, prefix: &str) -> Option<&RouteSetting> {
        self.settings.get(&(gateway, prefix.to_string()))
    }

    pub fn priority(&self, gateway: Uuid, prefix: &str) -> i32 {
        self.setting(gateway, prefix)
            .and_then(|s| s.priority)
            .unwrap_or(DEFAULT_ROUTE_PRIORITY)
    }

    pub fn network(&self, gateway: Uuid, prefix: &str) -> Option<&str> {
        self.setting(gateway, prefix)
            .and_then(|s| s.network.as_deref())
    }
}

/// How long gateway health may lag. Injected so tests control time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthTiming {
    /// A connected gateway is unhealthy when nothing (not even a pong to
    /// the controller's 25-second ping) arrived for this many seconds.
    pub heartbeat_max: i64,
    /// A gateway that was serving, failed and came back waits this long
    /// before it takes routes back.
    pub hold_down: i64,
}

impl Default for HealthTiming {
    fn default() -> Self {
        Self {
            heartbeat_max: 75,
            hold_down: 30,
        }
    }
}

/// What the controller sees of one gateway now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub connected: bool,
    /// When the gateway's control channel last delivered anything.
    pub heard_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default)]
struct GatewayState {
    /// Healthy without a break since.
    up_since: Option<i64>,
    /// It has been eligible since it was last seen, so a failure means it
    /// has to earn its routes back.
    was_eligible: bool,
    recovering: bool,
}

/// Gateway eligibility over time. Pure: every call passes the time.
#[derive(Debug)]
pub struct Tracker {
    timing: HealthTiming,
    gateways: BTreeMap<Uuid, GatewayState>,
}

impl Tracker {
    pub fn new(timing: HealthTiming) -> Self {
        Self {
            timing,
            gateways: BTreeMap::new(),
        }
    }

    /// Feeds the current observation of every gateway (devices with
    /// approved routes). Returns the connected gateways that may not carry
    /// routes now, with why, and when the answer next changes by itself.
    /// A gateway that is not connected is ineligible anyway and is not
    /// listed. A gateway seen for the first time is eligible at once, so a
    /// controller restart does not hold every gateway down.
    pub fn update(
        &mut self,
        now: i64,
        gateways: &BTreeMap<Uuid, Observation>,
    ) -> (BTreeMap<Uuid, String>, Option<i64>) {
        let t = self.timing;
        self.gateways.retain(|id, _| gateways.contains_key(id));
        let mut held = BTreeMap::new();
        let mut wake: Option<i64> = None;
        let mut soonest = |at: i64| wake = Some(wake.map_or(at, |w| w.min(at)));
        for (id, obs) in gateways {
            let st = self.gateways.entry(*id).or_default();
            let fresh = obs.heard_at.filter(|h| now - h <= t.heartbeat_max);
            match (obs.connected, fresh) {
                (true, Some(heard)) => {
                    let since = *st.up_since.get_or_insert(now);
                    soonest(heard + t.heartbeat_max + 1);
                    if st.recovering && now - since < t.hold_down {
                        held.insert(
                            *id,
                            format!(
                                "recovering: takes routes back after a {}s hold-down",
                                t.hold_down
                            ),
                        );
                        soonest(since + t.hold_down);
                    } else {
                        st.recovering = false;
                        st.was_eligible = true;
                    }
                }
                (connected, _) => {
                    st.up_since = None;
                    if st.was_eligible {
                        st.recovering = true;
                        st.was_eligible = false;
                    }
                    if connected {
                        held.insert(
                            *id,
                            match obs.heard_at {
                                Some(h) => format!("no control-channel heartbeat for {}s", now - h),
                                None => "no control-channel heartbeat".to_string(),
                            },
                        );
                    }
                }
            }
        }
        (held, wake)
    }
}

/// The controller's gateway health, updated by each policy recompute.
pub struct Health {
    inner: Mutex<(Tracker, BTreeMap<Uuid, String>)>,
}

impl Default for Health {
    fn default() -> Self {
        Self::new(HealthTiming::default())
    }
}

impl Health {
    pub fn new(timing: HealthTiming) -> Self {
        Self {
            inner: Mutex::new((Tracker::new(timing), BTreeMap::new())),
        }
    }

    /// The gateways held back by the latest recompute.
    pub fn held(&self) -> BTreeMap<Uuid, String> {
        self.inner.lock().map(|g| g.1.clone()).unwrap_or_default()
    }

    fn update(
        &self,
        now: i64,
        gateways: &BTreeMap<Uuid, Observation>,
    ) -> (BTreeMap<Uuid, String>, Option<i64>) {
        let Ok(mut g) = self.inner.lock() else {
            return (BTreeMap::new(), None);
        };
        let (held, wake) = g.0.update(now, gateways);
        for (id, why) in &held {
            if !g.1.contains_key(id) {
                info!(gateway = %id, reason = %why, "gateway no longer carries routes");
            }
        }
        for id in g.1.keys() {
            if !held.contains_key(id) && gateways.get(id).is_some_and(|o| o.connected) {
                info!(gateway = %id, "gateway carries routes again");
            }
        }
        g.1 = held.clone();
        (held, wake)
    }
}

/// Updates gateway health for a recompute from the control channels'
/// last heartbeats, and puts it into `snap`. Returns when health next
/// changes by itself, so the recompute loop wakes up then.
pub(crate) fn track(
    app: &App,
    snap: &mut Snapshot,
    heard: &BTreeMap<Uuid, i64>,
    now: i64,
) -> Option<i64> {
    let gateways: BTreeMap<Uuid, Observation> = snap
        .devices
        .values()
        .filter(|d| d.state == "approved" && !d.approved_routes.is_empty())
        .map(|d| {
            (
                d.id,
                Observation {
                    connected: heard.contains_key(&d.id),
                    heard_at: heard.get(&d.id).copied(),
                },
            )
        })
        .collect();
    let (held, wake) = app.route_health.update(now, &gateways);
    snap.routing.held = held;
    let connected = heard.keys().copied().collect();
    let expires = crate::route_checks::track(app, snap, &connected, now);
    match (wake, expires) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Puts the health the latest recompute used into a snapshot, so what an
/// API shows matches the maps devices hold.
pub(crate) fn overlay(app: &App, snap: &mut Snapshot) {
    snap.routing.held = app.route_health.held();
    snap.routing.checks = app.route_checks.current();
}

// ---- the read model ------------------------------------------------------------

/// One route of one gateway, whatever manages it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct RouteView {
    /// `<gateway id>:<destination>`.
    pub id: String,
    pub destination: String,
    /// `appliance`, `subnet` (a device's route) or `exit` (0.0.0.0/0).
    pub kind: &'static str,
    pub gateway: Uuid,
    pub gateway_name: String,
    pub gateway_online: bool,
    /// `global` or `network`.
    pub scope: &'static str,
    pub network: Option<String>,
    pub network_name: Option<String>,
    /// `nat` or `routed`; unknown (null) when the appliance's gateway file
    /// cannot be read.
    pub mode: Option<String>,
    pub priority: i32,
    pub priority_set: bool,
    /// `approved`, `pending`, `rejected` or `draft`.
    pub approval: &'static str,
    /// `active`, `standby`, `held`, `unreachable`, `offline`, `withdrawn`,
    /// `paused`, `not_approved`, `gateway_unavailable` or `draft`.
    pub live: &'static str,
    pub reason: Option<String>,
    /// Where to change it: `appliance` (routing table) or `device`.
    pub managed_in: &'static str,
    /// The gateway offers it now.
    pub advertised: bool,
    /// An enabled allow rule names this destination. Without one the route
    /// is ready but carries nothing.
    pub ruled: bool,
    /// Those rules.
    pub rules: Vec<RuleRef>,
    /// What the gateway checks behind the route, and what it found.
    pub check: Option<CheckView>,
    /// Other approved routes that share addresses with this one, and which
    /// of them carries what.
    pub overlaps: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct RuleRef {
    pub id: Uuid,
    pub name: String,
    /// The network whose rule set it is in; null for a global rule.
    pub network: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct CheckView {
    #[serde(flatten)]
    pub target: Target,
    /// `ok`, `failing`, `waiting` for a first report, or `silent`: the
    /// gateway is connected but its client does not check.
    pub state: &'static str,
    pub since: Option<i64>,
    pub rtt_ms: Option<u32>,
    pub detail: String,
}

impl CheckView {
    fn new(target: Target, c: Option<&Check>, now: i64) -> Self {
        let v = c.and_then(|c| c.verdict.as_ref());
        Self {
            target,
            state: c.map_or("waiting", |c| c.state(now)),
            since: v.map(|v| v.since),
            rtt_ms: v.and_then(|v| v.rtt_ms),
            detail: v.map(|v| v.detail.clone()).unwrap_or_default(),
        }
    }
}

pub(crate) struct Ctx<'a> {
    pub snap: &'a Snapshot,
    pub inputs: &'a policy::Inputs,
    /// Network id to name.
    names: &'a BTreeMap<String, String>,
    /// The appliance's gateway snapshot (`/etc/zentrust/gateway-state.json`).
    appliance: Option<&'a Value>,
}

impl Ctx<'_> {
    fn appliance_device(&self) -> Option<Uuid> {
        self.appliance?["device"].as_str()?.parse().ok()
    }

    fn appliance_rows(&self, key: &str) -> Vec<&Value> {
        self.appliance
            .and_then(|d| d["config"][key].as_array())
            .map(|v| v.iter().collect())
            .unwrap_or_default()
    }

    pub fn device_name(&self, id: Uuid) -> String {
        self.snap
            .devices
            .get(&id)
            .map_or_else(|| id.to_string(), |d| d.name.clone())
    }

    fn network_name(&self, id: &str) -> String {
        self.names
            .get(id)
            .cloned()
            .unwrap_or_else(|| format!("{id} (deleted)"))
    }

    pub fn policy_device(&self, id: Uuid) -> Option<&Device> {
        self.inputs.devices.iter().find(|d| d.id == id)
    }
}

fn kind_of(prefix: &str, appliance: bool) -> &'static str {
    if prefix == "0.0.0.0/0" {
        "exit"
    } else if appliance {
        "appliance"
    } else {
        "subnet"
    }
}

fn build_list(cx: &Ctx) -> Vec<RouteView> {
    let snap = cx.snap;
    let ruled = |prefix: &str| -> Vec<RuleRef> {
        let Ok(net) = prefix.parse::<Ipv4Net>() else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        cx.inputs
            .rules
            .iter()
            .filter(|r| r.enabled && r.action == Action::Allow && names_route(r, net))
            // one rule may compile to several
            .filter(|r| seen.insert(r.id))
            .map(|r| RuleRef {
                id: r.id,
                name: r.name.clone(),
                network: r.network.clone(),
            })
            .collect()
    };
    let time = now();
    let appliance_id = cx.appliance_device();
    let mut out = Vec::new();
    for d in snap.devices.values() {
        let appliance = snap.appliance_routes.contains_key(&d.id) || appliance_id == Some(d.id);
        let rows = if appliance_id == Some(d.id) {
            cx.appliance_rows("routes")
        } else {
            Vec::new()
        };
        let prefixes: BTreeSet<&String> = d
            .advertised_routes
            .iter()
            .chain(&d.approved_routes)
            .collect();
        let online = cx.policy_device(d.id).is_some_and(|p| p.online);
        for p in prefixes {
            let setting = snap.routing.setting(d.id, p).cloned().unwrap_or_default();
            let row = rows
                .iter()
                .find(|r| r["prefix"].as_str() == Some(p.as_str()));
            let active_on_appliance = snap.appliance_routes.get(&d.id).map(|m| m.get(p));
            let network = if appliance {
                active_on_appliance
                    .flatten()
                    .cloned()
                    .or_else(|| row.and_then(|r| r["network"].as_str()).map(str::to_string))
            } else {
                setting.network.clone()
            }
            .filter(|n| !n.is_empty());
            let approved = d.approved_routes.contains(p);
            let advertised = d.advertised_routes.contains(p);
            let approval = if approved {
                "approved"
            } else if setting.rejected_at.is_some() {
                "rejected"
            } else {
                "pending"
            };
            let mode = if appliance {
                row.map(|r| r["mode"].as_str().unwrap_or("nat").to_string())
            } else {
                Some("nat".to_string())
            };
            let (live, reason) = live_state(cx, d, p, approved, advertised, online);
            let rules = ruled(p);
            out.push(RouteView {
                id: format!("{}:{p}", d.id),
                destination: p.clone(),
                kind: kind_of(p, appliance),
                gateway: d.id,
                gateway_name: d.name.clone(),
                gateway_online: online,
                scope: if network.is_some() {
                    "network"
                } else {
                    "global"
                },
                network_name: network.as_deref().map(|n| cx.network_name(n)),
                network,
                mode,
                priority: setting.priority.unwrap_or(DEFAULT_ROUTE_PRIORITY),
                priority_set: setting.priority.is_some(),
                approval,
                live,
                reason,
                managed_in: if appliance { "appliance" } else { "device" },
                advertised,
                ruled: !rules.is_empty(),
                rules,
                check: setting
                    .check
                    .map(|t| CheckView::new(t, snap.routing.checks.get(&(d.id, p.clone())), time)),
                overlaps: Vec::new(),
            });
        }
    }
    if let Some(gw) = appliance_id {
        for row in cx.appliance_rows("drafts") {
            let Some(p) = row["prefix"].as_str() else {
                continue;
            };
            let network = row["network"]
                .as_str()
                .filter(|n| !n.is_empty())
                .map(str::to_string);
            let rules = ruled(p);
            out.push(RouteView {
                id: format!("{gw}:{p}:draft"),
                destination: p.to_string(),
                kind: kind_of(p, true),
                gateway: gw,
                gateway_name: cx.device_name(gw),
                gateway_online: cx.policy_device(gw).is_some_and(|d| d.online),
                scope: if network.is_some() {
                    "network"
                } else {
                    "global"
                },
                network_name: network.as_deref().map(|n| cx.network_name(n)),
                network,
                mode: Some(row["mode"].as_str().unwrap_or("routed").to_string()),
                priority: snap.routing.priority(gw, p),
                priority_set: snap
                    .routing
                    .setting(gw, p)
                    .is_some_and(|s| s.priority.is_some()),
                approval: "draft",
                live: "draft",
                reason: Some("drafts never reach the forwarding table or clients".into()),
                managed_in: "appliance",
                advertised: false,
                ruled: !rules.is_empty(),
                rules,
                check: None,
                overlaps: Vec::new(),
            });
        }
    }
    out.sort_by(|a, b| (&a.destination, a.gateway).cmp(&(&b.destination, b.gateway)));
    let notes: Vec<Vec<String>> = out.iter().map(|r| overlaps(r, &out)).collect();
    for (r, n) in out.iter_mut().zip(notes) {
        r.overlaps = n;
    }
    out
}

/// What `r` shares with the approved routes of other gateways that some
/// device may see together with it. The internet exit is left out: it never
/// carries what a subnet route covers.
fn overlaps(r: &RouteView, all: &[RouteView]) -> Vec<String> {
    let net = |r: &RouteView| {
        r.destination
            .parse::<Ipv4Net>()
            .ok()
            .filter(|n| n.prefix_len() > 0)
    };
    let Some(mine) = net(r) else {
        return Vec::new();
    };
    let settled = r.approval == "approved";
    let mut out = Vec::new();
    for o in all {
        let together = r.network.is_none() || o.network.is_none() || r.network == o.network;
        let Some(theirs) = net(o).filter(|n| n.overlaps(&mine)) else {
            continue;
        };
        if o.approval != "approved" || o.gateway == r.gateway || !together {
            continue;
        }
        let (dst, gw) = (&o.destination, &o.gateway_name);
        let note = if theirs == mine {
            // an approved pair is one route with a standby
            if settled {
                continue;
            }
            format!("{gw} already carries this destination")
        } else if theirs.prefix_len() > mine.prefix_len() {
            format!("{dst} goes through {gw}, which has the more specific route")
        } else if settled {
            format!("Takes its part of {dst} from {gw}: the more specific route is used")
        } else {
            format!("Would take its part of {dst} from {gw}: the more specific route is used")
        };
        if !out.contains(&note) {
            out.push(note);
        }
    }
    out.truncate(4);
    out
}

fn live_state(
    cx: &Ctx,
    d: &db::DeviceRow,
    prefix: &str,
    approved: bool,
    advertised: bool,
    online: bool,
) -> (&'static str, Option<String>) {
    let snap = cx.snap;
    if d.state != "approved" {
        return (
            "gateway_unavailable",
            Some(format!("gateway is {}", d.state)),
        );
    }
    if !approved {
        return ("not_approved", None);
    }
    if !advertised {
        return (
            "withdrawn",
            Some("the gateway no longer advertises this route".into()),
        );
    }
    let scope = crate::fabric::scope_of(snap, d.id, prefix);
    let Some(scope) = scope else {
        return (
            "paused",
            Some(
                "the appliance does not forward this route now (port off or route removed)".into(),
            ),
        );
    };
    if let Some(q) = cx.inputs.quarantine.get(&d.id) {
        return (
            "gateway_unavailable",
            Some(format!("gateway is quarantined: {q}")),
        );
    }
    if !online {
        return ("offline", Some("gateway is not connected".into()));
    }
    let Ok(net) = prefix.parse::<Ipv4Net>() else {
        return ("withdrawn", Some("not a valid IPv4 prefix".into()));
    };
    // among gateways of the same destination and scope, the best one is
    // active and the others stand by
    let best = cx
        .inputs
        .devices
        .iter()
        .filter(|g| {
            g.active
                && !g.quarantined
                && g.routes.contains(&net)
                && crate::fabric::scope_of(snap, g.id, prefix) == Some(scope)
        })
        .map(|g| crate::fabric::gateway_rank(snap, g, prefix))
        .min();
    let first = best.is_some_and(|r| r.id == d.id);
    let fallback = |why: String| {
        Some(if first {
            format!("{why}. Still used, because no other gateway is ready")
        } else {
            why
        })
    };
    if let Some(why) = snap.routing.failing(d.id, prefix) {
        return ("unreachable", fallback(why));
    }
    if let Some(why) = snap.routing.held.get(&d.id) {
        return ("held", fallback(why.clone()));
    }
    match best {
        Some(_) if first => ("active", None),
        Some(r) => {
            let name = cx.device_name(r.id);
            (
                "standby",
                Some(if r.priority == snap.routing.priority(d.id, prefix) {
                    format!(
                        "{name} is preferred; both have priority {}, so set one lower to choose",
                        r.priority
                    )
                } else {
                    format!("{name} is preferred (priority {})", r.priority)
                }),
            )
        }
        None => ("withdrawn", None),
    }
}

/// A route as one network sees it.
#[derive(Serialize)]
struct NetworkRoute {
    #[serde(flatten)]
    route: RouteView,
    /// `own` (scoped to this network), `inherited` (global) or
    /// `overridden` (global, but an approved route of this network for the
    /// same destination takes precedence for its members).
    relation: &'static str,
    overridden_by: Vec<String>,
}

fn for_network(all: Vec<RouteView>, network: &str) -> Vec<NetworkRoute> {
    let own: Vec<(String, String)> = all
        .iter()
        .filter(|r| r.network.as_deref() == Some(network) && r.approval == "approved")
        .map(|r| (r.destination.clone(), r.id.clone()))
        .collect();
    all.into_iter()
        .filter_map(|route| {
            let (relation, overridden_by) = match route.network.as_deref() {
                Some(n) if n == network => ("own", Vec::new()),
                Some(_) => return None,
                None => {
                    let by: Vec<String> = own
                        .iter()
                        .filter(|(dst, _)| *dst == route.destination)
                        .map(|(_, id)| id.clone())
                        .collect();
                    (
                        if by.is_empty() {
                            "inherited"
                        } else {
                            "overridden"
                        },
                        by,
                    )
                }
            };
            Some(NetworkRoute {
                route,
                relation,
                overridden_by,
            })
        })
        .collect()
}

// ---- effective routes of one device ----------------------------------------------

fn rank_json(r: &OwnerRank) -> Value {
    json!({"eligible":r.ineligible == 0,"network_scoped":r.scope==0,"priority":r.priority,"online":!r.offline})
}

/// Why `gw` cannot serve `source` at all.
fn excluded(cx: &Ctx, gw: &Device, prefix: &str) -> String {
    if !gw.active {
        return "gateway is not approved".into();
    }
    if gw.quarantined {
        return match cx.inputs.quarantine.get(&gw.id) {
            Some(q) => format!("gateway is quarantined: {q}"),
            None => "gateway is quarantined".into(),
        };
    }
    match crate::fabric::scope_of(cx.snap, gw.id, prefix) {
        None => "the appliance does not forward this route now".into(),
        Some(n) => format!(
            "scoped to network {}; this device is not an approved member",
            cx.network_name(n)
        ),
    }
}

fn ineligible_why(cx: &Ctx, gw: Uuid, r: &OwnerRank, prefix: &str) -> String {
    if r.offline {
        "gateway is not connected".into()
    } else {
        let routing = &cx.snap.routing;
        routing
            .failing(gw, prefix)
            .or_else(|| routing.held.get(&gw).cloned())
            .unwrap_or_else(|| "gateway is not eligible".into())
    }
}

/// Why the winner was chosen.
fn chosen_why(cx: &Ctx, w: &OwnerRank, prefix: &str) -> String {
    let mut parts = vec![if w.ineligible > 0 {
        format!(
            "no eligible gateway, best fallback ({})",
            ineligible_why(cx, w.id, w, prefix)
        )
    } else {
        "eligible".to_string()
    }];
    parts.push(match crate::fabric::scope_of(cx.snap, w.id, prefix) {
        Some(n) if !n.is_empty() => format!("route of network {}", cx.network_name(n)),
        _ => "global route".into(),
    });
    let set = cx
        .snap
        .routing
        .setting(w.id, prefix)
        .is_some_and(|s| s.priority.is_some());
    parts.push(if set {
        format!("priority {}", w.priority)
    } else {
        format!("default priority {}", w.priority)
    });
    if w.ineligible == 0 {
        parts.push(
            if w.offline {
                "not connected"
            } else {
                "connected"
            }
            .into(),
        );
    }
    parts.join("; ")
}

/// Why `r` lost to `w`: the first field where it ranks worse.
fn lost_why(cx: &Ctx, r: &OwnerRank, w: &OwnerRank, prefix: &str) -> String {
    let winner = cx.device_name(w.id);
    if r.ineligible != w.ineligible {
        format!("not eligible: {}", ineligible_why(cx, r.id, r, prefix))
    } else if r.scope != w.scope {
        format!("global route; the network route on {winner} overrides it for this device")
    } else if r.priority != w.priority {
        format!(
            "priority {} loses to {} on {winner} (lower wins)",
            r.priority, w.priority
        )
    } else if r.offline != w.offline {
        "gateway is not connected".into()
    } else {
        format!("equal rank; {winner} has the lower id")
    }
}

/// Whether a rule names a destination network served by `route`.
fn names_route(rule: &Rule, route: Ipv4Net) -> bool {
    rule.dst.iter().any(|s| match s {
        Selector::Net(want) => {
            want.overlaps(&route) && !(route.prefix_len() == 0 && want.prefix_len() != 0)
        }
        _ => false,
    })
}

/// Grants `source` holds towards gateway `gw` for `route`.
fn route_grants(
    view: Option<&zt_policy::View>,
    gw: &Device,
    route: Ipv4Net,
) -> Vec<zt_policy::Grant> {
    view.and_then(|v| v.peers.get(&gw.id))
        .map(|acc| {
            acc.outbound
                .iter()
                .filter(|g| {
                    g.net != Ipv4Net::host(gw.ip)
                        && g.net.overlaps(&route)
                        && (route.prefix_len() == 0) == (g.net.prefix_len() == 0)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn explain(cx: &Ctx, device: Uuid) -> Option<Value> {
    let me = cx.policy_device(device)?;
    let snap = cx.snap;
    let devices = &cx.inputs.devices;
    let rank = |s: Uuid, g: &Device, p: Ipv4Net| crate::fabric::owner_rank(snap, s, g, p);
    let views = crate::fabric::views(snap, cx.inputs);
    let isolation: Vec<Rule> = cx
        .inputs
        .rules
        .iter()
        // isolation and deny rules take away from what each allow rule grants
        .filter(|r| r.enabled && r.action != Action::Allow)
        .cloned()
        .collect();
    let destinations: BTreeSet<Ipv4Net> = devices.iter().flat_map(|d| d.routes.clone()).collect();
    let mut routes = Vec::new();
    for route in destinations {
        let prefix = route.to_string();
        let ranked = zt_policy::rank_owners(devices, device, route, rank);
        let winner = ranked.first().and_then(|(g, r)| r.map(|r| (*g, r)));
        let candidates: Vec<Value> = ranked
            .iter()
            .map(|(g, r)| {
                let chosen = winner.is_some_and(|(w, _)| w.id == g.id);
                let reason = match (r, winner) {
                    (Some(r), _) if chosen => chosen_why(cx, r, &prefix),
                    (Some(r), Some((_, w))) => lost_why(cx, r, &w, &prefix),
                    _ => excluded(cx, g, &prefix),
                };
                json!({"gateway":g.id,"name":cx.device_name(g.id),"chosen":chosen,
                       "rank":r.as_ref().map(rank_json),"reason":reason})
            })
            .collect();
        let mut item = json!({"destination":prefix,"candidates":candidates});
        let Some((w, wr)) = winner else {
            item["status"] = json!("no_gateway");
            item["reason"] = json!("no gateway of this route is available to this device");
            routes.push(item);
            continue;
        };
        let scope = crate::fabric::scope_of(snap, w.id, &prefix).filter(|s| !s.is_empty());
        item["gateway"] = json!(w.id);
        item["gateway_name"] = json!(cx.device_name(w.id));
        item["scope"] = json!(if scope.is_some() { "network" } else { "global" });
        item["network"] = json!(scope);
        item["network_name"] = json!(scope.map(|s| cx.network_name(s)));
        item["why_gateway"] = json!(chosen_why(cx, &wr, &prefix));
        // a gateway of the route uses its own connection, also while it
        // stands by for the others
        if w.id == device || (route.prefix_len() > 0 && me.active && me.routes.contains(&route)) {
            item["status"] = json!("self");
            item["reason"] = json!(if w.id == device {
                "this device is the chosen gateway for the route"
            } else {
                "this device is a gateway of the route and uses its own connection"
            });
            routes.push(item);
            continue;
        }
        let grants = route_grants(views.get(&device), w, route);
        let mut rules: Vec<Value> = Vec::new();
        let mut seen = BTreeSet::new();
        for rule in cx
            .inputs
            .rules
            .iter()
            .filter(|r| r.enabled && r.action == Action::Allow && names_route(r, route))
        {
            if seen.contains(&rule.id) {
                continue;
            }
            let mut alone = vec![rule.clone()];
            alone.extend(isolation.iter().cloned());
            let v = zt_policy::compile_ranked(&alone, devices, rank);
            if !route_grants(v.get(&device), w, route).is_empty() {
                seen.insert(rule.id);
                rules.push(json!({"id":rule.id,"name":rule.name}));
            }
        }
        item["status"] = json!(if grants.is_empty() {
            "no_rule"
        } else {
            "granted"
        });
        item["reason"] = json!(if grants.is_empty() {
            format!("no rule grants this device access to {prefix}")
        } else {
            format!("granted through {}", cx.device_name(w.id))
        });
        item["grants"] = json!(grants);
        item["rules"] = json!(rules);
        routes.push(item);
    }
    let networks: Vec<Value> = snap
        .networks
        .get(&device)
        .map(|m| {
            m.iter()
                .map(|(id, name)| json!({"id":id,"name":name}))
                .collect()
        })
        .unwrap_or_default();
    Some(json!({
        "device": device,
        "name": cx.device_name(device),
        "quarantined": me.quarantined,
        "networks": networks,
        "routes": routes,
    }))
}

// ---- approvals ---------------------------------------------------------------------

/// Why a prefix cannot be approved, if it cannot (the rules of
/// `PUT /devices/{id}/routes`).
pub(crate) fn approvable(
    prefix: &str,
    overlay: Ipv4Net,
    pools: &[Ipv4Net],
) -> Result<Ipv4Net, String> {
    let n: Ipv4Net = prefix.parse()?;
    if n.to_string() != prefix {
        return Err(format!("use the network address {n}"));
    }
    if n.prefix_len() == 0 {
        return Ok(n);
    }
    if n.prefix_len() < 8 {
        return Err(format!(
            "{n} is too wide; routes are /8 or longer, or 0.0.0.0/0 for an exit gateway"
        ));
    }
    if n.overlaps(&overlay) || pools.iter().any(|p| p.overlaps(&n)) {
        return Err(format!(
            "{n} overlaps the overlay network or a network address pool"
        ));
    }
    Ok(n)
}

pub(crate) async fn pools<'e, E: sqlx::PgExecutor<'e>>(db: E) -> ApiResult<Vec<Ipv4Net>> {
    let pools: Vec<String> = sqlx::query_scalar("SELECT pool FROM mesh_networks WHERE pool<>''")
        .fetch_all(db)
        .await?;
    Ok(pools.iter().filter_map(|p| p.parse().ok()).collect())
}

fn approval_items(all: &[RouteView], cx: &Ctx, overlay: Ipv4Net, pools: &[Ipv4Net]) -> Vec<Value> {
    all.iter()
        .filter(|r| r.approval == "pending" && r.advertised)
        .map(|r| {
            let body = json!({"gateway":r.gateway,"prefix":r.destination});
            json!({
                "id": format!("route:{}", r.id),
                "type": "route",
                "title": format!("{} offers {}", r.gateway_name, r.destination),
                "destination": r.destination,
                "kind": r.kind,
                "gateway": r.gateway,
                "gateway_name": r.gateway_name,
                "gateway_state": cx.snap.devices.get(&r.gateway).map(|d| d.state.as_str()),
                "gateway_online": r.gateway_online,
                "scope": r.scope,
                "network": r.network,
                "network_name": r.network_name,
                "mode": r.mode,
                "managed_in": r.managed_in,
                "permission": "setup_keys",
                "two_person": false,
                "blocked": approvable(&r.destination, overlay, pools).err(),
                "overlaps": r.overlaps,
                "actions": {
                    "approve": {"method":"POST","path":"/api/route-approvals/approve","body":body},
                    "reject": {"method":"POST","path":"/api/route-approvals/reject","body":body},
                },
            })
        })
        .collect()
}

// ---- handlers -----------------------------------------------------------------------

const APPLIANCE_STATE: &str = "/etc/zentrust/gateway-state.json";

/// The appliance's bounded, non-sensitive gateway snapshot, if there is one.
pub(crate) async fn appliance_state() -> Option<Value> {
    let meta = tokio::fs::metadata(APPLIANCE_STATE).await.ok()?;
    if meta.len() > 131_072 {
        return None;
    }
    serde_json::from_slice(&tokio::fs::read(APPLIANCE_STATE).await.ok()?).ok()
}

pub(crate) struct Loaded {
    snap: Snapshot,
    inputs: policy::Inputs,
    names: BTreeMap<String, String>,
    appliance: Option<Value>,
}

impl Loaded {
    pub fn cx(&self) -> Ctx<'_> {
        Ctx {
            snap: &self.snap,
            inputs: &self.inputs,
            names: &self.names,
            appliance: self.appliance.as_ref(),
        }
    }
}

pub(crate) async fn load(app: &App) -> ApiResult<Loaded> {
    let mut snap = app.live_snapshot().await?;
    overlay(app, &mut snap);
    let settings = db::settings(&app.db).await?;
    let online: BTreeSet<Uuid> = app.hub.connected().await.into_iter().collect();
    let inputs = policy::build(&snap, settings.posture_interval_secs, &online, now());
    let names = sqlx::query_as::<_, (String, String)>("SELECT id, name FROM mesh_networks")
        .fetch_all(&app.db)
        .await?
        .into_iter()
        .collect();
    Ok(Loaded {
        snap,
        inputs,
        names,
        appliance: appliance_state().await,
    })
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let l = load(&app).await?;
    Ok(Json(
        json!({"routes":build_list(&l.cx()),"default_priority":DEFAULT_ROUTE_PRIORITY}),
    ))
}

async fn network_routes(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let l = load(&app).await?;
    let Some(name) = l.names.get(&id).cloned() else {
        return Err(ApiError::not_found());
    };
    let routes = for_network(build_list(&l.cx()), &id);
    Ok(Json(
        json!({"network":{"id":id,"name":name},"routes":routes}),
    ))
}

async fn effective_routes(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let l = load(&app).await?;
    explain(&l.cx(), id)
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

async fn approvals(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let l = load(&app).await?;
    let pools = pools(&app.db).await?;
    let mut items = approval_items(&build_list(&l.cx()), &l.cx(), app.cfg.overlay_net, &pools);
    if crate::changes::required(&app).await? {
        for item in &mut items {
            item["two_person"] = json!(true);
        }
    }
    Ok(Json(json!({"items":items})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRef {
    gateway: Uuid,
    prefix: String,
}

async fn approve(
    State(app): State<Arc<App>>,
    s: Session,
    Json(r): Json<RouteRef>,
) -> ApiResult<axum::response::Response> {
    // the same permission as PUT /devices/{id}/routes
    s.require(Perm::SetupKeys)?;
    crate::route_review::RouteEdit::Approve {
        gateway: r.gateway,
        prefix: r.prefix,
    }
    .submit(&app, &s)
    .await
}

pub(crate) async fn approve_in(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &audit::Actor,
    gateway: Uuid,
    prefix: &str,
    check_only: bool,
) -> ApiResult<()> {
    let r = RouteRef {
        gateway,
        prefix: prefix.to_owned(),
    };
    sqlx::query("LOCK TABLE mesh_networks IN SHARE MODE")
        .execute(&mut **tx)
        .await?;
    let pools = pools(&mut **tx).await?;
    let (advertised, mut approved): (Vec<String>, Vec<String>) = sqlx::query_as(
        "SELECT advertised_routes, approved_routes FROM devices WHERE id = $1 FOR UPDATE",
    )
    .bind(r.gateway)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if !advertised.contains(&r.prefix) {
        return Err(ApiError::conflict(
            "The gateway no longer offers this route. Refresh the list.",
        ));
    }
    approvable(&r.prefix, app.cfg.overlay_net, &pools).map_err(ApiError::bad)?;
    approved.push(r.prefix.clone());
    approved.sort();
    approved.dedup();
    if approved.len() > 64 {
        return Err(ApiError::bad("at most 64 routes"));
    }
    if check_only {
        return Ok(());
    }
    sqlx::query("UPDATE devices SET approved_routes = $2 WHERE id = $1")
        .bind(r.gateway)
        .bind(&approved)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE route_settings SET rejected_at = NULL, updated_at = $3 WHERE gateway_id = $1 AND prefix = $2",
    )
    .bind(r.gateway)
    .bind(&r.prefix)
    .bind(now())
    .execute(&mut **tx)
    .await?;
    audit::append(
        tx,
        actor,
        "route.approve",
        &r.gateway.to_string(),
        json!({"prefix":r.prefix,"routes":approved}),
    )
    .await?;
    Ok(())
}

async fn reject(
    State(app): State<Arc<App>>,
    s: Session,
    Json(r): Json<RouteRef>,
) -> ApiResult<StatusCode> {
    s.require(Perm::SetupKeys)?;
    let mut tx = app.db.begin().await?;
    let (advertised, approved): (Vec<String>, Vec<String>) = sqlx::query_as(
        "SELECT advertised_routes, approved_routes FROM devices WHERE id = $1 FOR UPDATE",
    )
    .bind(r.gateway)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if approved.contains(&r.prefix) {
        return Err(ApiError::conflict(
            "The route is approved. Withdraw the approval in the gateway's routes instead.",
        ));
    }
    if !advertised.contains(&r.prefix) {
        return Err(ApiError::conflict(
            "The gateway no longer offers this route. Refresh the list.",
        ));
    }
    let t = now();
    sqlx::query(
        "INSERT INTO route_settings (gateway_id, prefix, rejected_at, updated_at) VALUES ($1, $2, $3, $3)
         ON CONFLICT (gateway_id, prefix) DO UPDATE SET rejected_at = $3, updated_at = $3",
    )
    .bind(r.gateway)
    .bind(&r.prefix)
    .bind(t)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &s.actor(),
        "route.reject",
        &r.gateway.to_string(),
        json!({"prefix":r.prefix}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsReq {
    pub(crate) gateway: Uuid,
    prefix: String,
    /// 0 to 1000, lower preferred; null for the default; absent to keep
    /// the stored value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    priority: Option<Option<i32>>,
    /// Limit a device's route to one network; null for global; absent to
    /// keep the stored value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    network: Option<Option<String>>,
    /// What the gateway checks behind the route; null for nothing; absent
    /// to keep the stored value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    check: Option<Option<CheckReq>>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckReq {
    address: std::net::Ipv4Addr,
    /// A TCP port to connect to; without one the address is pinged.
    #[serde(default)]
    port: Option<u16>,
}

/// Why a target cannot be checked behind `route`, if it cannot.
fn checkable(c: CheckReq, route: Ipv4Net) -> ApiResult<()> {
    if c.port == Some(0) {
        return Err(ApiError::bad("ports are 1 to 65535"));
    }
    // for the internet exit this means a public address
    if !route.covers(c.address) {
        return Err(ApiError::bad(if route.prefix_len() == 0 {
            "choose a public address on the internet for the check".to_string()
        } else {
            format!("the checked address has to be inside {route}")
        }));
    }
    let host = u32::from(c.address) - u32::from(route.addr());
    let last = u32::MAX.checked_shr(route.prefix_len().into()).unwrap_or(0);
    if route.prefix_len() < 31 && (host == 0 || host == last) {
        return Err(ApiError::bad(format!(
            "{} is not the address of a device in {route}",
            c.address
        )));
    }
    Ok(())
}

/// Tells a field given as null (`Some(None)`) from one left out (`None`,
/// with `#[serde(default)]`).
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

async fn save_settings(
    State(app): State<Arc<App>>,
    s: Session,
    Json(r): Json<SettingsReq>,
) -> ApiResult<axum::response::Response> {
    // choosing which gateway carries a network sits with approving routes
    s.require(Perm::SetupKeys)?;
    crate::route_review::RouteEdit::Settings(r)
        .submit(&app, &s)
        .await
}

pub(crate) async fn settings_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &audit::Actor,
    r: &SettingsReq,
    check_only: bool,
) -> ApiResult<()> {
    let net: Ipv4Net = r.prefix.parse().map_err(ApiError::bad)?;
    if net.to_string() != r.prefix {
        return Err(ApiError::bad(format!("use the network address {net}")));
    }
    if r.priority
        .flatten()
        .is_some_and(|p| !(0..=1000).contains(&p))
    {
        return Err(ApiError::bad("priority is 0 to 1000; lower is preferred"));
    }
    if r.priority.is_none() && r.network.is_none() && r.check.is_none() {
        return Err(ApiError::bad("give priority, network or check"));
    }
    if let Some(Some(c)) = r.check {
        checkable(c, net)?;
    }
    sqlx::query("SELECT id FROM devices WHERE id=$1 FOR UPDATE")
        .bind(r.gateway)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if let Some(Some(n)) = &r.network {
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mesh_networks WHERE id = $1)")
                .bind(n)
                .fetch_one(&mut **tx)
                .await?;
        if !known {
            return Err(ApiError::bad("unknown network"));
        }
        let appliance: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM settings WHERE key = 'appliance_routes' AND value ? $1)",
        )
        .bind(r.gateway.to_string())
        .fetch_one(&mut **tx)
        .await?;
        if appliance {
            return Err(ApiError::conflict(
                "Appliance routes take their network in the appliance routing table.",
            ));
        }
    }
    if check_only {
        return Ok(());
    }
    // a field left out keeps what is stored; a new row starts from the
    // defaults (null) for it
    sqlx::query(
        "INSERT INTO route_settings (gateway_id, prefix, priority, network_id, updated_at, check_target, check_port)
         VALUES ($1, $2, $3, $4, $5, $8, $9)
         ON CONFLICT (gateway_id, prefix) DO UPDATE SET
           priority = CASE WHEN $6 THEN $3 ELSE route_settings.priority END,
           network_id = CASE WHEN $7 THEN $4 ELSE route_settings.network_id END,
           check_target = CASE WHEN $10 THEN $8 ELSE route_settings.check_target END,
           check_port = CASE WHEN $10 THEN $9 ELSE route_settings.check_port END,
           updated_at = $5",
    )
    .bind(r.gateway)
    .bind(&r.prefix)
    .bind(r.priority.flatten())
    .bind(r.network.clone().flatten())
    .bind(now())
    .bind(r.priority.is_some())
    .bind(r.network.is_some())
    .bind(r.check.flatten().map(|c| c.address.to_string()))
    .bind(r.check.flatten().and_then(|c| c.port).map(i32::from))
    .bind(r.check.is_some())
    .execute(&mut **tx)
    .await?;
    let mut detail = json!({"prefix": r.prefix});
    if let Some(p) = r.priority {
        detail["priority"] = json!(p);
    }
    if let Some(n) = &r.network {
        detail["network"] = json!(n);
    }
    if let Some(c) = r.check {
        detail["check"] = json!(c.map(|c| {
            Target {
                address: c.address,
                port: c.port,
            }
            .to_string()
        }));
    }
    audit::append(tx, actor, "route.settings", &r.gateway.to_string(), detail).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DeviceRow;

    const NET: &str = "0123456789abcdef";

    fn row(n: u128, name: &str, routes: &[&str]) -> DeviceRow {
        let routes: Vec<String> = routes.iter().map(|s| s.to_string()).collect();
        DeviceRow {
            id: Uuid::from_u128(n),
            name: name.into(),
            user_id: None,
            os: "linux".into(),
            wg_key: vec![n as u8; 32],
            disco_key: vec![n as u8; 32],
            identity_key: vec![n as u8; 32],
            overlay_ip: 0x6440_0000 + n as i64,
            tags: vec![],
            state: "approved".into(),
            setup_key_id: None,
            created_at: n as i64,
            approved_at: Some(0),
            last_seen: None,
            quarantined: false,
            quarantine_reason: String::new(),
            posture: Value::Null,
            posture_at: None,
            client_version: "0.0.50".into(),
            advertised_routes: routes.clone(),
            approved_routes: routes,
            platform: String::new(),
            lock_sig: None,
            access_until: None,
            access_unlimited: false,
            temporary: false,
        }
    }

    const CLIENT: u128 = 1;
    const MEMBER: u128 = 2;
    const GW_A: u128 = 10;
    const GW_B: u128 = 11;
    const GW_NET: u128 = 12;

    /// A client, a network member, two global gateways for 10.1.0.0/16 and
    /// a third gateway whose 10.1.0.0/16 is scoped to the network.
    fn lab() -> Snapshot {
        let mut snap = Snapshot::default();
        for d in [
            row(CLIENT, "client", &[]),
            row(MEMBER, "member", &[]),
            row(GW_A, "gw-a", &["10.1.0.0/16"]),
            row(GW_B, "gw-b", &["10.1.0.0/16"]),
            row(GW_NET, "gw-net", &["10.1.0.0/16"]),
        ] {
            snap.devices.insert(d.id, d);
        }
        snap.networks
            .insert(Uuid::from_u128(MEMBER), [(NET.into(), "Lab".into())].into());
        snap.routing.settings.insert(
            (Uuid::from_u128(GW_NET), "10.1.0.0/16".into()),
            RouteSetting {
                network: Some(NET.into()),
                ..Default::default()
            },
        );
        snap.rules.push(db::RuleRow {
            id: Uuid::from_u128(99),
            name: "lan".into(),
            enabled: true,
            position: 0,
            src: vec!["*".into()],
            dst: vec!["net:10.1.2.0/24".into()],
            ports: vec!["tcp:443".into()],
            action: "allow".into(),
            schedule: None,
            valid_from: None,
            valid_until: None,
            require_posture: vec![],
            remediation: false,
            requestable: false,
            max_request_minutes: 60,
            mfa_max_age_minutes: None,
            network_id: None,
            log: false,
            min_health: None,
            src_when: None,
            dst_when: None,
        });
        snap
    }

    fn online(ids: &[u128]) -> BTreeSet<Uuid> {
        ids.iter().map(|n| Uuid::from_u128(*n)).collect()
    }

    fn set_priority(snap: &mut Snapshot, gw: u128, p: i32) {
        snap.routing
            .settings
            .entry((Uuid::from_u128(gw), "10.1.0.0/16".into()))
            .or_default()
            .priority = Some(p);
    }

    /// The gateways `of` reaches 10.1.2.0/24 through, as the maps say.
    fn gateway_of(snap: &Snapshot, on: &[u128], of: u128) -> Vec<Uuid> {
        let inputs = policy::build(snap, 300, &online(on), 1000);
        let net: Ipv4Net = "10.1.2.0/24".parse().unwrap();
        crate::fabric::views(snap, &inputs)[&Uuid::from_u128(of)]
            .peers
            .iter()
            .filter(|(_, a)| a.outbound.iter().any(|g| g.net == net))
            .map(|(id, _)| *id)
            .collect()
    }

    const ALL: &[u128] = &[CLIENT, MEMBER, GW_A, GW_B, GW_NET];

    #[test]
    fn selection_without_priority_is_unchanged() {
        let snap = lab();
        // connected wins, then the lowest id, as before
        assert_eq!(gateway_of(&snap, ALL, CLIENT), [Uuid::from_u128(GW_A)]);
        assert_eq!(
            gateway_of(&snap, &[CLIENT, GW_B], CLIENT),
            [Uuid::from_u128(GW_B)]
        );
        assert_eq!(
            gateway_of(&snap, &[CLIENT], CLIENT),
            [Uuid::from_u128(GW_A)]
        );
    }

    #[test]
    fn priority_chooses_the_gateway() {
        let mut snap = lab();
        set_priority(&mut snap, GW_B, 10);
        assert_eq!(gateway_of(&snap, ALL, CLIENT), [Uuid::from_u128(GW_B)]);
        set_priority(&mut snap, GW_A, 5);
        assert_eq!(gateway_of(&snap, ALL, CLIENT), [Uuid::from_u128(GW_A)]);
        // an eligible gateway beats a preferred one that is not connected
        assert_eq!(
            gateway_of(&snap, &[CLIENT, MEMBER, GW_B, GW_NET], CLIENT),
            [Uuid::from_u128(GW_B)]
        );
    }

    #[test]
    fn network_route_overrides_the_global_one_for_members() {
        let mut snap = lab();
        // even at a worse priority, the network's own route wins for members
        set_priority(&mut snap, GW_NET, 900);
        assert_eq!(gateway_of(&snap, ALL, MEMBER), [Uuid::from_u128(GW_NET)]);
        assert_eq!(gateway_of(&snap, ALL, CLIENT), [Uuid::from_u128(GW_A)]);
        // the network's gateway is down: members fall back to the global route
        assert_eq!(
            gateway_of(&snap, &[CLIENT, MEMBER, GW_A, GW_B], MEMBER),
            [Uuid::from_u128(GW_A)]
        );
        // the scoped gateway never serves outsiders, even as the only one
        snap.devices
            .get_mut(&Uuid::from_u128(GW_A))
            .unwrap()
            .approved_routes
            .clear();
        snap.devices
            .get_mut(&Uuid::from_u128(GW_B))
            .unwrap()
            .approved_routes
            .clear();
        assert!(gateway_of(&snap, ALL, CLIENT).is_empty());
        assert_eq!(gateway_of(&snap, ALL, MEMBER), [Uuid::from_u128(GW_NET)]);
    }

    #[test]
    fn global_route_is_used_when_the_scoped_owner_is_invisible() {
        // before per-source selection one owner was picked for everyone; a
        // scoped appliance route with the lowest id hid the global route
        let mut snap = lab();
        snap.routing.settings.clear();
        snap.appliance_routes.insert(
            Uuid::from_u128(GW_A),
            [("10.1.0.0/16".to_string(), NET.to_string())].into(),
        );
        assert_eq!(gateway_of(&snap, ALL, MEMBER), [Uuid::from_u128(GW_A)]);
        assert_eq!(gateway_of(&snap, ALL, CLIENT), [Uuid::from_u128(GW_B)]);
    }

    fn obs(connected: bool, heard_at: Option<i64>) -> Observation {
        Observation {
            connected,
            heard_at,
        }
    }

    #[test]
    fn failover_and_return_after_hold_down() {
        let timing = HealthTiming {
            heartbeat_max: 60,
            hold_down: 30,
        };
        let mut t = Tracker::new(timing);
        let a = Uuid::from_u128(GW_A);
        let b = Uuid::from_u128(GW_B);
        let mut snap = lab();
        set_priority(&mut snap, GW_B, 10);
        let mut step = |now: i64, a_obs: Observation| {
            let gws: BTreeMap<Uuid, Observation> = [(a, obs(true, Some(now))), (b, a_obs)].into();
            let (held, wake) = t.update(now, &gws);
            snap.routing.held = held;
            let on: Vec<u128> = [CLIENT, MEMBER, GW_A, GW_NET]
                .into_iter()
                .chain(a_obs.connected.then_some(GW_B))
                .collect();
            (gateway_of(&snap, &on, CLIENT), wake)
        };
        // the preferred gateway B serves
        assert_eq!(step(1000, obs(true, Some(1000))).0, [b]);
        // B's channel goes quiet: still connected, but no heartbeat
        assert_eq!(step(1050, obs(true, Some(1000))).0, [b]);
        let (gw, _) = step(1061, obs(true, Some(1000)));
        assert_eq!(gw, [a], "fails over once the heartbeat is stale");
        // B disconnects and reconnects
        assert_eq!(step(1070, obs(false, None)).0, [a]);
        let (gw, wake) = step(1080, obs(true, Some(1080)));
        assert_eq!(gw, [a], "held down after recovering");
        assert_eq!(wake, Some(1110), "wakes when the hold-down ends");
        assert_eq!(step(1109, obs(true, Some(1100))).0, [a]);
        assert_eq!(step(1110, obs(true, Some(1105))).0, [b], "moves back");
        // a flap restarts the hold-down
        assert_eq!(step(1200, obs(false, None)).0, [a]);
        assert_eq!(step(1201, obs(true, Some(1201))).0, [a]);
        assert_eq!(step(1205, obs(false, None)).0, [a]);
        assert_eq!(step(1210, obs(true, Some(1210))).0, [a]);
        assert_eq!(step(1239, obs(true, Some(1239))).0, [a]);
        assert_eq!(step(1240, obs(true, Some(1240))).0, [b]);
    }

    #[test]
    fn first_sight_is_not_held_and_lone_gateways_keep_serving() {
        let mut t = Tracker::new(HealthTiming::default());
        let a = Uuid::from_u128(GW_A);
        // seen disconnected first (a controller restart): no hold-down later
        assert!(t.update(0, &[(a, obs(false, None))].into()).0.is_empty());
        assert!(t.update(5, &[(a, obs(true, Some(5)))].into()).0.is_empty());
        // a held gateway that is the only one still serves (fallback)
        let mut snap = lab();
        for id in [GW_B, GW_NET] {
            snap.devices
                .get_mut(&Uuid::from_u128(id))
                .unwrap()
                .approved_routes
                .clear();
        }
        snap.routing.held.insert(a, "recovering".into());
        assert_eq!(gateway_of(&snap, ALL, CLIENT), [a]);
        // a connected gateway in hold-down beats a preferred one that is
        // not connected at all
        let mut snap = lab();
        set_priority(&mut snap, GW_B, 10);
        snap.routing.held.insert(a, "recovering".into());
        assert_eq!(gateway_of(&snap, &[CLIENT, GW_A], CLIENT), [a]);
    }

    fn cx_parts(snap: &Snapshot, on: &[u128]) -> (policy::Inputs, BTreeMap<String, String>) {
        (
            policy::build(snap, 300, &online(on), 1000),
            [(NET.to_string(), "Lab".to_string())].into(),
        )
    }

    #[test]
    fn listing_and_network_view() {
        let mut snap = lab();
        set_priority(&mut snap, GW_B, 10);
        snap.devices
            .get_mut(&Uuid::from_u128(GW_A))
            .unwrap()
            .advertised_routes
            .push("192.0.2.0/24".into());
        // the appliance gateway with its port switched off
        snap.appliance_routes
            .insert(Uuid::from_u128(GW_NET), BTreeMap::new());
        let (inputs, names) = cx_parts(&snap, ALL);
        let appliance = json!({"device": Uuid::from_u128(GW_NET), "config": {
            "routes": [{"prefix":"10.1.0.0/16","mode":"routed","interface":"eth1","via":""}],
            "drafts": [{"prefix":"10.9.0.0/24","interface":"eth1","via":"","network":NET}]}});
        let cx = Ctx {
            snap: &snap,
            inputs: &inputs,
            names: &names,
            appliance: Some(&appliance),
        };
        let all = build_list(&cx);
        let find = |gw: u128, dst: &str| {
            all.iter()
                .find(|r| r.gateway == Uuid::from_u128(gw) && r.destination == dst)
                .unwrap()
        };
        let b = find(GW_B, "10.1.0.0/16");
        assert_eq!((b.live, b.priority, b.priority_set), ("active", 10, true));
        assert_eq!(
            (b.kind, b.managed_in, b.mode.as_deref()),
            ("subnet", "device", Some("nat"))
        );
        assert_eq!(find(GW_A, "10.1.0.0/16").live, "standby");
        assert!(b.ruled, "a rule names part of the route");
        let pending = find(GW_A, "192.0.2.0/24");
        assert!(!pending.ruled);
        assert_eq!(
            (pending.approval, pending.live),
            ("pending", "not_approved")
        );
        let n = find(GW_NET, "10.1.0.0/16");
        assert_eq!(
            (n.kind, n.managed_in, n.mode.as_deref()),
            ("appliance", "appliance", Some("routed"))
        );
        // an appliance route missing from appliance_routes is paused
        assert_eq!(n.live, "paused");
        let draft = all.iter().find(|r| r.approval == "draft").unwrap();
        assert_eq!(
            (draft.destination.as_str(), draft.scope),
            ("10.9.0.0/24", "network")
        );

        let view = for_network(all.clone(), NET);
        let rel = |gw: u128| {
            view.iter()
                .find(|r| {
                    r.route.gateway == Uuid::from_u128(gw) && r.route.destination == "10.1.0.0/16"
                })
                .map(|r| r.relation)
        };
        // the appliance route has no active scope; only the draft is own
        assert_eq!(rel(GW_A), Some("inherited"));
        // scope a device route to the network: it overrides the global ones
        snap.appliance_routes.clear();
        let (inputs, names) = cx_parts(&snap, ALL);
        let cx = Ctx {
            snap: &snap,
            inputs: &inputs,
            names: &names,
            appliance: None,
        };
        let view = for_network(build_list(&cx), NET);
        let rel = |gw: u128| {
            view.iter()
                .find(|r| {
                    r.route.gateway == Uuid::from_u128(gw) && r.route.destination == "10.1.0.0/16"
                })
                .map(|r| (r.relation, r.overridden_by.len()))
        };
        assert_eq!(rel(GW_NET), Some(("own", 0)));
        assert_eq!(rel(GW_A), Some(("overridden", 1)));
        assert_eq!(rel(GW_B), Some(("overridden", 1)));
        // other networks' routes are not listed
        assert!(
            for_network(build_list(&cx), "fedcba9876543210")
                .iter()
                .all(|r| r.relation == "inherited" || r.route.approval != "approved")
        );
    }

    #[test]
    fn effective_routes_explain_winners_and_losers() {
        let mut snap = lab();
        set_priority(&mut snap, GW_A, 200);
        let (inputs, names) = cx_parts(&snap, ALL);
        let cx = Ctx {
            snap: &snap,
            inputs: &inputs,
            names: &names,
            appliance: None,
        };
        let e = explain(&cx, Uuid::from_u128(CLIENT)).unwrap();
        let r = &e["routes"][0];
        assert_eq!(r["destination"], "10.1.0.0/16");
        assert_eq!(r["status"], "granted");
        assert_eq!(r["gateway"], json!(Uuid::from_u128(GW_B)));
        assert_eq!(r["scope"], "global");
        assert_eq!(r["rules"][0]["name"], "lan");
        assert_eq!(r["grants"][0]["net"], "10.1.2.0/24");
        let cand = |gw: u128| {
            r["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["gateway"] == json!(Uuid::from_u128(gw)))
                .unwrap()
                .clone()
        };
        assert_eq!(cand(GW_B)["chosen"], true);
        assert!(
            cand(GW_B)["reason"]
                .as_str()
                .unwrap()
                .contains("default priority 100")
        );
        assert_eq!(
            cand(GW_A)["reason"],
            "priority 200 loses to 100 on gw-b (lower wins)"
        );
        assert_eq!(
            cand(GW_NET)["reason"],
            "scoped to network Lab; this device is not an approved member"
        );
        assert_eq!(cand(GW_NET)["rank"], Value::Null);
        // the member: the network route wins, the global ones lose on scope
        let e = explain(&cx, Uuid::from_u128(MEMBER)).unwrap();
        let r = &e["routes"][0];
        assert_eq!(r["gateway"], json!(Uuid::from_u128(GW_NET)));
        assert_eq!(
            (r["scope"].as_str(), r["network_name"].as_str()),
            (Some("network"), Some("Lab"))
        );
        let lost = r["candidates"][1]["reason"].as_str().unwrap();
        assert!(
            lost.contains("network route on gw-net overrides it"),
            "{lost}"
        );
        // no rule: the route is listed with why
        snap.rules.clear();
        let (inputs, names) = cx_parts(&snap, ALL);
        let cx = Ctx {
            snap: &snap,
            inputs: &inputs,
            names: &names,
            appliance: None,
        };
        let e = explain(&cx, Uuid::from_u128(CLIENT)).unwrap();
        assert_eq!(e["routes"][0]["status"], "no_rule");
        assert_eq!(
            e["routes"][0]["reason"],
            "no rule grants this device access to 10.1.0.0/16"
        );
        // a gateway explains itself
        let e = explain(&cx, Uuid::from_u128(GW_B)).unwrap();
        assert_eq!(e["routes"][0]["status"], "self");
        assert!(explain(&cx, Uuid::from_u128(777)).is_none());
    }

    #[test]
    fn approvals_list_pending_routes_with_their_actions() {
        let mut snap = lab();
        let gw = snap.devices.get_mut(&Uuid::from_u128(GW_A)).unwrap();
        gw.advertised_routes.extend([
            "192.0.2.0/24".to_string(),
            "100.64.1.0/24".to_string(),
            "198.51.100.0/24".to_string(),
        ]);
        snap.routing.settings.insert(
            (Uuid::from_u128(GW_A), "198.51.100.0/24".into()),
            RouteSetting {
                rejected_at: Some(5),
                ..Default::default()
            },
        );
        let (inputs, names) = cx_parts(&snap, ALL);
        let cx = Ctx {
            snap: &snap,
            inputs: &inputs,
            names: &names,
            appliance: None,
        };
        let items = approval_items(&build_list(&cx), &cx, "100.64.0.0/10".parse().unwrap(), &[]);
        let dst: Vec<&str> = items
            .iter()
            .map(|i| i["destination"].as_str().unwrap())
            .collect();
        assert_eq!(
            dst,
            ["100.64.1.0/24", "192.0.2.0/24"],
            "rejected and approved are left out"
        );
        assert!(items[0]["blocked"].as_str().unwrap().contains("overlaps"));
        assert_eq!(items[1]["blocked"], Value::Null);
        assert_eq!(
            items[1]["actions"]["approve"]["path"],
            "/api/route-approvals/approve"
        );
        assert_eq!(
            items[1]["actions"]["reject"]["body"]["prefix"],
            "192.0.2.0/24"
        );
        assert_eq!(items[1]["type"], "route");
        assert!(approvable("10.0.0.0/4", "100.64.0.0/10".parse().unwrap(), &[]).is_err());
        assert!(approvable("0.0.0.0/0", "100.64.0.0/10".parse().unwrap(), &[]).is_ok());
    }
}

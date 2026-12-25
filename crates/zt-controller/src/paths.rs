//! Peer-to-peer path read models: the state of every allowed pair, the share
//! of pairs that run direct (overall and per network), and one device's
//! paths with the reasons its peers are on the relay.
//!
//! Which pairs exist comes from the shared compiled snapshot
//! ([`crate::security::Cache`]); what the paths look like comes from what
//! connected devices last reported, merged per request.
use crate::{
    App,
    admin_api::{Perm, Session},
    error::{ApiError, ApiResult},
    security::Compiled,
    util::now,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;
use zt_wire::control::{LinkSample, NatType, NetReport, PathPolicy, RelayReason};

/// A report older than this no longer describes the path.
pub(crate) const REPORT_FRESH_SECS: i64 = 30;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/paths", get(mesh))
        .route("/paths/devices/{id}", get(device))
        .route(
            "/networks/{id}/path-policy",
            get(read_policy).put(set_policy),
        )
}

/// One network's path policy, read the way [`policies`] reads it.
async fn read_policy(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let row: Option<(Option<Value>,)> = sqlx::query_as(
        "SELECT s.value FROM mesh_networks n LEFT JOIN settings s ON s.key='network_path:'||n.id WHERE n.id=$1",
    )
    .bind(&id)
    .fetch_optional(&app.db)
    .await?;
    let (stored,) = row.ok_or_else(ApiError::not_found)?;
    let policy = stored.map_or(PathPolicy::Automatic, |v| {
        v["policy"].as_str().map_or(PathPolicy::RelayOnly, |s| {
            PathPolicy::parse(s).unwrap_or(PathPolicy::RelayOnly)
        })
    });
    Ok(Json(json!({ "network": id, "policy": policy })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    policy: String,
}

/// Sets a network's path policy. Like the network's DNS rules it needs both
/// the groups and the rules permission: relay only is a security control.
async fn set_policy(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(input): Json<PolicyInput>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    s.require(Perm::Groups)?;
    let policy = PathPolicy::parse(&input.policy)
        .ok_or_else(|| ApiError::bad("Use automatic, direct_preferred or relay_only."))?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT id FROM mesh_networks WHERE id=$1 FOR UPDATE")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let key = format!("network_path:{id}");
    let before: Option<Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key=$1")
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await?;
    let before = before
        .as_ref()
        .and_then(|v| v["policy"].as_str())
        .unwrap_or(PathPolicy::Automatic.as_str())
        .to_string();
    if policy.is_automatic() {
        sqlx::query("DELETE FROM settings WHERE key=$1")
            .bind(&key)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value")
            .bind(&key)
            .bind(json!({"policy": policy}))
            .execute(&mut *tx)
            .await?;
    }
    crate::audit::append(
        &mut tx,
        &s.actor(),
        "network.path_policy",
        &id,
        json!({"policy": policy, "before": before}),
    )
    .await?;
    tx.commit().await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

/// What a connected device last reported (see `Hub::link_reports`).
pub(crate) struct Reported {
    pub at: i64,
    pub samples: BTreeMap<Uuid, LinkSample>,
    pub net: Option<NetReport>,
}

/// Every network, id to name.
pub(crate) async fn network_names(db: &sqlx::PgPool) -> sqlx::Result<BTreeMap<String, String>> {
    Ok(
        sqlx::query_as::<_, (String, String)>("SELECT id,name FROM mesh_networks")
            .fetch_all(db)
            .await?
            .into_iter()
            .collect(),
    )
}

/// The path policy of each network that has one other than automatic. It
/// is kept in `settings` under `network_path:<id>`, beside the network's
/// DNS rules, so no schema change is needed; a row whose network is gone is
/// ignored.
pub(crate) async fn policies(db: &sqlx::PgPool) -> sqlx::Result<BTreeMap<String, PathPolicy>> {
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT n.id,s.value FROM mesh_networks n JOIN settings s ON s.key='network_path:'||n.id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, v)| {
            // stored values were checked on write; anything else is read
            // the way a client reads it, as relay only
            let p = v["policy"].as_str().map_or(PathPolicy::RelayOnly, |s| {
                PathPolicy::parse(s).unwrap_or(PathPolicy::RelayOnly)
            });
            (!p.is_automatic()).then_some((id, p))
        })
        .collect())
}

/// The networks both devices are approved members of.
pub(crate) fn shared_networks(
    memberships: &BTreeMap<Uuid, BTreeMap<String, String>>,
    a: Uuid,
    b: Uuid,
) -> Vec<String> {
    match (memberships.get(&a), memberships.get(&b)) {
        (Some(x), Some(y)) => x.keys().filter(|n| y.contains_key(*n)).cloned().collect(),
        _ => Vec::new(),
    }
}

/// The path policy for a pair: the most restrictive policy of the networks
/// both are members of (relay only, then automatic, then direct
/// preferred), automatic when they share none.
pub(crate) fn pair_policy(
    policies: &BTreeMap<String, PathPolicy>,
    memberships: &BTreeMap<Uuid, BTreeMap<String, String>>,
    a: Uuid,
    b: Uuid,
) -> PathPolicy {
    PathPolicy::strictest(
        shared_networks(memberships, a, b)
            .iter()
            .map(|n| policies.get(n).copied().unwrap_or_default()),
    )
}

/// The controller's reading of a device's relay reason: it knows whether
/// the peer is connected and what NAT the peer reported, which the device
/// cannot see. Reasons only the controller gives are not accepted from a
/// device.
pub(crate) fn refine(
    reason: Option<RelayReason>,
    peer_online: bool,
    own_nat: NatType,
    peer_nat: NatType,
) -> Option<RelayReason> {
    use RelayReason::*;
    match reason? {
        PeerOffline | SymmetricNatBoth => Some(Unknown),
        NoCandidates | Probing | NoResponse | SymmetricNatSuspected | DirectLost
            if !peer_online =>
        {
            Some(PeerOffline)
        }
        NoResponse | SymmetricNatSuspected
            if own_nat == NatType::EndpointDependent && peer_nat == NatType::EndpointDependent =>
        {
            Some(SymmetricNatBoth)
        }
        r => Some(r),
    }
}

/// One side of a pair, as its device reports it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Side {
    pub direct: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_reason: Option<RelayReason>,
    /// The policy the device enforces; absent from clients that enforce none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<PathPolicy>,
}

/// `direct`, `relay`, `mixed` (the two sides disagree), `offline` (at least
/// one of the two is not connected, so there is no path) or `unknown` (no
/// fresh report from either side).
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PairState {
    Direct,
    Relay,
    Mixed,
    Offline,
    Unknown,
}

pub(crate) fn pair_state(both_online: bool, a: Option<&Side>, b: Option<&Side>) -> PairState {
    if !both_online {
        return PairState::Offline;
    }
    match (a.map(|s| s.direct), b.map(|s| s.direct)) {
        (None, None) => PairState::Unknown,
        (Some(x), Some(y)) if x != y => PairState::Mixed,
        (Some(true), _) | (_, Some(true)) => PairState::Direct,
        _ => PairState::Relay,
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq)]
pub(crate) struct Summary {
    pub pairs: usize,
    pub direct: usize,
    pub relay: usize,
    pub mixed: usize,
    /// Pairs with a device that is not connected: neither direct nor relayed.
    pub offline: usize,
    pub unknown: usize,
    /// Direct pairs over pairs with a known state (mixed counts as not
    /// direct); absent when no pair has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_ratio: Option<f64>,
}

impl Summary {
    fn add(&mut self, s: PairState) {
        self.pairs += 1;
        match s {
            PairState::Direct => self.direct += 1,
            PairState::Relay => self.relay += 1,
            PairState::Mixed => self.mixed += 1,
            PairState::Offline => self.offline += 1,
            PairState::Unknown => self.unknown += 1,
        }
        let known = self.direct + self.relay + self.mixed;
        self.direct_ratio = (known > 0).then(|| self.direct as f64 / known as f64);
    }
}

#[derive(Serialize)]
pub(crate) struct Pair {
    pub a: Uuid,
    pub b: Uuid,
    pub state: PairState,
    /// What `a` reports about its path to `b`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a_side: Option<Side>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b_side: Option<Side>,
    /// About how long a round trip through the relay takes: what both
    /// devices measure to it. Only while the pair uses the relay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_rtt_us: Option<u64>,
    /// Networks both are members of.
    pub networks: Vec<String>,
    /// The policy the controller sends both for this pair.
    pub policy: PathPolicy,
}

/// The live view the read models merge with the compiled snapshot.
pub(crate) struct Live<'a> {
    pub reports: &'a BTreeMap<Uuid, Reported>,
    pub now: i64,
}

impl Live<'_> {
    fn fresh(&self, id: Uuid, online: &BTreeSet<Uuid>) -> Option<&Reported> {
        self.reports
            .get(&id)
            .filter(|r| online.contains(&id) && self.now - r.at <= REPORT_FRESH_SECS)
    }

    fn net(&self, id: Uuid, online: &BTreeSet<Uuid>) -> NatType {
        self.fresh(id, online)
            .and_then(|r| r.net)
            .map(|n| n.nat)
            .unwrap_or_default()
    }

    /// The round trip between two devices through the relay.
    fn relay_rtt(&self, a: Uuid, b: Uuid, online: &BTreeSet<Uuid>) -> Option<u64> {
        let leg = |id| self.fresh(id, online)?.net?.relay_rtt_us;
        leg(a)?.checked_add(leg(b)?)
    }

    fn side(&self, c: &Compiled, from: Uuid, to: Uuid) -> Option<Side> {
        let s = self.fresh(from, &c.online)?.samples.get(&to)?;
        Some(Side {
            direct: s.direct,
            rtt_us: s.rtt_us.filter(|_| s.direct),
            relay_reason: if s.direct {
                None
            } else {
                refine(
                    s.relay_reason,
                    c.online.contains(&to),
                    self.net(from, &c.online),
                    self.net(to, &c.online),
                )
            },
            policy: s.policy,
        })
    }
}

fn approved(c: &Compiled, id: &Uuid) -> bool {
    c.meta.get(id).is_some_and(|m| m.state == "approved")
}

/// Every pair that policy lets talk (in either direction), with its state.
pub(crate) fn pairs(c: &Compiled, live: &Live) -> Vec<Pair> {
    let mut keys = BTreeSet::new();
    for (a, view) in &c.views {
        if !approved(c, a) {
            continue;
        }
        for b in view.peers.keys() {
            if a != b && approved(c, b) {
                keys.insert(((*a).min(*b), (*a).max(*b)));
            }
        }
    }
    keys.into_iter()
        .map(|(a, b)| {
            let a_side = live.side(c, a, b);
            let b_side = live.side(c, b, a);
            let state = pair_state(
                c.online.contains(&a) && c.online.contains(&b),
                a_side.as_ref(),
                b_side.as_ref(),
            );
            Pair {
                a,
                b,
                state,
                a_side,
                b_side,
                relay_rtt_us: live
                    .relay_rtt(a, b, &c.online)
                    .filter(|_| matches!(state, PairState::Relay | PairState::Mixed)),
                networks: shared_networks(&c.memberships, a, b),
                policy: pair_policy(&c.path_policies, &c.memberships, a, b),
            }
        })
        .collect()
}

/// The whole mesh: every pair, the overall and per-network summaries, and
/// each device's own network report.
pub(crate) fn mesh_view(
    c: &Compiled,
    live: &Live,
    network_names: &BTreeMap<String, String>,
) -> Value {
    let pairs = pairs(c, live);
    let mut overall = Summary::default();
    let mut per_net: BTreeMap<&str, Summary> = BTreeMap::new();
    for p in &pairs {
        overall.add(p.state);
        for n in &p.networks {
            per_net.entry(n.as_str()).or_default().add(p.state);
        }
    }
    let networks: Vec<Value> = network_names
        .iter()
        .map(|(id, name)| {
            let members = c
                .memberships
                .values()
                .filter(|m| m.contains_key(id))
                .count();
            json!({
                "id": id,
                "name": name,
                "policy": c.path_policies.get(id).copied().unwrap_or_default(),
                "members": members,
                "summary": per_net.get(id.as_str()).copied().unwrap_or_default(),
            })
        })
        .collect();
    let devices: BTreeMap<Uuid, Value> = c
        .meta
        .iter()
        .filter(|(id, _)| approved(c, id))
        .map(|(id, m)| {
            let r = live.fresh(*id, &c.online);
            (
                *id,
                json!({
                    "name": m.name,
                    "online": c.online.contains(id),
                    "agent": m.agent,
                    "reported": r.map(|r| r.at),
                    "net": r.and_then(|r| r.net),
                }),
            )
        })
        .collect();
    json!({
        "at": live.now,
        "summary": overall,
        "networks": networks,
        "devices": devices,
        "pairs": pairs,
    })
}

/// One device's paths: its network report and every peer policy allows,
/// with what the device reports and the policy the controller sends.
pub(crate) fn device_view(c: &Compiled, live: &Live, id: Uuid) -> Option<Value> {
    let m = c.meta.get(&id)?;
    let r = live.fresh(id, &c.online);
    let peers: Vec<Value> = c
        .views
        .get(&id)
        .map(|v| v.peers.keys().copied().collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|p| *p != id && approved(c, p))
        .map(|p| {
            let side = live.side(c, id, p);
            let sample = r.and_then(|r| r.samples.get(&p));
            json!({
                "peer": p,
                "name": c.meta.get(&p).map(|m| m.name.as_str()),
                "online": c.online.contains(&p),
                "state": match &side {
                    _ if !(c.online.contains(&id) && c.online.contains(&p)) => "offline",
                    None => "unknown",
                    Some(s) if s.direct => "direct",
                    Some(_) => "relay",
                },
                "rtt_us": side.as_ref().and_then(|s| s.rtt_us),
                "relay_rtt_us": side
                    .as_ref()
                    .filter(|s| !s.direct && c.online.contains(&p))
                    .and_then(|_| live.relay_rtt(id, p, &c.online)),
                "relay_reason": side.as_ref().and_then(|s| s.relay_reason),
                "reported_policy": side.as_ref().and_then(|s| s.policy),
                "policy": pair_policy(&c.path_policies, &c.memberships, id, p),
                "networks": shared_networks(&c.memberships, id, p),
                "handshake_secs": sample.and_then(|s| s.handshake_secs),
                "tx": sample.map(|s| s.tx),
                "rx": sample.map(|s| s.rx),
            })
        })
        .collect();
    Some(json!({
        "id": id,
        "name": m.name,
        "state": m.state,
        "online": c.online.contains(&id),
        "agent": m.agent,
        "reported": r.map(|r| r.at),
        "net": r.and_then(|r| r.net),
        "peers": peers,
    }))
}

async fn mesh(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let c = app.hub.security.get(&app).await?;
    // read per request: creating a network changes no policy
    let names = network_names(&app.db).await?;
    let reports = app.hub.link_reports().await;
    let live = Live {
        reports: &reports,
        now: now(),
    };
    Ok(Json(mesh_view(&c, &live, &names)))
}

async fn device(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let c = app.hub.security.get(&app).await?;
    let reports = app.hub.link_reports().await;
    let live = Live {
        reports: &reports,
        now: now(),
    };
    device_view(&c, &live, id)
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use NatType::{EndpointDependent, EndpointIndependent};
    const NU: NatType = NatType::Unknown;
    use RelayReason::*;

    fn side(direct: bool) -> Side {
        Side {
            direct,
            rtt_us: None,
            relay_reason: None,
            policy: None,
        }
    }

    #[test]
    fn pair_state_merges_both_sides() {
        let (d, r) = (side(true), side(false));
        assert_eq!(pair_state(true, None, None), PairState::Unknown);
        assert_eq!(pair_state(true, Some(&d), None), PairState::Direct);
        assert_eq!(pair_state(true, None, Some(&r)), PairState::Relay);
        assert_eq!(pair_state(true, Some(&d), Some(&d)), PairState::Direct);
        assert_eq!(pair_state(true, Some(&r), Some(&r)), PairState::Relay);
        assert_eq!(pair_state(true, Some(&d), Some(&r)), PairState::Mixed);
        // a peer that is not connected has no path, whatever the other says
        assert_eq!(pair_state(false, Some(&r), None), PairState::Offline);
        assert_eq!(pair_state(false, None, None), PairState::Offline);
        let mut s = Summary::default();
        assert_eq!(s.direct_ratio, None);
        for st in [
            PairState::Direct,
            PairState::Direct,
            PairState::Relay,
            PairState::Mixed,
            PairState::Offline,
            PairState::Unknown,
        ] {
            s.add(st);
        }
        assert_eq!(
            (s.pairs, s.direct, s.relay, s.mixed, s.offline, s.unknown),
            (6, 2, 1, 1, 1, 1)
        );
        // offline and unreported pairs do not count against the ratio
        assert_eq!(s.direct_ratio, Some(0.5));
    }

    #[test]
    fn controller_refines_relay_reasons() {
        // the peer is offline: whatever the probes say
        for r in [
            NoCandidates,
            Probing,
            NoResponse,
            SymmetricNatSuspected,
            DirectLost,
        ] {
            assert_eq!(refine(Some(r), false, NU, NU), Some(PeerOffline));
        }
        // policy, local settings and blocked UDP stand even then
        for r in [PolicyRelayOnly, LocalRelayOnly, UdpBlocked] {
            assert_eq!(refine(Some(r), false, NU, NU), Some(r));
        }
        // both sides endpoint dependent
        assert_eq!(
            refine(Some(NoResponse), true, EndpointDependent, EndpointDependent),
            Some(SymmetricNatBoth)
        );
        assert_eq!(
            refine(
                Some(SymmetricNatSuspected),
                true,
                EndpointDependent,
                EndpointDependent
            ),
            Some(SymmetricNatBoth)
        );
        assert_eq!(
            refine(Some(SymmetricNatSuspected), true, EndpointDependent, NU),
            Some(SymmetricNatSuspected),
            "one side alone is only a suspicion"
        );
        assert_eq!(
            refine(
                Some(NoResponse),
                true,
                EndpointIndependent,
                EndpointDependent
            ),
            Some(NoResponse)
        );
        assert_eq!(
            refine(Some(Probing), true, EndpointDependent, EndpointDependent),
            Some(Probing)
        );
        // a device cannot claim the controller's reasons
        assert_eq!(refine(Some(PeerOffline), true, NU, NU), Some(Unknown));
        assert_eq!(refine(Some(SymmetricNatBoth), true, NU, NU), Some(Unknown));
        assert_eq!(refine(None, false, NU, NU), None);
    }

    #[test]
    fn the_most_restrictive_shared_network_decides() {
        let (a, b, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let nets = |ids: &[&str]| -> BTreeMap<String, String> {
            ids.iter().map(|i| (i.to_string(), i.to_string())).collect()
        };
        let memberships: BTreeMap<Uuid, BTreeMap<String, String>> = [
            (a, nets(&["office", "lab", "fast"])),
            (b, nets(&["office", "lab", "fast"])),
            (c, nets(&["fast", "other"])),
        ]
        .into_iter()
        .collect();
        let mut policies = BTreeMap::new();
        assert_eq!(
            pair_policy(&policies, &memberships, a, b),
            PathPolicy::Automatic
        );
        policies.insert("fast".to_string(), PathPolicy::DirectPreferred);
        assert_eq!(
            pair_policy(&policies, &memberships, a, c),
            PathPolicy::DirectPreferred,
            "only network shared with c"
        );
        assert_eq!(
            pair_policy(&policies, &memberships, a, b),
            PathPolicy::Automatic,
            "office and lab are automatic, which is stricter"
        );
        policies.insert("lab".to_string(), PathPolicy::RelayOnly);
        assert_eq!(
            pair_policy(&policies, &memberships, a, b),
            PathPolicy::RelayOnly
        );
        assert_eq!(
            pair_policy(&policies, &memberships, b, a),
            PathPolicy::RelayOnly
        );
        assert_eq!(
            pair_policy(&policies, &memberships, a, c),
            PathPolicy::DirectPreferred,
            "lab is not shared with c"
        );
        let stranger = Uuid::from_u128(9);
        assert_eq!(
            pair_policy(&policies, &memberships, a, stranger),
            PathPolicy::Automatic
        );
        assert_eq!(
            shared_networks(&memberships, a, c),
            vec!["fast".to_string()]
        );
    }
}

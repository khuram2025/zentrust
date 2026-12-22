//! Admin API for firewall rules (see `firewall.rs`): the global section,
//! each network's rule set and default, hit counters, the flow log, its
//! settings, and "can A reach B" explanations.
//!
//! Rules in either section are ordinary rules: they are edited and deleted
//! through `/rules/{id}` and go through two-person approval like every rule
//! change. Reading needs the `view` permission; changing needs `rules`.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::admin_zt::{self, RuleBody};
use crate::audit::{self, Actor};
use crate::changes::{self, Change};
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::firewall::{self, Compiled, DEFAULT_NAME};
use crate::policy;
use crate::util::now;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use uuid::Uuid;
use zt_policy::Proto;
use zt_policy::{Action, Selector};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/firewall/global", get(global))
        .route("/firewall/global/rules", post(create_global))
        .route("/networks/{id}/firewall", get(network))
        .route("/networks/{id}/firewall/rules", post(create_network_rule))
        .route("/networks/{id}/firewall/default", put(set_default))
        .route("/firewall/hits", get(hits))
        .route("/firewall/flows", get(flows))
        .route("/firewall/explain", post(explain))
        .route("/firewall/settings", get(read_settings).put(write_settings))
}

// ---- network defaults as changes -------------------------------------------

/// The current state of what a firewall change replaces.
pub(crate) async fn current(pool: &sqlx::PgPool, c: &Change) -> ApiResult<Option<Value>> {
    Ok(match c {
        Change::NetworkDefaultPut { network_id, .. } => members_reach(pool, network_id)
            .await?
            .map(|b| json!({ "members_can_reach": b })),
        _ => None,
    })
}

/// Checks a firewall change again just before it applies.
pub(crate) async fn recheck(pool: &sqlx::PgPool, c: &mut Change) -> ApiResult<()> {
    if let Change::NetworkDefaultPut { network_id, .. } = c
        && members_reach(pool, network_id).await?.is_none()
    {
        return Err(ApiError::bad("unknown network ID"));
    }
    Ok(())
}

/// Applies a firewall change and records it.
pub(crate) async fn persist(pool: &sqlx::PgPool, actor: &Actor, c: &Change) -> ApiResult<()> {
    let Change::NetworkDefaultPut {
        network_id,
        members_can_reach,
    } = c
    else {
        return Err(ApiError::bad("not a firewall change"));
    };
    let mut tx = pool.begin().await?;
    let n = sqlx::query("UPDATE mesh_networks SET members_reach = $2 WHERE id = $1")
        .bind(network_id)
        .bind(members_can_reach)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    audit::append(
        &mut tx,
        actor,
        "firewall.network_default",
        network_id,
        json!({ "members_can_reach": members_can_reach, "rule": firewall::default_id(network_id) }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn members_reach(pool: &sqlx::PgPool, id: &str) -> ApiResult<Option<bool>> {
    Ok(
        sqlx::query_scalar("SELECT members_reach FROM mesh_networks WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?,
    )
}

// ---- rule sets -----------------------------------------------------------------

async fn hit_counts(pool: &sqlx::PgPool) -> ApiResult<BTreeMap<Uuid, (i64, i64)>> {
    Ok(
        sqlx::query_as::<_, (Uuid, i64, i64)>("SELECT rule_id, hits, last_at FROM rule_hits")
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|(id, h, at)| (id, (h, at)))
            .collect(),
    )
}

fn with_hits(mut v: Value, id: Uuid, hits: &BTreeMap<Uuid, (i64, i64)>) -> Value {
    let (h, at) = hits.get(&id).copied().unwrap_or((0, 0));
    if let Some(o) = v.as_object_mut() {
        o.insert("hits".into(), json!(h));
        o.insert("last_hit_at".into(), json!((at > 0).then_some(at)));
    }
    v
}

async fn section(pool: &sqlx::PgPool, network: Option<&str>) -> ApiResult<Vec<Value>> {
    let t = now();
    let hits = hit_counts(pool).await?;
    Ok(db::rules(pool)
        .await?
        .into_iter()
        .filter(|r| r.network_id.as_deref() == network)
        .map(|r| {
            let id = r.id;
            with_hits(json!(admin_zt::rule_view(r, t)), id, &hits)
        })
        .collect())
}

async fn global(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    Ok(Json(json!({ "rules": section(&app.db, None).await? })))
}

/// The rule a network's default stands for, as the API shows it.
fn default_view(network: &str, on: bool, hits: &BTreeMap<Uuid, (i64, i64)>) -> Value {
    let id = firewall::default_id(network);
    let sel = format!("network:{network}");
    with_hits(
        json!({
            "id": id, "name": DEFAULT_NAME, "enabled": on, "builtin": true,
            "src": [sel], "dst": [sel], "ports": ["any"], "action": "allow",
            "network": network, "status": if on { "active" } else { "disabled" },
        }),
        id,
        hits,
    )
}

/// The enabled global rules that also decide what members of `network` may
/// reach: among each other, or behind a gateway. The network's own rules and
/// its default do not switch them off.
async fn inherited(app: &App, network: &str) -> ApiResult<Vec<Uuid>> {
    let snap = db::snapshot(&app.db).await?;
    let interval = db::settings(&app.db).await?.posture_interval_secs;
    let inputs = policy::build(&snap, interval, &Default::default(), now());
    let tag = format!("network:{network}");
    let members: Vec<&zt_policy::Device> = inputs
        .devices
        .iter()
        .filter(|d| d.active && d.tags.contains(&tag))
        .collect();
    let names = |list: &[Selector], d: &zt_policy::Device| list.iter().any(|s| s.matches(d));
    let applies = |rule: &zt_policy::Rule| {
        if rule.action == Action::Isolate {
            return members
                .iter()
                .any(|d| names(&rule.src, d) || names(&rule.dst, d));
        }
        let subnet = rule.dst.iter().any(|s| matches!(s, Selector::Net(_)));
        members.iter().filter(|d| names(&rule.src, d)).any(|from| {
            subnet
                || members
                    .iter()
                    .any(|to| to.id != from.id && names(&rule.dst, to))
        })
    };
    Ok(snap
        .rules
        .iter()
        .filter(|r| r.enabled && r.network_id.is_none() && applies(&r.to_policy()))
        .map(|r| r.id)
        .collect())
}

async fn network(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let on = members_reach(&app.db, &id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let hits = hit_counts(&app.db).await?;
    Ok(Json(json!({
        "network_id": id,
        "members_can_reach": on,
        "default_rule": default_view(&id, on, &hits),
        "rules": section(&app.db, Some(&id)).await?,
        "inherited": inherited(&app, &id).await?,
    })))
}

async fn create_in(
    app: &App,
    s: &Session,
    network: Option<String>,
    body: Value,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    let mut r: RuleBody =
        serde_json::from_value(body).map_err(|e| ApiError::bad(format!("invalid rule: {e}")))?;
    if r.network.is_some() && r.network != network {
        return Err(ApiError::bad("the rule's network is the one in the path"));
    }
    r.network = network;
    admin_zt::check_rule(&app.db, &mut r).await?;
    let id = Uuid::new_v4();
    changes::submit(app, s, Change::RuleCreate { id, rule: r }, || {
        Json(json!({ "id": id })).into_response()
    })
    .await
}

async fn create_global(
    State(app): State<Arc<App>>,
    s: Session,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    create_in(&app, &s, None, body).await
}

async fn create_network_rule(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if members_reach(&app.db, &id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    create_in(&app, &s, Some(id), body).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultBody {
    members_can_reach: bool,
}

async fn set_default(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(b): Json<DefaultBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if members_reach(&app.db, &id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    let change = Change::NetworkDefaultPut {
        network_id: id,
        members_can_reach: b.members_can_reach,
    };
    changes::submit(&app, &s, change, || StatusCode::NO_CONTENT.into_response()).await
}

// ---- counters and flow log -----------------------------------------------------

async fn hits(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let counts = hit_counts(&app.db).await?;
    let mut names: BTreeMap<Uuid, (String, Option<String>)> = db::rules(&app.db)
        .await?
        .into_iter()
        .map(|r| (r.id, (r.name, r.network_id)))
        .collect();
    let networks: Vec<String> = sqlx::query_scalar("SELECT id FROM mesh_networks")
        .fetch_all(&app.db)
        .await?;
    for n in networks {
        names.insert(firewall::default_id(&n), (DEFAULT_NAME.into(), Some(n)));
    }
    let rules: Vec<Value> = counts
        .iter()
        .filter_map(|(id, (h, at))| {
            let (name, network) = names.get(id)?;
            Some(json!({ "rule_id": id, "name": name, "network": network, "hits": h, "last_hit_at": at }))
        })
        .collect();
    let (dd, dd_at) = counts.get(&Uuid::nil()).copied().unwrap_or((0, 0));
    let st = &app.firewall;
    Ok(Json(json!({
        "rules": rules,
        "default_deny": { "hits": dd, "last_hit_at": (dd_at > 0).then_some(dd_at) },
        "reporting_devices": st.reporting_devices(now()),
        "lost": st.lost.load(Ordering::Relaxed),
        "rate_limited": st.rate_limited.load(Ordering::Relaxed),
    })))
}

#[derive(Deserialize)]
struct FlowFilter {
    network: Option<String>,
    device: Option<Uuid>,
    action: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    limit: Option<i64>,
    /// Rows older than this id (the previous page's `next`).
    before: Option<i64>,
}

#[derive(sqlx::FromRow, serde::Serialize)]
struct FlowRow {
    id: i64,
    at: i64,
    first_at: i64,
    reporter: Uuid,
    src_device: Option<Uuid>,
    dst_device: Option<Uuid>,
    src_ip: String,
    dst_ip: String,
    network_id: Option<String>,
    proto: String,
    port: Option<i32>,
    action: String,
    rule_id: Option<Uuid>,
    decided_by: String,
    count: i32,
}

async fn flows(
    State(app): State<Arc<App>>,
    s: Session,
    Query(f): Query<FlowFilter>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    if f.action
        .as_deref()
        .is_some_and(|a| a != "allow" && a != "deny")
    {
        return Err(ApiError::bad("action is allow or deny"));
    }
    let limit = f.limit.unwrap_or(100).clamp(1, 500);
    let rows: Vec<FlowRow> = sqlx::query_as(
        "SELECT id, at, first_at, reporter, src_device, dst_device, src_ip, dst_ip, network_id,
                proto, port, action, rule_id, decided_by, count
         FROM flow_log
         WHERE ($1::text IS NULL OR network_id = $1)
           AND ($2::uuid IS NULL OR src_device = $2 OR dst_device = $2)
           AND ($3::text IS NULL OR action = $3)
           AND ($4::bigint IS NULL OR at >= $4)
           AND ($5::bigint IS NULL OR at <= $5)
           AND ($6::bigint IS NULL OR id < $6)
         ORDER BY id DESC LIMIT $7",
    )
    .bind(&f.network)
    .bind(f.device)
    .bind(&f.action)
    .bind(f.from)
    .bind(f.to)
    .bind(f.before)
    .bind(limit)
    .fetch_all(&app.db)
    .await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|r| r.id))
        .flatten();
    Ok(Json(json!({ "flows": rows, "next": next })))
}

async fn read_settings(
    State(app): State<Arc<App>>,
    s: Session,
) -> ApiResult<Json<firewall::Settings>> {
    s.require(Perm::View)?;
    Ok(Json(firewall::settings(&app.db).await?))
}

async fn write_settings(
    State(app): State<Arc<App>>,
    s: Session,
    Json(cfg): Json<firewall::Settings>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    cfg.validate()?;
    let mut tx = app.db.begin().await?;
    firewall::save_settings(&mut tx, &cfg).await?;
    audit::append(
        &mut tx,
        &s.actor(),
        "firewall.settings",
        "firewall",
        json!(cfg),
    )
    .await?;
    tx.commit().await?;
    // the map tells clients whether and how often to report
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

// ---- explain -------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainBody {
    /// The device that opens the connection.
    src: Uuid,
    /// The destination device, or
    #[serde(default)]
    dst: Option<Uuid>,
    /// a destination address (a device's or one behind a gateway).
    #[serde(default)]
    dst_ip: Option<Ipv4Addr>,
    /// `tcp`, `udp`, `icmp` or an IP protocol number.
    proto: String,
    #[serde(default)]
    port: Option<u16>,
}

fn parse_proto(s: &str) -> ApiResult<Proto> {
    Ok(match s {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "icmp" => Proto::Icmp,
        n => Proto::from_number(
            n.parse()
                .map_err(|_| ApiError::bad("proto is tcp, udp, icmp or a protocol number"))?,
        ),
    })
}

async fn explain(
    State(app): State<Arc<App>>,
    s: Session,
    Json(b): Json<ExplainBody>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let proto = parse_proto(&b.proto)?;
    if matches!(proto, Proto::Tcp | Proto::Udp) != b.port.is_some() {
        return Err(ApiError::bad(
            "give a port for tcp and udp, and only for them",
        ));
    }
    let mut snap = db::snapshot(&app.db).await?;
    crate::routing::overlay(&app, &mut snap);
    let settings = db::settings(&app.db).await?;
    let online: BTreeSet<Uuid> = app.hub.connected().await.into_iter().collect();
    let inputs = policy::build(&snap, settings.posture_interval_secs, &online, now());
    let views = crate::fabric::views(&snap, &inputs);
    if !snap.devices.contains_key(&b.src) {
        return Err(ApiError::not_found());
    }
    let dst_ip = match (b.dst, b.dst_ip) {
        (Some(d), None) => snap.devices.get(&d).ok_or_else(ApiError::not_found)?.ip(),
        (None, Some(ip)) => ip,
        _ => return Err(ApiError::bad("give dst (a device) or dst_ip")),
    };
    let c = Compiled::new(&snap, &inputs.rules, &inputs.devices, &views);
    let mut ex = c.explain(b.src, dst_ip, proto, b.port, None, None);
    // the quarantine step says why, as the device page does
    let why = inputs.quarantine.get(&b.src).filter(|w| !w.is_empty());
    for st in &mut ex.steps {
        if st.effect == zt_policy::explain::Effect::Quarantined
            && let Some(w) = why
        {
            st.reason = Some(format!("the device is quarantined: {w}"));
        }
    }
    let dst_device = c.by_ip.get(&dst_ip).copied();
    let gateway = dst_device
        .is_none()
        .then(|| c.gateway(b.src, dst_ip).map(|g| g.id))
        .flatten();
    Ok(Json(json!({
        "allowed": ex.allowed,
        "decision": ex.decision,
        "decided_by": firewall::decided_by(&ex.decision, &c.rules),
        "steps": ex.steps,
        "dst_ip": dst_ip,
        "dst_device": dst_device,
        "gateway": gateway,
        "quarantine": inputs.quarantine.get(&b.src),
    })))
}

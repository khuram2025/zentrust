//! Admin API for the zero trust controls: rules with schedules and
//! validity, isolation and remediation rules, just-in-time access requests,
//! posture checks, quarantine and gateway routes.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::audit::{self, Actor};
use crate::changes::{self, Change};
use crate::db::{self, PostureRow, RuleRow};
use crate::error::{ApiError, ApiResult};
use crate::objects::{self, Objects};
use crate::policy;
use crate::schedule::Schedule;
use crate::signals::{ServerCheck, valid_attribute};
use crate::util::{now, valid_display_name};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;
use zt_policy::{HealthStatus, Ipv4Net, Port, Selector, When};
use zt_wire::control::CheckKind;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/rules", get(list_rules).post(create_rule))
        .route("/rules/{id}", put(update_rule).delete(delete_rule))
        .route("/security/recheck/{id}", post(crate::operations::recheck))
        .route("/security/simulate", post(crate::operations::simulate))
        .route("/security/ask", post(crate::operations::ask))
        .route("/security", get(crate::security::snapshot))
        .route("/devices/{id}/access", get(device_access))
        .route("/devices/{id}/quarantine", post(quarantine))
        .route("/devices/{id}/release", post(release))
        .route("/devices/{id}/routes", put(set_routes))
        .route("/posture-checks", get(list_checks).post(create_check))
        .route("/device-signals", post(post_signals))
        .route(
            "/posture-checks/{name}",
            put(update_check).delete(delete_check),
        )
        .route("/me/requestable", get(my_requestable))
        .route("/me/mfa-rules", get(my_mfa_rules))
        .route("/me/requests", get(my_requests).post(create_request))
        .route("/me/requests/{id}/cancel", post(cancel_request))
        .route("/requests", get(list_requests))
        .route("/requests/{id}/approve", post(approve_request))
        .route("/requests/{id}/deny", post(deny_request))
        .route("/requests/{id}/revoke", post(revoke_request))
        .route("/me/enrol/{code}", get(enrol_lookup))
        .route("/me/enrol/{code}/approve", post(enrol_approve))
        .route("/me/enrol/{code}/deny", post(enrol_deny))
}

// ---- browser enrolment -----------------------------------------------------

fn normal_code(code: &str) -> String {
    let c: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if c.len() == 8 {
        format!("{}-{}", &c[..4], &c[4..])
    } else {
        c
    }
}

#[derive(sqlx::FromRow)]
struct EnrolRow {
    code: String,
    identity_key: Vec<u8>,
    wg_key: Vec<u8>,
    disco_key: Vec<u8>,
    name: String,
    os: String,
    from_addr: String,
    created_at: i64,
    expires_at: i64,
    device_id: Option<Uuid>,
    denied: bool,
}

async fn open_request(app: &App, remote: std::net::SocketAddr, code: &str) -> ApiResult<EnrolRow> {
    // codes are short; limit guessing like sign-in attempts
    if !app.login_limit.allow_ip(remote.ip()) {
        return Err(ApiError::too_many());
    }
    let row: Option<EnrolRow> = sqlx::query_as(
        "SELECT code, identity_key, wg_key, disco_key, name, os, from_addr, created_at, expires_at, device_id, denied FROM enrol_requests WHERE code = $1",
    )
    .bind(normal_code(code))
    .fetch_optional(&app.db)
    .await?;
    let r = row.ok_or_else(ApiError::not_found)?;
    if r.device_id.is_some() || r.denied || r.expires_at <= now() {
        return Err(ApiError::new(
            StatusCode::GONE,
            "this code was already used or has expired",
        ));
    }
    Ok(r)
}

async fn enrol_lookup(
    State(app): State<Arc<App>>,
    axum::Extension(crate::server::RemoteAddr(remote)): axum::Extension<crate::server::RemoteAddr>,
    _s: Session,
    Path(code): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let r = open_request(&app, remote, &code).await?;
    Ok(Json(json!({
        "code": r.code, "name": r.name, "os": r.os, "from": r.from_addr,
        "created_at": r.created_at, "expires_at": r.expires_at,
    })))
}

async fn enrol_approve(
    State(app): State<Arc<App>>,
    axum::Extension(crate::server::RemoteAddr(remote)): axum::Extension<crate::server::RemoteAddr>,
    s: Session,
    Path(code): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let r = open_request(&app, remote, &code).await?;
    let settings = db::settings(&app.db).await?;
    let key = |b: &[u8]| -> ApiResult<zt_wire::Key32> {
        Ok(zt_wire::Key32(
            b.try_into().map_err(|_| ApiError::bad("bad key"))?,
        ))
    };
    let identity = key(&r.identity_key)?;
    let res = crate::device_api::create_device(
        &app,
        &identity,
        &crate::device_api::NewDevice {
            name: r.name.clone(),
            os: r.os.clone(),
            wg_key: key(&r.wg_key)?,
            disco_key: key(&r.disco_key)?,
        },
        crate::device_api::Enrollee {
            user: Some(s.user.id),
            tags: vec![],
            setup_key: None,
            network: None,
            approved: !settings.require_device_approval,
            temporary: false,
            actor: s.actor(),
        },
        &r.from_addr,
    )
    .await?;
    sqlx::query("UPDATE enrol_requests SET device_id = $2, claimed_by = $3 WHERE code = $1")
        .bind(&r.code)
        .bind(res.device_id)
        .bind(s.user.id)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({
        "device_id": res.device_id, "ip": res.overlay_ip.to_string(),
        "pending_approval": res.state == zt_wire::control::DeviceState::Pending,
    })))
}

async fn enrol_deny(
    State(app): State<Arc<App>>,
    axum::Extension(crate::server::RemoteAddr(remote)): axum::Extension<crate::server::RemoteAddr>,
    s: Session,
    Path(code): Path<String>,
) -> ApiResult<StatusCode> {
    let r = open_request(&app, remote, &code).await?;
    sqlx::query("UPDATE enrol_requests SET denied = TRUE, claimed_by = $2 WHERE code = $1")
        .bind(&r.code)
        .bind(s.user.id)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "device.enrol_refused",
        &r.code,
        json!({ "name": r.name, "from": r.from_addr }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- rules -----------------------------------------------------------------

fn yes() -> bool {
    true
}

fn allow() -> String {
    "allow".into()
}

fn sixty() -> i32 {
    60
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleBody {
    pub(crate) name: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    position: i32,
    src: Vec<String>,
    dst: Vec<String>,
    #[serde(default)]
    ports: Vec<String>,
    /// `allow`, `deny` or `isolate`.
    #[serde(default = "allow")]
    action: String,
    /// The network whose rule set holds the rule; absent for the global
    /// section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) network: Option<String>,
    /// Connections the rule decides go to the flow log.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) log: bool,
    /// Allow rules of a network: least health (`healthy` or `at_risk`) a
    /// source needs in the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_health: Option<String>,
    /// Allow rules: what source devices must meet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) src_when: Option<When>,
    /// Allow rules: what destination devices must meet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dst_when: Option<When>,
    #[serde(default)]
    schedule: Option<Schedule>,
    #[serde(default)]
    valid_from: Option<i64>,
    #[serde(default)]
    valid_until: Option<i64>,
    #[serde(default)]
    require_posture: Vec<String>,
    #[serde(default)]
    remediation: bool,
    #[serde(default)]
    requestable: bool,
    #[serde(default = "sixty")]
    max_request_minutes: i32,
    /// Source users must have completed MFA within this many minutes.
    #[serde(default)]
    mfa_max_age_minutes: Option<i32>,
}

/// Most tests in one side's condition, and how deep groups may nest: a
/// group, and groups inside it.
const WHEN_TESTS: usize = 16;
const WHEN_DEPTH: usize = 2;

/// Checks one side's condition. `section` is the rule's network.
async fn check_when(db: &sqlx::PgPool, w: &When, section: Option<&str>) -> ApiResult<()> {
    fn empty(w: &When) -> bool {
        match w {
            When::All(of) | When::Any(of) => of.is_empty() || of.iter().any(empty),
            _ => false,
        }
    }
    if empty(w) {
        return Err(ApiError::bad("a group of conditions cannot be empty"));
    }
    let tests = w.tests();
    if tests.len() > WHEN_TESTS || w.depth() > WHEN_DEPTH {
        return Err(ApiError::bad(
            "use at most 16 conditions, in groups no more than two deep",
        ));
    }
    for t in tests {
        match t {
            When::All(_) | When::Any(_) => {}
            When::Health { least, network } => {
                if !matches!(least, HealthStatus::Healthy | HealthStatus::AtRisk) {
                    return Err(ApiError::bad("least health is healthy or at_risk"));
                }
                let Some(n) = network else { continue };
                if section.is_some_and(|s| s != n) {
                    return Err(ApiError::bad(
                        "a network's rules cannot name another network",
                    ));
                }
                if !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM mesh_networks WHERE id=$1)",
                )
                .bind(n)
                .fetch_one(db)
                .await?
                {
                    return Err(ApiError::bad("unknown network ID"));
                }
            }
            When::Posture { check } => {
                if check_row(db, check).await?.is_none() {
                    return Err(ApiError::bad(format!("no posture check named {check:?}")));
                }
            }
            When::Os { platforms } => {
                if platforms.is_empty()
                    || platforms.len() > 3
                    || platforms
                        .iter()
                        .any(|p| !matches!(p.as_str(), "windows" | "linux" | "macos"))
                {
                    return Err(ApiError::bad("platforms are windows, linux and macos"));
                }
            }
            When::Client { at_least } => {
                if !dotted(at_least) {
                    return Err(ApiError::bad("versions look like 1.2.3"));
                }
            }
            When::CheckedIn { within_minutes } => {
                if !(5..=43_200).contains(within_minutes) {
                    return Err(ApiError::bad(
                        "last check-in is within 5 minutes to 30 days",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Numbers separated by dots, such as `1.2.3`.
fn dotted(s: &str) -> bool {
    !s.is_empty()
        && s.split('.').count() <= 4
        && s.split('.')
            .all(|p| !p.is_empty() && p.len() <= 6 && p.chars().all(|c| c.is_ascii_digit()))
}

pub(crate) async fn network_exists(db: &sqlx::PgPool, id: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mesh_networks WHERE id = $1)")
        .bind(id)
        .fetch_one(db)
        .await
}

pub(crate) async fn check_rule(db: &sqlx::PgPool, r: &mut RuleBody) -> ApiResult<()> {
    let known = Objects::load(db).await?;
    check_rule_with(db, r, &known).await
}

/// Checks a rule with the objects it names in place of `object:ID`, and
/// puts it in the form it is stored in, which keeps the references.
pub(crate) async fn check_rule_with(
    db: &sqlx::PgPool,
    r: &mut RuleBody,
    known: &Objects,
) -> ApiResult<()> {
    for s in r.src.iter_mut().chain(&mut r.dst).chain(&mut r.ports) {
        if let Some(id) = objects::reference(s) {
            *s = format!("object:{id}");
        } else if let Ok(Selector::Network(id)) = s.parse() {
            *s = format!("network:{id}");
        }
    }
    known.check(&r.src, &["devices"], "source")?;
    known.check(&r.dst, &["devices", "addresses"], "destination")?;
    known.check(&r.ports, &["services"], "service")?;
    let mut full = RuleBody {
        src: known.expand(&r.src, None),
        dst: known.expand(&r.dst, None),
        ports: known.expand(&r.ports, None),
        ..r.clone()
    };
    check_plain(db, &mut full).await?;
    r.require_posture = full.require_posture;
    if r.action == "isolate" {
        r.ports = full.ports;
    }
    Ok(())
}

/// Checks a rule that names no objects.
async fn check_plain(db: &sqlx::PgPool, r: &mut RuleBody) -> ApiResult<()> {
    if !valid_display_name(&r.name) {
        return Err(ApiError::bad("rule names are 1 to 64 printable characters"));
    }
    let isolate = match r.action.as_str() {
        "allow" | "deny" => false,
        "isolate" => true,
        _ => return Err(ApiError::bad("action is allow, deny or isolate")),
    };
    if r.action == "deny"
        && (r.requestable
            || r.remediation
            || !r.require_posture.is_empty()
            || r.mfa_max_age_minutes.is_some())
    {
        return Err(ApiError::bad(
            "deny rules cannot be requestable, remediation or need posture or MFA",
        ));
    }
    if let Some(n) = &r.network {
        if !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM mesh_networks WHERE id=$1)")
            .bind(n)
            .fetch_one(db)
            .await?
        {
            return Err(ApiError::bad("unknown network ID"));
        }
        // a network's rule set speaks about its own network only
        for s in r.src.iter().chain(r.dst.iter()) {
            if let Ok(Selector::Network(other)) = s.parse()
                && &other != n
            {
                return Err(ApiError::bad(
                    "a network's rules cannot name another network",
                ));
            }
        }
    }
    match r.min_health.as_deref() {
        None => {}
        Some("healthy" | "at_risk") if r.network.is_some() && r.action == "allow" => {}
        Some("healthy" | "at_risk") => {
            return Err(ApiError::bad(
                "only allow rules of a network can require a health status",
            ));
        }
        Some(_) => return Err(ApiError::bad("min_health is healthy or at_risk")),
    }
    if (r.src_when.is_some() || r.dst_when.is_some()) && r.action != "allow" {
        return Err(ApiError::bad("only allow rules can have conditions"));
    }
    for w in r.src_when.iter().chain(&r.dst_when) {
        check_when(db, w, r.network.as_deref()).await?;
    }
    if r.dst_when.is_some() && r.dst.iter().any(|s| s.starts_with("net:")) {
        return Err(ApiError::bad(
            "destination conditions are for devices; a subnet has no health",
        ));
    }
    if isolate {
        // isolation blocks everything; ports and the rest do not apply
        r.ports = vec!["any".into()];
        if r.requestable
            || r.remediation
            || !r.require_posture.is_empty()
            || r.mfa_max_age_minutes.is_some()
        {
            return Err(ApiError::bad(
                "isolation rules cannot be requestable, remediation or need posture or MFA",
            ));
        }
    }
    if r.src.is_empty() || r.dst.is_empty() || r.ports.is_empty() {
        return Err(ApiError::bad(
            "a rule needs sources, destinations and ports",
        ));
    }
    if r.src.len() + r.dst.len() > 256 || r.ports.len() > 64 {
        return Err(ApiError::bad("too many selectors or ports"));
    }
    for selector in r.src.iter().chain(&r.dst) {
        if let Ok(Selector::Network(id)) = selector.parse()
            && !network_exists(db, &id).await?
        {
            return Err(ApiError::bad("unknown network ID"));
        }
    }
    for s in &r.src {
        if matches!(
            s.parse::<Selector>().map_err(ApiError::bad)?,
            Selector::Net(_)
        ) {
            return Err(ApiError::bad(
                "networks can only be destinations (reached through a gateway)",
            ));
        }
    }
    for s in &r.dst {
        let sel = s.parse::<Selector>().map_err(ApiError::bad)?;
        if isolate && matches!(sel, Selector::Net(_)) {
            return Err(ApiError::bad(
                "isolation rules work on devices, not networks",
            ));
        }
    }
    for p in &r.ports {
        p.parse::<Port>().map_err(ApiError::bad)?;
    }
    if let Some(s) = &r.schedule {
        s.validate().map_err(ApiError::bad)?;
    }
    if let (Some(a), Some(b)) = (r.valid_from, r.valid_until)
        && a >= b
    {
        return Err(ApiError::bad("the rule must start before it ends"));
    }
    if r.mfa_max_age_minutes
        .is_some_and(|m| !(5..=30 * 24 * 60).contains(&m))
    {
        return Err(ApiError::bad(
            "recent MFA means within 5 minutes to 30 days",
        ));
    }
    if !(5..=7 * 24 * 60).contains(&r.max_request_minutes) {
        return Err(ApiError::bad("requests may last 5 minutes to 7 days"));
    }
    r.require_posture.sort();
    r.require_posture.dedup();
    if !r.require_posture.is_empty() {
        let checks = db::posture_checks(db).await?;
        for name in &r.require_posture {
            let check = checks
                .iter()
                .find(|c| &c.name == name)
                .ok_or_else(|| ApiError::bad(format!("no posture check named {name:?}")))?;
            if let Some(net) = &check.network_id
                && r.src != [format!("network:{net}")]
            {
                return Err(ApiError::bad(format!(
                    "use only network:{net} as source for {name}"
                )));
            }
            if let Some(id) = check.device_id
                && r.src != [format!("device:{id}")]
            {
                return Err(ApiError::bad(format!(
                    "use only device:{id} as source for {name}"
                )));
            }
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct RuleView {
    id: Uuid,
    #[serde(flatten)]
    pub(crate) body: RuleBody,
    /// active, off_schedule, not_started, ended, disabled or requestable.
    status: &'static str,
}

fn rule_status(r: &RuleRow, t: i64) -> &'static str {
    if !r.enabled {
        return "disabled";
    }
    if r.valid_from.is_some_and(|f| f > t) {
        return "not_started";
    }
    if r.valid_until.is_some_and(|u| u <= t) {
        return "ended";
    }
    match r.schedule() {
        Some(Ok(s)) if s.state(t).open_until.is_none() => return "off_schedule",
        Some(Err(_)) => return "off_schedule",
        _ => {}
    }
    if r.requestable {
        "requestable"
    } else {
        "active"
    }
}

pub(crate) fn rule_view(r: RuleRow, t: i64) -> RuleView {
    let status = rule_status(&r, t);
    let policy = r.to_policy();
    RuleView {
        id: r.id,
        status,
        body: RuleBody {
            schedule: r.schedule().and_then(|s| s.ok()),
            name: r.name,
            enabled: r.enabled,
            position: r.position,
            src: r.src,
            dst: r.dst,
            ports: r.ports,
            action: r.action,
            valid_from: r.valid_from,
            valid_until: r.valid_until,
            require_posture: r.require_posture,
            remediation: r.remediation,
            requestable: r.requestable,
            max_request_minutes: r.max_request_minutes,
            mfa_max_age_minutes: r.mfa_max_age_minutes,
            network: r.network_id,
            log: r.log,
            // a condition that cannot be read is shown as one nobody meets,
            // which is how it is enforced
            src_when: policy.src_when,
            dst_when: policy.dst_when,
            min_health: r.min_health,
        },
    }
}

/// A rule as it would be stored.
pub(crate) fn rule_row(id: Uuid, r: &RuleBody) -> ApiResult<RuleRow> {
    let mut body = json!(r);
    body["id"] = json!(id);
    serde_json::from_value(body).map_err(|_| ApiError::bad("invalid rule"))
}

async fn list_rules(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<RuleView>>> {
    s.require(Perm::View)?;
    let t = now();
    Ok(Json(
        db::rules(&app.db)
            .await?
            .into_iter()
            .map(|r| rule_view(r, t))
            .collect(),
    ))
}

pub(crate) async fn write_rule<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
    id: Uuid,
    r: &RuleBody,
    create: bool,
) -> ApiResult<bool> {
    let schedule = r
        .schedule
        .as_ref()
        .map(|s| serde_json::to_value(s).unwrap_or_default());
    let q = if create {
        "INSERT INTO rules (id, name, enabled, position, src, dst, ports, action, schedule, valid_from, valid_until, require_posture, remediation, requestable, max_request_minutes, created_at, updated_at, mfa_max_age_minutes, network_id, log, min_health, src_when, dst_when)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $17, $18, $19, $20, $21, $22)"
    } else {
        "UPDATE rules SET name = $2, enabled = $3, position = $4, src = $5, dst = $6, ports = $7, action = $8, schedule = $9, valid_from = $10, valid_until = $11, require_posture = $12, remediation = $13, requestable = $14, max_request_minutes = $15, updated_at = $16, mfa_max_age_minutes = $17, network_id = $18, log = $19, min_health = $20, src_when = $21, dst_when = $22 WHERE id = $1"
    };
    let n = sqlx::query(q)
        .bind(id)
        .bind(&r.name)
        .bind(r.enabled)
        .bind(r.position)
        .bind(&r.src)
        .bind(&r.dst)
        .bind(&r.ports)
        .bind(&r.action)
        .bind(schedule)
        .bind(r.valid_from)
        .bind(r.valid_until)
        .bind(&r.require_posture)
        .bind(r.remediation)
        .bind(r.requestable)
        .bind(r.max_request_minutes)
        .bind(now())
        .bind(r.mfa_max_age_minutes)
        .bind(&r.network)
        .bind(r.log)
        .bind(&r.min_health)
        .bind(r.src_when.as_ref().map(|w| json!(w)))
        .bind(r.dst_when.as_ref().map(|w| json!(w)))
        .execute(db)
        .await?
        .rows_affected();
    Ok(n > 0)
}

async fn create_rule(
    State(app): State<Arc<App>>,
    s: Session,
    Json(mut r): Json<RuleBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    check_rule(&app.db, &mut r).await?;
    let id = Uuid::new_v4();
    changes::submit(&app, &s, Change::RuleCreate { id, rule: r }, || {
        Json(json!({ "id": id })).into_response()
    })
    .await
}

async fn update_rule(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    let Some(stored) = rule_body(&app, id).await? else {
        return Err(ApiError::not_found());
    };
    let mut r = with_stored_firewall_fields(body, &stored)?;
    check_rule(&app.db, &mut r).await?;
    changes::submit(&app, &s, Change::RuleUpdate { id, rule: r }, || {
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

async fn delete_rule(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if rule_body(&app, id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    changes::submit(&app, &s, Change::RuleDelete { id }, || {
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

/// An update written before rules had sections, logging and health
/// conditions leaves those keys out. It keeps the stored values then, so an
/// older console cannot move a network rule to the global section (which
/// would widen it) or drop its health condition.
pub(crate) fn with_stored_firewall_fields(
    mut body: serde_json::Value,
    stored: &RuleBody,
) -> ApiResult<RuleBody> {
    if let Some(o) = body.as_object_mut() {
        if !o.contains_key("network") {
            o.insert("network".into(), json!(stored.network));
        }
        if !o.contains_key("log") {
            o.insert("log".into(), json!(stored.log));
        }
        if !o.contains_key("min_health") {
            o.insert("min_health".into(), json!(stored.min_health));
        }
        if !o.contains_key("src_when") {
            o.insert("src_when".into(), json!(stored.src_when));
        }
        if !o.contains_key("dst_when") {
            o.insert("dst_when".into(), json!(stored.dst_when));
        }
    }
    serde_json::from_value(body).map_err(|e| ApiError::bad(format!("invalid rule: {e}")))
}

/// A rule as the API shows it, if it exists.
pub(crate) async fn rule_body(app: &App, id: Uuid) -> ApiResult<Option<RuleBody>> {
    let row: Option<RuleRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::rule_cols!(),
        " FROM rules WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&app.db)
    .await?;
    Ok(row.map(|r| rule_view(r, now()).body))
}

/// A posture check as stored, if it exists.
pub(crate) async fn check_row(pool: &sqlx::PgPool, name: &str) -> ApiResult<Option<PostureRow>> {
    Ok(sqlx::query_as(
        "SELECT name, description, platforms, spec, required, device_id, network_id FROM posture_checks WHERE name = $1",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?)
}

pub(crate) async fn validate_check_update(
    pool: &sqlx::PgPool,
    c: &mut PostureRow,
) -> ApiResult<()> {
    let current = check_row(pool, &c.name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if c.device_id.is_some() && c.device_id != current.device_id {
        return Err(ApiError::bad("cannot retarget a health check"));
    }
    if c.network_id.is_some() && c.network_id != current.network_id {
        return Err(ApiError::bad("cannot retarget a network check"));
    }
    c.network_id = current.network_id;
    c.device_id = current.device_id;
    validate_posture(pool, c).await
}

pub(crate) async fn validate_posture(pool: &sqlx::PgPool, check: &PostureRow) -> ApiResult<()> {
    check_posture(check)?;
    if let Some(net) = &check.network_id
        && (check.device_id.is_some()
            || !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM mesh_networks WHERE id=$1)",
            )
            .bind(net)
            .fetch_one(pool)
            .await?)
    {
        return Err(ApiError::bad("choose one valid network or one device"));
    }
    if let Some(id) = check.device_id {
        let target = db::device(pool, id)
            .await?
            .ok_or_else(ApiError::not_found)?;
        if !policy::matches_platform(check, &target) {
            return Err(ApiError::bad(
                "check platform must match the selected device",
            ));
        }
    }
    Ok(())
}

/// Checks a change again just before it is applied (things it depends on,
/// such as posture checks a rule needs, may have changed meanwhile).
pub(crate) async fn recheck(app: &App, c: &mut Change) -> ApiResult<()> {
    match c {
        Change::RuleCreate { rule, .. } | Change::RuleUpdate { rule, .. } => {
            check_rule(&app.db, rule).await
        }
        Change::CheckCreate { check } | Change::CheckUpdate { check } => {
            validate_posture(&app.db, check).await
        }
        Change::CheckDelete { name } => check_unused(app, name).await,
        Change::HealthProfilePut { .. }
        | Change::HealthProfileDelete { .. }
        | Change::NetworkHealthPut { .. } => crate::health_api::recheck(&app.db, c).await,
        Change::NetworkDefaultPut { .. } => crate::firewall_api::recheck(&app.db, c).await,
        Change::ObjectPut { .. } | Change::ObjectDelete { .. } => objects::recheck(app, c).await,
        Change::RuleSetPut { .. } => crate::rule_sets::recheck(app, c).await,
        Change::RuleDelete { .. } | Change::Route { .. } | Change::ApprovalOff => Ok(()),
    }
}

/// Applies a rule or posture check change and records it.
pub(crate) async fn apply_policy_change(app: &App, actor: &Actor, c: &Change) -> ApiResult<()> {
    persist_policy(&app.db, actor, c).await?;
    app.hub.mark_dirty();
    Ok(())
}

pub(crate) async fn persist_policy(db: &sqlx::PgPool, actor: &Actor, c: &Change) -> ApiResult<()> {
    let sets = crate::rule_sets::before(db, c).await?;
    write_policy(db, actor, c).await?;
    crate::rule_sets::after(db, actor, sets).await;
    Ok(())
}

async fn write_policy(db: &sqlx::PgPool, actor: &Actor, c: &Change) -> ApiResult<()> {
    match c {
        Change::RuleCreate { id, rule } => {
            write_rule(db, *id, rule, true).await?;
            audit::record(
                db,
                actor,
                "rule.create",
                &id.to_string(),
                serde_json::to_value(rule).unwrap_or_default(),
            )
            .await?;
        }
        Change::RuleUpdate { id, rule } => {
            if !write_rule(db, *id, rule, false).await? {
                return Err(ApiError::not_found());
            }
            audit::record(
                db,
                actor,
                "rule.update",
                &id.to_string(),
                serde_json::to_value(rule).unwrap_or_default(),
            )
            .await?;
        }
        Change::RuleDelete { id } => {
            let n = sqlx::query("DELETE FROM rules WHERE id = $1")
                .bind(id)
                .execute(db)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
            audit::record(db, actor, "rule.delete", &id.to_string(), json!({})).await?;
        }
        Change::CheckCreate { check: c } => {
            sqlx::query("INSERT INTO posture_checks (name, description, platforms, spec, required, created_at, device_id, network_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
                .bind(&c.name)
                .bind(&c.description)
                .bind(&c.platforms)
                .bind(&c.spec)
                .bind(c.required)
                .bind(now()).bind(c.device_id).bind(&c.network_id)
                .execute(db)
                .await?;
            audit::record(
                db,
                actor,
                "posture.create",
                &c.name,
                serde_json::to_value(c).unwrap_or_default(),
            )
            .await?;
        }
        Change::CheckUpdate { check: c } => {
            let n = sqlx::query("UPDATE posture_checks SET description = $2, platforms = $3, spec = $4, required = $5 WHERE name = $1 AND device_id IS NOT DISTINCT FROM $6 AND network_id IS NOT DISTINCT FROM $7")
                .bind(&c.name)
                .bind(&c.description)
                .bind(&c.platforms)
                .bind(&c.spec)
                .bind(c.required)
                .bind(c.device_id).bind(&c.network_id)
                .execute(db)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
            audit::record(
                db,
                actor,
                "posture.update",
                &c.name,
                serde_json::to_value(c).unwrap_or_default(),
            )
            .await?;
        }
        Change::CheckDelete { name } => {
            let n = sqlx::query("DELETE FROM posture_checks WHERE name = $1")
                .bind(name)
                .execute(db)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
            audit::record(db, actor, "posture.delete", name, json!({})).await?;
        }
        Change::HealthProfilePut { .. }
        | Change::HealthProfileDelete { .. }
        | Change::NetworkHealthPut { .. } => crate::health_api::persist(db, actor, c).await?,
        Change::NetworkDefaultPut { .. } => crate::firewall_api::persist(db, actor, c).await?,
        Change::ObjectPut { .. } | Change::ObjectDelete { .. } => {
            objects::persist(db, actor, c).await?;
        }
        Change::RuleSetPut { .. } => crate::rule_sets::persist(db, actor, c).await?,
        Change::Route { .. } | Change::ApprovalOff => {
            return Err(ApiError::bad("not a policy change"));
        }
    }

    Ok(())
}

// ---- devices ---------------------------------------------------------------

/// What a device can reach and what can reach it, as policy compiles now.
async fn device_access(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::View)?;
    let mut snap = app.live_snapshot().await?;
    crate::routing::overlay(&app, &mut snap);
    let settings = db::settings(&app.db).await?;
    let online: BTreeSet<Uuid> = app.hub.connected().await.into_iter().collect();
    let inputs = policy::build(&snap, settings.posture_interval_secs, &online, now());
    let views = crate::fabric::views(&snap, &inputs);
    let view = views.get(&id).cloned().unwrap_or_default();
    let peers: Vec<_> = view
        .peers
        .iter()
        .filter_map(|(pid, acc)| {
            let p = snap.devices.get(pid)?;
            Some(json!({
                "id": pid, "name": p.name, "ip": p.ip().to_string(),
                "outbound": acc.outbound, "inbound": acc.inbound,
            }))
        })
        .collect();
    Ok(Json(json!({
        "peers": peers,
        "quarantine": inputs.quarantine.get(&id),
        "networks": snap.networks.get(&id),
        "health": snap.devices.get(&id).map(|d| {
            let t = now();
            let selectors = crate::security::selectors(&inputs);
            crate::security::health(&snap,d,crate::security::slice(&inputs.health,id),
                crate::security::slice(&selectors,id),settings.posture_interval_secs,t)
        }),
        "posture_checks": snap.devices.get(&id).map(|d| policy::checks_for(&snap, d)),
    })))
}

#[derive(Deserialize)]
struct QuarantineReq {
    #[serde(default)]
    reason: String,
}

async fn quarantine(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(q): Json<QuarantineReq>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Devices)?;
    let reason: String = q.reason.trim().chars().take(200).collect();
    let n =
        sqlx::query("UPDATE devices SET quarantined = TRUE, quarantine_reason = $2 WHERE id = $1")
            .bind(id)
            .bind(&reason)
            .execute(&app.db)
            .await?
            .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    audit::record(
        &app.db,
        &s.actor(),
        "device.quarantine",
        &id.to_string(),
        json!({ "reason": reason }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn release(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Devices)?;
    let n =
        sqlx::query("UPDATE devices SET quarantined = FALSE, quarantine_reason = '' WHERE id = $1")
            .bind(id)
            .execute(&app.db)
            .await?
            .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    audit::record(
        &app.db,
        &s.actor(),
        "device.release",
        &id.to_string(),
        json!({}),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RoutesReq {
    approved: Vec<String>,
}

async fn set_routes(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(r): Json<RoutesReq>,
) -> ApiResult<axum::response::Response> {
    // routes expose whole networks, so this sits with setup keys and tags
    s.require(Perm::SetupKeys)?;
    if r.approved.len() > 64 {
        return Err(ApiError::bad("at most 64 routes"));
    }
    let mut approved = r
        .approved
        .iter()
        .map(|x| {
            x.parse::<Ipv4Net>()
                .map(|n| n.to_string())
                .map_err(ApiError::bad)
        })
        .collect::<ApiResult<Vec<_>>>()?;
    approved.sort();
    approved.dedup();
    crate::route_review::RouteEdit::Replace {
        gateway: id,
        approved,
    }
    .submit(&app, &s)
    .await
}

pub(crate) async fn replace_in(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &audit::Actor,
    id: Uuid,
    approved: &[String],
    check_only: bool,
) -> ApiResult<()> {
    sqlx::query("LOCK TABLE mesh_networks IN SHARE MODE")
        .execute(&mut **tx)
        .await?;
    let pools: Vec<String> = sqlx::query_scalar("SELECT pool FROM mesh_networks WHERE pool<>''")
        .fetch_all(&mut **tx)
        .await?;
    let mut nets = Vec::new();
    for x in approved {
        let n: Ipv4Net = x.parse().map_err(ApiError::bad)?;
        // 0.0.0.0/0 makes the device an exit gateway for internet traffic
        let exit = n.prefix_len() == 0;
        if !exit && n.prefix_len() < 8 {
            return Err(ApiError::bad(format!(
                "{n} is too wide; routes are /8 or longer, or 0.0.0.0/0 for an exit gateway"
            )));
        }
        if !exit
            && (n.overlaps(&app.cfg.overlay_net)
                || pools
                    .iter()
                    .filter_map(|p| p.parse::<Ipv4Net>().ok())
                    .any(|p| p.overlaps(&n)))
        {
            return Err(ApiError::bad(format!("{n} overlaps the overlay network")));
        }
        nets.push(n.to_string());
    }
    nets.sort();
    nets.dedup();
    let before: Vec<String> = sqlx::query_scalar::<_, Vec<String>>(
        "SELECT approved_routes FROM devices WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if check_only {
        return Ok(());
    }
    sqlx::query("UPDATE devices SET approved_routes = $2 WHERE id = $1")
        .bind(id)
        .bind(&nets)
        .execute(&mut **tx)
        .await?;
    let gone: Vec<String> = before.into_iter().filter(|p| !nets.contains(p)).collect();
    crate::route_auto::withdrawn(tx, id, &gone).await?;
    audit::append(
        tx,
        actor,
        "device.routes_approved",
        &id.to_string(),
        json!({ "routes": nets }),
    )
    .await?;
    Ok(())
}

// ---- posture checks --------------------------------------------------------

pub(crate) fn check_posture(c: &PostureRow) -> ApiResult<()> {
    if ServerCheck::is_server_kind(&c.spec) {
        check_common(c)?;
        let sc: ServerCheck = serde_json::from_value(c.spec.clone())
            .map_err(|e| ApiError::bad(format!("check spec: {e}")))?;
        return sc.validate().map_err(ApiError::bad);
    }
    check_client_kind(c).map(|_| ())
}

fn check_common(c: &PostureRow) -> ApiResult<()> {
    if format!("tag:{}", c.name).parse::<Selector>().is_err() {
        return Err(ApiError::bad(
            "check names use letters, digits, '-', '_' and '.' (at most 64)",
        ));
    }
    if c.description.chars().count() > 200 {
        return Err(ApiError::bad("description too long"));
    }
    if let Some(p) = c
        .platforms
        .iter()
        .find(|p| !matches!(p.as_str(), "linux" | "windows" | "macos"))
    {
        return Err(ApiError::bad(format!("unknown platform {p:?}")));
    }
    Ok(())
}

fn check_client_kind(c: &PostureRow) -> ApiResult<CheckKind> {
    check_common(c)?;
    let kind: CheckKind = serde_json::from_value(c.spec.clone())
        .map_err(|e| ApiError::bad(format!("check spec: {e}")))?;
    match &kind {
        CheckKind::ClientVersion { min } if !dotted(min) => {
            return Err(ApiError::bad("versions look like 1.2.3"));
        }
        CheckKind::OsVersion {
            min_windows_build,
            min_linux_kernel,
            min_macos,
        } => {
            if min_windows_build.is_none() && min_linux_kernel.is_none() && min_macos.is_none() {
                return Err(ApiError::bad(
                    "give a Windows build, a Linux kernel or a macOS version",
                ));
            }
            if min_linux_kernel.as_deref().is_some_and(|k| !dotted(k)) {
                return Err(ApiError::bad("kernel versions look like 6.8"));
            }
            if min_macos.as_deref().is_some_and(|k| !dotted(k)) {
                return Err(ApiError::bad("macOS versions look like 14.5"));
            }
        }
        CheckKind::Software { name, min } => {
            if c.platforms != ["windows"]
                || name.trim().is_empty()
                || name.len() > 256
                || name.chars().any(char::is_control)
                || min.as_ref().is_some_and(|v| !dotted(v))
            {
                return Err(ApiError::bad(
                    "Choose Windows, an exact product name and an optional numeric minimum version.",
                ));
            }
        }
        CheckKind::Process { names } => {
            if names.is_empty()
                || names.len() > 16
                || names
                    .iter()
                    .any(|n| n.is_empty() || n.len() > 64 || n.contains(['/', '\\']))
            {
                return Err(ApiError::bad("give 1 to 16 process names, without paths"));
            }
        }
        CheckKind::File { path, sha256 } => {
            let abs = path.starts_with('/')
                || (path.len() > 2 && path.as_bytes()[1] == b':' && path.as_bytes()[2] == b'\\');
            if !abs || path.len() > 260 {
                return Err(ApiError::bad("file paths must be absolute"));
            }
            if sha256
                .as_deref()
                .is_some_and(|h| h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()))
            {
                return Err(ApiError::bad("SHA-256 is 64 hex digits"));
            }
        }
        CheckKind::ScreenLock { max_idle_minutes } => {
            if max_idle_minutes.is_some_and(|m| !(1..=1440).contains(&m)) {
                return Err(ApiError::bad("the idle limit is 1 to 1440 minutes"));
            }
        }
        CheckKind::SecureBoot | CheckKind::Tpm => {
            // macOS has neither; a check there could never pass
            if c.platforms.is_empty() || c.platforms.iter().any(|p| p == "macos") {
                return Err(ApiError::bad(format!(
                    "{} checks run on Windows and Linux: set platforms to windows, linux or both",
                    kind.name()
                )));
            }
        }
        CheckKind::Domain { domain } => {
            if domain.as_deref().is_some_and(|d| {
                d.trim().is_empty() || d.len() > 253 || d.chars().any(|c| c.is_control())
            }) {
                return Err(ApiError::bad("give a domain name such as corp.example"));
            }
        }
        CheckKind::Registry { key, value, equals } => {
            if c.platforms != ["windows"] {
                return Err(ApiError::bad(
                    "registry checks run on Windows only: set platforms to windows",
                ));
            }
            let upper = key.to_ascii_uppercase();
            let hive = ["HKLM\\", "HKEY_LOCAL_MACHINE\\"]
                .iter()
                .any(|h| upper.starts_with(h) && upper.len() > h.len());
            // the client runs as a service, so only machine-wide values mean
            // anything; quotes and control characters never belong in a key
            let bad = |t: &str| t.chars().any(|c| c.is_control() || c == '"');
            if !hive || key.len() > 255 || bad(key) || key.ends_with('\\') {
                return Err(ApiError::bad(
                    "registry keys start with HKLM\\ (machine-wide values only)",
                ));
            }
            if value.is_empty() || value.len() > 255 || bad(value) {
                return Err(ApiError::bad("give a registry value name"));
            }
            if equals.as_deref().is_some_and(|e| e.len() > 1024 || bad(e)) {
                return Err(ApiError::bad("the expected data is too long"));
            }
        }
        CheckKind::DeviceCertificate {
            ca_pem,
            path,
            key_path,
        } => {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            let cas: Vec<_> = CertificateDer::pem_slice_iter(ca_pem.as_bytes()).collect();
            if ca_pem.len() > 64 * 1024
                || cas.is_empty()
                || cas.len() > 16
                || cas.iter().any(|c| {
                    c.as_ref()
                        .map_or(true, |c| webpki::anchor_from_trusted_cert(c).is_err())
                })
            {
                return Err(ApiError::bad(
                    "give the issuing CA as 1 to 16 PEM certificates (BEGIN CERTIFICATE)",
                ));
            }
            // Windows reads the machine store; elsewhere the client reads files
            let files = c.platforms.is_empty() || c.platforms.iter().any(|p| p != "windows");
            if files && path.is_none() {
                return Err(ApiError::bad(
                    "give the certificate path for Linux and macOS, or set platforms to windows",
                ));
            }
            let abs = |p: &str| {
                p.starts_with('/') && p.len() <= 1024 && !p.chars().any(|c| c.is_control())
            };
            if path.as_deref().is_some_and(|p| !abs(p))
                || key_path.as_deref().is_some_and(|p| !abs(p))
            {
                return Err(ApiError::bad("certificate and key paths must be absolute"));
            }
        }
        CheckKind::Mdm { provider } => {
            // Linux has no common MDM enrolment to read
            if c.platforms.is_empty() || c.platforms.iter().any(|p| p != "windows" && p != "macos")
            {
                return Err(ApiError::bad(
                    "MDM enrolment checks run on Windows and macOS: set platforms to windows, macos or both",
                ));
            }
            if let Some(p) = provider {
                if c.platforms != ["windows"] {
                    return Err(ApiError::bad(
                        "only Windows reports the MDM provider: set platforms to windows, or leave the provider out",
                    ));
                }
                if p.trim().is_empty() || p.len() > 128 || p.chars().any(|c| c.is_control()) {
                    return Err(ApiError::bad("give a provider name such as MS DM Server"));
                }
            }
        }
        CheckKind::Defender if c.platforms != ["windows"] => {
            return Err(ApiError::bad("Defender requires the Windows platform"));
        }
        CheckKind::Unsupported => {
            return Err(ApiError::bad("check spec: unknown kind"));
        }
        _ => {}
    }
    Ok(kind)
}

async fn list_checks(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<PostureRow>>> {
    s.require(Perm::View)?;
    Ok(Json(db::posture_checks(&app.db).await?))
}

async fn create_check(
    State(app): State<Arc<App>>,
    s: Session,
    Json(c): Json<PostureRow>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    validate_posture(&app.db, &c).await?;
    if check_row(&app.db, &c.name).await?.is_some() {
        return Err(ApiError::conflict("a check with this name exists"));
    }
    changes::submit(&app, &s, Change::CheckCreate { check: c }, || {
        StatusCode::CREATED.into_response()
    })
    .await
}

async fn update_check(
    State(app): State<Arc<App>>,
    s: Session,
    Path(name): Path<String>,
    Json(mut c): Json<PostureRow>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    c.name = name;
    validate_check_update(&app.db, &mut c).await?;
    changes::submit(&app, &s, Change::CheckUpdate { check: c }, || {
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

async fn check_unused(app: &App, name: &str) -> ApiResult<()> {
    let used: Vec<String> = db::rules(&app.db)
        .await?
        .into_iter()
        .filter(|r| {
            let (src, dst) = r.posture_needed();
            src.iter().chain(&dst).any(|c| c == name)
        })
        .map(|r| r.name)
        .collect();
    if !used.is_empty() {
        return Err(ApiError::conflict(format!(
            "rules still need this check: {}",
            used.join(", ")
        )));
    }
    let profiles: Vec<String> = sqlx::query_scalar(
        "SELECT p.name FROM health_profile_checks c JOIN health_profiles p ON p.id = c.profile_id
         WHERE c.check_name = $1 ORDER BY p.name",
    )
    .bind(name)
    .fetch_all(&app.db)
    .await?;
    if !profiles.is_empty() {
        return Err(ApiError::conflict(format!(
            "health profiles still use this check: {}",
            profiles.join(", ")
        )));
    }
    Ok(())
}

async fn delete_check(
    State(app): State<Arc<App>>,
    s: Session,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    check_unused(&app, &name).await?;
    if check_row(&app.db, &name).await?.is_none() {
        return Err(ApiError::not_found());
    }
    changes::submit(&app, &s, Change::CheckDelete { name }, || {
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

// ---- signals from outside systems -------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignalsReq {
    /// The reporting system, such as `crowdstrike` or `intune`.
    source: String,
    devices: Vec<DeviceSignals>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceSignals {
    /// Device id, or its exact name when that is unique.
    device: String,
    attributes: BTreeMap<String, bool>,
}

/// Records what an EDR, MDM or other outside system says about devices.
/// `external` posture checks judge devices by these reports, which the
/// device itself cannot forge. Devices the controller does not know are
/// listed back rather than failing the whole report.
async fn post_signals(
    State(app): State<Arc<App>>,
    s: Session,
    Json(req): Json<SignalsReq>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::Devices)?;
    if !valid_display_name(&req.source) {
        return Err(ApiError::bad("the source is 1 to 64 printable characters"));
    }
    if req.devices.len() > 5000 {
        return Err(ApiError::bad("at most 5000 devices per report"));
    }
    for d in &req.devices {
        if d.attributes.is_empty() || d.attributes.len() > 32 {
            return Err(ApiError::bad("give 1 to 32 attributes per device"));
        }
        if let Some(a) = d.attributes.keys().find(|a| !valid_attribute(a)) {
            return Err(ApiError::bad(format!(
                "attribute {a:?}: names use letters, digits, '-', '_' and '.' (at most 64)"
            )));
        }
    }
    let devices: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, name FROM devices WHERE state <> 'revoked'")
            .fetch_all(&app.db)
            .await?;
    let mut by_name: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
    for (id, name) in &devices {
        by_name.entry(name.to_lowercase()).or_default().push(*id);
    }
    let ids: BTreeSet<Uuid> = devices.iter().map(|(id, _)| *id).collect();
    let mut unknown = Vec::new();
    let mut ambiguous = Vec::new();
    let mut changes = Vec::new();
    let mut updated = 0usize;
    let t = now();
    let mut tx = app.db.begin().await?;
    for d in &req.devices {
        let id = match d.device.parse::<Uuid>() {
            Ok(id) if ids.contains(&id) => id,
            Ok(_) => {
                unknown.push(d.device.clone());
                continue;
            }
            Err(_) => match by_name.get(&d.device.to_lowercase()).map(Vec::as_slice) {
                Some([id]) => *id,
                Some(_) => {
                    ambiguous.push(d.device.clone());
                    continue;
                }
                None => {
                    unknown.push(d.device.clone());
                    continue;
                }
            },
        };
        for (attribute, value) in &d.attributes {
            let before: Option<bool> = sqlx::query_scalar(
                "SELECT value FROM device_signals WHERE device_id = $1 AND attribute = $2",
            )
            .bind(id)
            .bind(attribute)
            .fetch_optional(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO device_signals (device_id, attribute, value, source, at) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (device_id, attribute) DO UPDATE SET value = EXCLUDED.value, source = EXCLUDED.source, at = EXCLUDED.at",
            )
            .bind(id)
            .bind(attribute)
            .bind(value)
            .bind(&req.source)
            .bind(t)
            .execute(&mut *tx)
            .await?;
            if before != Some(*value) {
                changes.push(json!({ "device": id, "attribute": attribute, "value": value }));
            }
        }
        updated += 1;
    }
    tx.commit().await?;
    // reports usually repeat; only changes go to the audit trail
    if !changes.is_empty() {
        let n = changes.len();
        changes.truncate(100);
        audit::record(
            &app.db,
            &s.actor(),
            "device.signals",
            &req.source,
            json!({ "changed": n, "changes": changes }),
        )
        .await?;
    }
    app.hub.mark_dirty();
    Ok(Json(json!({
        "updated": updated,
        "unknown": unknown,
        "ambiguous": ambiguous,
    })))
}

// ---- just-in-time access ---------------------------------------------------

/// Requestable rules whose sources cover the user.
async fn requestable_for(app: &App, user: Uuid) -> ApiResult<Vec<RuleRow>> {
    rules_for_user(app, user, |r| r.requestable).await
}

/// Enabled allow rules matching `pick` whose sources cover the user
/// (through any of the user's devices, or the user and groups alone if
/// there are none yet).
async fn rules_for_user(
    app: &App,
    user: Uuid,
    pick: impl Fn(&RuleRow) -> bool,
) -> ApiResult<Vec<RuleRow>> {
    let snap = app.live_snapshot().await?;
    let groups = snap.groups_of.get(&user).cloned().unwrap_or_default();
    let mut candidates: Vec<zt_policy::Device> = snap
        .devices
        .values()
        .filter(|d| d.user_id == Some(user))
        .map(|d| zt_policy::Device {
            id: d.id,
            user: Some(user),
            groups: groups.clone(),
            tags: d.tags.iter().cloned().collect(),
            ..Default::default()
        })
        .collect();
    candidates.push(zt_policy::Device {
        user: Some(user),
        groups,
        ..Default::default()
    });
    Ok(snap
        .rules
        .into_iter()
        .filter(|r| r.enabled && r.action == "allow" && pick(r))
        .filter(|r| {
            let pr = r.to_policy();
            candidates
                .iter()
                .any(|d| pr.src.iter().any(|s| s.matches(d)))
        })
        .collect())
}

async fn my_requestable(
    State(app): State<Arc<App>>,
    s: Session,
) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let t = now();
    let settings = db::settings(&app.db).await?;
    Ok(Json(
        requestable_for(&app, s.user.id)
            .await?
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.id, "name": r.name, "dst": r.dst, "ports": r.ports,
                    "max_minutes": r.max_request_minutes.min(settings.max_request_minutes),
                    "status": rule_status(&r, t),
                })
            })
            .collect(),
    ))
}

/// Rules that need recent MFA and cover the user, with when each closes
/// for the user's devices (None: closed until the user verifies again).
async fn my_mfa_rules(
    State(app): State<Arc<App>>,
    s: Session,
) -> ApiResult<Json<serde_json::Value>> {
    let t = now();
    let mfa_at = db::user(&app.db, s.user.id)
        .await?
        .ok_or_else(ApiError::not_found)?
        .mfa_at;
    let rules: Vec<serde_json::Value> =
        rules_for_user(&app, s.user.id, |r| r.mfa_max_age_minutes.is_some())
            .await?
            .into_iter()
            .map(|r| {
                let age = i64::from(r.mfa_max_age_minutes.unwrap_or(0)) * 60;
                let open_until = mfa_at.map(|m| m + age).filter(|e| *e > t);
                json!({
                    "id": r.id, "name": r.name, "dst": r.dst, "ports": r.ports,
                    "mfa_max_age_minutes": r.mfa_max_age_minutes,
                    "requestable": r.requestable,
                    "status": rule_status(&r, t),
                    "open_until": open_until,
                })
            })
            .collect();
    Ok(Json(json!({ "mfa_at": mfa_at, "rules": rules })))
}

#[derive(Deserialize)]
struct NewRequest {
    rule_id: Uuid,
    minutes: i32,
    reason: String,
}

async fn create_request(
    State(app): State<Arc<App>>,
    s: Session,
    Json(r): Json<NewRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let reason = r.reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(ApiError::bad("give a reason (at most 500 characters)"));
    }
    let rule = requestable_for(&app, s.user.id)
        .await?
        .into_iter()
        .find(|x| x.id == r.rule_id)
        .ok_or_else(|| ApiError::forbidden("you cannot request this access"))?;
    let settings = db::settings(&app.db).await?;
    let max = rule.max_request_minutes.min(settings.max_request_minutes);
    if !(5..=max).contains(&r.minutes) {
        return Err(ApiError::bad(format!("ask for 5 to {max} minutes")));
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_requests WHERE user_id = $1 AND rule_id = $2 AND state = 'pending'",
    )
    .bind(s.user.id)
    .bind(rule.id)
    .fetch_one(&app.db)
    .await?;
    if pending > 0 {
        return Err(ApiError::conflict(
            "you already have a request waiting for this",
        ));
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO access_requests (id, rule_id, user_id, reason, minutes, state, created_at) VALUES ($1, $2, $3, $4, $5, 'pending', $6)")
        .bind(id)
        .bind(rule.id)
        .bind(s.user.id)
        .bind(reason)
        .bind(r.minutes)
        .bind(now())
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "access.request",
        &id.to_string(),
        json!({ "rule": rule.name, "minutes": r.minutes, "reason": reason }),
    )
    .await?;
    Ok(Json(json!({ "id": id })))
}

#[derive(Serialize, sqlx::FromRow)]
struct RequestView {
    id: Uuid,
    rule_id: Uuid,
    rule_name: String,
    user_id: Uuid,
    username: String,
    reason: String,
    minutes: i32,
    state: String,
    created_at: i64,
    decided_by: Option<String>,
    decided_at: Option<i64>,
    expires_at: Option<i64>,
}

const REQUEST_SELECT: &str = "SELECT r.id, r.rule_id, ru.name AS rule_name, r.user_id, u.username, r.reason, r.minutes, r.state, r.created_at, d.username AS decided_by, r.decided_at, r.expires_at
     FROM access_requests r JOIN rules ru ON ru.id = r.rule_id JOIN users u ON u.id = r.user_id LEFT JOIN users d ON d.id = r.decided_by";

async fn my_requests(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<RequestView>>> {
    let q = format!("{REQUEST_SELECT} WHERE r.user_id = $1 ORDER BY r.created_at DESC LIMIT 100");
    Ok(Json(
        sqlx::query_as(sqlx::AssertSqlSafe(q))
            .bind(s.user.id)
            .fetch_all(&app.db)
            .await?,
    ))
}

#[derive(Deserialize)]
struct RequestQuery {
    state: Option<String>,
}

async fn list_requests(
    State(app): State<Arc<App>>,
    s: Session,
    Query(q): Query<RequestQuery>,
) -> ApiResult<Json<Vec<RequestView>>> {
    s.require(Perm::View)?;
    let sql = format!(
        "{REQUEST_SELECT} WHERE ($1::TEXT IS NULL OR r.state = $1) ORDER BY (r.state = 'pending') DESC, r.created_at DESC LIMIT 200"
    );
    Ok(Json(
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(q.state)
            .fetch_all(&app.db)
            .await?,
    ))
}

async fn decide(app: &App, s: &Session, id: Uuid, approve: bool) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    let row: Option<(Uuid, String, i32)> =
        sqlx::query_as("SELECT user_id, state, minutes FROM access_requests WHERE id = $1")
            .bind(id)
            .fetch_optional(&app.db)
            .await?;
    let (user, state, minutes) = row.ok_or_else(ApiError::not_found)?;
    if state != "pending" {
        return Err(ApiError::conflict(format!(
            "the request is already {state}"
        )));
    }
    if user == s.user.id {
        return Err(ApiError::forbidden(
            "someone else must decide on your own request",
        ));
    }
    let t = now();
    let n = sqlx::query(
        "UPDATE access_requests SET state = $2, decided_by = $3, decided_at = $4, expires_at = $5 WHERE id = $1 AND state = 'pending'",
    )
    .bind(id)
    .bind(if approve { "approved" } else { "denied" })
    .bind(s.user.id)
    .bind(t)
    .bind(approve.then(|| t + i64::from(minutes) * 60))
    .execute(&app.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict("the request changed; reload"));
    }
    audit::record(
        &app.db,
        &s.actor(),
        if approve {
            "access.approve"
        } else {
            "access.deny"
        },
        &id.to_string(),
        json!({ "minutes": minutes }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn approve_request(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    decide(&app, &s, id, true).await
}

async fn deny_request(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    decide(&app, &s, id, false).await
}

/// Ends a pending or running grant early.
async fn end_request(app: &App, s: &Session, id: Uuid, own_only: bool) -> ApiResult<StatusCode> {
    let row: Option<(Uuid, String)> =
        sqlx::query_as("SELECT user_id, state FROM access_requests WHERE id = $1")
            .bind(id)
            .fetch_optional(&app.db)
            .await?;
    let (user, state) = row.ok_or_else(ApiError::not_found)?;
    if own_only && user != s.user.id {
        return Err(ApiError::not_found());
    }
    if !matches!(state.as_str(), "pending" | "approved") {
        return Err(ApiError::conflict(format!(
            "the request is already {state}"
        )));
    }
    sqlx::query("UPDATE access_requests SET state = 'cancelled', expires_at = LEAST(expires_at, $2) WHERE id = $1")
        .bind(id)
        .bind(now())
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "access.end",
        &id.to_string(),
        json!({ "was": state }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn cancel_request(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    end_request(&app, &s, id, true).await
}

async fn revoke_request(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    end_request(&app, &s, id, false).await
}

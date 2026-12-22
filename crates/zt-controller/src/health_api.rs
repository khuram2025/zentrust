//! Admin API for health profiles, network health requirements and device
//! health (see `health.rs`).
//!
//! Profiles and network requirements are policy: changing them needs the
//! `rules` permission and, with two-person approval on, a second
//! administrator, like posture checks.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::audit::{self, Actor};
use crate::changes::{self, Change};
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::health::{Consequence, MAX_GRACE_SECS, Severity};
use crate::policy;
use crate::util::{now, valid_display_name};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/health-profiles", get(list).post(create))
        .route(
            "/health-profiles/{id}",
            get(read).put(update).delete(remove),
        )
        .route(
            "/networks/{id}/health",
            get(read_network).put(set_network).delete(clear_network),
        )
        .route(
            "/networks/{id}/health/tiers",
            get(crate::tiers::read).post(crate::tiers::preview),
        )
        .route("/devices/{id}/health", get(device_health))
        .route("/devices/{id}/health/timeline", get(device_timeline))
}

/// A profile as administrators write it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub checks: Vec<MemberBody>,
}

/// A check in a profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberBody {
    /// Posture check name.
    pub check: String,
    pub severity: Severity,
    /// How long the check may fail before it counts.
    #[serde(default)]
    pub grace_minutes: u32,
}

/// A network's health requirement as administrators write it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingBody {
    pub profile_id: Uuid,
    /// For unhealthy members. New requirements block the network.
    #[serde(default = "block_network")]
    pub on_unhealthy: Consequence,
    /// For at-risk members.
    #[serde(default = "warn")]
    pub on_at_risk: Consequence,
}

fn block_network() -> Consequence {
    Consequence::BlockNetwork
}

fn warn() -> Consequence {
    Consequence::Warn
}

/// Checks and normalises a profile. `id` is the profile being replaced,
/// if any.
pub(crate) async fn check_profile(
    pool: &sqlx::PgPool,
    id: Option<Uuid>,
    p: &mut ProfileBody,
) -> ApiResult<()> {
    p.name = p.name.trim().to_string();
    p.description = p.description.trim().to_string();
    if !valid_display_name(&p.name) {
        return Err(ApiError::bad("Use a profile name of 1 to 64 characters."));
    }
    if p.description.chars().count() > 200 || p.description.chars().any(char::is_control) {
        return Err(ApiError::bad("description too long"));
    }
    if p.checks.is_empty() || p.checks.len() > 64 {
        return Err(ApiError::bad("A profile has 1 to 64 checks."));
    }
    p.checks.sort_by(|a, b| a.check.cmp(&b.check));
    if p.checks.windows(2).any(|w| w[0].check == w[1].check) {
        return Err(ApiError::bad("Each check can appear only once."));
    }
    let checks: BTreeMap<String, (bool, bool)> = sqlx::query_as::<_, (String, bool, bool)>(
        "SELECT name, device_id IS NOT NULL, network_id IS NOT NULL FROM posture_checks",
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|(n, d, net)| (n, (d, net)))
    .collect();
    for m in &p.checks {
        match checks.get(&m.check) {
            None => {
                return Err(ApiError::bad(format!(
                    "no posture check named {:?}",
                    m.check
                )));
            }
            // the network that requires the profile decides where it applies
            Some((true, _)) | Some((_, true)) => {
                return Err(ApiError::bad(format!(
                    "{:?} is limited to one device or network; profiles use checks for all devices",
                    m.check
                )));
            }
            Some(_) => {}
        }
        if i64::from(m.grace_minutes) * 60 > MAX_GRACE_SECS {
            return Err(ApiError::bad("Grace periods are at most 30 days."));
        }
    }
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM health_profiles WHERE name = $1 AND id IS DISTINCT FROM $2)",
    )
    .bind(&p.name)
    .bind(id)
    .fetch_one(pool)
    .await?;
    if taken {
        return Err(ApiError::conflict("a profile with this name exists"));
    }
    Ok(())
}

/// Checks a network's health requirement.
pub(crate) async fn check_binding(
    pool: &sqlx::PgPool,
    network: &str,
    b: &BindingBody,
) -> ApiResult<()> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mesh_networks WHERE id = $1)")
            .bind(network)
            .fetch_one(pool)
            .await?;
    if !exists {
        return Err(ApiError::not_found());
    }
    let profile: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM health_profiles WHERE id = $1)")
            .bind(b.profile_id)
            .fetch_one(pool)
            .await?;
    if !profile {
        return Err(ApiError::bad("no such health profile"));
    }
    if b.on_unhealthy < b.on_at_risk {
        return Err(ApiError::bad(
            "Treat unhealthy members at least as strictly as at-risk ones.",
        ));
    }
    Ok(())
}

async fn stored_profile(pool: &sqlx::PgPool, id: Uuid) -> ApiResult<Option<ProfileBody>> {
    let Some((name, description)): Option<(String, String)> =
        sqlx::query_as("SELECT name, description FROM health_profiles WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?
    else {
        return Ok(None);
    };
    let checks = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT check_name, severity, grace_secs FROM health_profile_checks
         WHERE profile_id = $1 ORDER BY check_name",
    )
    .bind(id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|(check, severity, grace)| MemberBody {
        check,
        severity: Severity::parse(&severity),
        grace_minutes: u32::try_from(grace / 60).unwrap_or(u32::MAX),
    })
    .collect();
    Ok(Some(ProfileBody {
        name,
        description,
        checks,
    }))
}

async fn stored_binding(pool: &sqlx::PgPool, network: &str) -> ApiResult<Option<BindingBody>> {
    Ok(sqlx::query_as::<_, (Uuid, String, String)>(
        "SELECT profile_id, on_unhealthy, on_at_risk FROM network_health WHERE network_id = $1",
    )
    .bind(network)
    .fetch_optional(pool)
    .await?
    .map(|(profile_id, u, r)| BindingBody {
        profile_id,
        on_unhealthy: Consequence::parse(&u),
        on_at_risk: Consequence::parse(&r),
    }))
}

async fn networks_using(pool: &sqlx::PgPool, profile: Uuid) -> ApiResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT n.name FROM network_health h JOIN mesh_networks n ON n.id = h.network_id
         WHERE h.profile_id = $1 ORDER BY n.name",
    )
    .bind(profile)
    .fetch_all(pool)
    .await?)
}

/// The current state of what a health change replaces, for two-person
/// approval.
pub(crate) async fn current(pool: &sqlx::PgPool, c: &Change) -> ApiResult<Option<Value>> {
    Ok(match c {
        Change::HealthProfilePut { id, .. } | Change::HealthProfileDelete { id } => {
            stored_profile(pool, *id).await?.map(|p| json!(p))
        }
        Change::NetworkHealthPut { network_id, .. } => {
            stored_binding(pool, network_id).await?.map(|b| json!(b))
        }
        _ => None,
    })
}

/// Checks a health change again just before it applies.
pub(crate) async fn recheck(pool: &sqlx::PgPool, c: &mut Change) -> ApiResult<()> {
    match c {
        Change::HealthProfilePut { id, profile } => check_profile(pool, Some(*id), profile).await,
        Change::HealthProfileDelete { id } => {
            let used = networks_using(pool, *id).await?;
            if !used.is_empty() {
                return Err(ApiError::conflict(format!(
                    "networks still require this profile: {}",
                    used.join(", ")
                )));
            }
            Ok(())
        }
        Change::NetworkHealthPut {
            network_id,
            binding: Some(b),
        } => check_binding(pool, network_id, b).await,
        _ => Ok(()),
    }
}

/// Applies a health change and records it.
pub(crate) async fn persist(pool: &sqlx::PgPool, actor: &Actor, c: &Change) -> ApiResult<()> {
    let t = now();
    let mut tx = pool.begin().await?;
    match c {
        Change::HealthProfilePut { id, profile } => {
            let existed: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM health_profiles WHERE id = $1)")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
            sqlx::query(
                "INSERT INTO health_profiles (id, name, description, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $4)
                 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name,
                   description = EXCLUDED.description, updated_at = EXCLUDED.updated_at",
            )
            .bind(id)
            .bind(&profile.name)
            .bind(&profile.description)
            .bind(t)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM health_profile_checks WHERE profile_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            for m in &profile.checks {
                sqlx::query(
                    "INSERT INTO health_profile_checks (profile_id, check_name, severity, grace_secs)
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(id)
                .bind(&m.check)
                .bind(m.severity.as_str())
                .bind(i64::from(m.grace_minutes) * 60)
                .execute(&mut *tx)
                .await?;
            }
            audit::append(
                &mut tx,
                actor,
                if existed {
                    "health.profile_update"
                } else {
                    "health.profile_create"
                },
                &id.to_string(),
                json!(profile),
            )
            .await?;
        }
        Change::HealthProfileDelete { id } => {
            let n = sqlx::query("DELETE FROM health_profiles WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
            audit::append(
                &mut tx,
                actor,
                "health.profile_delete",
                &id.to_string(),
                json!({}),
            )
            .await?;
        }
        Change::NetworkHealthPut {
            network_id,
            binding: Some(b),
        } => {
            sqlx::query(
                "INSERT INTO network_health (network_id, profile_id, on_unhealthy, on_at_risk, updated_at)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (network_id) DO UPDATE SET profile_id = EXCLUDED.profile_id,
                   on_unhealthy = EXCLUDED.on_unhealthy, on_at_risk = EXCLUDED.on_at_risk,
                   updated_at = EXCLUDED.updated_at",
            )
            .bind(network_id)
            .bind(b.profile_id)
            .bind(b.on_unhealthy.as_str())
            .bind(b.on_at_risk.as_str())
            .bind(t)
            .execute(&mut *tx)
            .await?;
            audit::append(&mut tx, actor, "health.network_set", network_id, json!(b)).await?;
        }
        Change::NetworkHealthPut {
            network_id,
            binding: None,
        } => {
            let n = sqlx::query("DELETE FROM network_health WHERE network_id = $1")
                .bind(network_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(ApiError::not_found());
            }
            audit::append(
                &mut tx,
                actor,
                "health.network_clear",
                network_id,
                json!({}),
            )
            .await?;
        }
        _ => return Err(ApiError::bad("not a health change")),
    }
    tx.commit().await?;
    Ok(())
}

// ---- handlers ----------------------------------------------------------------

async fn profile_view(pool: &sqlx::PgPool, id: Uuid) -> ApiResult<Option<Value>> {
    let Some(p) = stored_profile(pool, id).await? else {
        return Ok(None);
    };
    let (created_at, updated_at): (i64, i64) =
        sqlx::query_as("SELECT created_at, updated_at FROM health_profiles WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await?;
    let networks: Vec<String> = sqlx::query_scalar(
        "SELECT network_id FROM network_health WHERE profile_id = $1 ORDER BY network_id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    Ok(Some(json!({
        "id": id, "name": p.name, "description": p.description, "checks": p.checks,
        "networks": networks, "created_at": created_at, "updated_at": updated_at,
    })))
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<Value>>> {
    s.require(Perm::View)?;
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM health_profiles ORDER BY lower(name), id")
            .fetch_all(&app.db)
            .await?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(v) = profile_view(&app.db, id).await? {
            out.push(v);
        }
    }
    Ok(Json(out))
}

async fn read(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    Ok(Json(
        profile_view(&app.db, id)
            .await?
            .ok_or_else(ApiError::not_found)?,
    ))
}

async fn create(
    State(app): State<Arc<App>>,
    s: Session,
    Json(mut profile): Json<ProfileBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    check_profile(&app.db, None, &mut profile).await?;
    let id = Uuid::new_v4();
    changes::submit(
        &app,
        &s,
        Change::HealthProfilePut { id, profile },
        move || (StatusCode::CREATED, Json(json!({ "id": id }))).into_response(),
    )
    .await
}

async fn update(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(mut profile): Json<ProfileBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if stored_profile(&app.db, id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    check_profile(&app.db, Some(id), &mut profile).await?;
    changes::submit(&app, &s, Change::HealthProfilePut { id, profile }, || {
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

async fn remove(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if stored_profile(&app.db, id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    let mut change = Change::HealthProfileDelete { id };
    recheck(&app.db, &mut change).await?;
    changes::submit(&app, &s, change, || StatusCode::NO_CONTENT.into_response()).await
}

async fn read_network(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mesh_networks WHERE id = $1)")
            .bind(&id)
            .fetch_one(&app.db)
            .await?;
    if !exists {
        return Err(ApiError::not_found());
    }
    let Some(b) = stored_binding(&app.db, &id).await? else {
        return Ok(Json(Value::Null));
    };
    let profile: Option<String> =
        sqlx::query_scalar("SELECT name FROM health_profiles WHERE id = $1")
            .bind(b.profile_id)
            .fetch_optional(&app.db)
            .await?;
    let mut v = json!(b);
    v["profile"] = json!(profile);
    // the members' statuses, from one snapshot for the whole network
    let snap = db::snapshot(&app.db).await?;
    let settings = db::settings(&app.db).await?;
    let t = now();
    v["at"] = json!(t);
    v["members"] = json!(network_members(
        &snap,
        &id,
        settings.posture_interval_secs,
        t
    ));
    Ok(Json(v))
}

/// Each approved member's health in `network`, by device name: its status,
/// what applies to it, the checks that fail or have no result, and when the
/// status may change by itself.
pub(crate) fn network_members(
    snap: &db::Snapshot,
    network: &str,
    posture_interval: u64,
    now: i64,
) -> Vec<Value> {
    let mut out: Vec<(String, Uuid, Value)> = snap
        .networks
        .iter()
        .filter(|(_, nets)| nets.contains_key(network))
        .filter_map(|(id, _)| {
            let d = snap.devices.get(id)?;
            let h = crate::health::evaluate(snap, d, posture_interval, now)
                .into_iter()
                .find(|h| h.network_id == network)?;
            let failing: Vec<&crate::health::CheckState> = h
                .checks
                .iter()
                .filter(|c| {
                    matches!(
                        c.outcome,
                        crate::health::Outcome::Fail | crate::health::Outcome::Unknown
                    )
                })
                .collect();
            Some((
                d.name.clone(),
                d.id,
                json!({
                    "device": d.id,
                    "name": d.name,
                    "state": d.state,
                    "status": h.status,
                    "consequence": h.consequence,
                    "failing": failing,
                    "next_change": h.next_change,
                }),
            ))
        })
        .collect();
    out.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    out.into_iter().map(|(_, _, v)| v).collect()
}

async fn set_network(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(binding): Json<BindingBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    check_binding(&app.db, &id, &binding).await?;
    changes::submit(
        &app,
        &s,
        Change::NetworkHealthPut {
            network_id: id,
            binding: Some(binding),
        },
        || StatusCode::NO_CONTENT.into_response(),
    )
    .await
}

async fn clear_network(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if stored_binding(&app.db, &id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    changes::submit(
        &app,
        &s,
        Change::NetworkHealthPut {
            network_id: id,
            binding: None,
        },
        || StatusCode::NO_CONTENT.into_response(),
    )
    .await
}

/// The device's health in each network that has a profile, with the
/// reason: every check of the profile, its weight, its result and its
/// grace state, and what applies because of it.
async fn device_health(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let snap = db::snapshot(&app.db).await?;
    if !snap.devices.contains_key(&id) {
        return Err(ApiError::not_found());
    }
    let settings = db::settings(&app.db).await?;
    let online: BTreeSet<Uuid> = app.hub.connected().await.into_iter().collect();
    let t = now();
    let inputs = policy::build(&snap, settings.posture_interval_secs, &online, t);
    let networks = inputs.health.get(&id).cloned().unwrap_or_default();
    let worst = networks.iter().map(|h| h.status).max();
    Ok(Json(json!({
        "device": id,
        "at": t,
        "worst": worst,
        "quarantine": inputs.quarantine.get(&id),
        "networks": networks,
    })))
}

#[derive(Deserialize)]
struct TimelineQuery {
    network: Option<String>,
    limit: Option<i64>,
}

async fn device_timeline(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Query(q): Query<TimelineQuery>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('at', at, 'network_id', network_id, 'profile_id', profile_id,
           'from', from_status, 'to', to_status, 'consequence', consequence, 'checks', checks)
         FROM health_timeline WHERE device_id = $1 AND ($2::text IS NULL OR network_id = $2)
         ORDER BY at DESC, id DESC LIMIT $3",
    )
    .bind(id)
    .bind(q.network)
    .bind(q.limit.unwrap_or(100).clamp(1, 500))
    .fetch_all(&app.db)
    .await?;
    Ok(Json(json!(rows)))
}

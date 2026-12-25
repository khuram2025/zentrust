//! Two-person approval for policy changes.
//!
//! With the `two_person_approval` setting on, a change to rules or posture
//! checks does not apply when an administrator makes it. It is stored as a
//! pending change, and applies only when a second administrator who may
//! also change policy approves it in a console session. So one stolen
//! administrator account, or one API token, cannot open access alone.
//!
//! - Nobody approves their own change, and API tokens cannot approve.
//! - A change to an existing rule or check records how it looked when the
//!   change was asked for; if it has changed since, approval fails and the
//!   change must be asked for again, so an approver always sees what the
//!   change replaces.
//! - The change is checked again when it is approved (for example, a check
//!   a rule needs may have been deleted meanwhile).
//! - Pending changes lapse after seven days.
//! - Turning the setting off is itself a change a second owner approves.

use crate::App;
use crate::admin_api::{Perm, Role, Session};
use crate::admin_zt::{self, RuleBody};
use crate::audit::{self, Actor};
use crate::db::{self, PostureRow};
use crate::error::{ApiError, ApiResult};
use crate::util::now;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

/// How long a change waits for approval.
pub const PENDING_SECS: i64 = 7 * 24 * 3600;

/// A change that may need a second administrator.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Change {
    RuleCreate {
        id: Uuid,
        rule: RuleBody,
    },
    RuleUpdate {
        id: Uuid,
        rule: RuleBody,
    },
    RuleDelete {
        id: Uuid,
    },
    CheckCreate {
        check: PostureRow,
    },
    CheckUpdate {
        check: PostureRow,
    },
    CheckDelete {
        name: String,
    },
    /// Creates or replaces a health profile (`health_api.rs`).
    HealthProfilePut {
        id: Uuid,
        profile: crate::health_api::ProfileBody,
    },
    HealthProfileDelete {
        id: Uuid,
    },
    /// Sets (or with no binding, removes) a network's health requirement.
    NetworkHealthPut {
        network_id: String,
        binding: Option<crate::health_api::BindingBody>,
    },
    /// Turns a network's "members can reach each other" default on or off
    /// (`firewall_api.rs`).
    NetworkDefaultPut {
        network_id: String,
        members_can_reach: bool,
    },
    /// Creates or replaces a reusable object (`objects.rs`).
    ObjectPut {
        id: Uuid,
        object: crate::objects::ObjectBody,
    },
    ObjectDelete {
        id: Uuid,
    },
    /// Replaces the rules and default of the global section or a network
    /// (`rule_sets.rs`).
    RuleSetPut {
        network: Option<String>,
        content: crate::rule_sets::Content,
        /// Fingerprint of the rule set it was reviewed against.
        over: String,
        note: String,
        /// The version it restores.
        restored: Option<i64>,
        /// Saved access tests that fail with it.
        failing_tests: Vec<String>,
    },
    Route {
        route: crate::route_review::RouteEdit,
    },
    /// Turns two-person approval off.
    ApprovalOff,
}

impl Change {
    /// What the change is about, for lists and the audit trail.
    pub fn target(&self) -> String {
        match self {
            Change::RuleCreate { id, .. }
            | Change::RuleUpdate { id, .. }
            | Change::RuleDelete { id } => id.to_string(),
            Change::CheckCreate { check } | Change::CheckUpdate { check } => check.name.clone(),
            Change::CheckDelete { name } => name.clone(),
            Change::HealthProfilePut { id, .. } | Change::HealthProfileDelete { id } => {
                id.to_string()
            }
            Change::NetworkHealthPut { network_id, .. }
            | Change::NetworkDefaultPut { network_id, .. } => network_id.clone(),
            Change::ObjectPut { id, .. } | Change::ObjectDelete { id } => id.to_string(),
            Change::RuleSetPut { network, .. } => {
                network.clone().unwrap_or_else(|| "global".into())
            }
            Change::Route { route } => route.target(),
            Change::ApprovalOff => "two_person_approval".into(),
        }
    }

    /// What the asker and the approver must both be allowed to do. Only
    /// owners can ask to turn approval off (it is a setting), but a policy
    /// admin can approve that, so a site with one owner is never stuck.
    fn perm(&self) -> Perm {
        if let Self::Route { route } = self {
            route.perm()
        } else {
            Perm::Rules
        }
    }
}

/// The current state of what a change replaces (None for something new).
async fn current(app: &App, c: &Change) -> ApiResult<Option<Value>> {
    Ok(match c {
        Change::Route { .. } => return Err(ApiError::bad("use route review")),
        Change::RuleUpdate { id, .. } | Change::RuleDelete { id } => admin_zt::rule_body(app, *id)
            .await?
            .map(|b| serde_json::to_value(b).unwrap_or_default()),
        Change::CheckUpdate { check } => admin_zt::check_row(&app.db, &check.name)
            .await?
            .map(|r| serde_json::to_value(r).unwrap_or_default()),
        Change::CheckDelete { name } => admin_zt::check_row(&app.db, name)
            .await?
            .map(|r| serde_json::to_value(r).unwrap_or_default()),
        Change::HealthProfilePut { .. }
        | Change::HealthProfileDelete { .. }
        | Change::NetworkHealthPut { .. } => crate::health_api::current(&app.db, c).await?,
        Change::NetworkDefaultPut { .. } => crate::firewall_api::current(&app.db, c).await?,
        Change::ObjectPut { id, .. } | Change::ObjectDelete { id } => {
            crate::objects::current(app, *id).await?
        }
        Change::RuleSetPut { network, .. } => {
            crate::rule_sets::current(app, network.as_deref()).await?
        }
        Change::RuleCreate { .. } | Change::CheckCreate { .. } | Change::ApprovalOff => None,
    })
}

/// Whether two-person approval is on.
pub async fn required(app: &App) -> ApiResult<bool> {
    Ok(db::settings(&app.db).await?.two_person_approval)
}

/// Applies the change now, or, with two-person approval on, stores it for
/// a second administrator and answers 202 with its id.
pub async fn submit(
    app: &App,
    s: &Session,
    change: Change,
    done: impl FnOnce() -> Response,
) -> ApiResult<Response> {
    if !required(app).await? {
        admin_zt::apply_policy_change(app, &s.actor(), &change).await?;
        return Ok(done());
    }
    let id = queue(app, s, change).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "pending": id, "message": "sent to a second administrator for approval" })),
    )
        .into_response())
}

/// Stores a change for approval.
pub async fn queue(app: &App, s: &Session, change: Change) -> ApiResult<Uuid> {
    let id = Uuid::new_v4();
    let before = current(app, &change).await?;
    let body = serde_json::to_value(&change).unwrap_or_default();
    sqlx::query(
        "INSERT INTO change_requests (id, change, before, requested_by, requested_via, created_at, state)
         VALUES ($1, $2, $3, $4, $5, $6, 'pending')",
    )
    .bind(id)
    .bind(&body)
    .bind(&before)
    .bind(s.user.id)
    .bind(s.token.as_deref())
    .bind(now())
    .execute(&app.db)
    .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "change.request",
        &id.to_string(),
        json!({ "change": body, "target": change.target() }),
    )
    .await?;
    Ok(id)
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/changes", get(list))
        .route("/changes/{id}/approve", post(approve))
        .route("/changes/{id}/reject", post(reject))
        .route("/changes/{id}/cancel", post(cancel))
}

#[derive(sqlx::FromRow)]
pub(crate) struct Row {
    pub(crate) id: Uuid,
    change: Value,
    pub(crate) before: Option<Value>,
    pub(crate) requested_by: Uuid,
    requested_via: Option<String>,
    created_at: i64,
    state: String,
    decided_by: Option<Uuid>,
    decided_at: Option<i64>,
    note: String,
}

#[derive(Serialize)]
struct View {
    id: Uuid,
    change: Value,
    before: Option<Value>,
    requested_by: String,
    requested_via: Option<String>,
    created_at: i64,
    /// pending, approved, rejected, cancelled, failed or expired.
    state: String,
    decided_by: Option<String>,
    decided_at: Option<i64>,
    note: String,
    expires_at: i64,
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<View>>> {
    s.require(Perm::View)?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, change, before, requested_by, requested_via, created_at, state, decided_by, decided_at, note
         FROM change_requests ORDER BY (state = 'pending') DESC, created_at DESC LIMIT 200",
    )
    .fetch_all(&app.db)
    .await?;
    let names: std::collections::BTreeMap<Uuid, String> =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, username FROM users")
            .fetch_all(&app.db)
            .await?
            .into_iter()
            .collect();
    let name = |u: Uuid| {
        names
            .get(&u)
            .cloned()
            .unwrap_or_else(|| "(deleted user)".into())
    };
    let t = now();
    Ok(Json(
        rows.into_iter()
            .map(|r| View {
                state: if r.state == "pending" && r.created_at + PENDING_SECS <= t {
                    "expired".into()
                } else {
                    r.state
                },
                id: r.id,
                change: r.change,
                before: r.before,
                requested_by: name(r.requested_by),
                requested_via: r.requested_via,
                created_at: r.created_at,
                decided_by: r.decided_by.map(name),
                decided_at: r.decided_at,
                note: r.note,
                expires_at: r.created_at + PENDING_SECS,
            })
            .collect(),
    ))
}

/// Loads a pending, unexpired change.
async fn pending(app: &App, id: Uuid) -> ApiResult<Row> {
    let r: Row = sqlx::query_as(
        "SELECT id, change, before, requested_by, requested_via, created_at, state, decided_by, decided_at, note
         FROM change_requests WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if r.state != "pending" {
        return Err(ApiError::conflict(format!(
            "this change is already {}",
            r.state
        )));
    }
    if r.created_at + PENDING_SECS <= now() {
        return Err(ApiError::conflict(
            "this change waited too long; ask for it again",
        ));
    }
    Ok(r)
}

/// Moves a pending change to its final state, once.
async fn decide(app: &App, id: Uuid, state: &str, by: Uuid, note: &str) -> ApiResult<()> {
    let n = sqlx::query(
        "UPDATE change_requests SET state = $2, decided_by = $3, decided_at = $4, note = $5
         WHERE id = $1 AND state = 'pending'",
    )
    .bind(id)
    .bind(state)
    .bind(by)
    .bind(now())
    .bind(note)
    .execute(&app.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict("someone else decided this change first"));
    }
    Ok(())
}

#[derive(Deserialize, Default)]
struct Note {
    #[serde(default)]
    note: String,
}

fn check_note(n: &Note) -> ApiResult<()> {
    if n.note.chars().count() > 500 || n.note.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ApiError::bad("notes are at most 500 characters"));
    }
    Ok(())
}

async fn approve(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    body: Option<Json<Note>>,
) -> ApiResult<Json<Value>> {
    let note = body.map(|b| b.0).unwrap_or_default();
    check_note(&note)?;
    let r = pending(&app, id).await?;
    let mut change: Change = serde_json::from_value(r.change.clone())
        .map_err(|e| ApiError::bad(format!("stored change unreadable: {e}")))?;
    s.require(change.perm())?;
    if s.token.is_some() {
        return Err(ApiError::forbidden(
            "approve changes in a console session, not with an API token",
        ));
    }
    if r.requested_by == s.user.id {
        return Err(ApiError::forbidden(
            "a second administrator must approve your change",
        ));
    }
    if let Change::Route { route } = &change {
        return route.approve(&app, &s, &r, &note.note).await;
    }
    // the person who asked must still be allowed to make the change
    let requester = db::user(&app.db, r.requested_by).await?;
    let still_allowed = requester.as_ref().is_some_and(|u| {
        !u.disabled
            && u.admin_role
                .as_deref()
                .and_then(Role::parse)
                .is_some_and(|role| role.can(change.perm()))
    });
    let why = if !still_allowed {
        Some("the administrator who asked for it may no longer make it".to_string())
    } else if current(&app, &change).await? != r.before {
        Some("what it changes has changed since; ask for it again".to_string())
    } else {
        admin_zt::recheck(&app, &mut change)
            .await
            .err()
            .map(|e| e.message)
    };
    if let Some(why) = why {
        decide(&app, id, "failed", s.user.id, &why).await?;
        audit::record(
            &app.db,
            &s.actor(),
            "change.failed",
            &id.to_string(),
            json!({ "why": why }),
        )
        .await?;
        return Err(ApiError::conflict(why));
    }
    decide(&app, id, "approved", s.user.id, &note.note).await?;
    audit::record(
        &app.db,
        &s.actor(),
        "change.approve",
        &id.to_string(),
        json!({ "target": change.target(), "note": note.note }),
    )
    .await?;
    let who = requester.map(|u| u.username).unwrap_or_default();
    let actor = Actor::User(format!("{who} (approved by {})", s.user.username));
    match &change {
        Change::ApprovalOff => {
            let mut st = db::settings(&app.db).await?;
            st.two_person_approval = false;
            db::save_settings(&app.db, &st).await?;
            audit::record(
                &app.db,
                &actor,
                "settings.update",
                "general",
                json!({ "two_person_approval": false }),
            )
            .await?;
        }
        c => admin_zt::apply_policy_change(&app, &actor, c).await?,
    }
    Ok(Json(json!({ "applied": true, "target": change.target() })))
}

async fn reject(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    body: Option<Json<Note>>,
) -> ApiResult<StatusCode> {
    let note = body.map(|b| b.0).unwrap_or_default();
    check_note(&note)?;
    let r = pending(&app, id).await?;
    let change: Change = serde_json::from_value(r.change)
        .map_err(|e| ApiError::bad(format!("stored change unreadable: {e}")))?;
    s.require(change.perm())?;
    decide(&app, id, "rejected", s.user.id, &note.note).await?;
    audit::record(
        &app.db,
        &s.actor(),
        "change.reject",
        &id.to_string(),
        json!({ "target": change.target(), "note": note.note }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn cancel(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let r = pending(&app, id).await?;
    if r.requested_by != s.user.id {
        return Err(ApiError::forbidden(
            "only the administrator who asked can withdraw it",
        ));
    }
    decide(&app, id, "cancelled", s.user.id, "").await?;
    audit::record(
        &app.db,
        &s.actor(),
        "change.cancel",
        &id.to_string(),
        json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Administrators who could approve policy changes (enabled owners and
/// policy admins).
pub async fn approvers(app: &App) -> ApiResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE NOT disabled AND admin_role IN ('owner', 'policy_admin')",
    )
    .fetch_one(&app.db)
    .await?)
}

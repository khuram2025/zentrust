//! API tokens for automation: scripts, CI jobs and infrastructure-as-code
//! tools call the admin API with `Authorization: Bearer ztk_...` instead of
//! a browser session.
//!
//! - Only an owner, signed in to the console with MFA, can create or revoke
//!   tokens; a token can never create another token.
//! - A token has its own role (often less than owner) and must expire,
//!   within a year.
//! - It works only while the owner who made it is still an enabled owner,
//!   so removing that person also disables their tokens.
//! - It cannot use personal endpoints (`/api/me/...`), sign in or out, or
//!   approve device enrolments for its owner.
//! - Only a SHA-256 of the token is stored; the token is shown once.
//! - Every change made with a token is audited as `user (token NAME)`.

use crate::App;
use crate::admin_api::{Perm, Role, Session};
use crate::audit;
use crate::auth;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::util::{now, random, valid_display_name};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{delete, get};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

/// Prefix of every token, so secret scanners can spot leaked ones.
pub const PREFIX: &str = "ztk_";
/// Longest allowed lifetime.
pub const MAX_DAYS: i64 = 365;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/tokens", get(list).post(create))
        .route("/tokens/{id}", delete(revoke))
}

/// The bearer token in a request, if it has one.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

/// Checks a bearer token and returns the session it stands for.
pub async fn session(app: &App, token: &str) -> ApiResult<Session> {
    let no = || ApiError::unauthorized("invalid or expired API token");
    let raw = token
        .strip_prefix(PREFIX)
        .and_then(|t| URL_SAFE_NO_PAD.decode(t).ok())
        .filter(|r| r.len() == 32)
        .ok_or_else(no)?;
    let hash = auth::sha256(&raw);
    let t = now();
    let row: Option<(Uuid, String, String, Uuid)> = sqlx::query_as(
        "UPDATE api_tokens SET last_used_at = $2
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2
         RETURNING id, name, role, created_by",
    )
    .bind(&hash)
    .bind(t)
    .fetch_optional(&app.db)
    .await?;
    let (_, name, role, owner) = row.ok_or_else(no)?;
    let user = db::user(&app.db, owner).await?.ok_or_else(no)?;
    let owner_still = user.admin_role.as_deref().and_then(Role::parse) == Some(Role::Owner);
    if user.disabled || !owner_still {
        return Err(ApiError::forbidden(
            "the owner who created this API token can no longer use it",
        ));
    }
    Ok(Session {
        user,
        role: crate::roles::resolve(&app.db, Some(&role)).await?,
        token: Some(name),
    })
}

#[derive(Serialize, sqlx::FromRow)]
struct TokenRow {
    id: Uuid,
    name: String,
    role: String,
    created_by: String,
    created_at: i64,
    expires_at: i64,
    last_used_at: Option<i64>,
    revoked_at: Option<i64>,
}

fn console_only(s: &Session) -> ApiResult<()> {
    s.require(Perm::Admins)?;
    if s.token.is_some() {
        return Err(ApiError::forbidden(
            "API tokens are managed in the console, not with another token",
        ));
    }
    Ok(())
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<TokenRow>>> {
    s.require(Perm::View)?;
    let rows = sqlx::query_as::<_, TokenRow>(
        "SELECT t.id, t.name, t.role, u.username AS created_by, t.created_at, t.expires_at,
                t.last_used_at, t.revoked_at
         FROM api_tokens t JOIN users u ON u.id = t.created_by
         ORDER BY t.created_at DESC",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct CreateReq {
    name: String,
    role: String,
    expires_in_days: i64,
}

async fn create(
    State(app): State<Arc<App>>,
    s: Session,
    Json(req): Json<CreateReq>,
) -> ApiResult<Json<serde_json::Value>> {
    console_only(&s)?;
    if !valid_display_name(&req.name) {
        return Err(ApiError::bad("name: 1 to 64 printable characters"));
    }
    if crate::roles::resolve(&app.db, Some(&req.role))
        .await?
        .is_none()
    {
        return Err(ApiError::bad(
            "role: owner, network_admin, policy_admin, helpdesk, auditor or a custom role",
        ));
    }
    let role = req.role.as_str();
    if !(1..=MAX_DAYS).contains(&req.expires_in_days) {
        return Err(ApiError::bad(format!(
            "expires_in_days: 1 to {MAX_DAYS} (tokens must expire)"
        )));
    }
    let raw = random::<32>();
    let id = Uuid::new_v4();
    let t = now();
    let expires_at = t + req.expires_in_days * 86_400;
    sqlx::query(
        "INSERT INTO api_tokens (id, name, token_hash, role, created_by, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(&req.name)
    .bind(auth::sha256(&raw))
    .bind(role)
    .bind(s.user.id)
    .bind(t)
    .bind(expires_at)
    .execute(&app.db)
    .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "token.create",
        &req.name,
        json!({ "id": id, "role": role, "expires_at": expires_at }),
    )
    .await?;
    Ok(Json(json!({
        "id": id,
        "name": req.name,
        "role": role,
        "expires_at": expires_at,
        "token": format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw)),
    })))
}

async fn revoke(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    console_only(&s)?;
    let name: Option<String> = sqlx::query_scalar(
        "UPDATE api_tokens SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING name",
    )
    .bind(id)
    .bind(now())
    .fetch_optional(&app.db)
    .await?;
    let name = name.ok_or_else(ApiError::not_found)?;
    audit::record(
        &app.db,
        &s.actor(),
        "token.revoke",
        &name,
        json!({ "id": id }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

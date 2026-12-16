//! Custom administrator roles (ADR 0013).
//!
//! An owner can define roles beyond the five built-in ones: a name and a
//! set of permissions out of devices, setup keys, users, groups and rules.
//! Every role can view; managing administrators, settings, updates, the
//! network lock and API tokens (`admins`) stays with owners and is never
//! part of a custom role. Users and API tokens carry the role by name, and
//! the name is looked up on every request, so changing a role's
//! permissions takes effect at once. A role in use cannot be deleted.

use crate::App;
use crate::admin_api::{Perm, Role, Session};
use crate::audit;
use crate::error::{ApiError, ApiResult};
use crate::util::now;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

/// Permissions a custom role may include.
pub const GRANTABLE: [Perm; 5] = [
    Perm::Devices,
    Perm::SetupKeys,
    Perm::Users,
    Perm::Groups,
    Perm::Rules,
];

const BUILT_IN: [Role; 5] = [
    Role::Owner,
    Role::NetworkAdmin,
    Role::PolicyAdmin,
    Role::Helpdesk,
    Role::Auditor,
];

/// The role a user or token carries, built-in or custom. `None` for no
/// role or a name that no longer exists.
pub async fn resolve(db: &PgPool, name: Option<&str>) -> sqlx::Result<Option<Role>> {
    let Some(name) = name else {
        return Ok(None);
    };
    if let Some(r) = Role::parse(name) {
        return Ok(Some(r));
    }
    let perms: Option<Vec<String>> =
        sqlx::query_scalar("SELECT permissions FROM admin_roles WHERE name = $1")
            .bind(name)
            .fetch_optional(db)
            .await?;
    Ok(perms.map(|p| Role::Custom(bits(&p))))
}

/// The bit set for permission names; unknown names and `admins` count for
/// nothing.
pub fn bits(names: &[String]) -> u8 {
    names
        .iter()
        .filter_map(|n| Perm::parse(n))
        .filter(|p| GRANTABLE.contains(p))
        .fold(0, |b, p| b | p.bit())
}

/// Whether `name` can be a custom role's name.
pub fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && name.as_bytes()[0].is_ascii_lowercase()
        && Role::parse(name).is_none()
        && name != "custom"
}

#[derive(Serialize)]
struct RoleView {
    name: String,
    description: String,
    permissions: Vec<&'static str>,
    built_in: bool,
    /// Users and unrevoked API tokens that carry it.
    users: i64,
    tokens: i64,
}

#[derive(Deserialize)]
struct RoleReq {
    name: Option<String>,
    #[serde(default)]
    description: String,
    permissions: Vec<String>,
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/roles", get(list).post(create))
        .route("/roles/{name}", put(update).delete(remove))
}

async fn uses(app: &App, name: &str) -> ApiResult<(i64, i64)> {
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE admin_role = $1")
        .bind(name)
        .fetch_one(&app.db)
        .await?;
    let tokens: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_tokens WHERE role = $1 AND revoked_at IS NULL AND expires_at > $2",
    )
    .bind(name)
    .bind(now())
    .fetch_one(&app.db)
    .await?;
    Ok((users, tokens))
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<RoleView>>> {
    s.require(Perm::View)?;
    let mut out = Vec::new();
    for r in BUILT_IN {
        let (users, tokens) = uses(&app, r.as_str()).await?;
        out.push(RoleView {
            name: r.as_str().into(),
            description: String::new(),
            permissions: r.permissions(),
            built_in: true,
            users,
            tokens,
        });
    }
    let rows: Vec<(String, String, Vec<String>)> =
        sqlx::query_as("SELECT name, description, permissions FROM admin_roles ORDER BY name")
            .fetch_all(&app.db)
            .await?;
    for (name, description, perms) in rows {
        let (users, tokens) = uses(&app, &name).await?;
        out.push(RoleView {
            permissions: Role::Custom(bits(&perms)).permissions(),
            name,
            description,
            built_in: false,
            users,
            tokens,
        });
    }
    Ok(Json(out))
}

/// Checks and normalizes the permission names of a request.
fn permissions(req: &RoleReq) -> ApiResult<Vec<String>> {
    if req.description.chars().count() > 200 {
        return Err(ApiError::bad("description: at most 200 characters"));
    }
    let mut out: Vec<String> = Vec::new();
    for n in &req.permissions {
        match Perm::parse(n) {
            Some(Perm::View) => {}
            Some(Perm::Admins) => {
                return Err(ApiError::bad(
                    "managing administrators and settings stays with owners",
                ));
            }
            Some(p) if !out.iter().any(|o| o == p.as_str()) => out.push(p.as_str().into()),
            Some(_) => {}
            None => {
                return Err(ApiError::bad(format!(
                    "unknown permission {n:?}; use devices, setup_keys, users, groups or rules"
                )));
            }
        }
    }
    // stored in a fixed order
    out.sort_by_key(|n| Perm::parse(n).map(|p| p as u8));
    Ok(out)
}

async fn create(
    State(app): State<Arc<App>>,
    s: Session,
    Json(req): Json<RoleReq>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Admins)?;
    let name = req.name.clone().unwrap_or_default();
    if !valid_name(&name) {
        return Err(ApiError::bad(
            "name: 1 to 32 lowercase letters, digits, '_' or '-', starting with a letter, and not a built-in role",
        ));
    }
    let perms = permissions(&req)?;
    let n = sqlx::query(
        "INSERT INTO admin_roles (name, description, permissions, created_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING",
    )
    .bind(&name)
    .bind(req.description.trim())
    .bind(&perms)
    .bind(now())
    .execute(&app.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict("a role with that name exists"));
    }
    audit::record(
        &app.db,
        &s.actor(),
        "role.create",
        &name,
        json!({ "permissions": perms, "description": req.description.trim() }),
    )
    .await?;
    Ok(StatusCode::CREATED)
}

async fn update(
    State(app): State<Arc<App>>,
    s: Session,
    Path(name): Path<String>,
    Json(req): Json<RoleReq>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Admins)?;
    if Role::parse(&name).is_some() {
        return Err(ApiError::bad("built-in roles cannot be changed"));
    }
    let perms = permissions(&req)?;
    let mut tx = app.db.begin().await?;
    let before: Option<Vec<String>> =
        sqlx::query_scalar("SELECT permissions FROM admin_roles WHERE name = $1 FOR UPDATE")
            .bind(&name)
            .fetch_optional(&mut *tx)
            .await?;
    let before = before.ok_or_else(ApiError::not_found)?;
    sqlx::query("UPDATE admin_roles SET description = $2, permissions = $3 WHERE name = $1")
        .bind(&name)
        .bind(req.description.trim())
        .bind(&perms)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    audit::record(
        &app.db,
        &s.actor(),
        "role.update",
        &name,
        json!({ "before": before, "permissions": perms, "description": req.description.trim() }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(app): State<Arc<App>>,
    s: Session,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Admins)?;
    if Role::parse(&name).is_some() {
        return Err(ApiError::bad("built-in roles cannot be deleted"));
    }
    // A role given to someone at the very moment it is deleted leaves them
    // with no permissions: unknown names fail closed.
    let mut tx = app.db.begin().await?;
    let found: Option<String> =
        sqlx::query_scalar("SELECT name FROM admin_roles WHERE name = $1 FOR UPDATE")
            .bind(&name)
            .fetch_optional(&mut *tx)
            .await?;
    if found.is_none() {
        return Err(ApiError::not_found());
    }
    let (users, tokens) = uses(&app, &name).await?;
    if users > 0 || tokens > 0 {
        return Err(ApiError::conflict(format!(
            "{users} users and {tokens} API tokens have this role; give them another one first"
        )));
    }
    sqlx::query("DELETE FROM admin_roles WHERE name = $1")
        .bind(&name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    audit::record(&app.db, &s.actor(), "role.delete", &name, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_roles_never_manage_admins() {
        let r = Role::Custom(bits(&["rules".into(), "admins".into(), "nope".into()]));
        assert!(r.can(Perm::View));
        assert!(r.can(Perm::Rules));
        assert!(!r.can(Perm::Admins));
        assert!(!r.can(Perm::Devices));
        assert_eq!(r.permissions(), ["view", "rules"]);
        // even a bit set that claims it
        assert!(!Role::Custom(0xff).can(Perm::Admins));
        assert_eq!(Role::Custom(0).permissions(), ["view"]);
        assert!(valid_name("vpn-helpdesk"));
        for bad in [
            "",
            "Owner",
            "owner",
            "auditor",
            "custom",
            "1st",
            "a b",
            &"x".repeat(33),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert_eq!(Role::parse("custom"), None);
    }
}

//! Directory sync over SCIM 2.0 (RFC 7643, RFC 7644), so users and groups
//! come from the customer's directory (Entra ID, Okta, JumpCloud and
//! others) and leavers lose access as soon as the directory says so.
//!
//! - Served at `/scim/v2` on the admin listener. Only API tokens
//!   (`Authorization: Bearer ztk_...`) are accepted, never console cookies,
//!   so no browser can be tricked into calling it. The token's role needs
//!   the users and groups permissions (owner or network admin).
//! - Users the directory creates have no password: they sign in with single
//!   sign-on. Setting `active` false disables the user, which takes their
//!   devices out of the mesh within seconds and ends their console
//!   sessions; deleting the user deletes their devices too.
//! - A group keeps the name rules use (`group:NAME`) when the directory
//!   renames it; the directory's name is shown beside it.
//! - Admin roles are never set over SCIM, and the last enabled owner can be
//!   neither disabled nor deleted.
//! - Supported: Users and Groups (list with `eq` filters and paging, get,
//!   create, replace, patch, delete), ServiceProviderConfig, ResourceTypes
//!   and Schemas.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::audit;
use crate::error::ApiError;
use crate::util::now;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const MAX_PAGE: i64 = 200;

/// A SCIM error response.
pub struct ScimError {
    status: StatusCode,
    scim_type: Option<&'static str>,
    detail: String,
}

impl ScimError {
    fn new(status: StatusCode, scim_type: Option<&'static str>, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
        }
    }
    fn bad(t: &'static str, d: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some(t), d)
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, None, "not found")
    }
    fn conflict(d: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, Some("uniqueness"), d)
    }
}

impl From<ApiError> for ScimError {
    fn from(e: ApiError) -> Self {
        Self::new(e.status, None, e.message)
    }
}

impl From<sqlx::Error> for ScimError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::from(e).into()
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut body = json!({
            "schemas": [ERROR],
            "status": self.status.as_u16().to_string(),
            "detail": self.detail,
        });
        if let Some(t) = self.scim_type {
            body["scimType"] = json!(t);
        }
        scim_json(self.status, body)
    }
}

type ScimResult<T> = Result<T, ScimError>;

fn scim_json(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/scim+json")],
        body.to_string(),
    )
        .into_response()
}

fn ok(body: Value) -> ScimResult<Response> {
    Ok(scim_json(StatusCode::OK, body))
}

/// Only API tokens whose role may manage users and groups.
fn allowed(s: &Session) -> ScimResult<()> {
    if s.token.is_none() {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            None,
            "SCIM takes an API token (Authorization: Bearer ztk_...)",
        ));
    }
    s.require(Perm::Users)?;
    s.require(Perm::Groups)?;
    Ok(())
}

pub fn router(app: Arc<App>) -> Router {
    let r = Router::new()
        .route("/Users", get(list_users).post(create_user))
        .route(
            "/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/Groups", get(list_groups).post(create_group))
        .route(
            "/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .route("/ServiceProviderConfig", get(service_provider_config))
        .route("/ResourceTypes", get(resource_types))
        .route("/Schemas", get(schemas))
        .with_state(app);
    Router::new().nest("/scim/v2", r)
}

// ---- filters and paging ------------------------------------------------------

/// `attr eq "value"`, the only filter directories need for provisioning.
fn parse_filter(f: &str) -> ScimResult<(String, String)> {
    let f = f.trim();
    let mut parts = f.splitn(3, char::is_whitespace);
    let (Some(attr), Some(op), Some(value)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ScimError::bad(
            "invalidFilter",
            "use: attribute eq \"value\"",
        ));
    };
    if !op.eq_ignore_ascii_case("eq") {
        return Err(ScimError::bad(
            "invalidFilter",
            "only eq filters are supported",
        ));
    }
    let value = value.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or_else(|| ScimError::bad("invalidFilter", "the value must be quoted"))?
        .replace("\\\"", "\"");
    Ok((attr.to_ascii_lowercase(), value))
}

#[derive(Deserialize)]
struct ListQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<i64>,
    count: Option<i64>,
}

fn page(q: &ListQuery) -> (i64, i64) {
    let start = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).clamp(0, MAX_PAGE);
    (start, count)
}

fn list_response(total: usize, start: i64, items: Vec<Value>) -> Value {
    json!({
        "schemas": [LIST],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": items.len(),
        "Resources": items,
    })
}

fn iso(t: i64) -> String {
    // RFC 3339 in UTC without a date library: days from civil (Howard Hinnant)
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// SCIM booleans sometimes arrive as strings ("True", "false").
fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

// ---- users -----------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct UserRec {
    id: Uuid,
    username: String,
    display_name: String,
    disabled: bool,
    external_id: Option<String>,
    admin_role: Option<String>,
    created_at: i64,
}

macro_rules! user_cols {
    () => {
        "id, username, display_name, disabled, external_id, admin_role, created_at"
    };
}

async fn user_groups(app: &App, user: Uuid) -> ScimResult<Vec<Value>> {
    let rows: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT g.id, g.name, g.display_name FROM group_members m JOIN groups g ON g.name = m.group_name
         WHERE m.user_id = $1 ORDER BY g.name",
    )
    .bind(user)
    .fetch_all(&app.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, display)| {
            json!({ "value": id, "display": display.unwrap_or(name), "$ref": format!("/scim/v2/Groups/{id}") })
        })
        .collect())
}

async fn user_json(app: &App, u: &UserRec) -> ScimResult<Value> {
    let mut v = json!({
        "schemas": [USER],
        "id": u.id,
        "userName": u.username,
        "displayName": u.display_name,
        "name": { "formatted": u.display_name },
        "active": !u.disabled,
        "groups": user_groups(app, u.id).await?,
        "meta": {
            "resourceType": "User",
            "created": iso(u.created_at),
            "location": format!("/scim/v2/Users/{}", u.id),
        },
    });
    if let Some(e) = &u.external_id {
        v["externalId"] = json!(e);
    }
    Ok(v)
}

async fn load_user(app: &App, id: Uuid) -> ScimResult<UserRec> {
    sqlx::query_as(concat!(
        "SELECT ",
        user_cols!(),
        " FROM users WHERE id = $1 AND ldap_id IS NULL"
    ))
    .bind(id)
    .fetch_optional(&app.db)
    .await?
    .ok_or_else(ScimError::not_found)
}

async fn list_users(
    State(app): State<Arc<App>>,
    s: Session,
    Query(q): Query<ListQuery>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let (start, count) = page(&q);
    let rows: Vec<UserRec> = match &q.filter {
        None => {
            sqlx::query_as(concat!(
                "SELECT ",
                user_cols!(),
                " FROM users WHERE ldap_id IS NULL ORDER BY created_at, id"
            ))
            .fetch_all(&app.db)
            .await?
        }
        Some(f) => {
            let (attr, value) = parse_filter(f)?;
            let q = match attr.as_str() {
                "username" => concat!(
                    "SELECT ",
                    user_cols!(),
                    " FROM users WHERE lower(username) = lower($1) AND ldap_id IS NULL ORDER BY created_at, id"
                ),
                "externalid" => concat!(
                    "SELECT ",
                    user_cols!(),
                    " FROM users WHERE external_id = $1 AND ldap_id IS NULL ORDER BY created_at, id"
                ),
                "id" => concat!(
                    "SELECT ",
                    user_cols!(),
                    " FROM users WHERE id::text = $1 AND ldap_id IS NULL ORDER BY created_at, id"
                ),
                _ => {
                    return Err(ScimError::bad(
                        "invalidFilter",
                        "filter on userName, externalId or id",
                    ));
                }
            };
            sqlx::query_as(q).bind(value).fetch_all(&app.db).await?
        }
    };
    let total = rows.len();
    let mut items = Vec::new();
    for u in rows.iter().skip((start - 1) as usize).take(count as usize) {
        items.push(user_json(&app, u).await?);
    }
    ok(list_response(total, start, items))
}

async fn get_user(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let u = load_user(&app, id).await?;
    ok(user_json(&app, &u).await?)
}

/// The user fields a directory may set.
#[derive(Default, Debug)]
struct UserFields {
    username: Option<String>,
    display_name: Option<String>,
    active: Option<bool>,
    external_id: Option<Option<String>>,
}

fn display_of(v: &Value) -> Option<String> {
    v.get("displayName")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            let n = v.get("name")?;
            n.get("formatted")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    let parts: Vec<&str> = ["givenName", "familyName"]
                        .iter()
                        .filter_map(|k| n.get(*k).and_then(Value::as_str))
                        .collect();
                    (!parts.is_empty()).then(|| parts.join(" "))
                })
        })
}

fn user_fields(v: &Value) -> ScimResult<UserFields> {
    let mut f = UserFields {
        username: v
            .get("userName")
            .and_then(Value::as_str)
            .map(str::to_string),
        display_name: display_of(v),
        active: v.get("active").and_then(as_bool),
        external_id: v.get("externalId").map(|e| e.as_str().map(str::to_string)),
    };
    check_fields(&mut f)?;
    Ok(f)
}

fn check_fields(f: &mut UserFields) -> ScimResult<()> {
    if let Some(u) = &f.username
        && !crate::admin_api::valid_username_pub(u)
    {
        return Err(ScimError::bad(
            "invalidValue",
            "userName: letters, digits, '.', '_', '-' and '@', at most 64",
        ));
    }
    if let Some(d) = &mut f.display_name {
        *d = d
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
    }
    if let Some(Some(e)) = &f.external_id
        && (e.len() > 256 || e.chars().any(char::is_control))
    {
        return Err(ScimError::bad("invalidValue", "externalId is too long"));
    }
    Ok(())
}

/// Refuses to take away the last enabled owner.
async fn keeps_an_owner(app: &App, u: &UserRec, disabling: bool) -> ScimResult<()> {
    if disabling && !u.disabled && u.admin_role.as_deref() == Some("owner") {
        let others: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM users WHERE admin_role = 'owner' AND NOT disabled AND id <> $1",
        )
        .bind(u.id)
        .fetch_one(&app.db)
        .await?;
        if others == 0 {
            return Err(ScimError::new(
                StatusCode::CONFLICT,
                Some("mutability"),
                "this is the last enabled owner",
            ));
        }
    }
    Ok(())
}

/// Writes user fields, ends sessions of a user being disabled, audits and
/// recomputes policy.
/// Whether another user has this name, ignoring case (sign-in ignores it).
async fn name_taken(app: &App, name: &str, except: Option<Uuid>) -> ScimResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1) AND id IS DISTINCT FROM $2)",
    )
    .bind(name)
    .bind(except)
    .fetch_one(&app.db)
    .await?)
}

async fn apply_user(app: &App, s: &Session, u: &UserRec, f: &UserFields) -> ScimResult<()> {
    keeps_an_owner(app, u, f.active == Some(false)).await?;
    if let Some(n) = &f.username
        && name_taken(app, n, Some(u.id)).await?
    {
        return Err(ScimError::conflict("userName is taken"));
    }
    let r = sqlx::query(
        "UPDATE users SET username = COALESCE($2, username), display_name = COALESCE($3, display_name),
         disabled = COALESCE($4, disabled), external_id = CASE WHEN $5 THEN $6 ELSE external_id END,
         scim = TRUE WHERE id = $1",
    )
    .bind(u.id)
    .bind(&f.username)
    .bind(&f.display_name)
    .bind(f.active.map(|a| !a))
    .bind(f.external_id.is_some())
    .bind(f.external_id.clone().flatten())
    .execute(&app.db)
    .await;
    if let Err(sqlx::Error::Database(d)) = &r
        && d.is_unique_violation()
    {
        return Err(ScimError::conflict("userName is taken"));
    }
    r?;
    if f.active == Some(false) {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(u.id)
            .execute(&app.db)
            .await?;
    }
    audit::record(
        &app.db,
        &s.actor(),
        "scim.user.update",
        &u.username,
        json!({
            "id": u.id, "userName": f.username, "displayName": f.display_name,
            "active": f.active,
        }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(())
}

async fn create_user(
    State(app): State<Arc<App>>,
    s: Session,
    Json(v): Json<Value>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let f = user_fields(&v)?;
    let username = f
        .username
        .clone()
        .ok_or_else(|| ScimError::bad("invalidValue", "userName is required"))?;
    if name_taken(&app, &username, None).await? {
        return Err(ScimError::conflict(format!(
            "a user named {username} exists"
        )));
    }
    let id = Uuid::new_v4();
    let r = sqlx::query(
        "INSERT INTO users (id, username, display_name, password_hash, disabled, external_id, scim, created_at)
         VALUES ($1, $2, $3, NULL, $4, $5, TRUE, $6)",
    )
    .bind(id)
    .bind(&username)
    .bind(f.display_name.clone().unwrap_or_default())
    .bind(!f.active.unwrap_or(true))
    .bind(f.external_id.clone().flatten())
    .bind(now())
    .execute(&app.db)
    .await;
    if let Err(sqlx::Error::Database(d)) = &r
        && d.is_unique_violation()
    {
        return Err(ScimError::conflict(format!(
            "a user named {username} exists"
        )));
    }
    r?;
    audit::record(
        &app.db,
        &s.actor(),
        "scim.user.create",
        &username,
        json!({ "id": id, "active": f.active.unwrap_or(true) }),
    )
    .await?;
    app.hub.mark_dirty();
    let u = load_user(&app, id).await?;
    Ok(scim_json(StatusCode::CREATED, user_json(&app, &u).await?))
}

async fn replace_user(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(v): Json<Value>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let u = load_user(&app, id).await?;
    let mut f = user_fields(&v)?;
    // a replace without `active` means active (RFC 7643 default)
    f.active.get_or_insert(true);
    apply_user(&app, &s, &u, &f).await?;
    let u = load_user(&app, id).await?;
    ok(user_json(&app, &u).await?)
}

#[derive(Deserialize)]
struct PatchBody {
    #[serde(default)]
    schemas: Vec<String>,
    #[serde(rename = "Operations")]
    operations: Vec<PatchOp>,
}

#[derive(Deserialize)]
struct PatchOp {
    op: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Value,
}

fn patch_ops(p: &PatchBody) -> ScimResult<()> {
    if !p.schemas.is_empty() && !p.schemas.iter().any(|s| s == PATCH) {
        return Err(ScimError::bad(
            "invalidSyntax",
            "expected the PatchOp schema",
        ));
    }
    if p.operations.is_empty() || p.operations.len() > 100 {
        return Err(ScimError::bad("invalidSyntax", "1 to 100 operations"));
    }
    Ok(())
}

async fn patch_user(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(p): Json<PatchBody>,
) -> ScimResult<Response> {
    allowed(&s)?;
    patch_ops(&p)?;
    let u = load_user(&app, id).await?;
    let mut f = UserFields::default();
    for op in &p.operations {
        let kind = op.op.to_ascii_lowercase();
        if !matches!(kind.as_str(), "add" | "replace" | "remove") {
            return Err(ScimError::bad(
                "invalidSyntax",
                format!("unknown op {}", op.op),
            ));
        }
        // without a path, the value is an object of attributes
        let pairs: Vec<(String, Value)> = match &op.path {
            Some(path) => vec![(path.to_ascii_lowercase(), op.value.clone())],
            None => op
                .value
                .as_object()
                .map(|o| {
                    o.iter()
                        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                        .collect()
                })
                .unwrap_or_default(),
        };
        for (path, value) in pairs {
            let remove = kind == "remove";
            match path.as_str() {
                "active" => {
                    f.active = Some(if remove {
                        false
                    } else {
                        as_bool(&value).ok_or_else(|| {
                            ScimError::bad("invalidValue", "active is true or false")
                        })?
                    })
                }
                "username" if !remove => f.username = value.as_str().map(str::to_string),
                "displayname" | "name.formatted" if !remove => {
                    f.display_name = value.as_str().map(str::to_string)
                }
                "name" if !remove => f.display_name = display_of(&json!({ "name": value })),
                "externalid" => {
                    f.external_id = Some(if remove {
                        None
                    } else {
                        value.as_str().map(str::to_string)
                    })
                }
                // attributes this controller does not keep are accepted and
                // ignored, as directories send many (emails, title, ...)
                _ => {}
            }
        }
    }
    check_fields(&mut f)?;
    apply_user(&app, &s, &u, &f).await?;
    let u = load_user(&app, id).await?;
    ok(user_json(&app, &u).await?)
}

async fn delete_user(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let u = load_user(&app, id).await?;
    if u.admin_role.as_deref() == Some("owner") {
        keeps_an_owner(&app, &u, true).await?;
    }
    if u.id == s.user.id {
        return Err(ScimError::new(
            StatusCode::CONFLICT,
            Some("mutability"),
            "the token's own owner cannot be deleted over SCIM",
        ));
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "scim.user.delete",
        &u.username,
        json!({ "id": id }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- groups ------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct GroupRec {
    id: Uuid,
    name: String,
    display_name: Option<String>,
    external_id: Option<String>,
    created_at: i64,
}

macro_rules! group_cols {
    () => {
        "id, name, display_name, external_id, created_at"
    };
}

impl GroupRec {
    fn shown(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.name)
    }
}

async fn load_group(app: &App, id: Uuid) -> ScimResult<GroupRec> {
    sqlx::query_as(concat!(
        "SELECT ",
        group_cols!(),
        " FROM groups WHERE id = $1 AND ldap_id IS NULL"
    ))
    .bind(id)
    .fetch_optional(&app.db)
    .await?
    .ok_or_else(ScimError::not_found)
}

async fn group_json(app: &App, g: &GroupRec, members: bool) -> ScimResult<Value> {
    let mut v = json!({
        "schemas": [GROUP],
        "id": g.id,
        "displayName": g.shown(),
        "meta": {
            "resourceType": "Group",
            "created": iso(g.created_at),
            "location": format!("/scim/v2/Groups/{}", g.id),
        },
        "urn:zentrust:params:scim:group": { "ruleName": format!("group:{}", g.name) },
    });
    if members {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT u.id, u.username FROM group_members m JOIN users u ON u.id = m.user_id
             WHERE m.group_name = $1 ORDER BY u.username",
        )
        .bind(&g.name)
        .fetch_all(&app.db)
        .await?;
        v["members"] = json!(
            rows.into_iter()
                .map(|(id, u)| json!({ "value": id, "display": u, "$ref": format!("/scim/v2/Users/{id}") }))
                .collect::<Vec<_>>()
        );
    }
    if let Some(e) = &g.external_id {
        v["externalId"] = json!(e);
    }
    Ok(v)
}

/// The name rules use for a directory group: its display name in lower
/// case with anything but letters, digits, '.', '_' and '-' turned into
/// dashes, made unique.
pub(crate) async fn rule_name_for<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
    display: &str,
) -> sqlx::Result<String> {
    let mut base = String::new();
    for c in display.trim().chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            base.push(c);
        } else if !base.ends_with('-') && !base.is_empty() {
            base.push('-');
        }
    }
    let mut base = base.trim_end_matches('-').to_string();
    base.truncate(56);
    if base.is_empty() {
        base = "group".into();
    }
    let taken: Vec<String> = sqlx::query_scalar("SELECT name FROM groups")
        .fetch_all(db)
        .await?;
    let mut name = base.clone();
    let mut n = 2;
    while taken.contains(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    Ok(name)
}

async fn list_groups(
    State(app): State<Arc<App>>,
    s: Session,
    Query(q): Query<ListQuery>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let (start, count) = page(&q);
    let rows: Vec<GroupRec> = match &q.filter {
        None => {
            sqlx::query_as(concat!(
                "SELECT ",
                group_cols!(),
                " FROM groups WHERE ldap_id IS NULL ORDER BY created_at, name"
            ))
            .fetch_all(&app.db)
            .await?
        }
        Some(f) => {
            let (attr, value) = parse_filter(f)?;
            let q = match attr.as_str() {
                "displayname" => concat!(
                    "SELECT ",
                    group_cols!(),
                    " FROM groups WHERE (display_name = $1 OR (display_name IS NULL AND lower(name) = lower($1))) AND ldap_id IS NULL ORDER BY created_at, name"
                ),
                "externalid" => concat!(
                    "SELECT ",
                    group_cols!(),
                    " FROM groups WHERE external_id = $1 AND ldap_id IS NULL ORDER BY created_at, name"
                ),
                "id" => concat!(
                    "SELECT ",
                    group_cols!(),
                    " FROM groups WHERE id::text = $1 AND ldap_id IS NULL ORDER BY created_at, name"
                ),
                _ => {
                    return Err(ScimError::bad(
                        "invalidFilter",
                        "filter on displayName, externalId or id",
                    ));
                }
            };
            sqlx::query_as(q).bind(value).fetch_all(&app.db).await?
        }
    };
    let total = rows.len();
    let mut items = Vec::new();
    for g in rows.iter().skip((start - 1) as usize).take(count as usize) {
        items.push(group_json(&app, g, true).await?);
    }
    ok(list_response(total, start, items))
}

async fn get_group(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let g = load_group(&app, id).await?;
    ok(group_json(&app, &g, true).await?)
}

fn member_ids(v: &Value) -> ScimResult<Vec<Uuid>> {
    let list = match v {
        Value::Array(a) => a.clone(),
        Value::Null => vec![],
        o @ Value::Object(_) => vec![o.clone()],
        _ => return Err(ScimError::bad("invalidValue", "members is a list")),
    };
    if list.len() > 10_000 {
        return Err(ScimError::bad("tooMany", "at most 10000 members at once"));
    }
    list.iter()
        .map(|m| {
            m.get("value")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ScimError::bad("invalidValue", "members need a user id in value"))
        })
        .collect()
}

/// Sets group members: `replace` gives the full list, otherwise adds and
/// removes. Unknown users are refused.
async fn change_members(
    app: &App,
    group: &str,
    replace: Option<&[Uuid]>,
    add: &[Uuid],
    remove: &[Uuid],
) -> ScimResult<()> {
    let wanted: Vec<Uuid> = replace.unwrap_or(&[]).iter().chain(add).copied().collect();
    if !wanted.is_empty() {
        let known: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT id) FROM users WHERE id = ANY($1) AND ldap_id IS NULL",
        )
        .bind(&wanted)
        .fetch_one(&app.db)
        .await?;
        let distinct: std::collections::BTreeSet<&Uuid> = wanted.iter().collect();
        if known != distinct.len() as i64 {
            return Err(ScimError::bad(
                "invalidValue",
                "a member is not a known user",
            ));
        }
    }
    let mut tx = app.db.begin().await?;
    if let Some(all) = replace {
        sqlx::query("DELETE FROM group_members WHERE group_name = $1 AND NOT (user_id = ANY($2))")
            .bind(group)
            .bind(all)
            .execute(&mut *tx)
            .await?;
    }
    for u in replace.unwrap_or(&[]).iter().chain(add) {
        sqlx::query(
            "INSERT INTO group_members (group_name, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(group)
        .bind(u)
        .execute(&mut *tx)
        .await?;
    }
    if !remove.is_empty() {
        sqlx::query("DELETE FROM group_members WHERE group_name = $1 AND user_id = ANY($2)")
            .bind(group)
            .bind(remove)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn check_display(d: &str) -> ScimResult<String> {
    let d: String = d.trim().chars().filter(|c| !c.is_control()).collect();
    if d.is_empty() || d.chars().count() > 128 {
        return Err(ScimError::bad(
            "invalidValue",
            "displayName: 1 to 128 characters",
        ));
    }
    Ok(d)
}

async fn create_group(
    State(app): State<Arc<App>>,
    s: Session,
    Json(v): Json<Value>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let display = check_display(
        v.get("displayName")
            .and_then(Value::as_str)
            .ok_or_else(|| ScimError::bad("invalidValue", "displayName is required"))?,
    )?;
    let exists: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM groups WHERE (display_name = $1 OR (display_name IS NULL AND lower(name) = lower($1))) AND ldap_id IS NULL",
    )
    .bind(&display)
    .fetch_optional(&app.db)
    .await?;
    if exists.is_some() {
        return Err(ScimError::conflict(format!("a group {display:?} exists")));
    }
    let members = member_ids(v.get("members").unwrap_or(&Value::Null))?;
    let name = rule_name_for(&app.db, &display).await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (name, description, created_at, id, display_name, external_id, scim)
         VALUES ($1, $2, $3, $4, $5, $6, TRUE)",
    )
    .bind(&name)
    .bind("from the directory")
    .bind(now())
    .bind(id)
    .bind(&display)
    .bind(v.get("externalId").and_then(Value::as_str))
    .execute(&app.db)
    .await?;
    change_members(&app, &name, None, &members, &[]).await?;
    audit::record(
        &app.db,
        &s.actor(),
        "scim.group.create",
        &name,
        json!({ "id": id, "displayName": display, "members": members.len() }),
    )
    .await?;
    app.hub.mark_dirty();
    let g = load_group(&app, id).await?;
    Ok(scim_json(
        StatusCode::CREATED,
        group_json(&app, &g, true).await?,
    ))
}

async fn set_display(app: &App, g: &GroupRec, display: &str) -> ScimResult<()> {
    let display = check_display(display)?;
    sqlx::query("UPDATE groups SET display_name = $2, scim = TRUE WHERE id = $1")
        .bind(g.id)
        .bind(display)
        .execute(&app.db)
        .await?;
    Ok(())
}

async fn replace_group(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(v): Json<Value>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let g = load_group(&app, id).await?;
    if let Some(d) = v.get("displayName").and_then(Value::as_str) {
        set_display(&app, &g, d).await?;
    }
    let members = member_ids(v.get("members").unwrap_or(&Value::Null))?;
    change_members(&app, &g.name, Some(&members), &[], &[]).await?;
    audit::record(
        &app.db,
        &s.actor(),
        "scim.group.replace",
        &g.name,
        json!({ "id": id, "members": members.len() }),
    )
    .await?;
    app.hub.mark_dirty();
    let g = load_group(&app, id).await?;
    ok(group_json(&app, &g, true).await?)
}

/// `members[value eq "ID"]`, as directories write a removal of one member.
fn member_in_path(path: &str) -> Option<Uuid> {
    let head = path.get(..8)?;
    if !head.eq_ignore_ascii_case("members[") {
        return None;
    }
    let inner = path[8..].strip_suffix(']')?;
    let (attr, value) = parse_filter(inner).ok()?;
    (attr == "value").then(|| value.parse().ok()).flatten()
}

async fn patch_group(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(p): Json<PatchBody>,
) -> ScimResult<Response> {
    allowed(&s)?;
    patch_ops(&p)?;
    let g = load_group(&app, id).await?;
    let mut replace: Option<Vec<Uuid>> = None;
    let mut add = Vec::new();
    let mut remove = Vec::new();
    let mut display = None;
    for op in &p.operations {
        let kind = op.op.to_ascii_lowercase();
        let path = op.path.as_deref().map(str::to_ascii_lowercase);
        match (kind.as_str(), path.as_deref()) {
            ("add", Some("members")) => add.extend(member_ids(&op.value)?),
            ("remove", Some("members")) => {
                if op.value.is_null() {
                    replace = Some(Vec::new());
                } else {
                    remove.extend(member_ids(&op.value)?)
                }
            }
            ("remove", Some(p)) if p.starts_with("members[") => {
                let original = op.path.as_deref().unwrap_or_default();
                let who = member_in_path(original)
                    .ok_or_else(|| ScimError::bad("invalidPath", original.to_string()))?;
                remove.push(who);
            }
            ("replace", Some("members")) => replace = Some(member_ids(&op.value)?),
            ("replace" | "add", Some("displayname")) => {
                display = op.value.as_str().map(str::to_string)
            }
            ("replace" | "add", None) => {
                if let Some(d) = op.value.get("displayName").and_then(Value::as_str) {
                    display = Some(d.to_string());
                }
                if let Some(m) = op.value.get("members") {
                    if kind == "replace" {
                        replace = Some(member_ids(m)?);
                    } else {
                        add.extend(member_ids(m)?);
                    }
                }
            }
            ("add" | "replace" | "remove", _) => {
                // externalId and attributes this controller does not keep
            }
            _ => {
                return Err(ScimError::bad(
                    "invalidSyntax",
                    format!("unknown op {}", op.op),
                ));
            }
        }
    }
    if let Some(d) = &display {
        set_display(&app, &g, d).await?;
    }
    change_members(&app, &g.name, replace.as_deref(), &add, &remove).await?;
    audit::record(
        &app.db,
        &s.actor(),
        "scim.group.update",
        &g.name,
        json!({
            "id": id, "displayName": display, "added": add.len(), "removed": remove.len(),
            "replaced": replace.as_ref().map(Vec::len),
        }),
    )
    .await?;
    app.hub.mark_dirty();
    let g = load_group(&app, id).await?;
    ok(group_json(&app, &g, true).await?)
}

async fn delete_group(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ScimResult<Response> {
    allowed(&s)?;
    let g = load_group(&app, id).await?;
    sqlx::query("DELETE FROM groups WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "scim.group.delete",
        &g.name,
        json!({ "id": id }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- discovery ---------------------------------------------------------------

async fn service_provider_config(s: Session) -> ScimResult<Response> {
    allowed(&s)?;
    ok(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": MAX_PAGE },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "API token",
            "description": "An owner creates a ztk_ API token with the network_admin role in the console",
        }],
    }))
}

async fn resource_types(s: Session) -> ScimResult<Response> {
    allowed(&s)?;
    let items = vec![
        json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User", "endpoint": "/Users", "schema": USER }),
        json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": GROUP }),
    ];
    ok(list_response(items.len(), 1, items))
}

async fn schemas(s: Session) -> ScimResult<Response> {
    allowed(&s)?;
    let attr = |name: &str, t: &str, required: bool| json!({ "name": name, "type": t, "multiValued": false, "required": required, "mutability": "readWrite", "returned": "default", "uniqueness": if name == "userName" { "server" } else { "none" } });
    let items = vec![
        json!({ "id": USER, "name": "User", "attributes": [
            attr("userName", "string", true), attr("displayName", "string", false),
            attr("active", "boolean", false), attr("externalId", "string", false),
        ] }),
        json!({ "id": GROUP, "name": "Group", "attributes": [
            attr("displayName", "string", true), attr("externalId", "string", false),
            { "name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default" },
        ] }),
    ];
    ok(list_response(items.len(), 1, items))
}

/// Users and groups the directory manages, for the console.
pub async fn summary(app: &App) -> Result<BTreeMap<&'static str, i64>, sqlx::Error> {
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE scim")
        .fetch_one(&app.db)
        .await?;
    let groups: i64 = sqlx::query_scalar("SELECT count(*) FROM groups WHERE scim")
        .fetch_one(&app.db)
        .await?;
    Ok([("users", users), ("groups", groups)].into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters() {
        assert_eq!(
            parse_filter(r#"userName eq "ann@corp.example""#)
                .ok()
                .unwrap(),
            ("username".into(), "ann@corp.example".into())
        );
        assert_eq!(
            parse_filter(r#"displayName EQ "Eng \"core\" team""#)
                .ok()
                .unwrap(),
            ("displayname".into(), "Eng \"core\" team".into())
        );
        assert!(parse_filter(r#"userName co "a""#).is_err());
        assert!(parse_filter("userName eq ann").is_err());
        assert_eq!(
            member_in_path(r#"members[value eq "2819c223-7f76-453a-919d-413861904646"]"#),
            Some("2819c223-7f76-453a-919d-413861904646".parse().unwrap())
        );
        assert_eq!(member_in_path("members"), None);
    }

    #[test]
    fn times_and_booleans() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_797_417_763), "2026-12-16T10:42:43Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(as_bool(&json!("False")), Some(false));
        assert_eq!(as_bool(&json!(true)), Some(true));
        assert_eq!(as_bool(&json!(1)), None);
    }
}

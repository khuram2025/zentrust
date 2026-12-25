//! The admin API behind the console.
//!
//! Sessions live in an HttpOnly, Secure, SameSite=Strict cookie; only a
//! SHA-256 of the token is stored. Every state-changing request must carry
//! the `X-ZenTrust: 1` header, which a cross-site form or script cannot add
//! without a CORS preflight that this API never grants. Sign-in always needs
//! TOTP once a user has it, and a user without it can do nothing but set it
//! up.

use crate::App;
use crate::audit::{self, Actor};
use crate::auth;
use crate::db::{self, DeviceRow, Settings, UserRow};
use crate::device_api::password_login;
use crate::error::{ApiError, ApiResult};
use crate::server::RemoteAddr;
use crate::util::{now, random, valid_display_name};
use axum::extract::{FromRequestParts, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;
use zt_policy::Selector;

const COOKIE: &str = "zt_session";

/// Administrator roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Everything, including other administrators and settings.
    Owner,
    /// Devices, users, groups and setup keys.
    NetworkAdmin,
    /// Access rules and groups.
    PolicyAdmin,
    /// Approve, revoke and rename devices.
    Helpdesk,
    /// Read everything, change nothing.
    Auditor,
}

/// What a role may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perm {
    View,
    Devices,
    SetupKeys,
    Users,
    Groups,
    Rules,
    Admins,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        serde_json::from_value(json!(s)).ok()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::NetworkAdmin => "network_admin",
            Role::PolicyAdmin => "policy_admin",
            Role::Helpdesk => "helpdesk",
            Role::Auditor => "auditor",
        }
    }

    pub fn can(&self, p: Perm) -> bool {
        use Perm::*;
        match self {
            Role::Owner => true,
            Role::NetworkAdmin => matches!(p, View | Devices | SetupKeys | Users | Groups),
            Role::PolicyAdmin => matches!(p, View | Rules | Groups),
            Role::Helpdesk => matches!(p, View | Devices),
            Role::Auditor => matches!(p, View),
        }
    }
}

/// A signed-in user. Extracting this requires a complete sign-in (MFA done,
/// password current); [`PartialSession`] accepts an incomplete one.
pub struct Session {
    /// The signed-in user, or for an API token the owner who created it.
    pub user: UserRow,
    pub role: Option<Role>,
    /// The API token's name when the request used one (`crate::tokens`).
    pub token: Option<String>,
}

/// A session that may still need TOTP set up or the password changed.
pub struct PartialSession {
    pub user: UserRow,
    pub token_hash: Vec<u8>,
    pub mfa_ok: bool,
    /// The settings when the request came in.
    pub settings: Settings,
}

impl PartialSession {
    /// Whether this session still has to complete a second factor before it
    /// counts as signed in: always when the console requires MFA, and for a
    /// user who has an authenticator even when it does not.
    pub fn needs_mfa(&self) -> bool {
        !self.mfa_ok && (self.settings.require_mfa_for_console || self.user.totp_secret.is_some())
    }
}

impl Session {
    pub(crate) fn require(&self, p: Perm) -> ApiResult<()> {
        if self.role.is_some_and(|r| r.can(p)) {
            Ok(())
        } else {
            Err(ApiError::forbidden("your role does not allow this"))
        }
    }

    pub(crate) fn actor(&self) -> Actor {
        match &self.token {
            Some(t) => Actor::User(format!("{} (token {t})", self.user.username)),
            None => Actor::User(self.user.username.clone()),
        }
    }
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
}

impl FromRequestParts<Arc<App>> for PartialSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        app: &Arc<App>,
    ) -> Result<Self, Self::Rejection> {
        let no = || ApiError::unauthorized("sign in first");
        let token = cookie_token(&parts.headers).ok_or_else(no)?;
        let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| no())?;
        let hash = auth::sha256(&raw);
        let settings = db::settings(&app.db).await?;
        let t = now();
        let row: Option<(Uuid, bool, i64, i64)> = sqlx::query_as(
            "SELECT user_id, mfa_ok, last_seen, expires_at FROM sessions WHERE token_hash = $1",
        )
        .bind(&hash)
        .fetch_optional(&app.db)
        .await?;
        let (user_id, mfa_ok, last_seen, expires_at) = row.ok_or_else(no)?;
        if expires_at <= t || last_seen + settings.session_idle_secs <= t {
            sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
                .bind(&hash)
                .execute(&app.db)
                .await?;
            return Err(ApiError::unauthorized("session expired; sign in again"));
        }
        let user = db::user(&app.db, user_id).await?.ok_or_else(no)?;
        if user.disabled {
            return Err(ApiError::forbidden("account disabled"));
        }
        sqlx::query("UPDATE sessions SET last_seen = $2 WHERE token_hash = $1")
            .bind(&hash)
            .bind(t)
            .execute(&app.db)
            .await?;
        Ok(PartialSession {
            user,
            token_hash: hash,
            mfa_ok,
            settings,
        })
    }
}

impl FromRequestParts<Arc<App>> for Session {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        app: &Arc<App>,
    ) -> Result<Self, Self::Rejection> {
        if let Some(token) = crate::tokens::bearer(&parts.headers) {
            let path = parts
                .extensions
                .get::<axum::extract::OriginalUri>()
                .map_or(parts.uri.path(), |u| u.path());
            let rest = path.strip_prefix("/api").unwrap_or(path);
            if rest == "/me" || rest.starts_with("/me/") {
                return Err(ApiError::forbidden(
                    "personal endpoints need a console session, not an API token",
                ));
            }
            return crate::tokens::session(app, token).await;
        }
        let p = PartialSession::from_request_parts(parts, app).await?;
        if p.needs_mfa() {
            return Err(ApiError::forbidden(if p.user.totp_secret.is_some() {
                "enter the code from your authenticator app first"
            } else {
                "set up your authenticator app first"
            }));
        }
        if p.user.password_reset {
            return Err(ApiError::forbidden("change your password first"));
        }
        let role = p.user.admin_role.as_deref().and_then(Role::parse);
        Ok(Session {
            user: p.user,
            role,
            token: None,
        })
    }
}

/// Rejects cross-site state changes and adds security headers.
async fn guard(req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD);
    let h = req.headers();
    let cross_site = h
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "cross-site");
    if !safe && (h.get("x-zentrust").and_then(|v| v.to_str().ok()) != Some("1") || cross_site) {
        return ApiError::forbidden("missing X-ZenTrust header").into_response();
    }
    let mut res = next.run(req).await;
    let hs = res.headers_mut();
    hs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

pub fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/me/password", post(change_password))
        .route("/me/totp/begin", post(totp_begin))
        .route("/me/totp/confirm", post(totp_confirm))
        .route("/me/totp/verify", post(totp_verify))
        .route("/me/devices", get(my_devices))
        .route("/overview", get(overview))
        .route("/v1/appliance", get(appliance))
        .route(
            "/v1/appliance/maintenance",
            get(maintenance_state).post(maintenance),
        )
        .route("/v1/appliance/backup", get(maintenance_backup))
        .route("/devices", get(list_devices))
        .route(
            "/devices/{id}",
            axum::routing::patch(update_device).delete(delete_device),
        )
        .route("/devices/{id}/approve", post(approve_device))
        .route("/devices/{id}/revoke", post(revoke_device))
        .route("/users", get(list_users).post(create_user))
        .route(
            "/users/{id}",
            axum::routing::patch(update_user).delete(delete_user),
        )
        .route("/users/{id}/reset-password", post(reset_password))
        .route("/users/{id}/reset-mfa", post(reset_mfa))
        .route("/groups", get(list_groups).post(create_group))
        .route("/groups/{name}", axum::routing::delete(delete_group))
        .route("/setup-keys", get(list_setup_keys).post(create_setup_key))
        .route("/setup-keys/{id}", axum::routing::delete(revoke_setup_key))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(verify_audit))
        .route("/settings", get(get_settings).put(put_settings))
        .route("/openapi.yaml", get(openapi))
        .merge(crate::admin_zt::routes())
        .merge(crate::installer::routes())
        .merge(crate::networks::routes())
        .merge(crate::oidc::routes())
        .merge(crate::saml::routes())
        .merge(crate::webauthn::routes())
        .merge(crate::updates::admin_routes())
        .merge(crate::lock::admin_routes())
        .merge(crate::tokens::routes())
        .merge(crate::changes::routes())
        .merge(crate::ldap::routes())
        .merge(crate::routing::routes())
        .merge(crate::route_auto::routes())
        .merge(crate::route_path::routes())
        .merge(crate::health_api::routes())
        .merge(crate::paths::routes())
        .merge(crate::path_history::routes())
        .merge(crate::path_tests::routes())
        .merge(crate::lifecycle::routes())
        .merge(crate::verification::routes())
        .merge(crate::notices::routes())
        .merge(crate::overview_history::routes())
        .merge(crate::events::routes())
        .merge(crate::firewall_api::routes())
        .merge(crate::local_access::routes())
        .merge(crate::direct::routes())
        .merge(crate::objects::routes())
        .merge(crate::rule_sets::routes())
        .merge(crate::access_tests::routes())
        .layer(middleware::from_fn(guard))
        .with_state(app);
    Router::new().nest("/api", api)
}

/// The OpenAPI description of this API (docs/api/openapi.yaml).
pub const OPENAPI: &str = include_str!("../../../docs/api/openapi.yaml");

async fn openapi(s: Session) -> ApiResult<Response> {
    s.require(Perm::View)?;
    Ok(([(header::CONTENT_TYPE, "application/yaml")], OPENAPI).into_response())
}

// ---- sign-in ---------------------------------------------------------------

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    totp: Option<String>,
}

#[derive(Serialize)]
struct MeResp {
    id: Uuid,
    username: String,
    display_name: String,
    role: Option<String>,
    mfa_ok: bool,
    totp_enabled: bool,
    password_reset: bool,
    /// When the user last completed MFA (Unix seconds).
    mfa_at: Option<i64>,
    /// Whether console sign-in requires a second factor.
    mfa_required: bool,
    /// Shortest password the controller accepts.
    min_password_length: usize,
}

fn me_of(u: &UserRow, mfa_ok: bool, st: &Settings) -> MeResp {
    MeResp {
        mfa_required: st.require_mfa_for_console,
        min_password_length: st.min_password_length.max(auth::MIN_PASSWORD_FLOOR),
        id: u.id,
        username: u.username.clone(),
        display_name: u.display_name.clone(),
        role: u.admin_role.clone(),
        mfa_ok,
        totp_enabled: u.totp_secret.is_some(),
        password_reset: u.password_reset,
        mfa_at: u.mfa_at,
    }
}

async fn login(
    State(app): State<Arc<App>>,
    Extension(RemoteAddr(remote)): Extension<RemoteAddr>,
    Json(req): Json<LoginReq>,
) -> ApiResult<Response> {
    if !app.login_limit.allow_ip(remote.ip()) {
        return Err(ApiError::too_many());
    }
    let (user, mfa_ok) = password_login(
        &app,
        &req.username,
        &req.password,
        req.totp.as_deref(),
        true,
    )
    .await?;
    let cookie = start_session(
        &app,
        &user,
        mfa_ok,
        &remote.ip().to_string(),
        if req.totp.as_deref().is_some_and(|c| c.starts_with("ZT-")) {
            "recovery"
        } else {
            "password"
        },
    )
    .await?;
    let st = db::settings(&app.db).await?;
    let mut res = Json(me_of(&user, mfa_ok, &st)).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::bad("cookie"))?,
    );
    Ok(res)
}

/// Opens a console session and returns the Set-Cookie value.
pub(crate) async fn start_session(
    app: &App,
    user: &UserRow,
    mfa_ok: bool,
    from: &str,
    how: &str,
) -> ApiResult<String> {
    let settings = db::settings(&app.db).await?;
    let raw = random::<32>();
    let t = now();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, mfa_ok, created_at, last_seen, expires_at, factor_at, factor_method) VALUES ($1, $2, $3, $4, $4, $5, CASE WHEN $3 THEN $4 END, $6)",
    )
    .bind(auth::sha256(&raw))
    .bind(user.id)
    .bind(mfa_ok)
    .bind(t)
    .bind(t + settings.session_max_secs)
    .bind(match how { "passkey" => "passkey", "password" => "totp", "recovery" => "recovery", _ => "sso" })
    .execute(&app.db)
    .await?;
    if mfa_ok && how != "recovery" {
        db::record_mfa(&app.db, user.id).await?;
        app.hub.mark_dirty();
    }
    audit::record(
        &app.db,
        &Actor::User(user.username.clone()),
        "session.start",
        &user.username,
        json!({ "from": from, "mfa": mfa_ok, "method": how }),
    )
    .await?;
    Ok(format!(
        "{COOKIE}={}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        URL_SAFE_NO_PAD.encode(raw),
        settings.session_max_secs
    ))
}

async fn logout(State(app): State<Arc<App>>, s: PartialSession) -> ApiResult<Response> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&s.token_hash)
        .execute(&app.db)
        .await?;
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "zt_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
        ),
    );
    Ok(res)
}

async fn me(s: PartialSession) -> Json<MeResp> {
    Json(me_of(&s.user, s.mfa_ok, &s.settings))
}

#[derive(Deserialize)]
struct PasswordReq {
    current: String,
    new: String,
}

async fn change_password(
    State(app): State<Arc<App>>,
    s: PartialSession,
    Json(req): Json<PasswordReq>,
) -> ApiResult<StatusCode> {
    if !s.mfa_ok && s.user.totp_secret.is_some() {
        return Err(ApiError::forbidden("sign in with your code first"));
    }
    if !auth::verify_password(s.user.password_hash.as_deref(), &req.current) {
        return Err(ApiError::unauthorized("current password is wrong"));
    }
    if let Some(p) =
        auth::password_problem(&req.new, &s.user.username, s.settings.min_password_length)
    {
        return Err(ApiError::bad(p));
    }
    if req.new == req.current {
        return Err(ApiError::bad("choose a new password"));
    }
    let hash = auth::hash_password(&req.new);
    sqlx::query("UPDATE users SET password_hash = $2, password_reset = FALSE WHERE id = $1")
        .bind(s.user.id)
        .bind(hash)
        .execute(&app.db)
        .await?;
    // end every other session of this user
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(s.user.id)
        .bind(&s.token_hash)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &Actor::User(s.user.username.clone()),
        "user.password_changed",
        &s.user.username,
        json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn qr_svg(text: &str) -> String {
    use qrcodegen::{QrCode, QrCodeEcc};
    let Ok(qr) = QrCode::encode_text(text, QrCodeEcc::Medium) else {
        return String::new();
    };
    let border = 4;
    let size = qr.size() + border * 2;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                path.push_str(&format!("M{},{}h1v1h-1z", x + border, y + border));
            }
        }
    }
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d="{path}" fill="#000"/></svg>"##
    )
}

async fn totp_begin(
    State(app): State<Arc<App>>,
    s: PartialSession,
) -> ApiResult<Json<serde_json::Value>> {
    if s.user.totp_secret.is_some() {
        return Err(ApiError::conflict(
            "an authenticator is already set up; ask an administrator to reset it",
        ));
    }
    let secret = random::<20>();
    sqlx::query("UPDATE users SET totp_pending = $2 WHERE id = $1")
        .bind(s.user.id)
        .bind(&secret[..])
        .execute(&app.db)
        .await?;
    let uri = auth::totp_uri("ZenTrust", &s.user.username, &secret);
    Ok(Json(json!({
        "secret": auth::base32(&secret),
        "uri": uri,
        "qr_svg": qr_svg(&uri),
    })))
}

#[derive(Deserialize)]
struct CodeReq {
    code: String,
}

async fn totp_confirm(
    State(app): State<Arc<App>>,
    s: PartialSession,
    Json(req): Json<CodeReq>,
) -> ApiResult<Json<MeResp>> {
    let pending = s
        .user
        .totp_pending
        .clone()
        .ok_or_else(|| ApiError::bad("start authenticator setup first"))?;
    let step = auth::verify_totp(&pending, &req.code, now(), 0)
        .ok_or_else(|| ApiError::bad("that code is not right; check the time on your phone"))?;
    sqlx::query(
        "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = $2 WHERE id = $1",
    )
    .bind(s.user.id)
    .bind(step)
    .execute(&app.db)
    .await?;
    sqlx::query("UPDATE sessions SET mfa_ok = TRUE, factor_at = $2, factor_method = 'totp' WHERE token_hash = $1")
        .bind(&s.token_hash).bind(now())
        .execute(&app.db)
        .await?;
    db::record_mfa(&app.db, s.user.id).await?;
    app.hub.mark_dirty();
    audit::record(
        &app.db,
        &Actor::User(s.user.username.clone()),
        "user.totp_enabled",
        &s.user.username,
        json!({}),
    )
    .await?;
    let user = db::user(&app.db, s.user.id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(me_of(&user, true, &s.settings)))
}

/// Completes a sign-in that did not include MFA (SSO without MFA at the
/// provider, or a passkey without user verification) with a TOTP code.
async fn totp_verify(
    State(app): State<Arc<App>>,
    Extension(RemoteAddr(remote)): Extension<RemoteAddr>,
    s: PartialSession,
    Json(req): Json<CodeReq>,
) -> ApiResult<Json<MeResp>> {
    if !app.login_limit.allow_ip(remote.ip()) {
        return Err(ApiError::too_many());
    }
    let secret = s
        .user
        .totp_secret
        .clone()
        .ok_or_else(|| ApiError::bad("set up an authenticator app first"))?;
    // the same lockout as a sign-in with password and code: whoever holds
    // this half-finished session (an SSO sign-in without MFA at the
    // provider) must not get unlimited guesses at the code
    let t = now();
    if s.user.locked_until > t {
        return Err(ApiError::forbidden(
            "account locked after repeated failures; try again later",
        ));
    }
    let step = match auth::verify_totp(&secret, &req.code, t, s.user.totp_last_step) {
        Some(step) => step,
        None => {
            crate::device_api::count_failure(&app, &s.user).await?;
            return Err(ApiError::unauthorized("that code is not right"));
        }
    };
    if !crate::device_api::use_totp_step(&app, s.user.id, step).await? {
        return Err(ApiError::unauthorized("that code was already used"));
    }
    if s.user.failed_logins != 0 {
        sqlx::query("UPDATE users SET failed_logins = 0 WHERE id = $1")
            .bind(s.user.id)
            .execute(&app.db)
            .await?;
    }
    sqlx::query("UPDATE sessions SET mfa_ok = TRUE, factor_at = $2, factor_method = 'totp' WHERE token_hash = $1")
        .bind(&s.token_hash).bind(now())
        .execute(&app.db)
        .await?;
    db::record_mfa(&app.db, s.user.id).await?;
    app.hub.mark_dirty();
    audit::record(
        &app.db,
        &Actor::User(s.user.username.clone()),
        "session.mfa",
        &s.user.username,
        json!({ "from": remote.ip().to_string() }),
    )
    .await?;
    Ok(Json(me_of(&s.user, true, &s.settings)))
}

// ---- devices ---------------------------------------------------------------

#[derive(Serialize)]
pub(crate) struct DeviceView {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) user: Option<String>,
    os: String,
    ip: String,
    tags: Vec<String>,
    pub(crate) state: String,
    created_at: i64,
    last_seen: Option<i64>,
    pub(crate) online: bool,
    control_source: crate::signals::ControlSource,
    client_version: String,
    /// Why the device is quarantined, if it is (by hand or by posture).
    pub(crate) quarantine: Option<String>,
    /// Quarantined by an administrator (as opposed to by posture).
    quarantined_by_admin: bool,
    posture: serde_json::Value,
    posture_at: Option<i64>,
    /// Checks the controller judges itself (source network, outside
    /// systems' reports), with their results now.
    server_posture: Vec<zt_wire::control::PostureResult>,
    /// Failing checks that limit what the device may reach. Other failures
    /// are report only.
    pub(crate) limited_by: Vec<String>,
    /// What outside systems last reported about the device.
    signals: Vec<crate::signals::Signal>,
    advertised_routes: Vec<String>,
    pub(crate) approved_routes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    appliance_routes: Option<BTreeMap<String, String>>,
    dns_name: Option<String>,
    /// When the device's access ends, if it does.
    pub(crate) access_until: Option<i64>,
    /// It has ended: the device reaches nothing until it is renewed.
    access_ended: bool,
    /// An administrator decided that it does not end.
    access_unlimited: bool,
    /// Removed once it has been offline for a while.
    temporary: bool,
}

impl DeviceView {
    /// Whether other devices may use it to reach networks behind it.
    pub(crate) fn is_gateway(&self) -> bool {
        self.state == "approved"
            && !self.access_ended
            && self
                .approved_routes
                .iter()
                .any(|r| self.advertised_routes.contains(r))
    }

    /// Whether it needs someone: in quarantine, limited by a check it fails,
    /// without access or waiting for approval. The console counts the same.
    pub(crate) fn attention(&self) -> bool {
        self.state != "revoked"
            && (self.quarantine.is_some()
                || !self.limited_by.is_empty()
                || self.access_ended
                || self.state == "pending")
    }

    /// Whether an approved device is online and whether it needs someone.
    pub(crate) fn member_state(&self) -> Option<(Uuid, (bool, bool))> {
        (self.state == "approved").then(|| (self.id, (self.online, self.attention())))
    }
}

pub(crate) async fn device_views(app: &App, rows: Vec<DeviceRow>) -> ApiResult<Vec<DeviceView>> {
    let users: BTreeMap<Uuid, String> =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, username FROM users")
            .fetch_all(&app.db)
            .await?
            .into_iter()
            .collect();
    let online: BTreeSet<Uuid> = app.hub.connected().await.into_iter().collect();
    let snap = app.live_snapshot().await?;
    let settings = db::settings(&app.db).await?;
    let inputs = crate::policy::build(&snap, settings.posture_interval_secs, &online, now());
    let labels = crate::policy::dns_labels(&snap.devices);
    let selectors = crate::security::selectors(&inputs);
    Ok(rows
        .into_iter()
        .map(|d| DeviceView {
            control_source: snap.control_source(d.id, now()),
            server_posture: crate::policy::server_results(&snap, &d, now()),
            limited_by: {
                let nets = crate::security::slice(&inputs.health, d.id);
                let named = crate::security::slice(&selectors, d.id);
                let interval = settings.posture_interval_secs;
                let checks = crate::security::health(&snap, &d, nets, named, interval, now());
                let names = crate::security::limiting(&checks).into_iter();
                names.map(str::to_string).collect()
            },
            signals: snap.signals.get(&d.id).cloned().unwrap_or_default(),
            ip: d.ip().to_string(),
            quarantine: inputs.quarantine.get(&d.id).cloned(),
            quarantined_by_admin: d.quarantined,
            dns_name: settings
                .dns_enabled
                .then(|| {
                    labels
                        .get(&d.id)
                        .map(|l| format!("{l}.{}", settings.dns_domain))
                })
                .flatten(),
            access_ended: d.access_ended(now()),
            access_until: d.access_until,
            access_unlimited: d.access_unlimited,
            temporary: d.temporary,
            client_version: d.client_version,
            posture: d.posture,
            posture_at: d.posture_at,
            advertised_routes: d.advertised_routes,
            approved_routes: d.approved_routes,
            appliance_routes: snap.appliance_routes.get(&d.id).cloned(),
            id: d.id,
            user: d.user_id.and_then(|u| users.get(&u).cloned()),
            online: online.contains(&d.id),
            name: d.name,
            os: d.os,
            tags: d.tags,
            state: d.state,
            created_at: d.created_at,
            last_seen: d.last_seen,
        })
        .collect())
}

async fn list_devices(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<DeviceView>>> {
    s.require(Perm::View)?;
    let rows = db::devices(&app.db).await?;
    Ok(Json(device_views(&app, rows).await?))
}

async fn my_devices(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<DeviceView>>> {
    let rows: Vec<DeviceRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::device_cols!(),
        " FROM devices WHERE user_id = $1 ORDER BY name"
    ))
    .bind(s.user.id)
    .fetch_all(&app.db)
    .await?;
    Ok(Json(device_views(&app, rows).await?))
}

async fn set_state(
    app: &App,
    s: &Session,
    id: Uuid,
    state: &str,
    action: &str,
) -> ApiResult<StatusCode> {
    s.require(Perm::Devices)?;
    let dev = db::device(&app.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if dev.state == "revoked" {
        return Err(ApiError::conflict("revoked devices must enrol again"));
    }
    sqlx::query("UPDATE devices SET state = $2, approved_at = CASE WHEN $2 = 'approved' THEN $3 ELSE approved_at END WHERE id = $1")
        .bind(id)
        .bind(state)
        .bind(now())
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        action,
        &id.to_string(),
        json!({ "name": dev.name }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn approve_device(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    set_state(&app, &s, id, "approved", "device.approve").await
}

async fn revoke_device(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    set_state(&app, &s, id, "revoked", "device.revoke").await
}

#[derive(Deserialize)]
struct DevicePatch {
    name: Option<String>,
    tags: Option<Vec<String>>,
}

fn check_tags(tags: &[String]) -> ApiResult<()> {
    for t in tags {
        format!("tag:{t}")
            .parse::<Selector>()
            .map_err(ApiError::bad)?;
    }
    Ok(())
}

async fn update_device(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(p): Json<DevicePatch>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Devices)?;
    if let Some(n) = &p.name
        && !valid_display_name(n)
    {
        return Err(ApiError::bad(
            "device names are 1 to 64 printable characters",
        ));
    }
    if let Some(t) = &p.tags {
        // tags grant access, so only those who manage policy-relevant
        // assets may change them
        s.require(Perm::SetupKeys)?;
        check_tags(t)?;
    }
    let n = sqlx::query(
        "UPDATE devices SET name = COALESCE($2, name), tags = COALESCE($3, tags) WHERE id = $1",
    )
    .bind(id)
    .bind(&p.name)
    .bind(&p.tags)
    .execute(&app.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    audit::record(
        &app.db,
        &s.actor(),
        "device.update",
        &id.to_string(),
        json!({ "name": p.name, "tags": p.tags }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_device(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Devices)?;
    let dev = db::device(&app.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    sqlx::query("DELETE FROM devices WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "device.delete",
        &id.to_string(),
        json!({ "name": dev.name }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

// ---- users and groups ------------------------------------------------------

#[derive(Serialize)]
struct UserView {
    id: Uuid,
    username: String,
    display_name: String,
    role: Option<String>,
    groups: Vec<String>,
    disabled: bool,
    totp_enabled: bool,
    locked: bool,
    created_at: i64,
    /// When the user last completed MFA.
    mfa_at: Option<i64>,
    /// Managed by the directory (SCIM).
    scim: bool,
    /// Synced from LDAP.
    ldap: bool,
}

async fn list_users(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<UserView>>> {
    s.require(Perm::View)?;
    let users: Vec<UserRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols!(),
        " FROM users ORDER BY username"
    ))
    .fetch_all(&app.db)
    .await?;
    let members: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT group_name, user_id FROM group_members ORDER BY group_name")
            .fetch_all(&app.db)
            .await?;
    let t = now();
    Ok(Json(
        users
            .into_iter()
            .map(|u| UserView {
                groups: members
                    .iter()
                    .filter(|(_, m)| *m == u.id)
                    .map(|(g, _)| g.clone())
                    .collect(),
                id: u.id,
                username: u.username,
                display_name: u.display_name,
                role: u.admin_role,
                disabled: u.disabled,
                totp_enabled: u.totp_secret.is_some(),
                locked: u.locked_until > t,
                created_at: u.created_at,
                mfa_at: u.mfa_at,
                scim: u.scim,
                ldap: u.ldap_id.is_some(),
            })
            .collect(),
    ))
}

fn temp_password() -> String {
    URL_SAFE_NO_PAD.encode(random::<15>())
}

pub(crate) fn valid_username_pub(u: &str) -> bool {
    valid_username(u)
}

fn valid_username(u: &str) -> bool {
    (1..=64).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    #[serde(default)]
    display_name: String,
    role: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

/// Sets a user's local groups. Membership of groups SCIM or LDAP manage
/// comes from the directory: it is kept, and asking for a change is refused.
async fn set_groups(app: &App, user: Uuid, groups: &[String]) -> ApiResult<()> {
    let directory: Vec<(String, bool)> = sqlx::query_as(
        "SELECT g.name, EXISTS (SELECT 1 FROM group_members m WHERE m.group_name = g.name AND m.user_id = $1)
         FROM groups g WHERE g.scim OR g.ldap_id IS NOT NULL",
    )
    .bind(user)
    .fetch_all(&app.db)
    .await?;
    for (name, member) in &directory {
        if *member != groups.contains(name) {
            return Err(ApiError::bad(format!(
                "membership of {name} comes from the directory"
            )));
        }
    }
    let mut tx = app.db.begin().await?;
    sqlx::query(
        "DELETE FROM group_members WHERE user_id = $1 AND group_name IN
         (SELECT name FROM groups WHERE NOT scim AND ldap_id IS NULL)",
    )
    .bind(user)
    .execute(&mut *tx)
    .await?;
    for g in groups {
        if directory.iter().any(|(n, _)| n == g) {
            continue;
        }
        let r = sqlx::query("INSERT INTO group_members (group_name, user_id) VALUES ($1, $2)")
            .bind(g)
            .bind(user)
            .execute(&mut *tx)
            .await;
        if let Err(sqlx::Error::Database(d)) = &r
            && d.is_foreign_key_violation()
        {
            return Err(ApiError::bad(format!("no group named {g:?}")));
        }
        r?;
    }
    tx.commit().await?;
    Ok(())
}

fn role_change_allowed(s: &Session, role: Option<&str>) -> ApiResult<Option<String>> {
    match role {
        None => Ok(None),
        Some(r) => {
            let r = Role::parse(r).ok_or_else(|| ApiError::bad("unknown role"))?;
            s.require(Perm::Admins)?;
            Ok(Some(r.as_str().to_string()))
        }
    }
}

async fn create_user(
    State(app): State<Arc<App>>,
    s: Session,
    Json(u): Json<NewUser>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::Users)?;
    if !valid_username(&u.username) {
        return Err(ApiError::bad(
            "usernames use letters, digits, '.', '_', '-' and '@'",
        ));
    }
    let role = role_change_allowed(&s, u.role.as_deref())?;
    let pw = temp_password();
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, display_name, password_hash, password_reset, admin_role, created_at) VALUES ($1, $2, $3, $4, TRUE, $5, $6)",
    )
    .bind(id)
    .bind(&u.username)
    .bind(&u.display_name)
    .bind(auth::hash_password(&pw))
    .bind(&role)
    .bind(now())
    .execute(&app.db)
    .await?;
    set_groups(&app, id, &u.groups).await?;
    audit::record(
        &app.db,
        &s.actor(),
        "user.create",
        &u.username,
        json!({ "role": role, "groups": u.groups }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(Json(json!({ "id": id, "temporary_password": pw })))
}

#[derive(Deserialize)]
struct UserPatch {
    display_name: Option<String>,
    /// `""` removes the admin role.
    role: Option<String>,
    disabled: Option<bool>,
    groups: Option<Vec<String>>,
}

async fn owners_left(app: &App, except: Uuid) -> ApiResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE admin_role = 'owner' AND NOT disabled AND id <> $1",
    )
    .bind(except)
    .fetch_one(&app.db)
    .await?)
}

async fn update_user(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(p): Json<UserPatch>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Users)?;
    let target = db::user(&app.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if target.admin_role.is_some() && (p.role.is_some() || p.disabled.is_some()) {
        s.require(Perm::Admins)?;
    }
    let new_role: Option<Option<String>> = match p.role.as_deref() {
        None => None,
        Some("") => {
            s.require(Perm::Admins)?;
            Some(None)
        }
        Some(r) => Some(role_change_allowed(&s, Some(r))?),
    };
    let demotes_owner = target.admin_role.as_deref() == Some("owner")
        && (new_role
            .as_ref()
            .is_some_and(|r| r.as_deref() != Some("owner"))
            || p.disabled == Some(true));
    if demotes_owner && owners_left(&app, id).await? == 0 {
        return Err(ApiError::conflict("there must always be one active owner"));
    }
    if let Some(n) = &p.display_name
        && n.chars().count() > 64
    {
        return Err(ApiError::bad("display name too long"));
    }
    sqlx::query(
        "UPDATE users SET display_name = COALESCE($2, display_name), disabled = COALESCE($3, disabled),
         ldap_disabled = CASE WHEN $3 IS NULL THEN ldap_disabled ELSE FALSE END,
         admin_role = CASE WHEN $4 THEN $5 ELSE admin_role END WHERE id = $1",
    )
    .bind(id)
    .bind(&p.display_name)
    .bind(p.disabled)
    .bind(new_role.is_some())
    .bind(new_role.clone().flatten())
    .execute(&app.db)
    .await?;
    if let Some(g) = &p.groups {
        s.require(Perm::Groups)?;
        set_groups(&app, id, g).await?;
    }
    if p.disabled == Some(true) {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&app.db)
            .await?;
    }
    audit::record(
        &app.db,
        &s.actor(),
        "user.update",
        &target.username,
        json!({ "role": new_role, "disabled": p.disabled, "groups": p.groups, "display_name": p.display_name }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_user(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Users)?;
    let target = db::user(&app.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if target.admin_role.is_some() {
        s.require(Perm::Admins)?;
    }
    if id == s.user.id {
        return Err(ApiError::conflict("you cannot delete yourself"));
    }
    if target.admin_role.as_deref() == Some("owner") && owners_left(&app, id).await? == 0 {
        return Err(ApiError::conflict("there must always be one active owner"));
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "user.delete",
        &target.username,
        json!({}),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn reset_password(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::Users)?;
    let target = db::user(&app.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if target.admin_role.is_some() {
        s.require(Perm::Admins)?;
    }
    let pw = temp_password();
    sqlx::query("UPDATE users SET password_hash = $2, password_reset = TRUE, failed_logins = 0, locked_until = 0 WHERE id = $1")
        .bind(id)
        .bind(auth::hash_password(&pw))
        .execute(&app.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "user.reset_password",
        &target.username,
        json!({}),
    )
    .await?;
    Ok(Json(json!({ "temporary_password": pw })))
}

async fn reset_mfa(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Users)?;
    let target = db::user(&app.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if target.admin_role.is_some() {
        s.require(Perm::Admins)?;
    }
    sqlx::query("DELETE FROM passkeys WHERE user_id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    sqlx::query("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0, oidc_issuer = NULL, oidc_subject = NULL WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "user.reset_mfa",
        &target.username,
        json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize, sqlx::FromRow)]
struct Group {
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Serialize, sqlx::FromRow)]
struct GroupView {
    name: String,
    description: String,
    /// The directory's name for it, when SCIM or LDAP manages it.
    display_name: Option<String>,
    scim: bool,
    ldap: bool,
}

async fn list_groups(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<GroupView>>> {
    s.require(Perm::View)?;
    Ok(Json(
        sqlx::query_as("SELECT name, description, display_name, scim, ldap_id IS NOT NULL AS ldap FROM groups ORDER BY name")
            .fetch_all(&app.db)
            .await?,
    ))
}

async fn create_group(
    State(app): State<Arc<App>>,
    s: Session,
    Json(g): Json<Group>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    format!("group:{}", g.name)
        .parse::<Selector>()
        .map_err(ApiError::bad)?;
    sqlx::query("INSERT INTO groups (name, description, created_at) VALUES ($1, $2, $3)")
        .bind(&g.name)
        .bind(&g.description)
        .bind(now())
        .execute(&app.db)
        .await?;
    audit::record(&app.db, &s.actor(), "group.create", &g.name, json!({})).await?;
    Ok(StatusCode::CREATED)
}

async fn delete_group(
    State(app): State<Arc<App>>,
    s: Session,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    let n = sqlx::query("DELETE FROM groups WHERE name = $1")
        .bind(&name)
        .execute(&app.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    audit::record(&app.db, &s.actor(), "group.delete", &name, json!({})).await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

// ---- setup keys ------------------------------------------------------------

#[derive(Serialize, sqlx::FromRow)]
struct SetupKeyView {
    id: Uuid,
    name: String,
    tags: Vec<String>,
    reusable: bool,
    uses: i32,
    expires_at: i64,
    revoked: bool,
    created_at: i64,
    /// The network devices enrolled with the key join.
    network_id: Option<String>,
    /// Its devices are removed once they have been offline for a while.
    temporary: bool,
}

async fn list_setup_keys(
    State(app): State<Arc<App>>,
    s: Session,
) -> ApiResult<Json<Vec<SetupKeyView>>> {
    s.require(Perm::View)?;
    Ok(Json(
        sqlx::query_as("SELECT id, name, tags, reusable, uses, expires_at, revoked, created_at, network_id, temporary FROM setup_keys ORDER BY created_at DESC")
            .fetch_all(&app.db)
            .await?,
    ))
}

#[derive(Deserialize)]
struct NewSetupKey {
    name: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    reusable: bool,
    /// Lifetime; at most 90 days.
    expires_in_hours: u32,
    /// Devices enrolled with the key join this network as approved members.
    #[serde(default)]
    network_id: Option<String>,
    /// Devices enrolled with the key are removed once they have been
    /// offline for a while.
    #[serde(default)]
    temporary: bool,
}

async fn create_setup_key(
    State(app): State<Arc<App>>,
    s: Session,
    Json(k): Json<NewSetupKey>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::SetupKeys)?;
    if !valid_display_name(&k.name) {
        return Err(ApiError::bad("names are 1 to 64 printable characters"));
    }
    check_tags(&k.tags)?;
    if k.expires_in_hours == 0 || k.expires_in_hours > 90 * 24 {
        return Err(ApiError::bad("setup keys last between 1 hour and 90 days"));
    }
    if let Some(net) = &k.network_id {
        // such a key approves members, which takes the right to do so
        s.require(Perm::Groups)?;
        if !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM mesh_networks WHERE id=$1)")
            .bind(net)
            .fetch_one(&app.db)
            .await?
        {
            return Err(ApiError::bad("Choose an existing network."));
        }
    }
    let id = Uuid::new_v4();
    let secret = random::<32>();
    let t = now();
    sqlx::query(
        "INSERT INTO setup_keys (id, name, secret_hash, tags, reusable, expires_at, created_by, created_at, network_id, temporary) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(&k.name)
    .bind(auth::sha256(&secret))
    .bind(&k.tags)
    .bind(k.reusable)
    .bind(t + i64::from(k.expires_in_hours) * 3600)
    .bind(s.user.id)
    .bind(t)
    .bind(&k.network_id)
    .bind(k.temporary)
    .execute(&app.db)
    .await?;
    let mut detail =
        json!({ "name": k.name, "tags": k.tags, "reusable": k.reusable, "temporary": k.temporary });
    if let Some(net) = &k.network_id {
        detail["network"] = json!(net);
    }
    audit::record(
        &app.db,
        &s.actor(),
        "setup_key.create",
        &id.to_string(),
        detail,
    )
    .await?;
    let key = format!("ztsk_{}_{}", id.simple(), URL_SAFE_NO_PAD.encode(secret));
    Ok(Json(json!({ "id": id, "key": key })))
}

async fn revoke_setup_key(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::SetupKeys)?;
    let n = sqlx::query("UPDATE setup_keys SET revoked = TRUE WHERE id = $1")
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
        "setup_key.revoke",
        &id.to_string(),
        json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- overview, audit, settings ---------------------------------------------

// A root-owned timer publishes a bounded, non-sensitive snapshot. The
// controller has no sudo capability and cannot choose a command or path.
pub(crate) fn maintenance_owner(s: &Session) -> ApiResult<()> {
    s.require(Perm::Admins)?;
    // Session extraction already enforces the console MFA policy and enrolled factors.
    if s.token.is_some() {
        return Err(ApiError::forbidden("Use an interactive owner session"));
    }
    Ok(())
}

async fn snapshot() -> ApiResult<serde_json::Value> {
    let file = "/etc/zentrust/maintenance.json";
    if !tokio::fs::metadata(file)
        .await
        .is_ok_and(|m| m.len() <= 65536)
    {
        return Ok(json!({"state":"idle"}));
    }
    let raw = tokio::fs::read(file)
        .await
        .map_err(|_| ApiError::conflict("Maintenance state unavailable"))?;
    serde_json::from_slice(&raw).map_err(|_| ApiError::conflict("Invalid maintenance state"))
}

async fn maintenance_state(s: Session) -> ApiResult<Json<serde_json::Value>> {
    maintenance_owner(&s)?;
    let mut state = snapshot().await?;
    let ports = "/etc/zentrust/gateway-state.json";
    if tokio::fs::metadata(ports)
        .await
        .is_ok_and(|m| m.len() <= 131072)
    {
        let raw = tokio::fs::read(ports)
            .await
            .map_err(|_| ApiError::conflict("Interface snapshot unavailable"))?;
        state["gateway"] = serde_json::from_slice(&raw)
            .map_err(|_| ApiError::conflict("Malformed interface snapshot"))?;
    }
    let directory = "/etc/zentrust/directory-state.json";
    if tokio::fs::metadata(directory)
        .await
        .is_ok_and(|m| m.len() <= 16384)
    {
        let raw = tokio::fs::read(directory)
            .await
            .map_err(|_| ApiError::conflict("Directory status unavailable"))?;
        state["directory"] = serde_json::from_slice(&raw)
            .map_err(|_| ApiError::conflict("Invalid directory state"))?;
    }
    let managed = "/etc/zentrust/standalone-state.json";
    if tokio::fs::metadata(managed)
        .await
        .is_ok_and(|m| m.len() <= 4096)
    {
        let raw = tokio::fs::read(managed)
            .await
            .map_err(|_| ApiError::conflict("Standalone status unavailable"))?;
        state["managed"] = serde_json::from_slice(&raw)
            .map_err(|_| ApiError::conflict("Invalid standalone status"))?;
    }
    let path = "/etc/zentrust/routing-state.json";
    if tokio::fs::metadata(path)
        .await
        .is_ok_and(|m| m.len() <= 32768)
    {
        let data = tokio::fs::read(path)
            .await
            .map_err(|_| ApiError::conflict("Routing status unavailable"))?;
        state["routing"] = serde_json::from_slice(&data)
            .map_err(|_| ApiError::conflict("Malformed routing status"))?;
    }
    Ok(Json(state))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Maintenance {
    action: String,
    #[serde(default)]
    release: String,
    #[serde(default)]
    backup: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    routing: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<serde_json::Value>,
}

fn hash_string(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}

async fn maintenance(
    State(app): State<Arc<App>>,
    s: Session,
    Json(req): Json<Maintenance>,
) -> ApiResult<Response> {
    maintenance_owner(&s)?;
    if req.profile.is_some() != matches!(req.action.as_str(), "enroll-managed" | "static-trial")
        || req
            .profile
            .as_ref()
            .is_some_and(|p| !p.is_object() || p.to_string().len() > 4096)
    {
        return Err(ApiError::conflict(
            "Unexpected enrollment or network settings",
        ));
    }
    if req.activation.is_some() != (req.action == "register-controller") {
        return Err(ApiError::conflict("Unexpected activation field"));
    }
    if req.routing.is_some()
        && !matches!(
            req.action.as_str(),
            "configure-routing" | "configure-gateway"
        )
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Unexpected routing configuration",
        ));
    }
    match req.action.as_str() {
        "register-controller"
            if req.release.is_empty()
                && req.backup.is_empty()
                && req
                    .activation
                    .as_ref()
                    .is_some_and(|v| v.len() == 32 && v.bytes().all(|c| c.is_ascii_hexdigit())) => {
        }
        "prepare-managed"
        | "enroll-managed"
        | "start-tunnel"
        | "stop-tunnel"
        | "leave-managed"
        | "static-trial"
        | "static-confirm"
        | "static-cancel"
        | "refresh-registration"
        | "disconnect-controller"
        | "fetch-agent"
            if req.release.is_empty() && req.backup.is_empty() => {}
        "configure-routing" | "configure-gateway"
            if hash_string(&req.release)
                && req.backup.is_empty()
                && req
                    .routing
                    .as_ref()
                    .is_some_and(|r| r.is_object() && r.to_string().len() <= 6144) => {}
        "check" | "backup" if req.release.is_empty() && req.backup.is_empty() => {}
        "install-core" | "install-os" if hash_string(&req.release) && hash_string(&req.backup) => {}
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Invalid maintenance request",
            ));
        }
    }
    if req.action == "configure-gateway" {
        return crate::route_review::RouteEdit::Appliance {
            revision: req.release,
            config: req.routing.expect("validated gateway"),
        }
        .submit(&app, &s)
        .await;
    }
    audit::record(
        &app.db,
        &s.actor(),
        "appliance.request",
        &req.action,
        json!({"release":req.release, "gateway":if req.action == "configure-gateway" { req.routing.as_ref() } else { None }}),
    )
    .await?;
    send_maintenance(&req).await?;
    Ok(StatusCode::ACCEPTED.into_response())
}

pub(crate) async fn publish_gateway(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &audit::Actor,
    revision: &str,
    config: &serde_json::Value,
) -> ApiResult<()> {
    let req = Maintenance {
        action: "configure-gateway".into(),
        release: revision.to_owned(),
        backup: String::new(),
        routing: Some(config.clone()),
        activation: None,
        profile: None,
    };
    audit::append(
        tx,
        actor,
        "appliance.request",
        &req.action,
        json!({"release":revision,"gateway":config}),
    )
    .await?;
    send_maintenance(&req).await
}

#[cfg(unix)]
async fn send_maintenance(req: &Maintenance) -> ApiResult<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let result = tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let mut conn = tokio::net::UnixStream::connect("/run/zt-maintenance.sock").await?;
        let mut msg = serde_json::to_vec(req)?;
        msg.push(b'\n');
        conn.write_all(&msg).await?;
        let mut response = [0u8; 3];
        conn.read_exact(&mut response).await?;
        Ok::<_, std::io::Error>(response)
    })
    .await;
    match result {
        Ok(Ok(bytes)) if &bytes == b"OK\n" => Ok(()),
        _ => Err(ApiError::conflict(
            "Maintenance busy or unavailable. Refresh and check the appliance service.",
        )),
    }
}

#[cfg(not(unix))]
async fn send_maintenance(_: &Maintenance) -> ApiResult<()> {
    Err(ApiError::conflict(
        "Maintenance requires a managed appliance",
    ))
}

async fn maintenance_backup(
    State(app): State<Arc<App>>,
    s: Session,
) -> ApiResult<impl IntoResponse> {
    maintenance_owner(&s)?;
    let snap = snapshot().await?;
    let hash = snap["backup"]
        .as_str()
        .filter(|h| hash_string(h))
        .ok_or_else(ApiError::not_found)?;
    let path = "/etc/zentrust/maintenance.ztbackup";
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|_| ApiError::not_found())?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return Err(ApiError::conflict("Use the offline backup workflow"));
    }
    let data = tokio::fs::read(path)
        .await
        .map_err(|_| ApiError::not_found())?;
    if zt_wire::update::hex(&auth::sha256(&data)) != hash {
        return Err(ApiError::conflict("Create a fresh backup"));
    }
    audit::record(
        &app.db,
        &s.actor(),
        "appliance.backup.download",
        "controller",
        json!({}),
    )
    .await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"ZenTrust.ztbackup\"",
            ),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        data,
    ))
}

async fn appliance(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::View)?;
    // what the appliance needs is told also when the report is not usable
    let upkeep = crate::upkeep::look(&app, now()).await?.items;
    let file = &app.cfg.appliance_dir.join("health.json");
    if tokio::fs::metadata(file)
        .await
        .is_ok_and(|m| m.len() > 32768)
    {
        return Err(ApiError::conflict("oversized appliance health snapshot"));
    }
    let Ok(raw) = tokio::fs::read(file).await else {
        return Ok(Json(json!({"available": false, "upkeep": upkeep})));
    };
    let report: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| ApiError::conflict("invalid appliance health snapshot"))?;
    if raw.len() > 32768 || report["schema"] != 1 {
        return Err(ApiError::conflict("unsupported appliance health snapshot"));
    }
    Ok(Json(
        json!({"available": true, "report": report, "upkeep": upkeep}),
    ))
}

async fn overview(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::View)?;
    let counts: Vec<(String, i64)> =
        sqlx::query_as("SELECT state, count(*) FROM devices GROUP BY state")
            .fetch_all(&app.db)
            .await?;
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&app.db)
        .await?;
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM rules WHERE enabled")
        .fetch_one(&app.db)
        .await?;
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "devices": counts.into_iter().collect::<BTreeMap<_, _>>(),
        "online": app.hub.connected().await.len(),
        "users": users,
        "rules": rules,
        "pin": app.keys.pin,
        "map_key": zt_wire::control::public_key(&app.keys.map_key).to_base64(),
        "device_url": app.cfg.device_url,
        "edges": app.cfg.edges,
        "overlay_net": app.cfg.overlay_net,
    })))
}

#[derive(Deserialize)]
struct AuditQuery {
    search: Option<String>,
    category: Option<String>,
    since: Option<i64>,
    before: Option<i64>,
    limit: Option<i64>,
}

async fn list_audit(
    State(app): State<Arc<App>>,
    s: Session,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::View)?;
    let rows: Vec<(i64, i64, String, String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT seq, at, actor, action, target, detail FROM audit_log WHERE seq < $1
           AND ($3 = '' OR strpos(lower(concat_ws(' ',actor,action,target,detail::text)),lower($3::text))>0)
           AND ($4 = '' OR split_part(action,'.',1) = ANY(string_to_array($4,',')))
           AND at >= $5 ORDER BY seq DESC LIMIT $2",
    )
    .bind(q.before.unwrap_or(i64::MAX))
    .bind(q.limit.unwrap_or(100).clamp(1, 500))
    .bind(q.search.unwrap_or_default()).bind(q.category.unwrap_or_default()).bind(q.since.unwrap_or(0))
    .fetch_all(&app.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(seq, at, actor, action, target, detail)| json!({ "seq": seq, "at": at, "actor": actor, "action": action, "target": target, "detail": detail }))
        .collect::<Vec<_>>())))
}

async fn verify_audit(
    State(app): State<Arc<App>>,
    s: Session,
) -> ApiResult<Json<audit::ChainCheck>> {
    s.require(Perm::View)?;
    Ok(Json(audit::verify(&app.db).await?))
}

async fn get_settings(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Settings>> {
    s.require(Perm::View)?;
    let mut st = db::settings(&app.db).await?;
    // secrets never leave; an empty secret on save keeps the stored one
    if let Some(o) = &mut st.oidc {
        o.client_secret.clear();
    }
    if let Some(l) = &mut st.ldap {
        l.bind_password.clear();
    }
    Ok(Json(st))
}

async fn put_settings(
    State(app): State<Arc<App>>,
    s: Session,
    Json(new): Json<Settings>,
) -> ApiResult<Response> {
    s.require(Perm::Admins)?;
    let old = db::settings(&app.db).await?;
    if !(300..=7 * 24 * 3600).contains(&new.map_ttl_secs) {
        return Err(ApiError::bad(
            "map lifetime must be between 5 minutes and 7 days",
        ));
    }
    if !(60..=24 * 3600).contains(&new.session_idle_secs)
        || !(300..=7 * 24 * 3600).contains(&new.session_max_secs)
    {
        return Err(ApiError::bad("session limits out of range"));
    }
    if !(30..=3600).contains(&new.posture_interval_secs) {
        return Err(ApiError::bad(
            "posture checks run every 30 seconds to 1 hour",
        ));
    }
    if new.device_access_days > 3650 {
        return Err(ApiError::bad(
            "devices are renewed after 1 to 3650 days, or never (0)",
        ));
    }
    if !(5..=7 * 24 * 60).contains(&new.max_request_minutes) {
        return Err(ApiError::bad(
            "just-in-time grants last 5 minutes to 7 days",
        ));
    }
    if !crate::util::valid_domain(&new.dns_domain) {
        return Err(ApiError::bad("the DNS domain is not a valid name"));
    }
    if !(auth::MIN_PASSWORD_FLOOR..=128).contains(&new.min_password_length) {
        return Err(ApiError::bad(
            "the minimum password length must be 8 to 128",
        ));
    }
    let console_mfa_changed = new.require_mfa_for_console != old.require_mfa_for_console;
    if console_mfa_changed && s.token.is_some() {
        return Err(ApiError::forbidden(
            "change console MFA in a console session, not with an API token",
        ));
    }
    if let Some(siem) = &new.siem {
        siem.validate().map_err(ApiError::bad)?;
    }
    crate::policy::check_lockdown_selectors(&new.lockdown_lan).map_err(ApiError::bad)?;
    crate::policy::check_lockdown_selectors(&new.lockdown_kill_switch).map_err(ApiError::bad)?;
    let mut new = new;
    if let Some(o) = &mut new.oidc {
        o.validate().map_err(ApiError::bad)?;
        if o.client_secret.is_empty()
            && let Some(old) = &old.oidc
        {
            o.client_secret = old.client_secret.clone();
        }
    }
    if let Some(sm) = &new.saml {
        sm.validate().map_err(ApiError::bad)?;
    }
    if let Some(l) = &mut new.ldap {
        if l.bind_password.is_empty()
            && let Some(old) = &old.ldap
        {
            l.bind_password = old.bind_password.clone();
        }
        l.validate().map_err(ApiError::bad)?;
    }
    if new.two_person_approval && !old.two_person_approval {
        // Turning it on changes only what comes next: networks created from
        // now on start with "members can reach each other" off, and existing
        // networks keep their setting (no silent change to who can reach
        // whom).
        if crate::changes::approvers(&app).await? < 2 {
            return Err(ApiError::bad(
                "two-person approval needs at least two enabled owners or policy admins",
            ));
        }
        if s.token.is_some() {
            return Err(ApiError::forbidden(
                "turn on two-person approval in a console session",
            ));
        }
    }
    // turning it off is itself a change a second administrator approves
    let turn_off = old.two_person_approval && !new.two_person_approval;
    if turn_off {
        new.two_person_approval = true;
    }
    db::save_settings(&app.db, &new).await?;
    if console_mfa_changed {
        audit::record(
            &app.db,
            &s.actor(),
            "settings.console_mfa",
            "general",
            json!({ "required": new.require_mfa_for_console }),
        )
        .await?;
    }
    audit::record(&app.db, &s.actor(), "settings.update", "general", {
        let mut v = serde_json::to_value(&new).unwrap_or_default();
        if let Some(o) = v.get_mut("oidc").and_then(|o| o.as_object_mut()) {
            o.insert("client_secret".into(), json!("(hidden)"));
        }
        if let Some(l) = v.get_mut("ldap").and_then(|l| l.as_object_mut()) {
            l.insert("bind_password".into(), json!("(hidden)"));
        }
        v
    })
    .await?;
    app.hub.mark_dirty();
    if turn_off {
        let id = crate::changes::queue(&app, &s, crate::changes::Change::ApprovalOff).await?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "pending": id,
                "message": "turning off two-person approval waits for a second administrator; the other settings are saved",
            })),
        )
            .into_response());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_permissions() {
        assert!(Role::Owner.can(Perm::Admins));
        assert!(!Role::NetworkAdmin.can(Perm::Rules));
        assert!(Role::PolicyAdmin.can(Perm::Rules));
        assert!(!Role::PolicyAdmin.can(Perm::Devices));
        assert!(Role::Helpdesk.can(Perm::Devices));
        assert!(!Role::Helpdesk.can(Perm::SetupKeys));
        assert!(Role::Auditor.can(Perm::View));
        assert!(!Role::Auditor.can(Perm::Devices));
        assert_eq!(Role::parse("policy_admin"), Some(Role::PolicyAdmin));
        assert_eq!(Role::parse("root"), None);
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; zt_session=abc; b=2"),
        );
        assert_eq!(cookie_token(&h).as_deref(), Some("abc"));
    }
}

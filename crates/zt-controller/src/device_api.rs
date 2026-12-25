//! The device-facing API: enrolment and the live control channel.

use crate::App;
use crate::audit::{self, Actor};
use crate::auth;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::server::{PeerIdentity, RemoteAddr};
use crate::util::{now, valid_display_name};
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use futures_util::{SinkExt, StreamExt};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;
use zt_wire::control::{
    ControllerMsg, DeviceMsg, DeviceState, EnrolMethod, EnrolPending, EnrolRequest, EnrolResponse,
    PROTOCOL_VERSION,
};

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/discover", post(discover))
        .route("/v1/enrol", post(enrol))
        .route("/v1/networks/join", post(crate::networks::join))
        .route("/v1/inventory", post(crate::networks::inventory))
        .route("/v1/enrol/poll", post(enrol_poll))
        .route("/v1/connect", get(connect))
        .route("/v1/relay", get(relay_stream))
        .route("/v1/health", get(|| async { "ok" }))
        .route("/v1/connect-feed/{file}", get(connect_feed))
        .route("/v1/updates/{sha}", get(download_update))
        .with_state(app)
}

fn parse_setup_key(s: &str) -> Option<(Uuid, Vec<u8>)> {
    let rest = s.trim().strip_prefix("ztsk_")?;
    let (id, secret) = rest.split_once('_')?;
    let id = Uuid::try_parse(id).ok()?;
    use base64::Engine as _;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(secret)
        .ok()?;
    (secret.len() == 32).then_some((id, secret))
}

/// Who the enrolment is for, once credentials check out.
pub(crate) struct Enrollee {
    pub user: Option<Uuid>,
    pub tags: Vec<String>,
    pub setup_key: Option<Uuid>,
    /// The network a setup key puts its devices in.
    pub network: Option<String>,
    pub approved: bool,
    /// Remove the device once it has been offline for a while.
    pub temporary: bool,
    pub actor: Actor,
}

async fn check_setup_key(app: &App, key: &str) -> ApiResult<Enrollee> {
    let refuse = || ApiError::unauthorized("setup key not valid");
    let (id, secret) = parse_setup_key(key).ok_or_else(refuse)?;
    let mut tx = app.db.begin().await?;
    #[derive(sqlx::FromRow)]
    struct Row {
        secret_hash: Vec<u8>,
        tags: Vec<String>,
        reusable: bool,
        uses: i32,
        expires_at: i64,
        revoked: bool,
        network_id: Option<String>,
        temporary: bool,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT secret_hash, tags, reusable, uses, expires_at, revoked, network_id, temporary FROM setup_keys WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(Row {
        secret_hash: hash,
        tags,
        reusable,
        uses,
        expires_at,
        revoked,
        network_id,
        temporary,
    }) = row
    else {
        return Err(refuse());
    };
    if !auth::constant_time_eq(&auth::sha256(&secret), &hash)
        || revoked
        || expires_at <= now()
        || (!reusable && uses > 0)
    {
        return Err(refuse());
    }
    sqlx::query("UPDATE setup_keys SET uses = uses + 1 WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Enrollee {
        user: None,
        tags,
        setup_key: Some(id),
        network: network_id,
        approved: true,
        temporary,
        actor: Actor::System,
    })
}

/// Locks an account for this long after [`MAX_FAILURES`] failed attempts.
pub(crate) const LOCKOUT_SECS: i64 = 15 * 60;
/// Failed sign-in attempts (password or code) before the account locks.
pub(crate) const MAX_FAILURES: i32 = 5;

/// Counts one failed attempt against `user`, and locks the account once
/// [`MAX_FAILURES`] have piled up. The count is kept by the database, so
/// attempts made in parallel are all counted.
pub(crate) async fn count_failure(app: &App, user: &db::UserRow) -> ApiResult<()> {
    let failed: i32 = sqlx::query_scalar(
        "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = $1 RETURNING failed_logins",
    )
    .bind(user.id)
    .fetch_one(&app.db)
    .await?;
    crate::metrics::Metrics::inc(&app.metrics.sign_in_failures);
    if failed >= MAX_FAILURES {
        crate::metrics::Metrics::inc(&app.metrics.lockouts);
        sqlx::query("UPDATE users SET failed_logins = 0, locked_until = $2 WHERE id = $1")
            .bind(user.id)
            .bind(now() + LOCKOUT_SECS)
            .execute(&app.db)
            .await?;
        audit::record(
            &app.db,
            &Actor::User(user.username.clone()),
            "user.locked",
            &user.username,
            serde_json::json!({ "failures": failed }),
        )
        .await?;
    }
    Ok(())
}

/// Takes TOTP time step `step` for `user` unless that step or a later one
/// was already used. False means the code was used already (perhaps by a
/// request running at the same moment).
pub(crate) async fn use_totp_step(app: &App, user: Uuid, step: i64) -> ApiResult<bool> {
    Ok(
        sqlx::query("UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2")
            .bind(user)
            .bind(step)
            .execute(&app.db)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Checks a username, password and TOTP code, with lockout after repeated
/// failures. Shared by enrolment and console sign-in.
pub async fn check_password(
    app: &App,
    username: &str,
    password: &str,
    totp: Option<&str>,
) -> ApiResult<(db::UserRow, bool)> {
    password_login(app, username, password, totp, false).await
}
pub async fn password_login(
    app: &App,
    username: &str,
    password: &str,
    totp: Option<&str>,
    allow_recovery: bool,
) -> ApiResult<(db::UserRow, bool)> {
    let refuse = || ApiError::unauthorized("wrong username, password or code");
    let user = db::user_by_name(&app.db, username).await?;
    let ok = auth::verify_password(
        user.as_ref().and_then(|u| u.password_hash.as_deref()),
        password,
    );
    let Some(user) = user else {
        return Err(refuse());
    };
    let t = now();
    if user.locked_until > t {
        return Err(ApiError::forbidden(
            "account locked after repeated failures; try again later",
        ));
    }
    let mut mfa_ok = false;
    let mut good = ok && !user.disabled;
    if good && let Some(secret) = &user.totp_secret {
        match totp.and_then(|c| auth::verify_totp(secret, c, t, user.totp_last_step)) {
            // a code works once, even for two sign-ins at the same moment
            Some(step) if use_totp_step(app, user.id, step).await? => {
                db::record_mfa(&app.db, user.id).await?;
                app.hub.mark_dirty();
                mfa_ok = true;
            }
            _ if allow_recovery && totp.is_some_and(|v| v.starts_with("ZT-") && v.len() == 35) => {
                let n = sqlx::query(
                    "DELETE FROM authenticator_recovery WHERE user_id=$1 AND digest=$2",
                )
                .bind(user.id)
                .bind(auth::sha256(totp.unwrap_or_default().as_bytes()))
                .execute(&app.db)
                .await?;
                good = n.rows_affected() == 1;
                mfa_ok = good;
            }
            _ => good = false,
        }
    }
    if !good {
        count_failure(app, &user).await?;
        return Err(if user.disabled && ok {
            ApiError::forbidden("account disabled")
        } else {
            refuse()
        });
    }
    if user.failed_logins != 0 {
        sqlx::query("UPDATE users SET failed_logins = 0 WHERE id = $1")
            .bind(user.id)
            .execute(&app.db)
            .await?;
    }
    Ok((user, mfa_ok))
}

async fn discover(
    State(app): State<Arc<App>>,
    Extension(RemoteAddr(remote)): Extension<RemoteAddr>,
    Json(req): Json<crate::networks::Join>,
) -> ApiResult<Json<serde_json::Value>> {
    if !app.enrol_limit.allow_ip(remote.ip()) {
        return Err(ApiError::too_many());
    }
    crate::fabric::discover(&app.db, &req.network_id).await?;
    Ok(Json(serde_json::json!({"network_id":req.network_id})))
}

async fn enrol(
    State(app): State<Arc<App>>,
    Extension(PeerIdentity(identity)): Extension<PeerIdentity>,
    Extension(RemoteAddr(remote)): Extension<RemoteAddr>,
    Json(req): Json<EnrolRequest>,
) -> ApiResult<Response> {
    if !app.enrol_limit.allow_ip(remote.ip()) {
        return Err(ApiError::too_many());
    }
    let identity = identity.ok_or_else(|| {
        ApiError::unauthorized("enrolment needs a device certificate on the TLS connection")
    })?;
    if !valid_display_name(&req.name) {
        return Err(ApiError::bad(
            "device names are 1 to 64 printable characters",
        ));
    }
    if req.os.len() > 128 {
        return Err(ApiError::bad("os too long"));
    }
    if db::device_by_identity(&app.db, &identity).await?.is_some() {
        return Err(ApiError::conflict("this device is already enrolled"));
    }
    let settings = db::settings(&app.db).await?;
    let who = match &req.auth {
        EnrolMethod::Network {
            network_id,
            invitation,
        } => {
            crate::fabric::discover(&app.db, network_id).await?;
            if let Some(token) = invitation {
                use sha2::{Digest, Sha256};
                if !sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM network_invitations WHERE network_id=$1 AND digest=$2 AND expires_at>$3)").bind(network_id).bind(Sha256::digest(token.as_bytes()).to_vec()).bind(now()).fetch_one(&app.db).await?{
                  return Err(ApiError::forbidden("Invitation expired or invalid"))
                }
            }
            if sqlx::query_scalar::<_, i64>("SELECT count(*) FROM devices WHERE state='pending'")
                .fetch_one(&app.db)
                .await?
                >= 100
            {
                return Err(ApiError::too_many());
            }
            Enrollee {
                user: None,
                tags: vec![],
                setup_key: None,
                network: None,
                approved: false,
                temporary: false,
                actor: Actor::System,
            }
        }
        EnrolMethod::Browser => {
            return start_browser_enrolment(&app, &identity, &req, &remote.ip().to_string())
                .await
                .map(|p| (axum::http::StatusCode::ACCEPTED, Json(p)).into_response());
        }
        EnrolMethod::SetupKey { key } => check_setup_key(&app, key).await?,
        EnrolMethod::Password {
            username,
            password,
            totp,
        } => {
            let (user, mfa_ok) = check_password(&app, username, password, totp.as_deref()).await?;
            if user.password_reset {
                return Err(ApiError::forbidden(
                    "sign in to the console and change your password first",
                ));
            }
            if settings.require_mfa_for_enrolment && !mfa_ok {
                return Err(ApiError::forbidden(
                    "set up an authenticator app in the console before enrolling devices",
                ));
            }
            Enrollee {
                user: Some(user.id),
                tags: vec![],
                setup_key: None,
                network: None,
                approved: !settings.require_device_approval,
                temporary: false,
                actor: Actor::User(user.username),
            }
        }
    };
    let network = who.network.clone();
    let r = create_device(
        &app,
        &identity,
        &NewDevice {
            name: req.name.clone(),
            os: req.os.clone(),
            wg_key: req.wg_key,
            disco_key: req.disco_key,
        },
        who,
        &remote.ip().to_string(),
    )
    .await?;
    if let Some(network) = network {
        crate::networks::join_by_key(&app.db, &network, r.device_id).await?;
        app.hub.mark_dirty();
    }
    if let EnrolMethod::Network {
        network_id,
        invitation,
    } = &req.auth
    {
        crate::fabric::request(&app, network_id, r.device_id, invitation.as_deref(), true).await?;
    }
    Ok(Json(r).into_response())
}

/// What a device brings to enrolment besides its identity.
pub(crate) struct NewDevice {
    pub name: String,
    pub os: String,
    pub wg_key: zt_wire::Key32,
    pub disco_key: zt_wire::Key32,
}

/// Creates the device row, allocating an overlay address.
pub(crate) async fn create_device(
    app: &App,
    identity: &zt_wire::Key32,
    req: &NewDevice,
    who: Enrollee,
    from: &str,
) -> ApiResult<EnrolResponse> {
    let access_until = match who.user {
        Some(_) => crate::lifecycle::access_until(&db::settings(&app.db).await?, now()),
        None => None,
    };
    // allocate an address; retry if another enrolment took it first
    let id = Uuid::new_v4();
    let mut ip = None;
    for _ in 0..5 {
        let candidate = db::allocate_ip(&app.db, app.cfg.overlay_net).await?;
        let state = if who.approved { "approved" } else { "pending" };
        let t = now();
        let r = sqlx::query(
            "INSERT INTO devices (id, name, user_id, os, wg_key, disco_key, identity_key, overlay_ip, tags, state, setup_key_id, created_at, approved_at, access_until, temporary)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(id)
        .bind(&req.name)
        .bind(who.user)
        .bind(&req.os)
        .bind(&req.wg_key.0[..])
        .bind(&req.disco_key.0[..])
        .bind(&identity.0[..])
        .bind(crate::util::ip_to_db(candidate))
        .bind(&who.tags)
        .bind(state)
        .bind(who.setup_key)
        .bind(t)
        .bind(who.approved.then_some(t))
        .bind(access_until)
        .bind(who.temporary)
        .execute(&app.db)
        .await;
        match r {
            Ok(_) => {
                ip = Some(candidate);
                break;
            }
            Err(sqlx::Error::Database(d)) if d.is_unique_violation() => {
                if d.constraint() == Some("devices_overlay_ip_key") {
                    continue;
                }
                return Err(ApiError::conflict(
                    "this device's keys are already enrolled",
                ));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let ip = ip.ok_or_else(|| ApiError::conflict("could not allocate an address; retry"))?;
    let actor = match who.actor {
        Actor::System => Actor::Device(id),
        a => a,
    };
    audit::record(
        &app.db,
        &actor,
        "device.enrol",
        &id.to_string(),
        serde_json::json!({
            "name": req.name, "os": req.os, "ip": ip.to_string(),
            "setup_key": who.setup_key, "approved": who.approved, "from": from,
        }),
    )
    .await?;
    info!(device = %req.name, %ip, approved = who.approved, "device enrolled");
    app.hub.mark_dirty();
    Ok(EnrolResponse {
        device_id: id,
        overlay_ip: ip,
        overlay_net: app.cfg.overlay_net,
        state: if who.approved {
            DeviceState::Approved
        } else {
            DeviceState::Pending
        },
        map_key: zt_wire::control::public_key(&app.keys.map_key),
    })
}

const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const BROWSER_ENROL_TTL: i64 = 15 * 60;

/// A code that is easy to read out: `XXXX-XXXX` from 32 unambiguous
/// characters, 40 bits.
fn new_code() -> String {
    let r = crate::util::random::<8>();
    let c: String = r
        .iter()
        .map(|b| CODE_ALPHABET[usize::from(*b) % 32] as char)
        .collect();
    format!("{}-{}", &c[..4], &c[4..])
}

async fn start_browser_enrolment(
    app: &App,
    identity: &zt_wire::Key32,
    req: &EnrolRequest,
    from: &str,
) -> ApiResult<EnrolPending> {
    let t = now();
    sqlx::query("DELETE FROM enrol_requests WHERE expires_at < $1 OR identity_key = $2")
        .bind(t - 3600)
        .bind(&identity.0[..])
        .execute(&app.db)
        .await?;
    let code = new_code();
    let expires_at = t + BROWSER_ENROL_TTL;
    sqlx::query("INSERT INTO enrol_requests (code, identity_key, wg_key, disco_key, name, os, from_addr, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)")
        .bind(&code)
        .bind(&identity.0[..])
        .bind(&req.wg_key.0[..])
        .bind(&req.disco_key.0[..])
        .bind(&req.name)
        .bind(&req.os)
        .bind(from)
        .bind(t)
        .bind(expires_at)
        .execute(&app.db)
        .await?;
    info!(device = %req.name, %code, "browser enrolment started");
    Ok(EnrolPending {
        code,
        expires_at: expires_at as u64,
    })
}

/// The device asks whether a user has claimed it yet.
async fn enrol_poll(
    State(app): State<Arc<App>>,
    Extension(PeerIdentity(identity)): Extension<PeerIdentity>,
) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| ApiError::unauthorized("device certificate required"))?;
    let row: Option<(String, i64, Option<Uuid>, bool)> = sqlx::query_as(
        "SELECT code, expires_at, device_id, denied FROM enrol_requests WHERE identity_key = $1",
    )
    .bind(&identity.0[..])
    .fetch_optional(&app.db)
    .await?;
    let (code, expires_at, device, denied) = row.ok_or_else(ApiError::not_found)?;
    if denied {
        return Err(ApiError::forbidden("the enrolment was refused"));
    }
    if let Some(id) = device {
        let d = db::device(&app.db, id)
            .await?
            .ok_or_else(ApiError::not_found)?;
        sqlx::query("DELETE FROM enrol_requests WHERE identity_key = $1")
            .bind(&identity.0[..])
            .execute(&app.db)
            .await?;
        return Ok(Json(EnrolResponse {
            device_id: d.id,
            overlay_ip: d.ip(),
            overlay_net: app.cfg.overlay_net,
            state: if d.state == "approved" {
                DeviceState::Approved
            } else {
                DeviceState::Pending
            },
            map_key: zt_wire::control::public_key(&app.keys.map_key),
        })
        .into_response());
    }
    if expires_at <= now() {
        return Err(ApiError::new(
            axum::http::StatusCode::GONE,
            "the code expired; enrol again",
        ));
    }
    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(EnrolPending {
            code,
            expires_at: expires_at as u64,
        }),
    )
        .into_response())
}

async fn connect(
    State(app): State<Arc<App>>,
    Extension(PeerIdentity(identity)): Extension<PeerIdentity>,
    Extension(RemoteAddr(remote)): Extension<RemoteAddr>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| ApiError::unauthorized("device certificate required"))?;
    let dev = db::device_by_identity(&app.db, &identity)
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown device"))?;
    if dev.state == "revoked" {
        return Err(ApiError::forbidden("device revoked"));
    }
    Ok(ws
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| session(app, dev.id, remote.ip(), socket)))
}

/// The relay over this TLS listener, for devices whose network blocks UDP:
/// a WebSocket whose binary messages are relay frames (register, forward,
/// deliver), exactly as on the UDP relay. Only an enrolled, not revoked
/// device may connect, and it may register only its own WireGuard key.
async fn relay_stream(
    State(app): State<Arc<App>>,
    Extension(PeerIdentity(identity)): Extension<PeerIdentity>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| ApiError::unauthorized("device certificate required"))?;
    let dev = db::device_by_identity(&app.db, &identity)
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown device"))?;
    if dev.state == "revoked" {
        return Err(ApiError::forbidden("device revoked"));
    }
    let Some(relay) = app.relay.clone() else {
        return Err(ApiError::not_found());
    };
    let (id, wg) = (dev.id, dev.wg());
    Ok(ws
        .max_message_size(4096)
        .on_upgrade(move |socket| relay_session(app, relay, id, wg, socket)))
}

async fn relay_session(
    app: Arc<App>,
    relay: Arc<zt_edge::Relay>,
    id: Uuid,
    wg: zt_wire::Key32,
    socket: WebSocket,
) {
    let (mut sink, mut stream) = socket.split();
    let (mut client, mut rx) = relay.open_stream();
    debug!(device = %id, "relay stream open");
    let mut recheck = tokio::time::interval(Duration::from_secs(30));
    recheck.tick().await;
    // Pings both ways, and a client that sends nothing for a minute (its
    // own pings come every 20 seconds) is gone: free its relay slot rather
    // than wait for TCP to give up.
    let mut ping = tokio::time::interval(Duration::from_secs(20));
    ping.tick().await;
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        tokio::select! {
            out = rx.recv() => {
                let Some(frame) = out else { break };
                if sink.send(Message::Binary(frame.into())).await.is_err() {
                    break;
                }
            }
            msg = stream.next() => {
                deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                match msg {
                    Some(Ok(Message::Binary(b))) => relay.stream_frame(&mut client, &b, Some(&wg)).await,
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => break,
                }
            }
            _ = ping.tick() => {
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                debug!(device = %id, "relay stream silent for 60s; closing");
                break;
            }
            _ = recheck.tick() => {
                // a device revoked while connected loses the relay too
                match db::device(&app.db, id).await {
                    Ok(Some(d)) if d.state != "revoked" => {}
                    _ => break,
                }
            }
        }
    }
    relay.close_stream(&client);
    let _ = sink.close().await;
    debug!(device = %id, "relay stream closed");
}

// Connect checks its own signed manifest independently of the node channel.
async fn connect_feed(
    State(app): State<Arc<App>>,
    Extension(PeerIdentity(identity)): Extension<PeerIdentity>,
    axum::extract::Path(file): axum::extract::Path<String>,
    req: axum::extract::Request,
) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| ApiError::unauthorized("device certificate required"))?;
    let dev = db::device_by_identity(&app.db, &identity)
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown device"))?;
    if dev.state != "approved" {
        return Err(ApiError::forbidden("device not approved"));
    }
    if !matches!(file.as_str(), "agent.msi" | "release.json" | "release.sig") {
        return Err(ApiError::not_found());
    }
    let dir = app.cfg.state_dir.join("connect-stable");
    let path = dir.join(file);
    if dir.is_symlink() || path.is_symlink() || !path.is_file() {
        return Err(ApiError::not_found());
    }
    use tower::ServiceExt;
    let mut res = tower_http::services::ServeFile::new(path)
        .oneshot(req)
        .await
        .map_err(|_| ApiError::not_found())?;
    res.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    Ok(res.map(axum::body::Body::new))
}

/// A release file, for enrolled devices only, and only while it is offered.
async fn download_update(
    State(app): State<Arc<App>>,
    Extension(PeerIdentity(identity)): Extension<PeerIdentity>,
    axum::extract::Path(sha): axum::extract::Path<String>,
    req: axum::extract::Request,
) -> ApiResult<Response> {
    let identity = identity.ok_or_else(|| ApiError::unauthorized("device certificate required"))?;
    let dev = db::device_by_identity(&app.db, &identity)
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown device"))?;
    if dev.state != "approved" {
        return Err(ApiError::forbidden("device not approved"));
    }
    if !crate::updates::downloadable(&app.db, &sha).await? {
        return Err(ApiError::not_found());
    }
    let path = crate::updates::dir(&app.cfg.state_dir).join(&sha);
    use tower::ServiceExt;
    let res = tower_http::services::ServeFile::new(path)
        .oneshot(req)
        .await
        .map_err(|_| ApiError::not_found())?;
    Ok(res.map(axum::body::Body::new))
}

fn usable_candidate(a: &SocketAddr) -> bool {
    a.port() != 0
        && match a.ip() {
            IpAddr::V4(v4) => {
                !(v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64))
            }
            IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
        }
}

fn clean(mut c: Vec<SocketAddr>) -> Vec<SocketAddr> {
    c.retain(usable_candidate);
    c.sort();
    c.dedup();
    c.truncate(16);
    c
}

/// Stores the client version and the subnet routes the device offers. New
/// routes wait for an administrator; a route the device stops offering stops
/// being used at once.
async fn record_hello(
    app: &App,
    id: Uuid,
    client_version: &str,
    platform: &str,
    routes: &[zt_policy::Ipv4Net],
) -> anyhow::Result<()> {
    let mut routes: Vec<String> = routes
        .iter()
        .filter(|r| r.prefix_len() >= 8 || r.prefix_len() == 0)
        .map(|r| r.to_string())
        .collect();
    routes.sort();
    routes.dedup();
    routes.truncate(64);
    let mut v = client_version.to_string();
    v.truncate(32);
    let mut platform: String = platform
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    platform.truncate(32);
    let prior: Option<(Vec<String>, String, String)> = sqlx::query_as(
        "SELECT advertised_routes, client_version, platform FROM devices WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await?;
    let before = prior.as_ref().map(|p| p.0.clone());
    sqlx::query("UPDATE devices SET client_version = $2, advertised_routes = $3, platform = $4 WHERE id = $1")
        .bind(id)
        .bind(&v)
        .bind(&routes)
        .bind(&platform)
        .execute(&app.db)
        .await?;
    if let Some((_, old_v, old_p)) = &prior
        && (old_v != &v || old_p != &platform)
    {
        if !old_v.is_empty() && old_v != &v {
            crate::audit::record(
                &app.db,
                &crate::audit::Actor::Device(id),
                "device.client_version",
                &id.to_string(),
                serde_json::json!({ "from": old_v, "to": v }),
            )
            .await?;
        }
        // the update a device is offered depends on both
        app.hub.mark_dirty();
    }
    if before.as_ref() != Some(&routes) {
        crate::audit::record(
            &app.db,
            &crate::audit::Actor::Device(id),
            "device.routes_advertised",
            &id.to_string(),
            serde_json::json!({ "routes": routes }),
        )
        .await?;
        app.hub.mark_dirty();
    }
    Ok(())
}

/// Refresh policy on changed results and on renewal of expired evidence.
async fn record_posture(
    app: &App,
    id: Uuid,
    mut results: Vec<zt_wire::control::PostureResult>,
) -> anyhow::Result<()> {
    results.truncate(64);
    for r in &mut results {
        r.name.truncate(64);
        if r.detail.len() > 256 {
            let mut cut = 256;
            while !r.detail.is_char_boundary(cut) {
                cut -= 1;
            }
            r.detail.truncate(cut);
        }
    }
    let prev: Option<(serde_json::Value, Option<i64>)> =
        sqlx::query_as("SELECT posture, posture_at FROM devices WHERE id = $1")
            .bind(id)
            .fetch_optional(&app.db)
            .await?;
    let passing = |v: &[zt_wire::control::PostureResult]| -> Vec<(String, bool)> {
        let mut p: Vec<_> = v.iter().map(|r| (r.name.clone(), r.ok)).collect();
        p.sort();
        p
    };
    let before: Vec<zt_wire::control::PostureResult> = prev
        .as_ref()
        .and_then(|(v, _)| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let received = now();
    let previous_at = prev.and_then(|(_, at)| at);
    // The minimum interval is 30 seconds. Avoid a settings read for recent
    // reports which cannot have expired under any supported configuration.
    let was_stale = previous_at.is_none()
        || (crate::policy::posture_expired(previous_at, 30, received)
            && crate::policy::posture_expired(
                previous_at,
                db::settings(&app.db).await?.posture_interval_secs,
                received,
            ));
    sqlx::query("UPDATE devices SET posture = $2, posture_at = $3 WHERE id = $1")
        .bind(id)
        .bind(serde_json::to_value(&results)?)
        .bind(received)
        .execute(&app.db)
        .await?;
    if was_stale || passing(&before) != passing(&results) {
        let failed: Vec<&str> = results
            .iter()
            .filter(|r| !r.ok)
            .map(|r| r.name.as_str())
            .collect();
        crate::audit::record(
            &app.db,
            &crate::audit::Actor::Device(id),
            "device.posture",
            &id.to_string(),
            serde_json::json!({ "failed": failed }),
        )
        .await?;
        app.hub.mark_dirty();
    }
    Ok(())
}

async fn session(app: Arc<App>, id: Uuid, remote: std::net::IpAddr, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let hello = tokio::time::timeout(Duration::from_secs(10), stream.next()).await;
    let (candidates, modern, connect_updates, path_tests) = match hello {
        Ok(Some(Ok(Message::Text(t)))) => match serde_json::from_str::<DeviceMsg>(&t) {
            Ok(DeviceMsg::Hello {
                version,
                candidates,
                client_version,
                routes,
                platform,
                connect_updates,
                path_tests,
                ..
            }) if version == PROTOCOL_VERSION => {
                debug!(device = %id, %client_version, "device connected");
                if let Err(e) = record_hello(&app, id, &client_version, &platform, &routes).await {
                    warn!(device = %id, error = %e, "could not record device details");
                }
                (
                    clean(candidates),
                    zt_wire::update::compare_versions(&client_version, "0.0.29")
                        .is_some_and(|o| !o.is_lt()),
                    connect_updates && platform == "windows-x86_64",
                    path_tests,
                )
            }
            _ => {
                let _ = sink.close().await;
                return;
            }
        },
        _ => return,
    };
    let (tx, mut rx) = mpsc::channel::<ControllerMsg>(64);
    if modern {
        let _ = tx.try_send(ControllerMsg::Observe);
    }
    let conn = app
        .hub
        .register_socket(id, tx, candidates, Some(remote))
        .await;
    if connect_updates {
        app.hub.enable_connect_updates(id, conn).await;
    }
    if path_tests {
        app.hub.enable_path_tests(id, conn).await;
    }
    db::touch_device(&app.db, id).await;
    // Every client answers pings. One that lost its power or network says
    // nothing, and over a direct connection TCP can take many minutes to
    // notice. Until then it would count as connected.
    let silence = Duration::from_millis(app.device_silence.load(Ordering::Relaxed));
    let mut ping = tokio::time::interval(silence * 5 / 18);
    ping.tick().await;
    let mut deadline = tokio::time::Instant::now() + silence;
    loop {
        tokio::select! {
            out = rx.recv() => {
                let Some(msg) = out else { break };
                let revoked = msg == ControllerMsg::Revoked;
                let Ok(text) = serde_json::to_string(&msg) else { break };
                if sink.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
                if revoked {
                    break;
                }
            }
            incoming = stream.next() => {
                // the heartbeat that keeps a gateway eligible for its routes
                if matches!(incoming, Some(Ok(_))) {
                    deadline = tokio::time::Instant::now() + silence;
                    app.hub.heard(id, conn).await;
                }
                match incoming {
                    Some(Ok(Message::Text(t))) => match serde_json::from_str::<DeviceMsg>(&t) {
                        Ok(DeviceMsg::Candidates { candidates }) => {
                            app.hub.update_candidates(id, clean(candidates)).await;
                        }
                        Ok(DeviceMsg::Links{samples,net,control})=>{
                            app.hub.observe_control(id,conn,control).await;
                            app.hub.observe(id,conn,samples,net).await
                        }
                        Ok(DeviceMsg::PortalResult{request,status})=>{
                            if app.hub.portal_result(id,conn,request,status).await {
                                let _=crate::audit::record(&app.db,&Actor::Device(id),"update.portal.result",&id.to_string(),serde_json::json!({"request":request,"status":status})).await;
                            }
                        }
                        Ok(DeviceMsg::Rechecked{request,results})=>{
                            if app.hub.expected(id,conn,request).await {
                                let failed:Vec<String>=results.iter().take(64).filter(|r|!r.ok).map(|r|r.name.chars().take(64).collect()).collect();
                                if record_posture(&app,id,results).await.is_ok(){
                                    app.hub.checked(id,conn,request).await;
                                    if let Err(e)=crate::audit::record(&app.db,&crate::audit::Actor::Device(id),"device.rechecked",&id.to_string(),serde_json::json!({"request":request,"failed":failed})).await{
                                        warn!(error=%e,"could not audit recheck");
                                    }
                                }
                            }
                        }
                        Ok(DeviceMsg::Posture { results }) => {
                            if let Err(e) = record_posture(&app, id, results).await {
                                warn!(device = %id, error = %e, "could not record posture");
                            }
                        }
                        Ok(DeviceMsg::Flows { records, lost }) => {
                            let now = crate::util::now();
                            if let Err(e) = crate::firewall::ingest(&app, id, records, lost, now).await {
                                warn!(device = %id, error = %e.message, "could not record flows");
                            }
                        }
                        Ok(DeviceMsg::PathTested { request, result }) => {
                            crate::path_tests::received(&app, id, request, result).await;
                        }
                        Ok(DeviceMsg::RouteChecks { results }) => {
                            crate::route_checks::received(&app, id, results).await;
                        }
                        Ok(DeviceMsg::Hello { .. }) | Err(_) => {
                            debug!(device = %id, "unexpected message; closing");
                            break;
                        }
                    },
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Binary(_))) => break,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
            _ = ping.tick() => {
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                debug!(device = %id, "device silent; closing");
                break;
            }
        }
    }
    app.hub.unregister(id, conn).await;
    // a peer that is gone does not take part in closing
    let _ = tokio::time::timeout(Duration::from_secs(2), sink.close()).await;
    db::touch_device(&app.db, id).await;
    debug!(device = %id, "device disconnected");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_key_format() {
        let id = Uuid::new_v4();
        use base64::Engine as _;
        let s = format!(
            "ztsk_{}_{}",
            id.simple(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([5u8; 32])
        );
        assert_eq!(parse_setup_key(&s), Some((id, vec![5u8; 32])));
        assert_eq!(parse_setup_key("ztsk_nope_x"), None);
        assert_eq!(parse_setup_key(&s.replace("ztsk_", "zt_")), None);
    }

    #[test]
    fn candidates_are_cleaned() {
        let c = clean(vec![
            "10.0.0.2:41641".parse().unwrap(),
            "100.64.0.9:41641".parse().unwrap(),
            "224.0.0.1:41641".parse().unwrap(),
            "0.0.0.0:41641".parse().unwrap(),
            "10.0.0.2:41641".parse().unwrap(),
            "203.0.113.5:0".parse().unwrap(),
        ]);
        assert_eq!(c, vec!["10.0.0.2:41641".parse().unwrap()]);
    }
}

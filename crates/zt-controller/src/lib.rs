//! ZenTrust controller.
//!
//! Three listeners:
//! * **device API** (TLS 1.3, device certificates): enrolment and the live
//!   control channel that delivers signed network maps;
//! * **admin API and console** (TLS 1.3): for administrators, meant for a
//!   management interface only;
//! * optionally the **edge** (UDP): STUN and relay, which can also run on its
//!   own with `zt-edge`.
//!
//! PostgreSQL holds all state. The controller's own keys live in its state
//! directory (see [`keys`]).

mod access_tests;
pub mod admin_api;
pub mod admin_zt;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod changes;
pub mod db;
pub mod device_api;
pub mod direct;
pub mod error;
pub mod events;
pub mod fabric;
pub mod firewall;
pub mod firewall_api;
pub mod health;
pub mod health_api;
pub mod httpc;
pub mod hub;
mod installer;
pub mod keys;
pub mod ldap;
pub mod lifecycle;
mod local_access;
pub mod lock;
pub mod metrics;
pub mod networks;
pub mod notices;
pub mod objects;
pub mod oidc;
mod operations;
pub mod overview_history;
pub mod path_history;
pub mod path_tests;
mod paths;
pub mod policy;
pub mod ratelimit;
pub mod route_auto;
pub mod route_checks;
mod route_path;
mod route_review;
pub mod routing;
pub mod rule_sets;
pub mod saml;
pub mod schedule;
pub mod scim;
mod security;
pub mod server;
pub mod siem;
pub mod signals;
pub mod smtp;
pub mod testing;
pub mod tiers;
pub mod tokens;
pub mod updates;
pub mod upkeep;
pub mod util;
pub mod verification;
pub mod webauthn;
pub mod xmldsig;

use anyhow::{Context, Result};
use axum::Router;
use axum::http::{HeaderName, HeaderValue, header};
use sqlx::PgPool;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::info;
use zt_policy::Ipv4Net;

/// Controller settings that come from the command line.
#[derive(Clone, Debug)]
pub struct Config {
    /// PostgreSQL URL.
    pub database_url: String,
    /// Where the controller's keys live.
    pub state_dir: PathBuf,
    /// Device API listen address.
    pub device_listen: SocketAddr,
    /// Admin API listen address.
    pub admin_listen: SocketAddr,
    /// Run the edge on this UDP address too.
    pub edge_listen: Option<SocketAddr>,
    /// Edge addresses devices should use.
    pub edges: Vec<SocketAddr>,
    /// The URL devices enrol with, shown in the console.
    pub device_url: String,
    /// DNS names and addresses for the generated certificates.
    pub names: Vec<String>,
    /// Built admin console files.
    pub console_dir: Option<PathBuf>,
    /// Overlay network.
    pub overlay_net: Ipv4Net,
    /// Seal the controller's keys to this TPM (TCTI string, such as
    /// `device:/dev/tpmrm0`). Needs the `tpm` feature.
    pub tpm: Option<String>,
    /// Release keys whose signed client updates this controller accepts
    /// ([`zt_wire::update::release_keys`] in production builds).
    pub release_keys: Vec<zt_wire::Key32>,
    /// Where the appliance's own services publish their state
    /// ([`upkeep::DIR`]).
    pub appliance_dir: PathBuf,
}

/// Shared state.
pub struct App {
    pub(crate) windows_installer: Option<installer::Installer>,
    pub db: PgPool,
    pub keys: keys::Keys,
    pub cfg: Config,
    pub hub: hub::Hub,
    pub login_limit: ratelimit::Limiter<IpAddr>,
    pub enrol_limit: ratelimit::Limiter<IpAddr>,
    pub oidc: oidc::Cache,
    /// SAML sign-ins in progress.
    pub saml: saml::Pending,
    /// The embedded edge's relay, also reachable as a WebSocket on the
    /// device listener (`/v1/relay`) for devices whose network blocks UDP.
    pub relay: Option<Arc<zt_edge::Relay>>,
    pub metrics: metrics::Metrics,
    pub ldap: ldap::SyncState,
    /// Which gateways may carry routes now (heartbeat and hold-down).
    pub route_health: routing::Health,
    /// Whether gateways reach the targets behind their routes.
    pub route_checks: route_checks::Checks,
    /// Connection tests between devices, started from the console.
    pub path_tests: path_tests::Tests,
    /// How the channels for notices did.
    pub channels: notices::Channels,
    /// Flow reports: the policy they are attributed to, rate limits.
    pub firewall: firewall::State,
    /// Port of the device API as bound.
    pub(crate) device_port: u16,
    /// A device that says nothing for this many milliseconds is gone.
    pub(crate) device_silence: std::sync::atomic::AtomicU64,
    /// The port the router forwards to the device API, if wanted.
    pub(crate) router_port: tokio::sync::watch::Sender<direct::RouterPort>,
    /// The owner changed the direct access settings.
    pub(crate) direct_changed: tokio::sync::Notify,
    /// Only [`testing::publish_endpoints`] sets this.
    pub(crate) test_endpoints: std::sync::Mutex<Option<Vec<zt_wire::control::ControllerEndpoint>>>,
}

/// A running controller.
pub struct Running {
    pub app: Arc<App>,
    pub device_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub edge_addr: Option<SocketAddr>,
    pub tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Running {
    /// Stops every task.
    pub fn abort(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

fn admin_router(app: Arc<App>) -> Router {
    let mut r = admin_api::router(app.clone())
        .merge(scim::router(app.clone()))
        .merge(metrics::router(app.clone()))
        .merge(saml::acs_router(app.clone()));
    if let Some(dir) = &app.cfg.console_dir {
        let index = dir.join("index.html");
        r = r.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
    }
    let set = |name: HeaderName, v: &'static str| {
        SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(v))
    };
    r.layer(set(header::CONTENT_SECURITY_POLICY, CSP))
        .layer(set(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(set(header::X_FRAME_OPTIONS, "DENY"))
        .layer(set(header::REFERRER_POLICY, "no-referrer"))
        .layer(set(
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ))
        .layer(set(
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ))
        .layer(set(
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ))
}

/// Starts the controller, then, if no edge addresses were configured, uses
/// the embedded edge's bound address. For tests that bind port 0.
pub async fn start_with_edge_fixup(mut cfg: Config) -> Result<Running> {
    let mut bound_edge = None;
    if cfg.edges.is_empty()
        && let Some(a) = cfg.edge_listen
    {
        // keep the socket: binding, closing and binding the same port again
        // races with other tests that bind port 0 at the same time
        let udp = std::net::UdpSocket::bind(a)?;
        let bound = udp.local_addr()?;
        udp.set_nonblocking(true)?;
        cfg.edge_listen = Some(bound);
        cfg.edges = vec![bound];
        bound_edge = Some(UdpSocket::from_std(udp)?);
    }
    start_inner(cfg, bound_edge).await
}

/// Starts the controller.
pub async fn start(cfg: Config) -> Result<Running> {
    start_inner(cfg, None).await
}

async fn start_inner(cfg: Config, bound_edge: Option<UdpSocket>) -> Result<Running> {
    let db = db::connect(&cfg.database_url)
        .await
        .context("connecting to PostgreSQL")?;
    let keys = keys::load(&cfg.state_dir, &cfg.names, cfg.tpm.as_deref())?;
    let device_tls = Arc::new(zt_tls::device_server_config(
        keys.device_chain.clone(),
        keys.device_key.clone_key(),
    )?);
    let admin_tls = Arc::new(zt_tls::admin_server_config(
        keys.admin_chain.clone(),
        keys.admin_key.clone_key(),
    )?);
    let device_l = TcpListener::bind(cfg.device_listen)
        .await
        .with_context(|| format!("binding {}", cfg.device_listen))?;
    let admin_l = TcpListener::bind(cfg.admin_listen)
        .await
        .with_context(|| format!("binding {}", cfg.admin_listen))?;
    let edge = match (bound_edge, cfg.edge_listen) {
        (Some(udp), _) => Some(udp),
        (None, Some(a)) => Some(
            UdpSocket::bind(a)
                .await
                .with_context(|| format!("binding UDP {a}"))?,
        ),
        (None, None) => None,
    };
    let device_addr = device_l.local_addr()?;
    let admin_addr = admin_l.local_addr()?;
    let edge_addr = edge.as_ref().map(|e| e.local_addr()).transpose()?;
    let map_pub = zt_wire::control::public_key(&keys.map_key);
    info!(%device_addr, %admin_addr, edge = ?edge_addr, pin = %keys.pin, map_key = %map_pub, "controller listening");

    let app = Arc::new(App {
        windows_installer: installer::Installer::load(&cfg.state_dir),
        db,
        keys,
        cfg,
        hub: hub::Hub::new(),
        login_limit: ratelimit::Limiter::new(10, 10),
        enrol_limit: ratelimit::Limiter::new(20, 20),
        oidc: oidc::Cache::default(),
        saml: saml::Pending::default(),
        relay: edge.as_ref().map(|_| zt_edge::Relay::new(map_pub)),
        metrics: metrics::Metrics::default(),
        ldap: ldap::SyncState::default(),
        route_health: routing::Health::default(),
        route_checks: Default::default(),
        path_tests: Default::default(),
        channels: Default::default(),
        firewall: firewall::State::default(),
        device_port: device_addr.port(),
        device_silence: 90_000.into(),
        router_port: Default::default(),
        direct_changed: Default::default(),
        test_endpoints: Default::default(),
    });
    let mut tasks = vec![
        tokio::spawn(hub::run(app.clone())),
        tokio::spawn(direct::run(app.clone())),
        tokio::spawn(events::run(app.clone())),
        tokio::spawn(siem::run(app.clone())),
        tokio::spawn(ldap::run_loop(app.clone())),
        tokio::spawn(firewall::run(app.clone())),
        tokio::spawn(path_history::run(app.clone())),
        tokio::spawn(lifecycle::run(app.clone())),
        tokio::spawn(notices::run(app.clone())),
        tokio::spawn(overview_history::run(app.clone())),
        tokio::spawn(server::serve(
            device_l,
            device_tls,
            device_api::router(app.clone()),
        )),
        tokio::spawn(server::serve(admin_l, admin_tls, admin_router(app.clone()))),
    ];
    if let (Some(udp), Some(relay)) = (edge, app.relay.clone()) {
        tasks.push(tokio::spawn(async move {
            if let Err(e) = relay.serve_udp(udp).await {
                tracing::error!(error = %e, "edge stopped");
            }
        }));
    }
    let a = app.clone();
    tasks.push(tokio::spawn(async move {
        // expired sessions
        loop {
            let _ = sqlx::query("DELETE FROM sessions WHERE expires_at < $1")
                .bind(util::now())
                .execute(&a.db)
                .await;
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        }
    }));
    Ok(Running {
        app,
        device_addr,
        admin_addr,
        edge_addr,
        tasks,
    })
}

/// Creates a user from the command line (first owner, recovery).
pub async fn create_user(
    database_url: &str,
    username: &str,
    password: &str,
    role: Option<&str>,
) -> Result<uuid::Uuid> {
    let db = db::connect(database_url).await?;
    let min = db::settings(&db).await?.min_password_length;
    if let Some(p) = auth::password_problem(password, username, min) {
        anyhow::bail!("{p}");
    }
    let role = match role {
        Some(r) => Some(
            admin_api::Role::parse(r)
                .context("roles: owner, network_admin, policy_admin, helpdesk, auditor")?
                .as_str(),
        ),
        None => None,
    };
    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, admin_role, created_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(username)
    .bind(auth::hash_password(password))
    .bind(role)
    .bind(util::now())
    .execute(&db)
    .await?;
    audit::record(
        &db,
        &audit::Actor::System,
        "user.create",
        username,
        serde_json::json!({ "role": role, "via": "command line" }),
    )
    .await?;
    Ok(id)
}

/// Turns the console's MFA requirement on or off from the command line
/// (root on the appliance). Returns the previous value.
pub async fn cli_set_console_mfa(database_url: &str, required: bool) -> Result<bool> {
    let db = db::connect(database_url).await?;
    let mut st = db::settings(&db).await?;
    let before = st.require_mfa_for_console;
    st.require_mfa_for_console = required;
    db::save_settings(&db, &st).await?;
    audit::record(
        &db,
        &audit::Actor::System,
        "settings.console_mfa",
        "general",
        serde_json::json!({ "required": required, "before": before, "via": "command line" }),
    )
    .await?;
    Ok(before)
}

/// Sets the shortest console password accepted (8 to 128).
pub async fn cli_set_min_password_length(database_url: &str, length: usize) -> Result<usize> {
    anyhow::ensure!(
        (auth::MIN_PASSWORD_FLOOR..=128).contains(&length),
        "the minimum password length must be 8 to 128"
    );
    let db = db::connect(database_url).await?;
    let mut st = db::settings(&db).await?;
    let before = st.min_password_length;
    st.min_password_length = length;
    db::save_settings(&db, &st).await?;
    audit::record(
        &db,
        &audit::Actor::System,
        "settings.min_password_length",
        "general",
        serde_json::json!({ "length": length, "before": before, "via": "command line" }),
    )
    .await?;
    Ok(before)
}

/// Sets an existing user's console password from the command line, for
/// recovery. Unlocks the account and ends the user's sessions. With
/// `remove_mfa`, also removes the user's authenticator, passkeys and single
/// sign-on link, so they sign in again with the password (and set up a
/// second factor again if the console requires one).
pub async fn cli_set_password(
    database_url: &str,
    username: &str,
    password: &str,
    remove_mfa: bool,
) -> Result<()> {
    let db = db::connect(database_url).await?;
    let min = db::settings(&db).await?.min_password_length;
    if let Some(p) = auth::password_problem(password, username, min) {
        anyhow::bail!("{p}");
    }
    let user = db::user_by_name(&db, username)
        .await?
        .with_context(|| format!("no user named {username}"))?;
    let mut tx = db.begin().await?;
    sqlx::query(
        "UPDATE users SET password_hash = $2, password_reset = FALSE, failed_logins = 0, locked_until = 0 WHERE id = $1",
    )
    .bind(user.id)
    .bind(auth::hash_password(password))
    .execute(&mut *tx)
    .await?;
    if remove_mfa {
        sqlx::query("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0, oidc_issuer = NULL, oidc_subject = NULL WHERE id = $1")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM passkeys WHERE user_id = $1")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    audit::record(
        &db,
        &audit::Actor::System,
        "user.password_set",
        username,
        serde_json::json!({ "mfa_removed": remove_mfa, "via": "command line" }),
    )
    .await?;
    Ok(())
}

/// Creates a setup key from the command line.
pub async fn cli_setup_key(
    database_url: &str,
    name: &str,
    tags: &[String],
    reusable: bool,
    hours: u32,
) -> Result<String> {
    use base64::Engine as _;
    anyhow::ensure!(util::valid_display_name(name), "bad name");
    anyhow::ensure!((1..=2160).contains(&hours), "hours must be 1 to 2160");
    for t in tags {
        format!("tag:{t}")
            .parse::<zt_policy::Selector>()
            .map_err(|e| anyhow::anyhow!(e))?;
    }
    let db = db::connect(database_url).await?;
    let id = uuid::Uuid::new_v4();
    let secret = util::random::<32>();
    let t = util::now();
    sqlx::query(
        "INSERT INTO setup_keys (id, name, secret_hash, tags, reusable, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(name)
    .bind(auth::sha256(&secret))
    .bind(tags)
    .bind(reusable)
    .bind(t + i64::from(hours) * 3600)
    .bind(t)
    .execute(&db)
    .await?;
    audit::record(
        &db,
        &audit::Actor::System,
        "setup_key.create",
        &id.to_string(),
        serde_json::json!({ "name": name, "tags": tags, "reusable": reusable, "via": "command line" }),
    )
    .await?;
    Ok(format!(
        "ztsk_{}_{}",
        id.simple(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret)
    ))
}

/// Adds a rule from the command line. A running controller picks it up at
/// its next periodic recompute (within a minute).
pub async fn cli_add_rule(
    database_url: &str,
    name: &str,
    src: Vec<String>,
    dst: Vec<String>,
    ports: Vec<String>,
    require_posture: Vec<String>,
) -> Result<uuid::Uuid> {
    let id = uuid::Uuid::new_v4();
    let rule = serde_json::from_value(
        serde_json::json!({"name":name,"src":src,"dst":dst,"ports":ports,"require_posture":require_posture}),
    )?;
    cli_policy(database_url, changes::Change::RuleCreate { id, rule }).await?;
    Ok(id)
}

pub async fn cli_add_check(database_url: &str, check: db::PostureRow, update: bool) -> Result<()> {
    cli_policy(
        database_url,
        if update {
            changes::Change::CheckUpdate { check }
        } else {
            changes::Change::CheckCreate { check }
        },
    )
    .await
}

pub async fn cli_remove_rule(database_url: &str, id: uuid::Uuid) -> Result<()> {
    cli_policy(database_url, changes::Change::RuleDelete { id }).await
}

async fn cli_policy(database_url: &str, mut change: changes::Change) -> Result<()> {
    use changes::Change;
    let db = db::connect(database_url).await?;
    anyhow::ensure!(
        !db::settings(&db).await?.two_person_approval,
        "Two-person approval is enabled. Submit the change through the console."
    );
    let valid = match &mut change {
        Change::RuleCreate { rule, .. } => admin_zt::check_rule(&db, rule).await,
        Change::CheckCreate { check } => admin_zt::validate_posture(&db, check).await,
        Change::CheckUpdate { check } => admin_zt::validate_check_update(&db, check).await,
        Change::RuleDelete { .. } => Ok(()),
        _ => anyhow::bail!("unsupported provisioning operation"),
    };
    valid.map_err(|e| anyhow::anyhow!(e.message))?;
    admin_zt::persist_policy(&db, &audit::Actor::System, &change)
        .await
        .map_err(|e| anyhow::anyhow!(e.message))
}

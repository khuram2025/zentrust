//! Helpers for tests in this and other crates: a throwaway database and a
//! controller on loopback.
//!
//! Tests need `ZT_TEST_DATABASE_URL`, a PostgreSQL URL for a role that may
//! create databases (CI sets it). Without it they are skipped, unless
//! `ZT_REQUIRE_DB=1`, in which case they fail.

use crate::{Config, Running};
use sqlx::Connection;
use std::path::PathBuf;

/// A fresh, empty database. `None` when tests are not configured for one.
pub async fn fresh_database() -> Option<String> {
    let Ok(admin) = std::env::var("ZT_TEST_DATABASE_URL") else {
        assert!(
            std::env::var("ZT_REQUIRE_DB").is_err(),
            "ZT_REQUIRE_DB is set but ZT_TEST_DATABASE_URL is not"
        );
        eprintln!("skipped: set ZT_TEST_DATABASE_URL to run database tests");
        return None;
    };
    let name = format!("zt_test_{}", uuid::Uuid::new_v4().simple());
    let mut c = sqlx::PgConnection::connect(&admin)
        .await
        .expect("connecting to ZT_TEST_DATABASE_URL");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut c)
        .await
        .expect("creating test database");
    let (base, query) = match admin.split_once('?') {
        Some((b, q)) => (b.to_string(), format!("?{q}")),
        None => (admin.clone(), String::new()),
    };
    let base = base
        .rsplit_once('/')
        .map(|(b, _)| b.to_string())
        .unwrap_or(base);
    Some(format!("{base}/{name}{query}"))
}

/// A temporary state directory.
pub fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zt-{tag}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// A controller with everything on 127.0.0.1 and an embedded edge. What an
/// appliance's services would publish is read from an empty directory.
pub async fn controller(database_url: String) -> Running {
    let cfg = Config {
        database_url,
        state_dir: temp_dir("ctl"),
        appliance_dir: temp_dir("appliance"),
        device_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        edge_listen: Some("127.0.0.1:0".parse().unwrap()),
        edges: vec![],
        device_url: String::new(),
        names: vec!["localhost".into()],
        console_dir: None,
        overlay_net: "100.64.0.0/10".parse().unwrap(),
        tpm: None,
        release_keys: Vec::new(),
    };
    crate::start_with_edge_fixup(cfg)
        .await
        .expect("controller starts")
}

/// Creates a setup key directly in the database and returns it.
pub async fn setup_key(app: &crate::App, tags: &[&str], reusable: bool) -> String {
    use base64::Engine as _;
    let id = uuid::Uuid::new_v4();
    let secret = crate::util::random::<32>();
    sqlx::query(
        "INSERT INTO setup_keys (id, name, secret_hash, tags, reusable, expires_at, created_at) VALUES ($1, 'test', $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(crate::auth::sha256(&secret))
    .bind(tags.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    .bind(reusable)
    .bind(crate::util::now() + 3600)
    .bind(crate::util::now())
    .execute(&app.db)
    .await
    .expect("insert setup key");
    format!(
        "ztsk_{}_{}",
        id.simple(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret)
    )
}

/// Adds an allow rule directly and recomputes maps.
pub async fn add_rule(app: &crate::App, src: &[&str], dst: &[&str], ports: &[&str]) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO rules (id, name, src, dst, ports, created_at, updated_at) VALUES ($1, 'test', $2, $3, $4, 0, 0)",
    )
    .bind(id)
    .bind(v(src))
    .bind(v(dst))
    .bind(v(ports))
    .execute(&app.db)
    .await
    .expect("insert rule");
    app.hub.mark_dirty();
    id
}

/// Tells devices these addresses of the device API, whatever the settings
/// and the appliance say. Tests listen on loopback, which is never published
/// otherwise.
pub fn publish_endpoints(app: &crate::App, e: Vec<zt_wire::control::ControllerEndpoint>) {
    *app.test_endpoints.lock().unwrap() = Some(e);
    app.hub.mark_dirty();
}

/// Shortens how long a device may be silent, for connections from now on.
pub fn device_silence(app: &crate::App, limit: std::time::Duration) {
    app.device_silence.store(
        limit.as_millis() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Records the present state of every connected pair in the path history.
pub async fn sample_paths(app: &crate::App, at: i64) {
    crate::path_history::sample(app, at)
        .await
        .expect("a path history sample");
}

/// Sets a device's state directly and recomputes maps.
pub async fn set_device_state(app: &crate::App, id: uuid::Uuid, state: &str) {
    sqlx::query("UPDATE devices SET state = $2 WHERE id = $1")
        .bind(id)
        .bind(state)
        .execute(&app.db)
        .await
        .expect("update device");
    app.hub.mark_dirty();
}

/// A complete console session for a user, without signing in. Returns the
/// cookie header value.
pub async fn session_cookie(app: &crate::App, user: uuid::Uuid) -> String {
    use base64::Engine as _;
    let raw = crate::util::random::<32>();
    let t = crate::util::now();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, mfa_ok, created_at, last_seen, expires_at) VALUES ($1, $2, TRUE, $3, $3, $4)",
    )
    .bind(crate::auth::sha256(&raw))
    .bind(user)
    .bind(t)
    .bind(t + 3600)
    .execute(&app.db)
    .await
    .expect("insert session");
    format!(
        "zt_session={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    )
}

/// An API token for `role`, made by `creator` (an owner). Returns the
/// `Authorization` header value.
pub async fn api_token(app: &crate::App, creator: uuid::Uuid, role: &str) -> String {
    use base64::Engine as _;
    let raw = crate::util::random::<32>();
    sqlx::query(
        "INSERT INTO api_tokens (id, name, token_hash, role, created_by, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, 0, $6)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(format!("test-{role}"))
    .bind(crate::auth::sha256(&raw))
    .bind(role)
    .bind(creator)
    .bind(crate::util::now() + 3600)
    .execute(&app.db)
    .await
    .expect("insert token");
    format!(
        "Bearer ztk_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    )
}

/// Calls the admin API over its pinned TLS. Returns status and JSON body.
pub async fn admin_call(
    ctl: &Running,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let headers: Vec<(&str, &str)> = cookie.map(|c| ("cookie", c)).into_iter().collect();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let (status, bytes) = admin_raw(ctl, method, path, &headers, body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// Calls the admin listener over its pinned TLS with extra headers.
/// Returns status and the raw body.
pub async fn admin_raw(
    ctl: &Running,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: String,
) -> (u16, Vec<u8>) {
    let mut all = vec![("content-type", "application/json"), ("x-zentrust", "1")];
    all.extend_from_slice(headers);
    let (status, _, body) = admin_request(ctl, method, path, &all, body).await;
    (status, body)
}

/// Sends exactly these headers (and Host) to the admin listener, as a
/// browser on another site would. Returns status, headers and body.
pub async fn admin_request(
    ctl: &Running,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: String,
) -> (u16, hyper::HeaderMap, Vec<u8>) {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    let pin = zt_tls::pin_of(&ctl.app.keys.admin_chain[0]).expect("pin");
    let cfg = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls")
        .dangerous()
        .with_custom_certificate_verifier(zt_tls::PinnedServer::new(pin))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(ctl.admin_addr)
        .await
        .expect("connect");
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect("localhost".try_into().expect("name"), tcp)
        .await
        .expect("tls");
    let (mut tx, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
        .await
        .expect("http");
    tokio::spawn(conn);
    let mut req = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = tx
        .send_request(req.body(Full::new(Bytes::from(body))).expect("request"))
        .await
        .expect("send");
    let status = res.status().as_u16();
    let hs = res.headers().clone();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    (status, hs, bytes.to_vec())
}

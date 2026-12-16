//! Single sign-on to the console with OpenID Connect.
//!
//! Authorization code flow with PKCE (S256), a `state` bound to the browser
//! by a short-lived cookie and stored hashed in the database, and a `nonce`
//! bound into the ID token. The ID token is verified here with `ring`
//! against the provider's published keys: RS256, ES256 or EdDSA only, the
//! key type must match the algorithm, and issuer, audience, authorized
//! party, expiry, issue time and nonce are all checked. Discovery and keys
//! are cached for ten minutes; an unknown key id triggers one refresh, so
//! key rotation at the provider just works.
//!
//! A user signs in by a claim (by default `preferred_username`) that must
//! match a ZenTrust username, or creates one when auto-creation is on. Group
//! membership can follow a groups claim. Unless the provider is trusted to
//! have done MFA (or says so in `amr`), a user with TOTP still enters a code.

use crate::App;
use crate::admin_api::start_session;
use crate::audit::{self, Actor};
use crate::auth;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::httpc;
use crate::util::{now, random};
use anyhow::{Context, Result, anyhow, bail};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::warn;

const STATE_COOKIE: &str = "zt_oidc";
const LOGIN_TTL: i64 = 600;
const CLOCK_SKEW: i64 = 120;

fn default_username_claim() -> String {
    "preferred_username".into()
}

fn default_label() -> String {
    "Sign in with SSO".into()
}

/// Identity provider settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcConfig {
    /// Issuer URL exactly as the provider states it.
    pub issuer: String,
    pub client_id: String,
    /// Kept in the database; the API never returns it.
    #[serde(default)]
    pub client_secret: String,
    /// `https://<console>/api/oidc/callback`, registered at the provider.
    pub redirect_url: String,
    /// Claim that holds the ZenTrust username.
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// Claim with group names; members are synced to ZenTrust groups of the
    /// same names that already exist.
    #[serde(default)]
    pub groups_claim: Option<String>,
    /// Create users on first sign-in.
    #[serde(default)]
    pub auto_create: bool,
    /// The provider enforces MFA, so TOTP is not asked again.
    #[serde(default)]
    pub trust_idp_mfa: bool,
    /// PEM of a private CA that issued the provider's certificate.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// Text on the sign-in button.
    #[serde(default = "default_label")]
    pub label: String,
}

impl OidcConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (what, u) in [
            ("issuer", &self.issuer),
            ("redirect URL", &self.redirect_url),
        ] {
            if !u.starts_with("https://") || u.len() > 512 {
                return Err(format!("the {what} must be an https:// URL"));
            }
        }
        if !self.redirect_url.ends_with("/api/oidc/callback") {
            return Err("the redirect URL must end in /api/oidc/callback".into());
        }
        if self.client_id.is_empty() || self.client_id.len() > 256 {
            return Err("client id required".into());
        }
        if self.username_claim.is_empty() {
            return Err("username claim required".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

/// A JSON Web Key, the fields we use.
#[derive(Clone, Debug, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

struct Cached {
    for_issuer: String,
    at: Instant,
    disc: Discovery,
    jwks: Jwks,
}

/// Provider metadata and keys.
#[derive(Default)]
pub struct Cache(Mutex<Option<Cached>>);

async fn fetch_json<T: serde::de::DeserializeOwned>(url: &str, cfg: &OidcConfig) -> Result<T> {
    let r = httpc::send(url, None, None, cfg.ca_pem.as_deref()).await?;
    if r.status != 200 {
        bail!("{url}: HTTP {}", r.status);
    }
    serde_json::from_slice(&r.body).with_context(|| format!("{url}: bad JSON"))
}

async fn load(cfg: &OidcConfig) -> Result<(Discovery, Jwks)> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer.trim_end_matches('/')
    );
    let disc: Discovery = fetch_json(&url, cfg).await?;
    if disc.issuer != cfg.issuer {
        bail!(
            "the provider says its issuer is {:?}, not {:?}",
            disc.issuer,
            cfg.issuer
        );
    }
    for u in [
        &disc.authorization_endpoint,
        &disc.token_endpoint,
        &disc.jwks_uri,
    ] {
        if !u.starts_with("https://") {
            bail!("provider endpoint {u} is not https");
        }
    }
    let jwks: Jwks = fetch_json(&disc.jwks_uri, cfg).await?;
    Ok((disc, jwks))
}

impl Cache {
    async fn get(&self, cfg: &OidcConfig, refresh: bool) -> Result<(Discovery, Jwks)> {
        let mut g = self.0.lock().await;
        if !refresh
            && let Some(c) = g.as_ref()
            && c.for_issuer == cfg.issuer
            && c.at.elapsed() < Duration::from_secs(600)
        {
            return Ok((c.disc.clone(), c.jwks.clone()));
        }
        let (disc, jwks) = load(cfg).await?;
        *g = Some(Cached {
            for_issuer: cfg.issuer.clone(),
            at: Instant::now(),
            disc: disc.clone(),
            jwks: jwks.clone(),
        });
        Ok((disc, jwks))
    }
}

// ---- ID token verification -------------------------------------------------

/// Why an ID token was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    Algorithm,
    /// No key with that id; the caller may refresh the key set once.
    UnknownKey,
    Signature,
    Claims(&'static str),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::Malformed => f.write_str("malformed token"),
            TokenError::Algorithm => f.write_str("unsupported signing algorithm"),
            TokenError::UnknownKey => f.write_str("unknown signing key"),
            TokenError::Signature => f.write_str("bad signature"),
            TokenError::Claims(c) => write!(f, "bad claim: {c}"),
        }
    }
}

fn b64(s: &str) -> Result<Vec<u8>, TokenError> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| TokenError::Malformed)
}

fn verify_sig(alg: &str, key: &Jwk, msg: &[u8], sig: &[u8]) -> Result<(), TokenError> {
    use ring::signature;
    let need = |v: &Option<String>| v.as_deref().ok_or(TokenError::Malformed).and_then(b64);
    let ok = match alg {
        "RS256" => {
            if key.kty != "RSA" {
                return Err(TokenError::Algorithm);
            }
            let (n, e) = (need(&key.n)?, need(&key.e)?);
            signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .is_ok()
        }
        "ES256" => {
            if key.kty != "EC" || key.crv.as_deref() != Some("P-256") {
                return Err(TokenError::Algorithm);
            }
            let (x, y) = (need(&key.x)?, need(&key.y)?);
            if x.len() != 32 || y.len() != 32 {
                return Err(TokenError::Malformed);
            }
            let mut pt = vec![4u8];
            pt.extend_from_slice(&x);
            pt.extend_from_slice(&y);
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pt)
                .verify(msg, sig)
                .is_ok()
        }
        "EdDSA" => {
            if key.kty != "OKP" || key.crv.as_deref() != Some("Ed25519") {
                return Err(TokenError::Algorithm);
            }
            let x = need(&key.x)?;
            signature::UnparsedPublicKey::new(&signature::ED25519, x)
                .verify(msg, sig)
                .is_ok()
        }
        _ => return Err(TokenError::Algorithm),
    };
    if ok {
        Ok(())
    } else {
        Err(TokenError::Signature)
    }
}

/// Verifies an ID token and returns its claims.
pub fn verify_id_token(
    token: &str,
    jwks: &Jwks,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<Value, TokenError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::Malformed);
    };
    let header: Value = serde_json::from_slice(&b64(h)?).map_err(|_| TokenError::Malformed)?;
    let alg = header["alg"].as_str().ok_or(TokenError::Malformed)?;
    if !matches!(alg, "RS256" | "ES256" | "EdDSA") {
        return Err(TokenError::Algorithm);
    }
    if header.get("crit").is_some() {
        return Err(TokenError::Malformed);
    }
    let kid = header["kid"].as_str();
    let usable = |k: &&Jwk| {
        k.use_.as_deref().is_none_or(|u| u == "sig") && k.alg.as_deref().is_none_or(|a| a == alg)
    };
    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(usable)
        .filter(|k| kid.is_none() || k.kid.as_deref() == kid)
        .collect();
    if candidates.is_empty() || (kid.is_none() && candidates.len() > 1) {
        return Err(TokenError::UnknownKey);
    }
    let msg = format!("{h}.{p}");
    verify_sig(alg, candidates[0], msg.as_bytes(), &b64(s)?)?;

    let c: Value = serde_json::from_slice(&b64(p)?).map_err(|_| TokenError::Malformed)?;
    if c["iss"].as_str() != Some(issuer) {
        return Err(TokenError::Claims("iss"));
    }
    let auds: Vec<&str> = match &c["aud"] {
        Value::String(a) => vec![a.as_str()],
        Value::Array(v) => v.iter().filter_map(|a| a.as_str()).collect(),
        _ => vec![],
    };
    if !auds.contains(&client_id) {
        return Err(TokenError::Claims("aud"));
    }
    if (auds.len() > 1 || c.get("azp").is_some()) && c["azp"].as_str() != Some(client_id) {
        return Err(TokenError::Claims("azp"));
    }
    let exp = c["exp"].as_i64().ok_or(TokenError::Claims("exp"))?;
    if exp + CLOCK_SKEW <= now {
        return Err(TokenError::Claims("exp"));
    }
    if c["iat"].as_i64().is_some_and(|iat| iat > now + CLOCK_SKEW) {
        return Err(TokenError::Claims("iat"));
    }
    if c["nonce"].as_str() != Some(nonce) {
        return Err(TokenError::Claims("nonce"));
    }
    if c["sub"].as_str().is_none_or(|s| s.is_empty()) {
        return Err(TokenError::Claims("sub"));
    }
    Ok(c)
}

// ---- HTTP handlers ---------------------------------------------------------

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/oidc/info", get(info))
        .route("/oidc/login", get(login))
        .route("/oidc/callback", get(callback))
}

async fn config(app: &App) -> ApiResult<OidcConfig> {
    db::settings(&app.db)
        .await?
        .oidc
        .ok_or_else(ApiError::not_found)
}

/// Public: whether SSO is on and what the button says.
async fn info(State(app): State<Arc<App>>) -> ApiResult<Json<Value>> {
    let s = db::settings(&app.db).await?;
    Ok(Json(match s.oidc {
        Some(c) => json!({ "enabled": true, "label": c.label }),
        None => json!({ "enabled": false }),
    }))
}

pub(crate) fn redirect(to: &str, cookie: Option<String>) -> Response {
    let mut r = (StatusCode::FOUND, [(header::LOCATION, to.to_string())]).into_response();
    if let Some(c) = cookie
        && let Ok(v) = HeaderValue::from_str(&c)
    {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

pub(crate) fn fail(why: &str) -> Response {
    redirect(&format!("/?sso_error={}", httpc::query_encode(why)), None)
}

async fn login(State(app): State<Arc<App>>) -> ApiResult<Response> {
    let cfg = config(&app).await?;
    let (disc, _) = match app.oidc.get(&cfg, false).await {
        Ok(d) => d,
        Err(e) => {
            warn!(error = %e, "SSO provider unreachable");
            return Ok(fail("the identity provider cannot be reached"));
        }
    };
    let state = URL_SAFE_NO_PAD.encode(random::<32>());
    let nonce = URL_SAFE_NO_PAD.encode(random::<32>());
    let verifier = URL_SAFE_NO_PAD.encode(random::<32>());
    let challenge = URL_SAFE_NO_PAD.encode(auth::sha256(verifier.as_bytes()));
    let t = now();
    sqlx::query("DELETE FROM oidc_logins WHERE created_at < $1")
        .bind(t - LOGIN_TTL)
        .execute(&app.db)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_logins (state_hash, nonce, verifier, created_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(auth::sha256(state.as_bytes()))
    .bind(&nonce)
    .bind(&verifier)
    .bind(t)
    .execute(&app.db)
    .await?;
    let q = |s: &str| httpc::query_encode(s);
    let sep = if disc.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!(
        "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        disc.authorization_endpoint,
        q(&cfg.client_id),
        q(&cfg.redirect_url),
        q("openid profile email"),
        q(&state),
        q(&nonce),
        q(&challenge),
    );
    // SameSite=Lax: the provider sends the browser back with a top-level
    // cross-site navigation, which Strict cookies would not survive
    let cookie = format!(
        "{STATE_COOKIE}={state}; Path=/api/oidc; HttpOnly; Secure; SameSite=Lax; Max-Age={LOGIN_TTL}"
    );
    Ok(redirect(&url, Some(cookie)))
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn state_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == STATE_COOKIE)
        .map(|(_, v)| v.to_string())
}

const CLEAR_STATE: &str = "zt_oidc=; Path=/api/oidc; HttpOnly; Secure; SameSite=Lax; Max-Age=0";

async fn callback(
    State(app): State<Arc<App>>,
    Extension(crate::server::RemoteAddr(remote)): Extension<crate::server::RemoteAddr>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    match finish(&app, &headers, q, &remote.ip().to_string()).await {
        Ok(cookie) => {
            let mut r = redirect("/", Some(cookie));
            r.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_static(CLEAR_STATE));
            r
        }
        Err(e) => {
            warn!(error = %e, "SSO sign-in refused");
            let _ = audit::record(
                &app.db,
                &Actor::System,
                "session.sso_refused",
                "oidc",
                json!({ "from": remote.ip().to_string(), "why": e.to_string() }),
            )
            .await;
            let mut r = fail(&e.to_string());
            r.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_static(CLEAR_STATE));
            r
        }
    }
}

async fn finish(app: &App, headers: &HeaderMap, q: CallbackQuery, from: &str) -> Result<String> {
    if let Some(e) = q.error {
        bail!(
            "the identity provider said: {}",
            e.chars().take(100).collect::<String>()
        );
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        bail!("incomplete answer from the identity provider");
    };
    // the state must be the one this browser started with, and unused
    if state_cookie(headers).as_deref() != Some(state.as_str()) {
        bail!("this sign-in was not started in this browser");
    }
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "DELETE FROM oidc_logins WHERE state_hash = $1 RETURNING nonce, verifier, created_at",
    )
    .bind(auth::sha256(state.as_bytes()))
    .fetch_optional(&app.db)
    .await?;
    let (nonce, verifier, created) = row.ok_or_else(|| anyhow!("unknown or used sign-in"))?;
    if created + LOGIN_TTL < now() {
        bail!("the sign-in took too long; try again");
    }
    let cfg = db::settings(&app.db)
        .await?
        .oidc
        .ok_or_else(|| anyhow!("SSO is off"))?;
    let (disc, mut jwks) = app.oidc.get(&cfg, false).await?;

    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", cfg.redirect_url.as_str()),
        ("client_id", cfg.client_id.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    let basic = disc.token_endpoint_auth_methods_supported.is_empty()
        || disc
            .token_endpoint_auth_methods_supported
            .iter()
            .any(|m| m == "client_secret_basic");
    let res = if cfg.client_secret.is_empty() {
        httpc::send(
            &disc.token_endpoint,
            Some(&form),
            None,
            cfg.ca_pem.as_deref(),
        )
        .await?
    } else if basic {
        httpc::send(
            &disc.token_endpoint,
            Some(&form),
            Some((&cfg.client_id, &cfg.client_secret)),
            cfg.ca_pem.as_deref(),
        )
        .await?
    } else {
        let mut f = form.to_vec();
        f.push(("client_secret", cfg.client_secret.as_str()));
        httpc::send(&disc.token_endpoint, Some(&f), None, cfg.ca_pem.as_deref()).await?
    };
    if res.status != 200 {
        bail!("the token request failed (HTTP {})", res.status);
    }
    let tok: Value = serde_json::from_slice(&res.body).context("token response")?;
    let id_token = tok["id_token"]
        .as_str()
        .ok_or_else(|| anyhow!("no ID token in the response"))?;
    let t = now();
    let claims = match verify_id_token(id_token, &jwks, &cfg.issuer, &cfg.client_id, &nonce, t) {
        Err(TokenError::UnknownKey) => {
            // the provider may have rotated its keys
            jwks = app.oidc.get(&cfg, true).await?.1;
            verify_id_token(id_token, &jwks, &cfg.issuer, &cfg.client_id, &nonce, t)
        }
        r => r,
    }
    .map_err(|e| anyhow!("ID token refused: {e}"))?;

    let sub = claims["sub"].as_str().unwrap_or_default().to_string();
    let username = claims[cfg.username_claim.as_str()]
        .as_str()
        .ok_or_else(|| anyhow!("the token has no {} claim", cfg.username_claim))?
        .to_string();
    let groups = cfg.groups_claim.as_ref().and_then(|gc| {
        claims[gc.as_str()].as_array().map(|a| {
            a.iter()
                .filter_map(|g| g.as_str())
                .map(String::from)
                .collect()
        })
    });
    sign_in(
        app,
        Identity {
            issuer: &cfg.issuer,
            subject: &sub,
            username,
            display_name: claims["name"].as_str().unwrap_or("").to_string(),
            groups,
            mfa_ok: cfg.trust_idp_mfa || amr_is_mfa(&claims["amr"]),
            auto_create: cfg.auto_create,
            via: "sso",
        },
        from,
    )
    .await
}

/// Who the identity provider (OIDC or SAML) says signed in.
pub(crate) struct Identity<'a> {
    /// The provider: OIDC issuer or SAML entity ID.
    pub issuer: &'a str,
    /// The person's stable identifier there.
    pub subject: &'a str,
    pub username: String,
    pub display_name: String,
    /// Group names, when the provider sends them.
    pub groups: Option<Vec<String>>,
    pub mfa_ok: bool,
    pub auto_create: bool,
    /// Session method recorded in the audit log.
    pub via: &'a str,
}

/// Finds (or creates) the user an identity provider vouched for, syncs
/// groups and opens a session; returns the Set-Cookie value.
pub(crate) async fn sign_in(app: &App, id: Identity<'_>, from: &str) -> Result<String> {
    let t = now();
    let username = id.username.to_ascii_lowercase();
    let (issuer, sub) = (id.issuer, id.subject);
    if sub.is_empty() {
        bail!("the identity provider sent no subject");
    }
    // The provider's subject identifies the person; the username claim only
    // finds the account the first time. A user already linked to this
    // subject signs in as that user even if the claim changed.
    let linked: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE oidc_issuer = $1 AND oidc_subject = $2")
            .bind(issuer)
            .bind(sub)
            .fetch_optional(&app.db)
            .await?;
    let user = match linked {
        Some(uid) => db::user(&app.db, uid)
            .await?
            .ok_or_else(|| anyhow!("user vanished"))?,
        None => match db::user_by_name(&app.db, &username).await? {
            Some(u) => {
                link(app, &u, issuer, sub).await?;
                u
            }
            None if id.auto_create => {
                if !crate::admin_api::valid_username_pub(&username) {
                    bail!("{username:?} is not a valid ZenTrust username");
                }
                let uid = uuid::Uuid::new_v4();
                let display = id.display_name.chars().take(64).collect::<String>();
                sqlx::query("INSERT INTO users (id, username, display_name, created_at, oidc_issuer, oidc_subject) VALUES ($1, $2, $3, $4, $5, $6)")
                    .bind(uid)
                    .bind(&username)
                    .bind(display.trim())
                    .bind(t)
                    .bind(issuer)
                    .bind(sub)
                    .execute(&app.db)
                    .await?;
                audit::record(
                    &app.db,
                    &Actor::System,
                    "user.create",
                    &username,
                    json!({ "via": id.via }),
                )
                .await?;
                db::user(&app.db, uid)
                    .await?
                    .ok_or_else(|| anyhow!("user vanished"))?
            }
            None => bail!("{username} has no ZenTrust account"),
        },
    };
    if user.disabled {
        bail!("this account is disabled");
    }
    if let Some(names) = &id.groups {
        let mut tx = app.db.begin().await?;
        // groups SCIM or LDAP manage take their members from the directory
        sqlx::query(
            "DELETE FROM group_members WHERE user_id = $1 AND group_name IN
             (SELECT name FROM groups WHERE NOT scim AND ldap_id IS NULL)",
        )
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO group_members (group_name, user_id) SELECT name, $1 FROM groups
             WHERE name = ANY($2) AND NOT scim AND ldap_id IS NULL",
        )
        .bind(user.id)
        .bind(names)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        app.hub.mark_dirty();
    }
    start_session(app, &user, id.mfa_ok, from, id.via)
        .await
        .map_err(|e| anyhow!("{}", e.message))
}

/// Whether the `amr` claim (RFC 8176) shows multi-factor authentication:
/// the provider says `mfa`, or lists at least two different methods. One
/// method alone, even a code or a key, is a single factor (an emailed code
/// in place of a password, or a security key without a PIN).
pub fn amr_is_mfa(amr: &Value) -> bool {
    let Some(methods) = amr.as_array() else {
        return false;
    };
    let names: std::collections::BTreeSet<&str> =
        methods.iter().filter_map(Value::as_str).collect();
    names.contains("mfa") || names.len() >= 2
}

/// Links `user` to the provider account `(issuer, sub)` on its first SSO
/// sign-in (or the first since an owner moved SSO to another provider).
/// Refuses if the user is already linked to another account there: then
/// someone else at the provider carries this username now (renamed, reused
/// or self-chosen), and must not become this user.
async fn link(app: &App, user: &db::UserRow, issuer: &str, sub: &str) -> Result<()> {
    let n = sqlx::query(
        "UPDATE users SET oidc_issuer = $2, oidc_subject = $3
         WHERE id = $1 AND (oidc_subject IS NULL OR oidc_issuer IS DISTINCT FROM $2)",
    )
    .bind(user.id)
    .bind(issuer)
    .bind(sub)
    .execute(&app.db)
    .await?
    .rows_affected();
    if n == 0 {
        bail!(
            "{} is linked to a different account at the identity provider; an administrator can reset the link",
            user.username
        );
    }
    audit::record(
        &app.db,
        &Actor::User(user.username.clone()),
        "user.sso_linked",
        &user.username,
        json!({ "issuer": issuer }),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{self, KeyPair};

    fn jwt(header: Value, claims: Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let h = URL_SAFE_NO_PAD.encode(header.to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let s = sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(s))
    }

    fn claims(now: i64) -> Value {
        json!({ "iss": "https://idp", "aud": "zt", "sub": "1", "exp": now + 60, "iat": now, "nonce": "n1", "preferred_username": "dev" })
    }

    #[test]
    fn amr_needs_two_factors() {
        for (amr, mfa) in [
            (json!(["pwd", "mfa"]), true),
            (json!(["mfa"]), true),
            (json!(["pwd", "otp"]), true),
            (json!(["hwk", "pin"]), true),
            (json!(["otp"]), false),
            (json!(["hwk"]), false),
            (json!(["swk"]), false),
            (json!(["pwd"]), false),
            (json!(["otp", "otp"]), false),
            (json!("mfa"), false),
            (Value::Null, false),
        ] {
            assert_eq!(amr_is_mfa(&amr), mfa, "{amr}");
        }
    }

    #[test]
    fn rs256_with_a_real_rsa_key() {
        let der = include_bytes!("../tests/fixtures/test-rsa.der");
        let n = include_str!("../tests/fixtures/test-rsa.n").trim();
        let kp = signature::RsaKeyPair::from_der(der).unwrap();
        let sign = |m: &[u8]| {
            let mut s = vec![0; kp.public().modulus_len()];
            kp.sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                m,
                &mut s,
            )
            .unwrap();
            s
        };
        let jwks: Jwks = serde_json::from_value(json!({ "keys": [
            { "kty": "RSA", "kid": "k1", "use": "sig", "n": n, "e": "AQAB" }
        ]}))
        .unwrap();
        let t = 1_800_000_000;
        let tok = jwt(json!({"alg": "RS256", "kid": "k1"}), claims(t), sign);
        let c = verify_id_token(&tok, &jwks, "https://idp", "zt", "n1", t).unwrap();
        assert_eq!(c["preferred_username"], "dev");
        // each claim is checked
        assert_eq!(
            verify_id_token(&tok, &jwks, "https://idp", "zt", "other", t),
            Err(TokenError::Claims("nonce"))
        );
        assert_eq!(
            verify_id_token(&tok, &jwks, "https://evil", "zt", "n1", t),
            Err(TokenError::Claims("iss"))
        );
        assert_eq!(
            verify_id_token(&tok, &jwks, "https://idp", "other-app", "n1", t),
            Err(TokenError::Claims("aud"))
        );
        assert_eq!(
            verify_id_token(&tok, &jwks, "https://idp", "zt", "n1", t + 3600),
            Err(TokenError::Claims("exp"))
        );
        // a changed payload breaks the signature
        let mut parts: Vec<&str> = tok.split('.').collect();
        let mut forged = claims(t);
        forged["preferred_username"] = json!("admin");
        let p = URL_SAFE_NO_PAD.encode(forged.to_string());
        parts[1] = &p;
        assert_eq!(
            verify_id_token(&parts.join("."), &jwks, "https://idp", "zt", "n1", t),
            Err(TokenError::Signature)
        );
        // unknown key id
        let tok2 = jwt(json!({"alg": "RS256", "kid": "k2"}), claims(t), sign);
        assert_eq!(
            verify_id_token(&tok2, &jwks, "https://idp", "zt", "n1", t),
            Err(TokenError::UnknownKey)
        );
    }

    #[test]
    fn es256_eddsa_and_algorithm_confusion() {
        let rng = SystemRandom::new();
        let t = 1_800_000_000;
        let pk8 = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let ec = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pk8.as_ref(),
            &rng,
        )
        .unwrap();
        let pt = ec.public_key().as_ref().to_vec();
        let ed8 = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed = signature::Ed25519KeyPair::from_pkcs8(ed8.as_ref()).unwrap();
        let jwks: Jwks = serde_json::from_value(json!({ "keys": [
            { "kty": "EC", "kid": "ec", "crv": "P-256", "x": URL_SAFE_NO_PAD.encode(&pt[1..33]), "y": URL_SAFE_NO_PAD.encode(&pt[33..]) },
            { "kty": "OKP", "kid": "ed", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(ed.public_key().as_ref()) },
        ]}))
        .unwrap();
        let es = jwt(json!({"alg": "ES256", "kid": "ec"}), claims(t), |m| {
            ec.sign(&rng, m).unwrap().as_ref().to_vec()
        });
        assert!(verify_id_token(&es, &jwks, "https://idp", "zt", "n1", t).is_ok());
        let edt = jwt(json!({"alg": "EdDSA", "kid": "ed"}), claims(t), |m| {
            ed.sign(m).as_ref().to_vec()
        });
        assert!(verify_id_token(&edt, &jwks, "https://idp", "zt", "n1", t).is_ok());
        // an EdDSA signature presented as ES256 with the Ed25519 key id
        let confused = jwt(json!({"alg": "ES256", "kid": "ed"}), claims(t), |m| {
            ed.sign(m).as_ref().to_vec()
        });
        assert_eq!(
            verify_id_token(&confused, &jwks, "https://idp", "zt", "n1", t),
            Err(TokenError::Algorithm)
        );
        for alg in ["none", "HS256", "RS512"] {
            let t2 = jwt(json!({"alg": alg, "kid": "ec"}), claims(t), |_| vec![]);
            assert_eq!(
                verify_id_token(&t2, &jwks, "https://idp", "zt", "n1", t),
                Err(TokenError::Algorithm),
                "{alg}"
            );
        }
        // several audiences need azp
        let mut c = claims(t);
        c["aud"] = json!(["zt", "other"]);
        let multi = jwt(json!({"alg": "EdDSA", "kid": "ed"}), c.clone(), |m| {
            ed.sign(m).as_ref().to_vec()
        });
        assert_eq!(
            verify_id_token(&multi, &jwks, "https://idp", "zt", "n1", t),
            Err(TokenError::Claims("azp"))
        );
        c["azp"] = json!("zt");
        let ok = jwt(json!({"alg": "EdDSA", "kid": "ed"}), c, |m| {
            ed.sign(m).as_ref().to_vec()
        });
        assert!(verify_id_token(&ok, &jwks, "https://idp", "zt", "n1", t).is_ok());
    }
}

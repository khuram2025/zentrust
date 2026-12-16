//! Passkeys (WebAuthn) for the console.
//!
//! A signed-in user can register passkeys, then sign in with one instead of
//! a password and code. Registration and sign-in both require user
//! verification (PIN or biometrics on the authenticator), so a passkey
//! counts as multi-factor. Supported algorithms are ES256 and EdDSA.
//! Attestation is not requested ("none"), so the controller does not vouch
//! for the authenticator's make; it trusts the key the user registered while
//! signed in.
//!
//! Checks on every ceremony: the challenge is single use and expires after
//! five minutes; the client data type and origin match; the relying party id
//! hash in the authenticator data matches; user presence and verification
//! flags are set; the signature verifies with `ring`; and a signature
//! counter that does not increase marks a cloned authenticator and is
//! refused.

use crate::App;
use crate::admin_api::{Session, start_session};
use crate::audit::{self, Actor};
use crate::auth;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::server::RemoteAddr;
use crate::util::{now, random};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

const CHALLENGE_TTL: i64 = 300;
const ES256: i64 = -7;
const EDDSA: i64 = -8;

// ---- minimal CBOR (definite lengths, what WebAuthn uses) --------------------

/// A CBOR value.
#[derive(Clone, Debug, PartialEq)]
pub enum Cbor {
    Uint(u64),
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        match self {
            Cbor::Uint(u) => i64::try_from(*u).ok(),
            Cbor::Neg(n) => Some(*n),
            _ => None,
        }
    }
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// Decodes one CBOR item; returns it and the bytes it used.
pub fn cbor_decode(b: &[u8]) -> Option<(Cbor, usize)> {
    fn item(b: &[u8], i: &mut usize, depth: u8) -> Option<Cbor> {
        if depth > 8 {
            return None;
        }
        let ib = *b.get(*i)?;
        *i += 1;
        let (major, info) = (ib >> 5, ib & 0x1f);
        let arg = match info {
            0..=23 => u64::from(info),
            24 => {
                let v = u64::from(*b.get(*i)?);
                *i += 1;
                v
            }
            25 => {
                let v = u16::from_be_bytes(b.get(*i..*i + 2)?.try_into().ok()?);
                *i += 2;
                u64::from(v)
            }
            26 => {
                let v = u32::from_be_bytes(b.get(*i..*i + 4)?.try_into().ok()?);
                *i += 4;
                u64::from(v)
            }
            27 => {
                let v = u64::from_be_bytes(b.get(*i..*i + 8)?.try_into().ok()?);
                *i += 8;
                v
            }
            _ => return None, // indefinite lengths are not used here
        };
        let len = |n: u64| -> Option<usize> { usize::try_from(n).ok().filter(|n| *n <= 65536) };
        Some(match major {
            0 => Cbor::Uint(arg),
            1 => Cbor::Neg(-1 - i64::try_from(arg).ok()?),
            2 => {
                let n = len(arg)?;
                let v = b.get(*i..*i + n)?.to_vec();
                *i += n;
                Cbor::Bytes(v)
            }
            3 => {
                let n = len(arg)?;
                let v = std::str::from_utf8(b.get(*i..*i + n)?).ok()?.to_string();
                *i += n;
                Cbor::Text(v)
            }
            4 => {
                let n = len(arg)?.min(1024);
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(item(b, i, depth + 1)?);
                }
                Cbor::Array(v)
            }
            5 => {
                let n = len(arg)?.min(1024);
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = item(b, i, depth + 1)?;
                    v.push((k, item(b, i, depth + 1)?));
                }
                Cbor::Map(v)
            }
            7 => match info {
                20 => Cbor::Bool(false),
                21 => Cbor::Bool(true),
                22 => Cbor::Null,
                _ => return None,
            },
            _ => return None,
        })
    }
    let mut i = 0;
    let v = item(b, &mut i, 0)?;
    Some((v, i))
}

// ---- ceremonies (pure) -----------------------------------------------------

/// A credential public key, as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredKey {
    pub alg: i64,
    /// Uncompressed P-256 point, or the Ed25519 public key.
    pub key: Vec<u8>,
}

/// Why a ceremony was refused.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub &'static str);

fn cose_key(c: &Cbor) -> Result<CredKey, Refused> {
    let field = |k: i64| {
        c.get(&if k >= 0 {
            Cbor::Uint(k as u64)
        } else {
            Cbor::Neg(k)
        })
    };
    let kty = field(1).and_then(Cbor::int).ok_or(Refused("key type"))?;
    let alg = field(3)
        .and_then(Cbor::int)
        .ok_or(Refused("key algorithm"))?;
    match (kty, alg) {
        (2, ES256) => {
            if field(-1).and_then(Cbor::int) != Some(1) {
                return Err(Refused("curve"));
            }
            let x = field(-2).and_then(Cbor::bytes).ok_or(Refused("x"))?;
            let y = field(-3).and_then(Cbor::bytes).ok_or(Refused("y"))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(Refused("point"));
            }
            let mut key = vec![4];
            key.extend_from_slice(x);
            key.extend_from_slice(y);
            Ok(CredKey { alg, key })
        }
        (1, EDDSA) => {
            if field(-1).and_then(Cbor::int) != Some(6) {
                return Err(Refused("curve"));
            }
            let x = field(-2).and_then(Cbor::bytes).ok_or(Refused("x"))?;
            if x.len() != 32 {
                return Err(Refused("key"));
            }
            Ok(CredKey {
                alg,
                key: x.to_vec(),
            })
        }
        _ => Err(Refused("unsupported algorithm")),
    }
}

/// Parsed authenticator data.
pub struct AuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    /// Credential id and key, present at registration.
    pub attested: Option<(Vec<u8>, CredKey)>,
}

pub fn parse_auth_data(d: &[u8]) -> Result<AuthData, Refused> {
    if d.len() < 37 {
        return Err(Refused("authenticator data too short"));
    }
    let flags = d[32];
    let mut out = AuthData {
        rp_id_hash: d[..32].try_into().map_err(|_| Refused("rp"))?,
        flags,
        sign_count: u32::from_be_bytes(d[33..37].try_into().map_err(|_| Refused("count"))?),
        attested: None,
    };
    if flags & 0x40 != 0 {
        let rest = &d[37..];
        if rest.len() < 18 {
            return Err(Refused("attested data too short"));
        }
        let n = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if n == 0 || n > 1023 || rest.len() < 18 + n {
            return Err(Refused("credential id"));
        }
        let id = rest[18..18 + n].to_vec();
        let (k, _) = cbor_decode(&rest[18 + n..]).ok_or(Refused("credential key"))?;
        out.attested = Some((id, cose_key(&k)?));
    }
    Ok(out)
}

fn check_client_data(
    raw: &[u8],
    kind: &str,
    challenge: &[u8],
    origin: &str,
) -> Result<(), Refused> {
    let c: Value = serde_json::from_slice(raw).map_err(|_| Refused("client data"))?;
    if c["type"].as_str() != Some(kind) {
        return Err(Refused("ceremony type"));
    }
    let got = c["challenge"]
        .as_str()
        .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok())
        .ok_or(Refused("challenge"))?;
    if !auth::constant_time_eq(&got, challenge) {
        return Err(Refused("challenge"));
    }
    if c["origin"].as_str() != Some(origin) {
        return Err(Refused("origin"));
    }
    if c["crossOrigin"].as_bool() == Some(true) {
        return Err(Refused("cross-origin"));
    }
    Ok(())
}

fn check_flags(ad: &AuthData, rp_id: &str) -> Result<(), Refused> {
    if ad.rp_id_hash[..] != auth::sha256(rp_id.as_bytes())[..] {
        return Err(Refused("relying party"));
    }
    if ad.flags & 0x01 == 0 {
        return Err(Refused("user presence"));
    }
    if ad.flags & 0x04 == 0 {
        return Err(Refused("user verification"));
    }
    Ok(())
}

/// Verifies a registration and returns the new credential.
pub fn verify_registration(
    client_data: &[u8],
    attestation_object: &[u8],
    challenge: &[u8],
    origin: &str,
    rp_id: &str,
) -> Result<(Vec<u8>, CredKey, u32), Refused> {
    check_client_data(client_data, "webauthn.create", challenge, origin)?;
    let (att, _) = cbor_decode(attestation_object).ok_or(Refused("attestation object"))?;
    let ad = att
        .get(&Cbor::Text("authData".into()))
        .and_then(Cbor::bytes)
        .ok_or(Refused("authenticator data"))?;
    let ad = parse_auth_data(ad)?;
    check_flags(&ad, rp_id)?;
    let (id, key) = ad.attested.ok_or(Refused("no credential"))?;
    Ok((id, key, ad.sign_count))
}

/// Verifies a sign-in assertion; returns the new signature counter.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    key: &CredKey,
    stored_count: u32,
    client_data: &[u8],
    auth_data: &[u8],
    signature: &[u8],
    challenge: &[u8],
    origin: &str,
    rp_id: &str,
) -> Result<u32, Refused> {
    use ring::signature as sig;
    check_client_data(client_data, "webauthn.get", challenge, origin)?;
    let ad = parse_auth_data(auth_data)?;
    check_flags(&ad, rp_id)?;
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(&auth::sha256(client_data));
    let alg: &dyn sig::VerificationAlgorithm = match key.alg {
        ES256 => &sig::ECDSA_P256_SHA256_ASN1,
        EDDSA => &sig::ED25519,
        _ => return Err(Refused("algorithm")),
    };
    sig::UnparsedPublicKey::new(alg, &key.key)
        .verify(&msg, signature)
        .map_err(|_| Refused("signature"))?;
    if (stored_count != 0 || ad.sign_count != 0) && ad.sign_count <= stored_count {
        return Err(Refused(
            "signature counter went back: possible cloned authenticator",
        ));
    }
    Ok(ad.sign_count)
}

// ---- HTTP ------------------------------------------------------------------

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/me/passkeys", get(list))
        .route("/me/passkeys/begin", post(register_begin))
        .route("/me/passkeys/finish", post(register_finish))
        .route("/me/passkeys/{id}", delete(remove))
        .route("/passkeys/login/begin", post(login_begin))
        .route("/passkeys/login/finish", post(login_finish))
}

/// The console origin and relying party id: the configured console URL, or
/// the host the browser used (the Host header in HTTP/1.1, the request's
/// authority in HTTP/2, which has no Host header).
async fn relying_party(app: &App, headers: &HeaderMap, uri: &Uri) -> ApiResult<(String, String)> {
    let s = db::settings(&app.db).await?;
    let origin = if s.console_url.is_empty() {
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| uri.authority().map(|a| a.as_str()))
            .ok_or_else(|| ApiError::bad("no host"))?;
        format!("https://{host}")
    } else {
        s.console_url.trim_end_matches('/').to_string()
    };
    let host = origin
        .strip_prefix("https://")
        .ok_or_else(|| ApiError::bad("the console URL must be https"))?;
    let rp_id = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("").to_string()
    } else {
        host.split(':').next().unwrap_or("").to_string()
    };
    Ok((origin, rp_id))
}

async fn new_challenge(app: &App, user: Option<Uuid>, kind: &str) -> ApiResult<Vec<u8>> {
    let c = random::<32>().to_vec();
    let t = now();
    sqlx::query("DELETE FROM webauthn_challenges WHERE created_at < $1")
        .bind(t - CHALLENGE_TTL)
        .execute(&app.db)
        .await?;
    sqlx::query("INSERT INTO webauthn_challenges (challenge_hash, user_id, kind, created_at) VALUES ($1, $2, $3, $4)")
        .bind(auth::sha256(&c))
        .bind(user)
        .bind(kind)
        .bind(t)
        .execute(&app.db)
        .await?;
    Ok(c)
}

/// Takes a challenge out of the store if it is one this server issued for
/// this ceremony (and user), recently.
async fn take_challenge(
    app: &App,
    client_data: &[u8],
    kind: &str,
    user: Option<Uuid>,
) -> ApiResult<Vec<u8>> {
    let bad = || ApiError::unauthorized("the passkey answer is not valid; try again");
    let c: Value = serde_json::from_slice(client_data).map_err(|_| bad())?;
    let ch = c["challenge"]
        .as_str()
        .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok())
        .ok_or_else(bad)?;
    let row: Option<(Option<Uuid>, i64)> = sqlx::query_as(
        "DELETE FROM webauthn_challenges WHERE challenge_hash = $1 AND kind = $2 RETURNING user_id, created_at",
    )
    .bind(auth::sha256(&ch))
    .bind(kind)
    .fetch_optional(&app.db)
    .await?;
    let (owner, at) = row.ok_or_else(bad)?;
    if at + CHALLENGE_TTL < now() || owner != user {
        return Err(bad());
    }
    Ok(ch)
}

fn d(s: &str) -> ApiResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| ApiError::bad("bad encoding"))
}

#[derive(Serialize, sqlx::FromRow)]
struct PasskeyView {
    #[serde(serialize_with = "ser_b64")]
    id: Vec<u8>,
    name: String,
    created_at: i64,
    last_used: Option<i64>,
}

fn ser_b64<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&URL_SAFE_NO_PAD.encode(v))
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<PasskeyView>>> {
    Ok(Json(
        sqlx::query_as("SELECT id, name, created_at, last_used FROM passkeys WHERE user_id = $1 ORDER BY created_at")
            .bind(s.user.id)
            .fetch_all(&app.db)
            .await?,
    ))
}

async fn register_begin(
    State(app): State<Arc<App>>,
    uri: Uri,
    headers: HeaderMap,
    s: Session,
) -> ApiResult<Json<Value>> {
    let (_, rp_id) = relying_party(&app, &headers, &uri).await?;
    let challenge = new_challenge(&app, Some(s.user.id), "register").await?;
    let existing: Vec<Vec<u8>> = sqlx::query_scalar("SELECT id FROM passkeys WHERE user_id = $1")
        .bind(s.user.id)
        .fetch_all(&app.db)
        .await?;
    Ok(Json(json!({
        "challenge": URL_SAFE_NO_PAD.encode(&challenge),
        "rp": { "id": rp_id, "name": "ZenTrust" },
        "user": {
            "id": URL_SAFE_NO_PAD.encode(s.user.id.as_bytes()),
            "name": s.user.username,
            "displayName": if s.user.display_name.is_empty() { &s.user.username } else { &s.user.display_name },
        },
        "pubKeyCredParams": [{ "type": "public-key", "alg": ES256 }, { "type": "public-key", "alg": EDDSA }],
        "timeout": CHALLENGE_TTL * 1000,
        "attestation": "none",
        "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
        "excludeCredentials": existing.iter().map(|id| json!({ "type": "public-key", "id": URL_SAFE_NO_PAD.encode(id) })).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
struct RegisterFinish {
    name: String,
    client_data_json: String,
    attestation_object: String,
}

async fn register_finish(
    State(app): State<Arc<App>>,
    uri: Uri,
    headers: HeaderMap,
    s: Session,
    Json(r): Json<RegisterFinish>,
) -> ApiResult<StatusCode> {
    let name = r.name.trim();
    if !crate::util::valid_display_name(name) {
        return Err(ApiError::bad("passkey names are 1 to 64 characters"));
    }
    let (origin, rp_id) = relying_party(&app, &headers, &uri).await?;
    let cd = d(&r.client_data_json)?;
    let challenge = take_challenge(&app, &cd, "register", Some(s.user.id)).await?;
    let (id, key, count) =
        verify_registration(&cd, &d(&r.attestation_object)?, &challenge, &origin, &rp_id)
            .map_err(|e| ApiError::bad(format!("passkey refused: {}", e.0)))?;
    sqlx::query("INSERT INTO passkeys (id, user_id, name, alg, public_key, sign_count, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)")
        .bind(&id)
        .bind(s.user.id)
        .bind(name)
        .bind(key.alg as i32)
        .bind(&key.key)
        .bind(i64::from(count))
        .bind(now())
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "user.passkey_added",
        &s.user.username,
        json!({ "name": name }),
    )
    .await?;
    Ok(StatusCode::CREATED)
}

async fn remove(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let n = sqlx::query("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
        .bind(d(&id)?)
        .bind(s.user.id)
        .execute(&app.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    audit::record(
        &app.db,
        &s.actor(),
        "user.passkey_removed",
        &s.user.username,
        json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn login_begin(
    State(app): State<Arc<App>>,
    Extension(RemoteAddr(remote)): Extension<RemoteAddr>,
    uri: Uri,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    if !app.login_limit.allow_ip(remote.ip()) {
        return Err(ApiError::too_many());
    }
    let (_, rp_id) = relying_party(&app, &headers, &uri).await?;
    let challenge = new_challenge(&app, None, "login").await?;
    Ok(Json(json!({
        "challenge": URL_SAFE_NO_PAD.encode(&challenge),
        "rpId": rp_id,
        "timeout": CHALLENGE_TTL * 1000,
        "userVerification": "required",
        "allowCredentials": [],
    })))
}

#[derive(Deserialize)]
struct LoginFinish {
    id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    #[serde(default)]
    user_handle: Option<String>,
}

async fn login_finish(
    State(app): State<Arc<App>>,
    Extension(RemoteAddr(remote)): Extension<RemoteAddr>,
    uri: Uri,
    headers: HeaderMap,
    Json(r): Json<LoginFinish>,
) -> ApiResult<Response> {
    if !app.login_limit.allow_ip(remote.ip()) {
        return Err(ApiError::too_many());
    }
    let no = || ApiError::unauthorized("that passkey is not known here");
    let (origin, rp_id) = relying_party(&app, &headers, &uri).await?;
    let cd = d(&r.client_data_json)?;
    let challenge = take_challenge(&app, &cd, "login", None).await?;
    let id = d(&r.id)?;
    let row: Option<(Uuid, i32, Vec<u8>, i64)> =
        sqlx::query_as("SELECT user_id, alg, public_key, sign_count FROM passkeys WHERE id = $1")
            .bind(&id)
            .fetch_optional(&app.db)
            .await?;
    let (user_id, alg, key, count) = row.ok_or_else(no)?;
    if let Some(h) = &r.user_handle
        && !h.is_empty()
        && d(h)? != user_id.as_bytes()
    {
        return Err(no());
    }
    let user = db::user(&app.db, user_id).await?.ok_or_else(no)?;
    let key = CredKey {
        alg: i64::from(alg),
        key,
    };
    let new_count = match verify_assertion(
        &key,
        count as u32,
        &cd,
        &d(&r.authenticator_data)?,
        &d(&r.signature)?,
        &challenge,
        &origin,
        &rp_id,
    ) {
        Ok(c) => c,
        Err(e) => {
            audit::record(
                &app.db,
                &Actor::User(user.username.clone()),
                "session.passkey_refused",
                &user.username,
                json!({ "from": remote.ip().to_string(), "why": e.0 }),
            )
            .await?;
            return Err(ApiError::unauthorized(format!("passkey refused: {}", e.0)));
        }
    };
    if user.disabled {
        return Err(ApiError::forbidden("account disabled"));
    }
    sqlx::query("UPDATE passkeys SET sign_count = $2, last_used = $3 WHERE id = $1")
        .bind(&id)
        .bind(i64::from(new_count))
        .bind(now())
        .execute(&app.db)
        .await?;
    let cookie = start_session(&app, &user, true, &remote.ip().to_string(), "passkey").await?;
    let mut res = Json(json!({ "username": user.username })).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::bad("cookie"))?,
    );
    Ok(res)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{self, KeyPair};

    /// A software authenticator, for tests.
    pub struct SoftKey {
        pub id: Vec<u8>,
        kp: signature::EcdsaKeyPair,
        pub count: u32,
    }

    fn cbor_bytes(out: &mut Vec<u8>, major: u8, b: &[u8]) {
        head(out, major, b.len() as u64);
        out.extend_from_slice(b);
    }

    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=255 => out.extend_from_slice(&[m | 24, n as u8]),
            _ => {
                out.push(m | 25);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
        }
    }

    impl SoftKey {
        pub fn new() -> Self {
            let rng = SystemRandom::new();
            let pk8 = signature::EcdsaKeyPair::generate_pkcs8(
                &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &rng,
            )
            .unwrap();
            Self {
                id: random::<16>().to_vec(),
                kp: signature::EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    pk8.as_ref(),
                    &rng,
                )
                .unwrap(),
                count: 0,
            }
        }

        fn cose(&self) -> Vec<u8> {
            let pt = self.kp.public_key().as_ref();
            let mut c = vec![0xa5]; // map of 5
            c.extend_from_slice(&[0x01, 0x02]); // kty: EC2
            c.extend_from_slice(&[0x03, 0x26]); // alg: -7
            c.extend_from_slice(&[0x20, 0x01]); // crv: P-256
            c.push(0x21); // x
            cbor_bytes(&mut c, 2, &pt[1..33]);
            c.push(0x22); // y
            cbor_bytes(&mut c, 2, &pt[33..]);
            c
        }

        pub fn auth_data(&self, rp_id: &str, flags: u8, attested: bool) -> Vec<u8> {
            let mut a = auth::sha256(rp_id.as_bytes());
            a.push(flags | if attested { 0x40 } else { 0 });
            a.extend_from_slice(&self.count.to_be_bytes());
            if attested {
                a.extend_from_slice(&[0; 16]);
                a.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
                a.extend_from_slice(&self.id);
                a.extend_from_slice(&self.cose());
            }
            a
        }

        pub fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
            json!({ "type": kind, "challenge": URL_SAFE_NO_PAD.encode(challenge), "origin": origin, "crossOrigin": false })
                .to_string()
                .into_bytes()
        }

        pub fn attestation(&self, rp_id: &str, flags: u8) -> Vec<u8> {
            let mut o = vec![0xa3];
            cbor_bytes(&mut o, 3, b"fmt");
            cbor_bytes(&mut o, 3, b"none");
            cbor_bytes(&mut o, 3, b"attStmt");
            o.push(0xa0);
            cbor_bytes(&mut o, 3, b"authData");
            cbor_bytes(&mut o, 2, &self.auth_data(rp_id, flags, true));
            o
        }

        pub fn assert(&mut self, rp_id: &str, flags: u8, cd: &[u8]) -> (Vec<u8>, Vec<u8>) {
            self.count += 1;
            let ad = self.auth_data(rp_id, flags, false);
            let mut msg = ad.clone();
            msg.extend_from_slice(&auth::sha256(cd));
            let sig = self.kp.sign(&SystemRandom::new(), &msg).unwrap();
            (ad, sig.as_ref().to_vec())
        }
    }

    const ORIGIN: &str = "https://zt.example:9443";
    const RP: &str = "zt.example";

    #[test]
    fn register_then_sign_in() {
        let mut k = SoftKey::new();
        let ch = random::<32>();
        let cd = SoftKey::client_data("webauthn.create", &ch, ORIGIN);
        let (id, key, _) =
            verify_registration(&cd, &k.attestation(RP, 0x05), &ch, ORIGIN, RP).unwrap();
        assert_eq!(id, k.id);
        assert_eq!(key.alg, ES256);

        let ch = random::<32>();
        let cd = SoftKey::client_data("webauthn.get", &ch, ORIGIN);
        let (ad, sig) = k.assert(RP, 0x05, &cd);
        assert_eq!(
            verify_assertion(&key, 0, &cd, &ad, &sig, &ch, ORIGIN, RP),
            Ok(1)
        );
        // replaying it (same counter) is refused
        assert!(verify_assertion(&key, 1, &cd, &ad, &sig, &ch, ORIGIN, RP).is_err());
        // a different challenge, origin or relying party is refused
        let other = random::<32>();
        assert_eq!(
            verify_assertion(&key, 0, &cd, &ad, &sig, &other, ORIGIN, RP),
            Err(Refused("challenge"))
        );
        assert_eq!(
            verify_assertion(&key, 0, &cd, &ad, &sig, &ch, "https://evil.example", RP),
            Err(Refused("origin"))
        );
        assert_eq!(
            verify_assertion(&key, 0, &cd, &ad, &sig, &ch, ORIGIN, "evil.example"),
            Err(Refused("relying party"))
        );
        // without user verification
        let cd = SoftKey::client_data("webauthn.get", &ch, ORIGIN);
        let (ad, sig) = k.assert(RP, 0x01, &cd);
        assert_eq!(
            verify_assertion(&key, 1, &cd, &ad, &sig, &ch, ORIGIN, RP),
            Err(Refused("user verification"))
        );
        // a forged signature
        let (ad, mut sig) = k.assert(RP, 0x05, &cd);
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert_eq!(
            verify_assertion(&key, 2, &cd, &ad, &sig, &ch, ORIGIN, RP),
            Err(Refused("signature"))
        );
        // a registration answer is not a sign-in answer
        let cd = SoftKey::client_data("webauthn.create", &ch, ORIGIN);
        let (ad, sig) = k.assert(RP, 0x05, &cd);
        assert_eq!(
            verify_assertion(&key, 3, &cd, &ad, &sig, &ch, ORIGIN, RP),
            Err(Refused("ceremony type"))
        );
    }

    #[test]
    fn cbor_edges() {
        assert_eq!(cbor_decode(&[0x18, 0x64]), Some((Cbor::Uint(100), 2)));
        assert_eq!(cbor_decode(&[0x38, 0x63]), Some((Cbor::Neg(-100), 2)));
        assert_eq!(cbor_decode(&[0x9f]), None, "indefinite length");
        assert_eq!(cbor_decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]), None, "huge");
        // deep nesting stops
        assert_eq!(cbor_decode(&[0x81; 40]), None);
        let k = SoftKey::new();
        let (c, n) = cbor_decode(&k.attestation(RP, 5)).unwrap();
        assert!(n > 100);
        assert!(c.get(&Cbor::Text("authData".into())).is_some());
    }
}

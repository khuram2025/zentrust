//! Single sign-on to the console with SAML 2.0 (ADR 0012).
//!
//! Service-provider initiated only: the console sends an `AuthnRequest`
//! with the HTTP-Redirect binding and takes the answer at
//! `/api/saml/acs` with the HTTP-POST binding. The answer must say
//! `InResponseTo` a request this controller made for this browser in the
//! last ten minutes (bound by a short-lived cookie and the RelayState), and
//! each request is used once, so unsolicited and replayed responses fail.
//!
//! The response or its assertion must be signed by a configured
//! certificate (see `xmldsig`). The assertion's issuer, audience,
//! recipient, validity window and bearer confirmation are all checked.
//! Encrypted assertions are not supported: the response travels over
//! HTTPS to this controller only.
//!
//! People are linked by (IdP entity ID, NameID) exactly as OIDC links by
//! (issuer, subject); the rest (auto-create, groups, MFA trust) is the
//! shared `oidc::sign_in`.

use crate::App;
use crate::audit::{self, Actor};
use crate::auth;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::httpc;
use crate::oidc::{self, Identity};
use crate::util::{now, random};
use crate::xmldsig::{self, DSIG, Doc, Key};
use anyhow::{Result, anyhow, bail};
use axum::extract::{Form, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tracing::warn;

const P: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const A: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
const POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
/// Authentication context classes that mean more than one factor.
const MFA_CLASSES: &[&str] = &[
    "https://refeds.org/profile/mfa",
    "http://schemas.microsoft.com/claims/multipleauthn",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken",
];

const STATE_COOKIE: &str = "zt_saml";
const LOGIN_TTL: i64 = 600;
const CLOCK_SKEW: i64 = 120;
const MAX_PENDING: usize = 10_000;

fn default_label() -> String {
    "Sign in with SAML".into()
}

/// Identity provider settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlConfig {
    /// The provider's entity ID (its `Issuer`).
    pub idp_entity_id: String,
    /// The provider's single sign-on URL for the HTTP-Redirect binding.
    pub idp_sso_url: String,
    /// PEM of the provider's signing certificate; several for rotation.
    pub idp_certificate: String,
    /// This console's entity ID, as registered at the provider (the
    /// audience of its assertions).
    pub sp_entity_id: String,
    /// `https://<console>/api/saml/acs`, registered at the provider.
    pub acs_url: String,
    /// Attribute that holds the ZenTrust username; empty: the NameID.
    #[serde(default)]
    pub username_attribute: Option<String>,
    /// Attribute with the display name.
    #[serde(default)]
    pub display_name_attribute: Option<String>,
    /// Attribute with group names; members are synced to ZenTrust groups
    /// of the same names that already exist (not SCIM or LDAP groups).
    #[serde(default)]
    pub groups_attribute: Option<String>,
    /// Create users on first sign-in.
    #[serde(default)]
    pub auto_create: bool,
    /// The provider enforces MFA, so TOTP is not asked again.
    #[serde(default)]
    pub trust_idp_mfa: bool,
    /// Text on the sign-in button.
    #[serde(default = "default_label")]
    pub label: String,
}

impl SamlConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (what, u) in [
            ("single sign-on URL", &self.idp_sso_url),
            ("ACS URL", &self.acs_url),
        ] {
            if !u.starts_with("https://") || u.len() > 512 {
                return Err(format!("the {what} must be an https:// URL"));
            }
        }
        if !self.acs_url.ends_with("/api/saml/acs") {
            return Err("the ACS URL must end in /api/saml/acs".into());
        }
        for (what, v) in [
            ("identity provider entity ID", &self.idp_entity_id),
            ("console entity ID", &self.sp_entity_id),
        ] {
            if v.trim().is_empty() || v.len() > 512 || v.trim() != v {
                return Err(format!("the {what} is required"));
            }
        }
        if self.idp_certificate.len() > 64 * 1024 {
            return Err("the certificate PEM is too large".into());
        }
        xmldsig::keys_from_pem(&self.idp_certificate)?;
        for a in [
            &self.username_attribute,
            &self.display_name_attribute,
            &self.groups_attribute,
        ]
        .into_iter()
        .flatten()
        {
            if a.is_empty() || a.len() > 256 {
                return Err("attribute names are 1 to 256 characters".into());
            }
        }
        Ok(())
    }
}

/// What a verified assertion says.
#[derive(Debug, PartialEq, Eq)]
pub struct Assertion {
    pub name_id: String,
    /// Attribute values by `Name` (and by `FriendlyName` when given).
    pub attributes: BTreeMap<String, Vec<String>>,
    /// The provider says more than one factor was used.
    pub mfa: bool,
}

impl Assertion {
    fn first(&self, name: Option<&String>) -> Option<&str> {
        name.and_then(|n| self.attributes.get(n))
            .and_then(|v| v.first())
            .map(String::as_str)
    }
}

fn time(doc: &Doc, id: usize, attr: &str) -> Result<Option<i64>> {
    doc.attr(id, attr)
        .map(|v| {
            v.parse::<jiff::Timestamp>()
                .map(|t| t.as_second())
                .map_err(|_| anyhow!("bad {attr} time"))
        })
        .transpose()
}

/// Checks a SAML response (the decoded XML) and returns what its
/// assertion says. `request_id` is the ID of the AuthnRequest this browser
/// was sent with; `t` is the current time.
pub fn check_response(
    xml: &str,
    cfg: &SamlConfig,
    keys: &[Key],
    request_id: &str,
    t: i64,
) -> Result<Assertion> {
    let doc = Doc::parse(xml)?;
    let root = doc.root();
    if !doc.is(root, P, "Response") || doc.attr(root, "Version") != Some("2.0") {
        bail!("not a SAML 2.0 response");
    }
    if doc.attr(root, "InResponseTo") != Some(request_id) {
        bail!("the response does not answer this sign-in");
    }
    if let Some(d) = doc.attr(root, "Destination")
        && d != cfg.acs_url
    {
        bail!("the response is addressed to {d}, not this console");
    }
    let status = doc.only_child(root, P, "Status")?;
    let code = doc.only_child(status, P, "StatusCode")?;
    if doc.attr(code, "Value") != Some(SUCCESS) {
        let sub = doc
            .children(code, P, "StatusCode")
            .next()
            .and_then(|c| doc.attr(c, "Value"))
            .or(doc.attr(code, "Value"))
            .unwrap_or("");
        let short = sub.rsplit(':').next().unwrap_or(sub);
        bail!("the identity provider refused the sign-in ({short})");
    }
    for i in doc.children(root, A, "Issuer") {
        if doc.text(i).trim() != cfg.idp_entity_id {
            bail!("the response comes from another identity provider");
        }
    }
    if doc.elements().any(|e| doc.is(e, A, "EncryptedAssertion")) {
        bail!(
            "encrypted assertions are not supported; turn off assertion encryption at the identity provider"
        );
    }
    // exactly one assertion, directly in the response: nothing for a
    // wrapping attack to hide behind
    let all: Vec<usize> = doc
        .elements()
        .filter(|&e| doc.is(e, A, "Assertion"))
        .collect();
    let assertion = doc.only_child(root, A, "Assertion")?;
    if all.len() != 1 {
        bail!("more than one assertion");
    }
    // every signature is on the response or on the assertion, and each
    // one present must verify
    for s in doc.elements().filter(|&e| doc.is(e, DSIG, "Signature")) {
        let parent = doc.element(s).parent;
        if parent != Some(root) && parent != Some(assertion) {
            bail!("unexpected signature in the response");
        }
    }
    let (rs, as_) = (
        xmldsig::is_signed(&doc, root),
        xmldsig::is_signed(&doc, assertion),
    );
    if !rs && !as_ {
        bail!("the response is not signed");
    }
    if rs {
        xmldsig::verify(&doc, root, keys)?;
    }
    if as_ {
        xmldsig::verify(&doc, assertion, keys)?;
    }

    if doc.attr(assertion, "Version") != Some("2.0") {
        bail!("not a SAML 2.0 assertion");
    }
    let issuer = doc.only_child(assertion, A, "Issuer")?;
    if doc.text(issuer).trim() != cfg.idp_entity_id {
        bail!("the assertion comes from another identity provider");
    }
    let issued = time(&doc, assertion, "IssueInstant")?
        .ok_or_else(|| anyhow!("the assertion has no issue time"))?;
    if issued > t + CLOCK_SKEW || issued < t - LOGIN_TTL - CLOCK_SKEW {
        bail!("the assertion is too old or from the future; check the clocks");
    }
    let subject = doc.only_child(assertion, A, "Subject")?;
    let name_el = doc.only_child(subject, A, "NameID")?;
    if doc.attr(name_el, "Format") == Some(TRANSIENT) {
        bail!(
            "the identity provider sends a transient NameID; use a persistent one or email address"
        );
    }
    let name_id = doc.text(name_el).trim().to_string();
    if name_id.is_empty() || name_id.len() > 256 {
        bail!("the assertion has no usable NameID");
    }
    let confirmed = doc.children(subject, A, "SubjectConfirmation").any(|c| {
        if doc.attr(c, "Method") != Some(BEARER) {
            return false;
        }
        let Ok(data) = doc.only_child(c, A, "SubjectConfirmationData") else {
            return false;
        };
        let until = time(&doc, data, "NotOnOrAfter").ok().flatten();
        let from = time(&doc, data, "NotBefore");
        doc.attr(data, "Recipient") == Some(cfg.acs_url.as_str())
            && until.is_some_and(|u| u + CLOCK_SKEW > t)
            && from.is_ok_and(|nb| nb.is_none_or(|nb| nb <= t + CLOCK_SKEW))
            && doc
                .attr(data, "InResponseTo")
                .is_none_or(|r| r == request_id)
    });
    if !confirmed {
        bail!("the assertion is not confirmed for this console (recipient, time or request)");
    }
    let cond = doc.only_child(assertion, A, "Conditions")?;
    if time(&doc, cond, "NotBefore")?.is_some_and(|nb| nb > t + CLOCK_SKEW) {
        bail!("the assertion is not valid yet; check the clocks");
    }
    if time(&doc, cond, "NotOnOrAfter")?.is_some_and(|na| na + CLOCK_SKEW <= t) {
        bail!("the assertion has expired");
    }
    let restrictions: Vec<usize> = doc.children(cond, A, "AudienceRestriction").collect();
    if restrictions.is_empty()
        || !restrictions.iter().all(|&r| {
            doc.children(r, A, "Audience")
                .any(|a| doc.text(a).trim() == cfg.sp_entity_id)
        })
    {
        bail!("the assertion is meant for another service (audience)");
    }
    let statements: Vec<usize> = doc.children(assertion, A, "AuthnStatement").collect();
    if statements.is_empty() {
        bail!("the assertion has no authentication statement");
    }
    let mut mfa = false;
    for s in &statements {
        if time(&doc, *s, "SessionNotOnOrAfter")?.is_some_and(|e| e <= t) {
            bail!("the identity provider session has ended");
        }
        for ctx in doc.children(*s, A, "AuthnContext") {
            for class in doc.children(ctx, A, "AuthnContextClassRef") {
                mfa |= MFA_CLASSES.contains(&doc.text(class).trim());
            }
        }
    }
    let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for st in doc.children(assertion, A, "AttributeStatement") {
        for a in doc.children(st, A, "Attribute") {
            let values: Vec<String> = doc
                .children(a, A, "AttributeValue")
                .map(|v| doc.text(v).trim().to_string())
                .collect();
            for key in [doc.attr(a, "Name"), doc.attr(a, "FriendlyName")]
                .into_iter()
                .flatten()
            {
                attributes
                    .entry(key.to_string())
                    .or_default()
                    .extend(values.iter().cloned());
            }
        }
    }
    Ok(Assertion {
        name_id,
        attributes,
        mfa,
    })
}

/// Sign-ins in progress: hashed browser state to (request ID, started).
/// Kept in memory: a controller restart only cancels sign-ins under way.
#[derive(Default)]
pub struct Pending(Mutex<HashMap<Vec<u8>, (String, i64)>>);

impl Pending {
    fn start(&self, state: &str, request_id: String, t: i64) -> bool {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, (_, at)| *at + LOGIN_TTL >= t);
        if m.len() >= MAX_PENDING {
            return false;
        }
        m.insert(auth::sha256(state.as_bytes()), (request_id, t));
        true
    }

    fn take(&self, state: &str, t: i64) -> Option<String> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (id, at) = m.remove(&auth::sha256(state.as_bytes()))?;
        (at + LOGIN_TTL >= t).then_some(id)
    }
}

/// The AuthnRequest for the HTTP-Redirect binding.
pub fn authn_request(cfg: &SamlConfig, id: &str, t: i64) -> String {
    let instant = jiff::Timestamp::from_second(t)
        .map(|t| t.to_string())
        .unwrap_or_default();
    let e = xmldsig::escape;
    format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{P}\" xmlns:saml=\"{A}\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{instant}\" Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" ProtocolBinding=\"{POST_BINDING}\"><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",
        e(id),
        e(&cfg.idp_sso_url),
        e(&cfg.acs_url),
        e(&cfg.sp_entity_id),
    )
}

/// Service provider metadata to give the identity provider.
pub fn metadata(cfg: &SamlConfig) -> String {
    let e = xmldsig::escape;
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{}\"><md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"{P}\"><md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat><md:AssertionConsumerService Binding=\"{POST_BINDING}\" Location=\"{}\" index=\"0\" isDefault=\"true\"/></md:SPSSODescriptor></md:EntityDescriptor>\n",
        e(&cfg.sp_entity_id),
        e(&cfg.acs_url),
    )
}

fn deflate(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    // writing to a Vec cannot fail
    let _ = enc.write_all(data);
    enc.finish().unwrap_or_default()
}

// ---- HTTP handlers ---------------------------------------------------------

/// Routes behind the console's cross-site guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/saml/info", get(info))
        .route("/saml/login", get(login))
        .route("/saml/metadata", get(sp_metadata))
}

/// The assertion consumer service. The identity provider's page posts
/// here from another site, so it sits outside the console's cross-site
/// guard; the one-time request and the browser-bound state protect it.
pub fn acs_router(app: Arc<App>) -> Router {
    let acs_route = Router::new().route("/saml/acs", post(acs));
    Router::new().nest("/api", acs_route).with_state(app)
}

async fn config(app: &App) -> ApiResult<SamlConfig> {
    db::settings(&app.db)
        .await?
        .saml
        .ok_or_else(ApiError::not_found)
}

/// Public: whether SAML sign-in is on and what the button says.
async fn info(State(app): State<Arc<App>>) -> ApiResult<Json<Value>> {
    let s = db::settings(&app.db).await?;
    Ok(Json(match s.saml {
        Some(c) => json!({ "enabled": true, "label": c.label }),
        None => json!({ "enabled": false }),
    }))
}

/// Public: metadata for setting up the identity provider.
async fn sp_metadata(State(app): State<Arc<App>>) -> ApiResult<Response> {
    let cfg = config(&app).await?;
    Ok((
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        metadata(&cfg),
    )
        .into_response())
}

async fn login(State(app): State<Arc<App>>) -> ApiResult<Response> {
    let cfg = config(&app).await?;
    let t = now();
    let state = URL_SAFE_NO_PAD.encode(random::<32>());
    let request_id = format!(
        "_{}",
        random::<20>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    if !app.saml.start(&state, request_id.clone(), t) {
        return Ok(oidc::fail(
            "too many sign-ins in progress; try again shortly",
        ));
    }
    let req = STANDARD.encode(deflate(authn_request(&cfg, &request_id, t).as_bytes()));
    let sep = if cfg.idp_sso_url.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!(
        "{}{sep}SAMLRequest={}&RelayState={}",
        cfg.idp_sso_url,
        httpc::query_encode(&req),
        httpc::query_encode(&state),
    );
    // SameSite=None: the provider returns the browser with a cross-site
    // POST, which Lax and Strict cookies do not survive
    let cookie = format!(
        "{STATE_COOKIE}={state}; Path=/api/saml; HttpOnly; Secure; SameSite=None; Max-Age={LOGIN_TTL}"
    );
    Ok(oidc::redirect(&url, Some(cookie)))
}

#[derive(Deserialize)]
struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    response: Option<String>,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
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

const CLEAR_STATE: &str = "zt_saml=; Path=/api/saml; HttpOnly; Secure; SameSite=None; Max-Age=0";

fn see_other(to: &str) -> Response {
    let mut r = (StatusCode::SEE_OTHER, [(header::LOCATION, to.to_string())]).into_response();
    let hs = r.headers_mut();
    hs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hs.append(header::SET_COOKIE, HeaderValue::from_static(CLEAR_STATE));
    r
}

async fn acs(
    State(app): State<Arc<App>>,
    Extension(crate::server::RemoteAddr(remote)): Extension<crate::server::RemoteAddr>,
    headers: HeaderMap,
    Form(f): Form<AcsForm>,
) -> Response {
    match finish(&app, &headers, f, &remote.ip().to_string()).await {
        Ok(cookie) => {
            let mut r = see_other("/");
            if let Ok(v) = HeaderValue::from_str(&cookie) {
                r.headers_mut().append(header::SET_COOKIE, v);
            }
            r
        }
        Err(e) => {
            warn!(error = %e, "SAML sign-in refused");
            let _ = audit::record(
                &app.db,
                &Actor::System,
                "session.sso_refused",
                "saml",
                json!({ "from": remote.ip().to_string(), "why": e.to_string() }),
            )
            .await;
            see_other(&format!(
                "/?sso_error={}",
                httpc::query_encode(&e.to_string())
            ))
        }
    }
}

async fn finish(app: &App, headers: &HeaderMap, f: AcsForm, from: &str) -> Result<String> {
    let (Some(resp), Some(state)) = (f.response, f.relay_state) else {
        bail!("incomplete answer from the identity provider");
    };
    if state_cookie(headers).as_deref() != Some(state.as_str()) {
        bail!("this sign-in was not started in this browser");
    }
    let t = now();
    let request_id = app
        .saml
        .take(&state, t)
        .ok_or_else(|| anyhow!("unknown, used or expired sign-in; try again"))?;
    let cfg = db::settings(&app.db)
        .await?
        .saml
        .ok_or_else(|| anyhow!("SAML sign-in is off"))?;
    let keys = xmldsig::keys_from_pem(&cfg.idp_certificate).map_err(|e| anyhow!(e))?;
    let clean: String = resp.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.len() > xmldsig::MAX_LEN * 4 / 3 + 4 {
        bail!("the response is too large");
    }
    let raw = STANDARD
        .decode(clean)
        .map_err(|_| anyhow!("the response is not base64"))?;
    let xml = String::from_utf8(raw).map_err(|_| anyhow!("the response is not UTF-8"))?;
    let a = check_response(&xml, &cfg, &keys, &request_id, t)?;
    let username = match &cfg.username_attribute {
        Some(n) => a
            .first(Some(n))
            .ok_or_else(|| anyhow!("the assertion has no {n} attribute"))?
            .to_string(),
        None => a.name_id.clone(),
    };
    let display_name = a
        .first(cfg.display_name_attribute.as_ref())
        .unwrap_or("")
        .to_string();
    let groups = cfg
        .groups_attribute
        .as_ref()
        .and_then(|g| a.attributes.get(g).cloned());
    oidc::sign_in(
        app,
        Identity {
            issuer: &cfg.idp_entity_id,
            subject: &a.name_id,
            username,
            display_name,
            groups,
            mfa_ok: cfg.trust_idp_mfa || a.mfa,
            auto_create: cfg.auto_create,
            via: "saml",
        },
        from,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA: &str = include_str!("testdata/saml/idp-rsa.crt");
    const EC: &str = include_str!("testdata/saml/idp-ec.crt");
    const OTHER: &str = include_str!("testdata/saml/other.crt");
    // Signed by pysaml2 (which signs with xmlsec1) and by xmlsec1 itself:
    // independent implementations of canonicalization and signing.
    const BOTH: &str = include_str!("testdata/saml/pysaml2-both.xml");
    const ASSERTION: &str = include_str!("testdata/saml/pysaml2-assertion.xml");
    const RESPONSE: &str = include_str!("testdata/saml/pysaml2-response.xml");
    const EC_SIGNED: &str = include_str!("testdata/saml/xmlsec-ec.xml");

    fn cfg(cert: &str) -> SamlConfig {
        SamlConfig {
            idp_entity_id: "https://idp.example.test/saml".into(),
            idp_sso_url: "https://idp.example.test/sso".into(),
            idp_certificate: cert.into(),
            sp_entity_id: "https://zt.example.test/api/saml/metadata".into(),
            acs_url: "https://zt.example.test/api/saml/acs".into(),
            username_attribute: None,
            display_name_attribute: None,
            groups_attribute: None,
            auto_create: false,
            trust_idp_mfa: false,
            label: default_label(),
        }
    }

    fn ts(s: &str) -> i64 {
        s.parse::<jiff::Timestamp>().unwrap().as_second()
    }

    /// pysaml2 fixtures were made at this time.
    fn t_py() -> i64 {
        ts("2026-12-16T14:54:29Z") + 5
    }

    fn check(xml: &str, cert: &str, t: i64) -> Result<Assertion> {
        let c = cfg(cert);
        check_response(xml, &c, &xmldsig::keys_from_pem(cert).unwrap(), "_req1", t)
    }

    fn err(xml: &str, cert: &str, t: i64) -> String {
        check(xml, cert, t).unwrap_err().to_string()
    }

    #[test]
    fn accepts_responses_from_independent_signers() {
        for xml in [BOTH, ASSERTION, RESPONSE] {
            let a = check(xml, RSA, t_py()).unwrap();
            assert_eq!(a.name_id, "ann-guid-1");
            assert_eq!(a.attributes["uid"], ["Ann"]);
            assert_eq!(a.attributes["urn:oid:0.9.2342.19200300.100.1.1"], ["Ann"]);
            assert_eq!(a.attributes["eduPersonAffiliation"], ["finance", "staff"]);
        }
        assert!(!check(BOTH, RSA, t_py()).unwrap().mfa);
        assert!(check(ASSERTION, RSA, t_py()).unwrap().mfa, "REFEDS MFA");

        // ECDSA, default namespaces, pretty-printed, InclusiveNamespaces
        let a = check(EC_SIGNED, EC, ts("2026-12-16T12:00:05Z")).unwrap();
        assert_eq!(a.name_id, "bob@example.test");
        assert_eq!(
            a.attributes["http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"],
            ["Finance & Ops", "Engineers"]
        );
        assert_eq!(a.attributes["name"], ["Bob   Example"]);
        assert!(a.mfa);
        // several certificates (rotation): any one may sign
        let both = format!("{OTHER}{EC}");
        check(EC_SIGNED, &both, ts("2026-12-16T12:00:05Z")).unwrap();
    }

    #[test]
    fn refuses_changed_or_foreign_signatures() {
        let t = t_py();
        assert!(err(ASSERTION, OTHER, t).contains("does not match"));
        assert!(err(EC_SIGNED, RSA, ts("2026-12-16T12:00:05Z")).contains("not accepted"));
        let changed = ASSERTION.replace(">ann-guid-1<", ">admin<");
        assert!(err(&changed, RSA, t).contains("changed"));
        let changed = ASSERTION.replace(">Ann<", ">root<");
        assert!(err(&changed, RSA, t).contains("changed"));
        // a comment that would split the NameID for a naive reader
        let comment = ASSERTION.replace(">ann-guid-1<", ">ann-guid-1<!---->.evil<");
        assert!(err(&comment, RSA, t).contains("comments"));
        let dtd = ASSERTION.replace(
            "<?xml version=\"1.0\"?>",
            "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY e \"x\">]>",
        );
        assert!(err(&dtd, RSA, t).contains("DTD"));
        // stripping the signature leaves nothing to trust
        let start = ASSERTION.find("<ns2:Signature").unwrap();
        let end = ASSERTION.find("</ns2:Signature>").unwrap() + "</ns2:Signature>".len();
        let unsigned = format!("{}{}", &ASSERTION[..start], &ASSERTION[end..]);
        assert!(err(&unsigned, RSA, t).contains("not signed"));
        // the signed response's assertion is covered too
        let changed = RESPONSE.replace(">ann-guid-1<", ">admin<");
        assert!(err(&changed, RSA, t).contains("changed"));
    }

    #[test]
    fn refuses_signature_wrapping() {
        let t = t_py();
        let a0 = ASSERTION.find("<ns1:Assertion").unwrap();
        let a1 = ASSERTION.find("</ns1:Assertion>").unwrap() + "</ns1:Assertion>".len();
        let signed = &ASSERTION[a0..a1];
        let evil = signed
            .replace(">ann-guid-1<", ">admin<")
            .replace("ID=\"id-", "ID=\"evil-");
        // the signed assertion tucked away, an evil one beside it
        let wrapped = format!(
            "{}<ns0:Extensions>{signed}</ns0:Extensions>{evil}{}",
            &ASSERTION[..a0],
            &ASSERTION[a1..]
        );
        assert!(err(&wrapped, RSA, t).contains("more than one assertion"));
        let twice = format!("{}{signed}{evil}{}", &ASSERTION[..a0], &ASSERTION[a1..]);
        assert!(err(&twice, RSA, t).contains("more than one Assertion"));
        // an element elsewhere with the signed ID
        let id = Doc::parse(ASSERTION)
            .map(|d| {
                let a = d.only_child(d.root(), A, "Assertion").unwrap();
                d.attr(a, "ID").unwrap().to_string()
            })
            .unwrap();
        let dup = ASSERTION.replace("<ns0:Status>", &format!("<ns0:Status ID=\"{id}\">"));
        assert!(err(&dup, RSA, t).contains("not unique"));
    }

    #[test]
    fn checks_request_audience_recipient_and_time() {
        let t = t_py();
        let keys = xmldsig::keys_from_pem(RSA).unwrap();
        let c = cfg(RSA);
        let e = check_response(BOTH, &c, &keys, "_other", t).unwrap_err();
        assert!(e.to_string().contains("does not answer"));
        let mut c2 = c.clone();
        c2.sp_entity_id = "https://elsewhere.test/sp".into();
        let e = check_response(BOTH, &c2, &keys, "_req1", t).unwrap_err();
        assert!(e.to_string().contains("audience"), "{e}");
        let mut c2 = c.clone();
        c2.acs_url = "https://elsewhere.test/api/saml/acs".into();
        let e = check_response(BOTH, &c2, &keys, "_req1", t).unwrap_err();
        assert!(e.to_string().contains("addressed"), "{e}");
        let mut c2 = c.clone();
        c2.idp_entity_id = "https://evil.test/idp".into();
        let e = check_response(BOTH, &c2, &keys, "_req1", t).unwrap_err();
        assert!(e.to_string().contains("another identity provider"), "{e}");
        // after the confirmation window, and before the assertion existed
        assert!(err(BOTH, RSA, t + 3600).contains("too old"));
        assert!(err(BOTH, RSA, t - 3600).contains("future"));
        let e = err(BOTH, RSA, ts("2026-12-16T15:09:29Z") + CLOCK_SKEW);
        assert!(e.contains("not confirmed") || e.contains("too old"), "{e}");
    }

    #[test]
    fn config_rules_and_request() {
        let c = cfg(RSA);
        c.validate().unwrap();
        let mut bad = c.clone();
        bad.acs_url = "http://zt.example.test/api/saml/acs".into();
        assert!(bad.validate().is_err());
        let mut bad = c.clone();
        bad.idp_certificate = "not a pem".into();
        assert!(bad.validate().is_err());
        let mut bad = c.clone();
        bad.sp_entity_id = String::new();
        assert!(bad.validate().is_err());
        // the request is well-formed XML with everything escaped
        let mut odd = c.clone();
        odd.sp_entity_id = "urn:x&\"<y>".into();
        let r = authn_request(&odd, "_abc", 1_800_000_000);
        let doc = Doc::parse(&r).unwrap();
        assert!(doc.is(doc.root(), P, "AuthnRequest"));
        assert_eq!(doc.attr(doc.root(), "ID"), Some("_abc"));
        let issuer = doc.only_child(doc.root(), A, "Issuer").unwrap();
        assert_eq!(doc.text(issuer), "urn:x&\"<y>");
        assert!(r.contains("IssueInstant=\"2027-01-15T08:00:00Z\""));
        Doc::parse(metadata(&odd).trim_start_matches(|c| c != '\n')).unwrap();
        // pending sign-ins are single use
        let p = Pending::default();
        assert!(p.start("s1", "_r1".into(), 100));
        assert_eq!(p.take("s1", 101).as_deref(), Some("_r1"));
        assert_eq!(p.take("s1", 102), None);
        assert!(p.start("s2", "_r2".into(), 100));
        assert_eq!(p.take("s2", 100 + LOGIN_TTL + 1), None);
    }
}

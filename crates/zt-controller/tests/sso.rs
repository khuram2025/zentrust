//! Single sign-on against a mock OpenID Connect provider over real TLS:
//! the whole code flow with PKCE, state and nonce, group sync, user
//! creation, and the ways a sign-in must fail. Needs `ZT_TEST_DATABASE_URL`.

use axum::extract::{Form, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zt_controller::{oidc::OidcConfig, testing};
use zt_tls::rustls;
use zt_tls::rustls::pki_types::pem::PemObject;

struct Idp {
    issuer: String,
    key: EcdsaKeyPair,
    /// What the controller sent to the authorize endpoint.
    nonce: Mutex<String>,
    challenge: Mutex<String>,
    /// Claims for the next token.
    claims: Mutex<Value>,
    token_requests: Mutex<u32>,
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

async fn discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    Json(json!({
        "issuer": idp.issuer,
        "authorization_endpoint": format!("{}/authorize", idp.issuer),
        "token_endpoint": format!("{}/token", idp.issuer),
        "jwks_uri": format!("{}/jwks", idp.issuer),
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
    }))
}

async fn jwks(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let pt = idp.key.public_key().as_ref();
    Json(
        json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "x": b64(&pt[1..33]), "y": b64(&pt[33..]) }] }),
    )
}

async fn token(
    State(idp): State<Arc<Idp>>,
    headers: axum::http::HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    *idp.token_requests.lock().unwrap() += 1;
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let want = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("zentrust:s3cret")
    );
    let verifier = f.get("code_verifier").cloned().unwrap_or_default();
    let challenge = b64(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    if auth != want
        || f.get("code").map(String::as_str) != Some("good-code")
        || challenge != *idp.challenge.lock().unwrap()
    {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    let mut claims = idp.claims.lock().unwrap().clone();
    let now = zt_controller::util::now();
    claims["iss"] = json!(idp.issuer);
    claims["exp"] = json!(now + 300);
    claims["iat"] = json!(now);
    if claims.get("nonce").is_none() {
        claims["nonce"] = json!(*idp.nonce.lock().unwrap());
    }
    let h = b64(json!({ "alg": "ES256", "kid": "k1" })
        .to_string()
        .as_bytes());
    let p = b64(claims.to_string().as_bytes());
    let sig = idp
        .key
        .sign(&SystemRandom::new(), format!("{h}.{p}").as_bytes())
        .unwrap();
    Ok(Json(
        json!({ "id_token": format!("{h}.{p}.{}", b64(sig.as_ref())), "token_type": "Bearer", "access_token": "x" }),
    ))
}

/// Starts the mock provider on TLS; returns it and its certificate PEM.
async fn start_idp() -> (Arc<Idp>, String) {
    let (cert_pem, key_pem) = zt_tls::controller_identity(vec!["localhost".into()]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let rng = SystemRandom::new();
    let pk8 =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let idp = Arc::new(Idp {
        issuer: format!("https://localhost:{port}"),
        key: EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pk8.as_ref(),
            &rng,
        )
        .unwrap(),
        nonce: Mutex::new(String::new()),
        challenge: Mutex::new(String::new()),
        claims: Mutex::new(Value::Null),
        token_requests: Mutex::new(0),
    });
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(idp.clone());
    let certs =
        vec![rustls::pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()];
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let cfg = zt_tls::admin_server_config(certs, key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper_util::service::TowerToHyperService::new(app);
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(TokioIo::new(tls), svc)
                .await;
            });
        }
    });
    (idp, cert_pem)
}

struct Resp {
    status: u16,
    location: String,
    cookies: Vec<String>,
    body: Value,
}

async fn call(ctl: &zt_controller::Running, path: &str, cookie: Option<&str>) -> Resp {
    let pin = zt_tls::pin_of(&ctl.app.keys.admin_chain[0]).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(zt_tls::PinnedServer::new(pin))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(ctl.admin_addr)
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut req = hyper::Request::get(path).header("host", "localhost");
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    let res = tx
        .send_request(req.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    let status = res.status().as_u16();
    let location = res
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let cookies = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        location,
        cookies,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn param(url: &str, name: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    let v = q
        .split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
        .unwrap();
    // only unreserved characters in these values, except %20 in scope
    v.replace("%20", " ")
}

/// Starts a sign-in; returns the state cookie and the state.
async fn begin(ctl: &zt_controller::Running, idp: &Idp) -> (String, String) {
    let r = call(ctl, "/api/oidc/login", None).await;
    assert_eq!(r.status, 302);
    assert!(
        r.location
            .starts_with(&format!("{}/authorize?", idp.issuer)),
        "{}",
        r.location
    );
    assert_eq!(param(&r.location, "code_challenge_method"), "S256");
    assert_eq!(param(&r.location, "client_id"), "zentrust");
    *idp.nonce.lock().unwrap() = param(&r.location, "nonce");
    *idp.challenge.lock().unwrap() = param(&r.location, "code_challenge");
    let cookie = r
        .cookies
        .iter()
        .find(|c| c.starts_with("zt_oidc="))
        .unwrap();
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax") && cookie.contains("Secure")
    );
    let state = param(&r.location, "state");
    (format!("zt_oidc={state}"), state)
}

fn session_cookie(r: &Resp) -> Option<String> {
    r.cookies
        .iter()
        .find(|c| c.starts_with("zt_session=") && !c.starts_with("zt_session=;"))
        .map(|c| c.split(';').next().unwrap().to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_sign_on_with_openid_connect() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let (idp, ca) = start_idp().await;
    let mut st = zt_controller::db::settings(&ctl.app.db).await.unwrap();
    st.oidc = Some(OidcConfig {
        issuer: idp.issuer.clone(),
        client_id: "zentrust".into(),
        client_secret: "s3cret".into(),
        redirect_url: "https://localhost/api/oidc/callback".into(),
        username_claim: "preferred_username".into(),
        groups_claim: Some("groups".into()),
        auto_create: false,
        trust_idp_mfa: false,
        ca_pem: Some(ca),
        label: "Sign in with Example".into(),
    });
    zt_controller::db::save_settings(&ctl.app.db, &st)
        .await
        .unwrap();
    zt_controller::create_user(&db, "dev", "correct horse 123", None)
        .await
        .unwrap();
    sqlx::query("INSERT INTO groups (name, created_at) VALUES ('eng', 0)")
        .execute(&ctl.app.db)
        .await
        .unwrap();

    let info = call(&ctl, "/api/oidc/info", None).await;
    assert_eq!(
        info.body,
        json!({ "enabled": true, "label": "Sign in with Example" })
    );

    // the happy path: MFA at the provider, groups follow the claim
    *idp.claims.lock().unwrap() = json!({ "aud": "zentrust", "sub": "u-1", "preferred_username": "Dev", "groups": ["eng", "not-here"], "amr": ["pwd", "mfa"] });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    assert_eq!(
        (r.status, r.location.as_str()),
        (302, "/"),
        "{:?}",
        r.location
    );
    let s = session_cookie(&r).expect("session cookie");
    let me = call(&ctl, "/api/me", Some(&s)).await;
    assert_eq!(me.body["username"], "dev");
    assert_eq!(me.body["mfa_ok"], true);
    let groups: Vec<String> =
        sqlx::query_scalar("SELECT group_name FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE u.username = 'dev'")
            .fetch_all(&ctl.app.db)
            .await
            .unwrap();
    assert_eq!(groups, vec!["eng".to_string()]);

    // the same answer cannot be replayed
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    assert!(r.location.starts_with("/?sso_error="), "{}", r.location);
    assert!(session_cookie(&r).is_none());

    // a state that this browser did not start is refused, before any
    // token request
    let before = *idp.token_requests.lock().unwrap();
    let (_, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some("zt_oidc=someone-elses"),
    )
    .await;
    assert!(
        r.location.contains("not%20started%20in%20this%20browser"),
        "{}",
        r.location
    );
    assert_eq!(*idp.token_requests.lock().unwrap(), before);

    // a token with the wrong nonce is refused
    *idp.claims.lock().unwrap() = json!({ "aud": "zentrust", "sub": "u-1", "preferred_username": "dev", "nonce": "replayed" });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    assert!(r.location.contains("nonce"), "{}", r.location);

    // a token for another application is refused
    *idp.claims.lock().unwrap() =
        json!({ "aud": "other-app", "sub": "u-1", "preferred_username": "dev" });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    assert!(r.location.contains("aud"), "{}", r.location);

    // without MFA at the provider, the session still needs TOTP
    *idp.claims.lock().unwrap() =
        json!({ "aud": "zentrust", "sub": "u-1", "preferred_username": "dev", "amr": ["pwd"] });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    let s = session_cookie(&r).unwrap();
    let me = call(&ctl, "/api/me", Some(&s)).await;
    assert_eq!(me.body["mfa_ok"], false);
    assert_eq!(call(&ctl, "/api/me/devices", Some(&s)).await.status, 403);

    // dev is now linked to provider account u-1: someone else at the
    // provider who carries the name dev (renamed, reused or self-chosen)
    // does not become dev
    *idp.claims.lock().unwrap() =
        json!({ "aud": "zentrust", "sub": "u-evil", "preferred_username": "dev", "amr": ["mfa"] });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    assert!(
        r.location.contains("linked%20to%20a%20different%20account"),
        "{}",
        r.location
    );
    assert!(session_cookie(&r).is_none());
    // while u-1 is still dev after the provider renames them
    *idp.claims.lock().unwrap() = json!({ "aud": "zentrust", "sub": "u-1", "preferred_username": "dev.renamed", "amr": ["mfa"] });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    let s = session_cookie(&r).expect("linked subject signs in");
    assert_eq!(
        call(&ctl, "/api/me", Some(&s)).await.body["username"],
        "dev"
    );
    // an owner resetting dev's sign-in factors also drops the link, so a
    // new provider account can claim the name once
    let owner = zt_controller::create_user(&db, "boss", "correct horse 456", Some("owner"))
        .await
        .unwrap();
    let owner_cookie = testing::session_cookie(&ctl.app, owner).await;
    let dev_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'dev'")
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    let (st, e) = testing::admin_call(
        &ctl,
        "POST",
        &format!("/api/users/{dev_id}/reset-mfa"),
        Some(&owner_cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, 204, "{e}");
    *idp.claims.lock().unwrap() =
        json!({ "aud": "zentrust", "sub": "u-new", "preferred_username": "dev", "amr": ["mfa"] });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    assert!(session_cookie(&r).is_some(), "{}", r.location);
    let linked: Option<String> =
        sqlx::query_scalar("SELECT oidc_subject FROM users WHERE username = 'dev'")
            .fetch_one(&ctl.app.db)
            .await
            .unwrap();
    assert_eq!(linked.as_deref(), Some("u-new"));

    // unknown users are refused unless auto-creation is on
    *idp.claims.lock().unwrap() = json!({ "aud": "zentrust", "sub": "u-2", "preferred_username": "newbie", "name": "New Bie", "amr": ["mfa"] });
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    assert!(
        r.location.contains("no%20ZenTrust%20account"),
        "{}",
        r.location
    );
    let mut st = zt_controller::db::settings(&ctl.app.db).await.unwrap();
    st.oidc.as_mut().unwrap().auto_create = true;
    zt_controller::db::save_settings(&ctl.app.db, &st)
        .await
        .unwrap();
    let (cookie, state) = begin(&ctl, &idp).await;
    let r = call(
        &ctl,
        &format!("/api/oidc/callback?code=good-code&state={state}"),
        Some(&cookie),
    )
    .await;
    let s = session_cookie(&r).expect("auto-created user signs in");
    let me = call(&ctl, "/api/me", Some(&s)).await;
    assert_eq!(me.body["username"], "newbie");
    assert_eq!(me.body["display_name"], "New Bie");
    assert_eq!(me.body["role"], Value::Null, "new users get no admin role");

    // all of it is audited
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'session.sso_refused'")
            .fetch_one(&ctl.app.db)
            .await
            .unwrap();
    assert!(n >= 5, "{n}");
    ctl.abort();
}

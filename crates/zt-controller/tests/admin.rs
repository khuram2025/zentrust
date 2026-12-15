//! Admin API over real TLS: sign-in with TOTP, roles, CSRF guard, CRUD and
//! the audit chain. Needs `ZT_TEST_DATABASE_URL` (see `testing`).

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::sync::Arc;
use zt_controller::{auth, testing};
use zt_tls::rustls;

struct Client {
    addr: std::net::SocketAddr,
    pin: String,
    cookie: Option<String>,
}

impl Client {
    fn new(ctl: &zt_controller::Running) -> Self {
        Self {
            addr: ctl.admin_addr,
            pin: zt_tls::pin_of(&ctl.app.keys.admin_chain[0]).unwrap(),
            cookie: None,
        }
    }

    async fn call(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
        csrf: bool,
    ) -> (u16, Value) {
        let cfg = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(zt_tls::PinnedServer::new(self.pin.clone()))
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json");
        if csrf {
            req = req.header("x-zentrust", "1");
        }
        if let Some(c) = &self.cookie {
            req = req.header("cookie", c);
        }
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let res = tx
            .send_request(req.body(Full::new(Bytes::from(body))).unwrap())
            .await
            .unwrap();
        let status = res.status().as_u16();
        if let Some(sc) = res.headers().get("set-cookie") {
            let v = sc.to_str().unwrap();
            assert!(
                v.contains("HttpOnly") && v.contains("Secure") && v.contains("SameSite=Strict")
            );
            self.cookie = Some(v.split(';').next().unwrap().to_string());
        }
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn post(&mut self, path: &str, body: Value) -> (u16, Value) {
        self.call("POST", path, Some(body), true).await
    }

    async fn get(&mut self, path: &str) -> (u16, Value) {
        self.call("GET", path, None, false).await
    }
}

fn code(secret_b32: &str, offset_steps: i64) -> String {
    // decode base32
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::new();
    for c in secret_b32.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => continue,
        };
        bits = (bits << 5) | u32::from(v);
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    let step = zt_controller::util::now() / auth::TOTP_STEP + offset_steps;
    format!("{:06}", auth::totp_code(&out, step))
}

/// Signs in a fresh user who has no TOTP yet and enrols TOTP. Returns the
/// client and the base32 secret.
async fn sign_in_with_new_totp(
    ctl: &zt_controller::Running,
    user: &str,
    pw: &str,
) -> (Client, String) {
    let mut c = Client::new(ctl);
    let (s, me) = c
        .post("/api/login", json!({ "username": user, "password": pw }))
        .await;
    assert_eq!(s, 200, "{me}");
    assert_eq!(me["mfa_ok"], false);
    // a partial session can do nothing but set up TOTP
    assert_eq!(c.get("/api/devices").await.0, 403);
    let (s, t) = c.post("/api/me/totp/begin", json!({})).await;
    assert_eq!(s, 200);
    let secret = t["secret"].as_str().unwrap().to_string();
    assert!(t["qr_svg"].as_str().unwrap().starts_with("<svg"));
    let (s, me) = c
        .post("/api/me/totp/confirm", json!({ "code": code(&secret, 0) }))
        .await;
    assert_eq!(s, 200, "{me}");
    assert_eq!(me["mfa_ok"], true);
    (c, secret)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_in_roles_and_audit() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();

    // wrong password, then the owner enrols TOTP
    let mut bad = Client::new(&ctl);
    assert_eq!(
        bad.post(
            "/api/login",
            json!({ "username": "owner", "password": "nope" })
        )
        .await
        .0,
        401
    );
    let (mut owner, secret) = sign_in_with_new_totp(&ctl, "owner", "correct horse 123").await;

    // the next sign-in needs the code, and a used code is refused
    let mut again = Client::new(&ctl);
    assert_eq!(
        again
            .post(
                "/api/login",
                json!({ "username": "owner", "password": "correct horse 123" })
            )
            .await
            .0,
        401
    );
    let (s, _) = again
        .post("/api/login", json!({ "username": "owner", "password": "correct horse 123", "totp": code(&secret, 1) }))
        .await;
    assert_eq!(s, 200);
    assert_eq!(again.get("/api/overview").await.0, 200);

    // state changes need the CSRF header
    let (s, _) = owner
        .call("POST", "/api/groups", Some(json!({ "name": "eng" })), false)
        .await;
    assert_eq!(s, 403);
    assert_eq!(
        owner.post("/api/groups", json!({ "name": "eng" })).await.0,
        201
    );
    assert_eq!(
        owner
            .post("/api/groups", json!({ "name": "bad name" }))
            .await
            .0,
        400
    );

    // users, roles, rules, setup keys
    let (s, u) = owner
        .post(
            "/api/users",
            json!({ "username": "aud", "role": "auditor", "groups": ["eng"] }),
        )
        .await;
    assert_eq!(s, 200, "{u}");
    let temp = u["temporary_password"].as_str().unwrap().to_string();
    let (s, r) = owner
        .post("/api/rules", json!({ "name": "eng to db", "src": ["group:eng"], "dst": ["tag:db"], "ports": ["tcp:5432"] }))
        .await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(
        owner
            .post(
                "/api/rules",
                json!({ "name": "x", "src": ["group:eng"], "dst": ["tag:db"], "ports": ["tcp:0"] })
            )
            .await
            .0,
        400
    );
    let (s, k) = owner
        .post(
            "/api/setup-keys",
            json!({ "name": "db servers", "tags": ["db"], "expires_in_hours": 24 }),
        )
        .await;
    assert_eq!(s, 200);
    assert!(k["key"].as_str().unwrap().starts_with("ztsk_"));
    let (_, keys) = owner.get("/api/setup-keys").await;
    assert!(keys[0].get("secret_hash").is_none(), "secrets never leave");

    // the auditor must change the temporary password, set up TOTP, and then
    // may read but not write
    let mut aud = Client::new(&ctl);
    let (s, me) = aud
        .post("/api/login", json!({ "username": "aud", "password": temp }))
        .await;
    assert_eq!(s, 200);
    assert_eq!(me["password_reset"], true);
    assert_eq!(
        aud.post(
            "/api/me/password",
            json!({ "current": temp, "new": "another phrase 77" })
        )
        .await
        .0,
        204
    );
    let (mut aud, _) = sign_in_with_new_totp(&ctl, "aud", "another phrase 77").await;
    assert_eq!(aud.get("/api/rules").await.0, 200);
    assert_eq!(
        aud.post(
            "/api/rules",
            json!({ "name": "y", "src": ["*"], "dst": ["*"], "ports": ["any"] })
        )
        .await
        .0,
        403
    );
    assert_eq!(aud.post("/api/groups", json!({ "name": "x" })).await.0, 403);

    // there is always an owner
    let owner_id = owner.get("/api/me").await.1["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        owner
            .call(
                "PATCH",
                &format!("/api/users/{owner_id}"),
                Some(json!({ "role": "auditor" })),
                true
            )
            .await
            .0,
        409
    );

    // the audit chain covers all of this and detects tampering
    let (_, v) = owner.get("/api/audit/verify").await;
    assert_eq!(v["broken_at"], Value::Null, "{v}");
    assert!(v["entries"].as_u64().unwrap() >= 8);
    sqlx::query("UPDATE audit_log SET actor = 'user:mallory' WHERE seq = 3")
        .execute(&ctl.app.db)
        .await
        .unwrap();
    let (_, v) = owner.get("/api/audit/verify").await;
    assert_eq!(v["broken_at"], 3);

    // logging out ends the session
    assert_eq!(owner.post("/api/logout", json!({})).await.0, 204);
    assert_eq!(owner.get("/api/overview").await.0, 401);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_failures_lock_the_account() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    zt_controller::create_user(&db, "bob", "battery staple 99", None)
        .await
        .unwrap();
    let mut c = Client::new(&ctl);
    for _ in 0..5 {
        assert_eq!(
            c.post(
                "/api/login",
                json!({ "username": "bob", "password": "wrong" })
            )
            .await
            .0,
            401
        );
    }
    let (s, e) = c
        .post(
            "/api/login",
            json!({ "username": "bob", "password": "battery staple 99" }),
        )
        .await;
    assert_eq!(s, 403, "{e}");
    ctl.abort();
}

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
    bearer: Option<String>,
}

impl Client {
    fn new(ctl: &zt_controller::Running) -> Self {
        Self {
            addr: ctl.admin_addr,
            pin: zt_tls::pin_of(&ctl.app.keys.admin_chain[0]).unwrap(),
            cookie: None,
            bearer: None,
        }
    }

    fn with_token(ctl: &zt_controller::Running, token: &str) -> Self {
        Self {
            bearer: Some(token.to_string()),
            ..Self::new(ctl)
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
        if let Some(t) = &self.bearer {
            req = req.header("authorization", format!("Bearer {t}"));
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

    let mut anonymous = Client::new(&ctl);
    for path in [
        "/api/downloads/windows-x64",
        "/api/downloads/windows-x64.msi",
    ] {
        assert_eq!(anonymous.get(path).await.0, 401);
    }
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

    assert_eq!(
        owner.get("/api/downloads/windows-x64").await,
        (200, Value::Null)
    );
    assert_eq!(owner.get("/api/downloads/windows-x64.msi").await.0, 404);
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
        aud.post("/api/security/ask", json!({"question":"List activity"}))
            .await
            .0,
        403
    );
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
    let (status, result) = aud
        .post("/api/security/ask", json!({"question":"Approve this rule"}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(result["intent"], "A");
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

/// A code that is not valid now, one step before or one step after.
fn wrong_code(secret_b32: &str) -> String {
    let valid: Vec<String> = (-1..=1).map(|o| code(secret_b32, o)).collect();
    (0..1_000_000)
        .map(|n| format!("{n:06}"))
        .find(|c| !valid.contains(c))
        .unwrap()
}

/// A session that signed in without MFA (as an SSO sign-in does when the
/// provider did not do MFA), for a user who has TOTP.
async fn half_signed_in(ctl: &zt_controller::Running, user: &str) -> Client {
    use base64::Engine as _;
    let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(user)
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    let raw = zt_controller::util::random::<32>();
    let t = zt_controller::util::now();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, mfa_ok, created_at, last_seen, expires_at) VALUES ($1, $2, FALSE, $3, $3, $4)",
    )
    .bind(auth::sha256(&raw))
    .bind(id)
    .bind(t)
    .bind(t + 3600)
    .execute(&ctl.app.db)
    .await
    .unwrap();
    let mut c = Client::new(ctl);
    c.cookie = Some(format!(
        "zt_session={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    ));
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_codes_lock_a_half_finished_sign_in() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    zt_controller::create_user(&db, "carol", "battery staple 99", None)
        .await
        .unwrap();
    let (_, secret) = sign_in_with_new_totp(&ctl, "carol", "battery staple 99").await;
    let mut c = half_signed_in(&ctl, "carol").await;
    assert_eq!(c.get("/api/me").await.1["mfa_ok"], false);
    for _ in 0..5 {
        let (s, e) = c
            .post(
                "/api/me/totp/verify",
                json!({ "code": wrong_code(&secret) }),
            )
            .await;
        assert_eq!(s, 401, "{e}");
    }
    // locked now: even the right code does not finish the sign-in, and the
    // password does not open a new one
    let (s, e) = c
        .post("/api/me/totp/verify", json!({ "code": code(&secret, 0) }))
        .await;
    assert_eq!(s, 403, "{e}");
    assert_eq!(c.get("/api/devices").await.0, 403);
    let (s, e) = Client::new(&ctl)
        .post(
            "/api/login",
            json!({ "username": "carol", "password": "battery staple 99", "totp": code(&secret, 0) }),
        )
        .await;
    assert_eq!(s, 403, "{e}");
    let locks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'user.locked' AND target = 'carol'",
    )
    .fetch_one(&ctl.app.db)
    .await
    .unwrap();
    assert_eq!(locks, 1);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parallel_guesses_all_count_towards_the_lockout() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    zt_controller::create_user(&db, "dan", "battery staple 99", None)
        .await
        .unwrap();
    let guesses = (0..8).map(|i| {
        let mut c = Client::new(&ctl);
        async move {
            c.post(
                "/api/login",
                json!({ "username": "dan", "password": format!("wrong guess {i}") }),
            )
            .await
            .0
        }
    });
    for s in futures_util::future::join_all(guesses).await {
        assert!(s == 401 || s == 403, "{s}");
    }
    let (s, e) = Client::new(&ctl)
        .post(
            "/api/login",
            json!({ "username": "dan", "password": "battery staple 99" }),
        )
        .await;
    assert_eq!(s, 403, "eight guesses at once must lock the account: {e}");
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_trust_controls_over_the_api() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let (mut owner, _) = sign_in_with_new_totp(&ctl, "owner", "correct horse 123").await;
    assert_eq!(
        owner.post("/api/groups", json!({ "name": "eng" })).await.0,
        201
    );
    let (s, u) = owner
        .post(
            "/api/users",
            json!({ "username": "dev", "groups": ["eng"] }),
        )
        .await;
    assert_eq!(s, 200, "{u}");
    let dev_id = u["id"].as_str().unwrap().to_string();
    let temp = u["temporary_password"].as_str().unwrap().to_string();
    let mut dev = Client::new(&ctl);
    dev.post("/api/login", json!({ "username": "dev", "password": temp }))
        .await;
    dev.post(
        "/api/me/password",
        json!({ "current": temp, "new": "another phrase 77" }),
    )
    .await;
    let (mut dev, _) = sign_in_with_new_totp(&ctl, "dev", "another phrase 77").await;

    let networks = "/api/networks";
    assert_eq!(
        dev.post(networks, json!({"name":"unauthorized"})).await.0,
        403
    );
    let (code, net) = owner.post(networks, json!({"name":"Staging"})).await;
    assert_eq!(code, 200, "{net}");
    let id = net["id"].as_str().unwrap();
    assert_eq!(id.len(), 16);
    let item = format!("{networks}/{id}");
    let fabric = format!("{item}/fabric");
    let invitations = format!("{item}/invitations");
    let config = json!({"pool":"10.219.17.0/24","auto_join":false,"discoverable":true});
    assert_eq!(owner.get(&fabric).await.1["discoverable"], false);
    assert_eq!(
        dev.call("PUT", &fabric, Some(config.clone()), true).await.0,
        403
    );
    assert_eq!(owner.call("PUT", &fabric, Some(config), true).await.0, 204);
    assert_eq!(owner.get(&fabric).await.1["pool"], "10.219.17.0/24");
    assert_eq!(dev.post(&invitations, json!({})).await.0, 403);
    assert_eq!(owner.post(&invitations, json!({})).await.0, 200);
    assert_eq!(owner.get(&fabric).await.1["invitations"], 1);
    assert_eq!(owner.call("DELETE", &invitations, None, true).await.0, 204);
    assert_eq!(owner.get(&fabric).await.1["invitations"], 0);
    assert_eq!(
        owner
            .call(
                "PUT",
                &fabric,
                Some(json!({"pool":"0.0.0.0/0","auto_join":false,"discoverable":false})),
                true
            )
            .await
            .0,
        400
    );
    assert_eq!(owner.get(networks).await.1[0]["id"], id);
    assert_eq!(
        owner
            .call("PUT", &item, Some(json!({"name":"Lab"})), true)
            .await
            .0,
        204
    );
    let detail = owner.get(&item).await.1;
    assert_eq!(detail["network"]["name"], "Lab");
    assert_eq!(detail["members"], json!([]));
    let r = json!({"name":"Peers","src":[format!("network:{id}")],"dst":[format!("network:{id}")],"ports":["icmp"]});
    let (code, created) = owner.post("/api/rules", r.clone()).await;
    assert!((200..300).contains(&code), "{created}");
    assert_eq!(owner.call("DELETE", &item, None, true).await.0, 409);
    let key = owner.get("/api/rules").await.1[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        owner
            .call("DELETE", &format!("/api/rules/{key}"), None, true)
            .await
            .0,
        204
    );
    assert_eq!(owner.call("DELETE", &item, None, true).await.0, 204);
    assert_eq!(owner.get(&item).await.0, 404);
    assert_eq!(owner.post("/api/rules", r).await.0, 400);
    // posture checks are validated
    let (s, e) = owner
        .post(
            "/api/posture-checks",
            json!({ "name": "edr", "spec": { "kind": "process", "names": ["falcon-sensor"] }, "required": true }),
        )
        .await;
    assert_eq!(s, 201, "{e}");
    // an organisation's CA, for device certificate checks
    let (ca, _) = zt_tls::controller_identity(vec!["ca.corp.example".into()]).unwrap();
    for bad in [
        json!({ "name": "x", "spec": { "kind": "file", "path": "relative" } }),
        json!({ "name": "x", "spec": { "kind": "process", "names": [] } }),
        json!({ "name": "x y", "spec": { "kind": "firewall" } }),
        json!({ "name": "x", "spec": { "kind": "firewall" }, "platforms": ["beos"] }),
        json!({ "name": "x", "spec": { "kind": "teleport" } }),
        json!({ "name": "x", "spec": { "kind": "unsupported" } }),
        json!({ "name": "x", "spec": { "kind": "screen_lock", "max_idle_minutes": 0 } }),
        json!({ "name": "x", "spec": { "kind": "secure_boot" } }),
        json!({ "name": "x", "spec": { "kind": "tpm" }, "platforms": ["linux", "macos"] }),
        json!({ "name": "x", "spec": { "kind": "domain", "domain": " " } }),
        json!({ "name": "x", "spec": { "kind": "registry", "key": "HKLM\\SOFTWARE\\X", "value": "On" } }),
        json!({ "name": "x", "spec": { "kind": "registry", "key": "HKCU\\SOFTWARE\\X", "value": "On" }, "platforms": ["windows"] }),
        json!({ "name": "x", "spec": { "kind": "registry", "key": "HKLM\\", "value": "On" }, "platforms": ["windows"] }),
        json!({ "name": "x", "spec": { "kind": "registry", "key": "HKLM\\SOFTWARE\\X", "value": "" }, "platforms": ["windows"] }),
        json!({ "name": "x", "spec": { "kind": "device_certificate", "ca_pem": "not a certificate" }, "platforms": ["windows"] }),
        json!({ "name": "x", "spec": { "kind": "device_certificate", "ca_pem": ca } }),
        json!({ "name": "x", "spec": { "kind": "device_certificate", "ca_pem": ca, "path": "device.pem" } }),
        json!({ "name": "x", "spec": { "kind": "device_certificate", "ca_pem": ca, "path": "/etc/device.pem", "key_path": "key" } }),
        json!({ "name": "x", "spec": { "kind": "mdm" } }),
        json!({ "name": "x", "spec": { "kind": "mdm" }, "platforms": ["windows", "linux"] }),
        json!({ "name": "x", "spec": { "kind": "mdm", "provider": "MS DM Server" }, "platforms": ["windows", "macos"] }),
        json!({ "name": "x", "spec": { "kind": "mdm", "provider": " " }, "platforms": ["windows"] }),
    ] {
        assert_eq!(
            owner.post("/api/posture-checks", bad.clone()).await.0,
            400,
            "{bad}"
        );
    }

    for good in [
        json!({ "name": "lock", "spec": { "kind": "screen_lock", "max_idle_minutes": 10 } }),
        json!({ "name": "secure-boot", "spec": { "kind": "secure_boot" }, "platforms": ["windows", "linux"] }),
        json!({ "name": "tpm", "spec": { "kind": "tpm" }, "platforms": ["windows"] }),
        json!({ "name": "ad", "spec": { "kind": "domain", "domain": "corp.example" } }),
        json!({ "name": "defender", "spec": { "kind": "registry", "key": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender", "value": "DisableAntiSpyware", "equals": "0" }, "platforms": ["windows"] }),
        json!({ "name": "cert-win", "spec": { "kind": "device_certificate", "ca_pem": ca }, "platforms": ["windows"] }),
        json!({ "name": "cert", "spec": { "kind": "device_certificate", "ca_pem": ca, "path": "/etc/zentrust/device.pem", "key_path": "/etc/zentrust/device.key" } }),
        json!({ "name": "intune", "spec": { "kind": "mdm", "provider": "MS DM Server" }, "platforms": ["windows"] }),
        json!({ "name": "mdm", "spec": { "kind": "mdm" }, "platforms": ["windows", "macos"] }),
    ] {
        let (s, e) = owner.post("/api/posture-checks", good.clone()).await;
        assert_eq!(s, 201, "{good}: {e}");
    }

    // rules: schedules, posture, isolation and networks are validated
    let office = json!({ "tz": "Asia/Riyadh", "windows": [{ "days": ["sun","mon","tue","wed","thu"], "start": "08:00", "end": "17:00" }] });
    let (s, e) = owner
        .post("/api/rules", json!({ "name": "office", "src": ["group:eng"], "dst": ["tag:web"], "ports": ["tcp:443"], "schedule": office, "require_posture": ["edr"] }))
        .await;
    assert_eq!(s, 200, "{e}");
    for bad in [
        json!({ "name": "b", "src": ["*"], "dst": ["*"], "ports": ["any"], "schedule": { "tz": "Nowhere/City", "windows": [{ "days": ["mon"], "start": "08:00", "end": "09:00" }] } }),
        json!({ "name": "b", "src": ["*"], "dst": ["*"], "ports": ["any"], "require_posture": ["unknown"] }),
        json!({ "name": "b", "src": ["net:10.0.0.0/8"], "dst": ["*"], "ports": ["any"] }),
        json!({ "name": "b", "src": ["*"], "dst": ["*"], "action": "isolate", "requestable": true }),
        json!({ "name": "b", "src": ["*"], "dst": ["*"], "ports": ["any"], "valid_from": 200, "valid_until": 100 }),
    ] {
        assert_eq!(owner.post("/api/rules", bad.clone()).await.0, 400, "{bad}");
    }
    let (s, _) = owner
        .post("/api/rules", json!({ "name": "isolate eng", "src": ["group:eng"], "dst": ["group:eng"], "action": "isolate" }))
        .await;
    assert_eq!(s, 200);
    let (s, r) = owner
        .post("/api/rules", json!({ "name": "ssh to db", "src": ["group:eng"], "dst": ["tag:db"], "ports": ["tcp:22"], "requestable": true, "max_request_minutes": 60 }))
        .await;
    assert_eq!(s, 200);
    let ssh = r["id"].as_str().unwrap().to_string();
    let (_, rules) = owner.get("/api/rules").await;
    let statuses: Vec<&str> = rules
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["status"].as_str().unwrap())
        .collect();
    assert!(statuses.contains(&"requestable"), "{rules}");

    // just-in-time access: request, limits, approval by someone else
    let (_, can) = dev.get("/api/me/requestable").await;
    assert_eq!(can[0]["id"], ssh.as_str(), "{can}");
    assert_eq!(
        owner
            .post(
                "/api/me/requests",
                json!({ "rule_id": ssh, "minutes": 30, "reason": "x" })
            )
            .await
            .0,
        403,
        "the owner is not in eng"
    );
    assert_eq!(
        dev.post(
            "/api/me/requests",
            json!({ "rule_id": ssh, "minutes": 120, "reason": "fix" })
        )
        .await
        .0,
        400
    );
    let (s, req) = dev
        .post(
            "/api/me/requests",
            json!({ "rule_id": ssh, "minutes": 30, "reason": "fix the replica" }),
        )
        .await;
    assert_eq!(s, 200, "{req}");
    let req = req["id"].as_str().unwrap().to_string();
    assert_eq!(
        dev.post(
            "/api/me/requests",
            json!({ "rule_id": ssh, "minutes": 30, "reason": "again" })
        )
        .await
        .0,
        409
    );
    assert_eq!(
        dev.post(&format!("/api/requests/{req}/approve"), json!({}))
            .await
            .0,
        403
    );
    let grants = |ctl: &zt_controller::Running| {
        let db = ctl.app.db.clone();
        async move {
            let snap = zt_controller::db::snapshot(&db).await.unwrap();
            let inputs = zt_controller::policy::build(
                &snap,
                300,
                &Default::default(),
                zt_controller::util::now(),
            );
            inputs
                .rules
                .into_iter()
                .filter(|r| r.for_user.is_some())
                .collect::<Vec<_>>()
        }
    };
    assert!(grants(&ctl).await.is_empty(), "pending grants nothing");
    assert_eq!(
        owner
            .post(&format!("/api/requests/{req}/approve"), json!({}))
            .await
            .0,
        204
    );
    let g = grants(&ctl).await;
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].for_user.unwrap().to_string(), dev_id);
    let left = g[0].until.unwrap() as i64 - zt_controller::util::now();
    assert!((1700..=1800).contains(&left), "{left}");
    let (_, mine) = dev.get("/api/me/requests").await;
    assert_eq!(mine[0]["state"], "approved");
    assert_eq!(mine[0]["decided_by"], "owner");
    // ending it early removes the grant
    assert_eq!(
        dev.post(&format!("/api/me/requests/{req}/cancel"), json!({}))
            .await
            .0,
        204
    );
    assert!(grants(&ctl).await.is_empty());

    // settings are checked
    let (_, mut st) = owner.get("/api/settings").await;
    st["dns_domain"] = json!("Bad_Domain");
    assert_eq!(
        owner
            .call("PUT", "/api/settings", Some(st.clone()), true)
            .await
            .0,
        400
    );
    st["dns_domain"] = json!("corp.zt");
    st["siem"] = json!({ "host": "siem.example", "port": 6514, "tls": true });
    assert_eq!(
        owner
            .call("PUT", "/api/settings", Some(st.clone()), true)
            .await
            .0,
        400
    );
    st["siem"] = Value::Null;
    assert_eq!(
        owner.call("PUT", "/api/settings", Some(st), true).await.0,
        204
    );

    // all of it is in the audit log, and the chain holds
    let (_, log) = owner.get("/api/audit?limit=200").await;
    let actions: Vec<&str> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for a in [
        "posture.create",
        "access.request",
        "access.approve",
        "access.end",
    ] {
        assert!(actions.contains(&a), "{a} missing from {actions:?}");
    }
    assert_eq!(
        owner.get("/api/audit/verify").await.1["broken_at"],
        Value::Null
    );
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_log_reaches_the_siem() {
    use tokio::io::AsyncReadExt;
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let siem = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = siem.local_addr().unwrap().port();
    let mut s = zt_controller::db::settings(&ctl.app.db).await.unwrap();
    s.siem = Some(zt_controller::siem::SiemConfig {
        host: "127.0.0.1".into(),
        port,
        tls: false,
        ca_pem: None,
        flows: false,
    });
    zt_controller::db::save_settings(&ctl.app.db, &s)
        .await
        .unwrap();
    zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let (mut conn, _) = tokio::time::timeout(std::time::Duration::from_secs(20), siem.accept())
        .await
        .expect("controller connects to the SIEM")
        .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !String::from_utf8_lossy(&got).contains("user.create") {
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0, "SIEM connection closed");
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("audit entry forwarded");
    let text = String::from_utf8_lossy(&got);
    let (len, rest) = text.split_once(' ').unwrap();
    let len: usize = len.parse().unwrap();
    assert!(rest[..len].starts_with("<110>1 "), "{text}");
    assert!(text.contains("action=\"user.create\""), "{text}");
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_tokens_for_automation() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    for u in ["owner", "owner2"] {
        zt_controller::create_user(&db, u, "correct horse 123", Some("owner"))
            .await
            .unwrap();
    }
    let (mut owner, _) = sign_in_with_new_totp(&ctl, "owner", "correct horse 123").await;
    let (mut owner2, _) = sign_in_with_new_totp(&ctl, "owner2", "correct horse 123").await;

    // tokens must expire within a year and need a known role
    for (days, role) in [(0, "policy_admin"), (366, "policy_admin"), (30, "root")] {
        let (s, _) = owner
            .post(
                "/api/tokens",
                json!({ "name": "ci", "role": role, "expires_in_days": days }),
            )
            .await;
        assert_eq!(s, 400, "{days} {role}");
    }
    let (s, t) = owner
        .post(
            "/api/tokens",
            json!({ "name": "ci", "role": "policy_admin", "expires_in_days": 30 }),
        )
        .await;
    assert_eq!(s, 200, "{t}");
    let token = t["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("ztk_"));
    let id = t["id"].as_str().unwrap().to_string();
    // only a hash is stored
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM api_tokens")
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    assert!(
        !stored
            .windows(8)
            .any(|w| token.as_bytes().windows(8).any(|x| x == w))
    );

    // the token works within its role, and still needs the CSRF header
    let mut bot = Client::with_token(&ctl, &token);
    assert_eq!(bot.get("/api/rules").await.0, 200);
    assert_eq!(bot.get("/api/openapi.yaml").await.0, 200);
    assert_eq!(
        bot.call("POST", "/api/groups", Some(json!({ "name": "ops" })), false)
            .await
            .0,
        403
    );
    assert_eq!(
        bot.post("/api/groups", json!({ "name": "ops" })).await.0,
        201
    );
    assert_eq!(
        bot.post("/api/users", json!({ "username": "x" })).await.0,
        403,
        "policy_admin cannot manage users"
    );
    // no personal endpoints, no minting more tokens
    assert_eq!(bot.get("/api/me").await.0, 401, "no console session");
    assert_eq!(bot.get("/api/me/devices").await.0, 403);
    assert_eq!(
        bot.post(
            "/api/tokens",
            json!({ "name": "more", "role": "owner", "expires_in_days": 1 })
        )
        .await
        .0,
        403
    );
    // a made-up or mangled token gets nothing
    assert_eq!(
        Client::with_token(&ctl, "ztk_nope")
            .get("/api/rules")
            .await
            .0,
        401
    );
    let mut mangled = token.clone();
    mangled.pop();
    mangled.push(if token.ends_with('A') { 'B' } else { 'A' });
    assert_eq!(
        Client::with_token(&ctl, &mangled).get("/api/rules").await.0,
        401
    );

    // the audit log names the token
    let (_, log) = owner.get("/api/audit?limit=50").await;
    let e = log
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "group.create" && e["target"] == "ops")
        .expect("group.create audited");
    assert_eq!(e["actor"], "user:owner (token ci)", "{e}");
    let (_, list) = owner.get("/api/tokens").await;
    assert_eq!(list[0]["name"], "ci");
    assert!(list[0]["last_used_at"].is_i64());
    assert!(list[0].get("token").is_none() && list[0].get("token_hash").is_none());

    // revoking ends it at once
    let (s, _) = owner
        .call("DELETE", &format!("/api/tokens/{id}"), None, true)
        .await;
    assert_eq!(s, 204);
    assert_eq!(bot.get("/api/rules").await.0, 401);

    // a token stops working when its creator is no longer an owner
    let (_, t2) = owner2
        .post(
            "/api/tokens",
            json!({ "name": "tf", "role": "auditor", "expires_in_days": 1 }),
        )
        .await;
    let mut tf = Client::with_token(&ctl, t2["token"].as_str().unwrap());
    assert_eq!(tf.get("/api/devices").await.0, 200);
    let o2: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'owner2'")
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    let (s, v) = owner
        .call(
            "PATCH",
            &format!("/api/users/{o2}"),
            Some(json!({ "role": "auditor" })),
            true,
        )
        .await;
    assert_eq!(s, 204, "{v}");
    assert_eq!(tf.get("/api/devices").await.0, 403);
    // and an expired token is refused
    sqlx::query("UPDATE api_tokens SET expires_at = 0")
        .execute(&ctl.app.db)
        .await
        .unwrap();
    assert_eq!(tf.get("/api/devices").await.0, 401);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_that_need_recent_mfa() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let (mut owner, _) = sign_in_with_new_totp(&ctl, "owner", "correct horse 123").await;
    assert_eq!(
        owner.post("/api/groups", json!({ "name": "eng" })).await.0,
        201
    );
    let (_, u) = owner
        .post(
            "/api/users",
            json!({ "username": "dev", "groups": ["eng"] }),
        )
        .await;
    let dev_id: uuid::Uuid = u["id"].as_str().unwrap().parse().unwrap();
    let temp = u["temporary_password"].as_str().unwrap().to_string();
    let mut dev = Client::new(&ctl);
    dev.post("/api/login", json!({ "username": "dev", "password": temp }))
        .await;
    dev.post(
        "/api/me/password",
        json!({ "current": temp, "new": "another phrase 77" }),
    )
    .await;
    let (mut dev, secret) = sign_in_with_new_totp(&ctl, "dev", "another phrase 77").await;
    let (_, me) = dev.get("/api/me").await;
    let first_mfa = me["mfa_at"].as_i64().expect("TOTP set-up counts as MFA");
    assert!((zt_controller::util::now() - first_mfa).abs() < 10);

    // a laptop of dev's and a database server with no user
    for (n, (name, user, tags)) in [
        ("laptop", Some(dev_id), vec![]),
        ("db1", None, vec!["db".to_string()]),
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::query(
            "INSERT INTO devices (id, name, user_id, wg_key, disco_key, identity_key, overlay_ip, tags, state, created_at)
             VALUES ($1, $2, $3, $4, $4, $5, $6, $7, 'approved', 0)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(name)
        .bind(user)
        .bind(vec![n as u8 + 1; 32])
        .bind(vec![n as u8 + 10; 32])
        .bind(0x6440_0010_i64 + n as i64)
        .bind(tags)
        .execute(&pool)
        .await
        .unwrap();
    }

    for bad in [
        json!({ "name": "b", "src": ["*"], "dst": ["*"], "ports": ["any"], "mfa_max_age_minutes": 1 }),
        json!({ "name": "b", "src": ["*"], "dst": ["*"], "ports": ["any"], "mfa_max_age_minutes": 50000 }),
        json!({ "name": "b", "src": ["*"], "dst": ["*"], "action": "isolate", "mfa_max_age_minutes": 60 }),
    ] {
        assert_eq!(owner.post("/api/rules", bad.clone()).await.0, 400, "{bad}");
    }
    let (s, r) = owner
        .post("/api/rules", json!({ "name": "db with recent MFA", "src": ["group:eng"], "dst": ["tag:db"], "ports": ["tcp:5432"], "mfa_max_age_minutes": 60 }))
        .await;
    assert_eq!(s, 200, "{r}");
    let rule: uuid::Uuid = r["id"].as_str().unwrap().parse().unwrap();
    // servers never satisfy it: they have no user to do MFA
    let (s, _) = owner
        .post("/api/rules", json!({ "name": "servers", "src": ["tag:db"], "dst": ["tag:db"], "ports": ["any"], "mfa_max_age_minutes": 60 }))
        .await;
    assert_eq!(s, 200);
    let (_, rules) = owner.get("/api/rules").await;
    assert_eq!(rules[0]["mfa_max_age_minutes"], 60, "{rules}");

    let gpool = pool.clone();
    let grants = || {
        let db = gpool.clone();
        async move {
            let snap = zt_controller::db::snapshot(&db).await.unwrap();
            let now = zt_controller::util::now();
            let inputs = zt_controller::policy::build(&snap, 300, &Default::default(), now);
            (
                inputs
                    .rules
                    .into_iter()
                    .filter(|r| r.id == rule || r.name == "servers")
                    .collect::<Vec<_>>(),
                inputs.next_change,
            )
        }
    };
    let (g, next) = grants().await;
    assert_eq!(g.len(), 1, "{g:?}");
    assert_eq!(g[0].id, rule);
    assert_eq!(g[0].for_user, Some(dev_id));
    assert_eq!(g[0].until, Some((first_mfa + 3600) as u64));
    assert_eq!(
        next,
        Some(first_mfa + 3600),
        "maps are rebuilt when it lapses"
    );
    let (_, mine) = dev.get("/api/me/mfa-rules").await;
    assert_eq!(mine["rules"][0]["name"], "db with recent MFA", "{mine}");
    assert_eq!(mine["rules"][0]["open_until"], first_mfa + 3600);

    // two hours later the rule is closed for dev's devices
    sqlx::query("UPDATE users SET mfa_at = mfa_at - 7200 WHERE id = $1")
        .bind(dev_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(grants().await.0.is_empty());
    let (_, mine) = dev.get("/api/me/mfa-rules").await;
    assert_eq!(mine["rules"][0]["open_until"], Value::Null, "{mine}");
    assert_eq!(owner.get("/api/me/mfa-rules").await.1["rules"], json!([]));

    // a fresh code opens it again for another hour
    let (s, me) = dev
        .post("/api/me/totp/verify", json!({ "code": code(&secret, 1) }))
        .await;
    assert_eq!(s, 200, "{me}");
    let (g, _) = grants().await;
    assert_eq!(g.len(), 1);
    let left = g[0].until.unwrap() as i64 - zt_controller::util::now();
    assert!((3590..=3600).contains(&left), "{left}");

    // a just-in-time grant on such a rule ends with the MFA too
    let (s, r) = owner
        .post("/api/rules", json!({ "name": "jit", "src": ["group:eng"], "dst": ["tag:db"], "ports": ["tcp:22"], "requestable": true, "max_request_minutes": 240, "mfa_max_age_minutes": 30 }))
        .await;
    assert_eq!(s, 200);
    let jit = r["id"].as_str().unwrap().to_string();
    let (_, req) = dev
        .post(
            "/api/me/requests",
            json!({ "rule_id": jit, "minutes": 240, "reason": "upgrade" }),
        )
        .await;
    let req = req["id"].as_str().unwrap().to_string();
    assert_eq!(
        owner
            .post(&format!("/api/requests/{req}/approve"), json!({}))
            .await
            .0,
        204
    );
    let snap = zt_controller::db::snapshot(&pool).await.unwrap();
    let now = zt_controller::util::now();
    let inputs = zt_controller::policy::build(&snap, 300, &Default::default(), now);
    let j: Vec<_> = inputs.rules.iter().filter(|r| r.name == "jit").collect();
    assert_eq!(j.len(), 1);
    let left = j[0].until.unwrap() as i64 - now;
    assert!((1790..=1800).contains(&left), "{left}");
    sqlx::query("UPDATE users SET mfa_at = mfa_at - 3600 WHERE id = $1")
        .bind(dev_id)
        .execute(&pool)
        .await
        .unwrap();
    let snap = zt_controller::db::snapshot(&pool).await.unwrap();
    let inputs = zt_controller::policy::build(&snap, 300, &Default::default(), now);
    assert!(inputs.rules.iter().all(|r| r.name != "jit"));
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_the_controller_judges_itself() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let (mut owner, _) = sign_in_with_new_totp(&ctl, "owner", "correct horse 123").await;

    for bad in [
        json!({ "name": "x", "spec": { "kind": "source_network", "networks": [] } }),
        json!({ "name": "x", "spec": { "kind": "source_network", "networks": ["10.1.2.3/8"] } }),
        json!({ "name": "x", "spec": { "kind": "source_network", "networks": ["office"] } }),
        json!({ "name": "x", "spec": { "kind": "source_network" } }),
        json!({ "name": "x", "spec": { "kind": "external", "attribute": "edr healthy" } }),
        json!({ "name": "x", "spec": { "kind": "external", "attribute": "edr", "max_age_minutes": 0 } }),
        json!({ "name": "x", "spec": { "kind": "external", "attribute": "edr", "extra": 1 } }),
    ] {
        assert_eq!(
            owner.post("/api/posture-checks", bad.clone()).await.0,
            400,
            "{bad}"
        );
    }
    for good in [
        json!({ "name": "office", "spec": { "kind": "source_network", "networks": ["198.51.100.0/24", "2001:db8::/32"] } }),
        json!({ "name": "edr", "spec": { "kind": "external", "attribute": "edr_healthy", "max_age_minutes": 60 }, "required": true }),
    ] {
        let (s, e) = owner.post("/api/posture-checks", good.clone()).await;
        assert_eq!(s, 201, "{good}: {e}");
    }

    let mut ids = Vec::new();
    for (n, name) in ["laptop", "kiosk", "kiosk"].into_iter().enumerate() {
        let id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO devices (id, name, wg_key, disco_key, identity_key, overlay_ip, state, created_at, client_version)
             VALUES ($1, $2, $3, $3, $4, $5, 'approved', 0, '0.0.1')",
        )
        .bind(id)
        .bind(name)
        .bind(vec![n as u8 + 1; 32])
        .bind(vec![n as u8 + 10; 32])
        .bind(0x6440_0010_i64 + n as i64)
        .execute(&pool)
        .await
        .unwrap();
        ids.push(id);
    }
    let laptop = ids[0];
    // An explicit target survives edits, cannot be moved, and cannot gate a broad rule.
    let mut scoped = json!({"name":"single","device_id":uuid::Uuid::new_v4(),"spec":{"kind":"client_version","min":"0.0.1"}});
    let path = "/api/posture-checks/single";
    assert_eq!(
        owner.post("/api/posture-checks", scoped.clone()).await.0,
        404
    );
    scoped["device_id"] = json!(laptop);
    scoped["platforms"] = json!(["windows"]);
    assert_eq!(
        owner.post("/api/posture-checks", scoped.clone()).await.0,
        400
    );
    scoped["platforms"] = json!([]);
    assert_eq!(
        owner.post("/api/posture-checks", scoped.clone()).await.0,
        201
    );
    scoped["device_id"] = json!(ids[1]);
    assert_eq!(
        owner.call("PUT", path, Some(scoped.clone()), true).await.0,
        400
    );
    scoped.as_object_mut().unwrap().remove("device_id");
    assert_eq!(owner.call("PUT", path, Some(scoped), true).await.0, 204);
    let checks = owner.get("/api/posture-checks").await.1;
    assert_eq!(
        checks
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "single")
            .unwrap()["device_id"],
        json!(laptop)
    );
    let broad = json!({"name":"too-wide","src":["*"],"dst":["*"],"ports":["tcp:443"],"require_posture":["single"]});
    assert_eq!(owner.post("/api/rules", broad).await.0, 400);
    assert_eq!(owner.call("DELETE", path, None, true).await.0, 204);
    let (code, snapshot) = owner.get("/api/security").await;
    assert_eq!(code, 200);
    assert!(
        snapshot["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == json!(laptop))
    );
    let (code, rows) = owner
        .get("/api/audit?category=posture&search=single&since=0")
        .await;
    assert_eq!(code, 200);
    let selected = rows.as_array().unwrap();
    assert!(!selected.is_empty());
    assert!(
        selected
            .iter()
            .all(|e| e["target"] == "single"
                && e["action"].as_str().unwrap().starts_with("posture."))
    );
    // Simulation is read-only even for an owner. Unsupported agents cannot be rechecked.
    let before_rules = owner.get("/api/rules").await.1;
    let before_checks = owner.get("/api/posture-checks").await.1;
    let preview = json!({"kind":"rule","rule":{"name":"preview only","src":["*"],"dst":["*"],"ports":["icmp"]}});
    let (code, result) = owner.post("/api/security/simulate", preview).await;
    assert_eq!(code, 200, "{result}");
    assert!(result["changes"].is_array());
    assert_eq!(
        owner
            .post(
                "/api/security/simulate",
                json!({"kind":"require","name":"office"})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        owner
            .post(
                "/api/security/simulate",
                json!({"kind":"toggle","id":uuid::Uuid::new_v4()})
            )
            .await
            .0,
        404
    );
    let question = json!({"question":"Show route history"});
    let status = Client::new(&ctl)
        .post("/api/security/ask", question.clone())
        .await
        .0;
    assert!(matches!(status, 401 | 403));
    let (status, answer) = owner.post("/api/security/ask", question).await;
    assert_eq!(status, 200);
    assert_eq!(answer["intent"], "E");
    #[cfg(not(target_os = "linux"))]
    assert_eq!(answer["local"], false);
    assert_eq!(
        owner
            .post("/api/security/ask", json!({"question":""}))
            .await
            .0,
        400
    );
    assert_eq!(
        owner
            .post(&format!("/api/security/recheck/{laptop}"), json!({}))
            .await
            .0,
        400
    );
    assert_eq!(owner.get("/api/rules").await.1, before_rules);
    assert_eq!(owner.get("/api/posture-checks").await.1, before_checks);
    let judge = || {
        let app = ctl.app.clone();
        async move {
            let snap = app.live_snapshot().await.unwrap();
            let dev = snap.devices[&laptop].clone();
            // never sent to devices, whatever their version
            assert!(zt_controller::policy::checks_for(&snap, &dev).is_empty());
            let inputs = zt_controller::policy::build(
                &snap,
                300,
                &Default::default(),
                zt_controller::util::now(),
            );
            let d = inputs.devices.into_iter().find(|d| d.id == laptop).unwrap();
            (d.posture_ok, inputs.quarantine.get(&laptop).cloned())
        }
    };
    let (ok, q) = judge().await;
    assert!(ok.is_empty(), "{ok:?}");
    assert_eq!(q.as_deref(), Some("fails required posture: edr"));

    // Stored history alone cannot authorize a disconnected device.
    sqlx::query("UPDATE devices SET last_addr = '198.51.100.7' WHERE id = $1")
        .bind(laptop)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!judge().await.0.contains("office"));
    let register = |remote: &'static str| {
        let app = ctl.app.clone();
        async move {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let g = app
                .hub
                .register_socket(
                    laptop,
                    tx,
                    vec!["198.51.100.7:6554".parse().unwrap()],
                    Some(remote.parse().unwrap()),
                )
                .await;
            (g, rx)
        }
    };
    let (office, _first) = register("::ffff:198.51.100.7").await;
    assert!(judge().await.0.contains("office"));

    // A reconnect through the local tunnel loses the old evidence. Late
    // cleanup of the old socket cannot undo the replacement.
    let (proxy, _second) = register("127.0.0.1").await;
    ctl.app.hub.unregister(laptop, office).await;
    assert!(!judge().await.0.contains("office"));
    let (_, devices) = owner.get("/api/devices").await;
    let lap = devices
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "laptop")
        .unwrap();
    assert_eq!(lap["control_source"], json!({"kind":"local_proxy"}));
    let results = lap["server_posture"].as_array().unwrap();
    assert!(results.iter().any(|r| r["name"] == "office"
        && r["ok"] == false
        && r["detail"].as_str().unwrap().contains("unknown")));
    ctl.app.hub.unregister(laptop, proxy).await;
    assert!(!judge().await.0.contains("office"));
    let (_, _third) = register("203.0.113.7").await;
    assert!(!judge().await.0.contains("office"));

    // an EDR reports through the API
    let (s, r) = owner
        .post(
            "/api/device-signals",
            json!({ "source": "edr-server", "devices": [
                { "device": "LAPTOP", "attributes": { "edr_healthy": true } },
                { "device": "kiosk", "attributes": { "edr_healthy": true } },
                { "device": "ghost", "attributes": { "edr_healthy": true } },
                { "device": ids[1].to_string(), "attributes": { "edr_healthy": false } },
            ] }),
        )
        .await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["updated"], 2, "{r}");
    assert_eq!(r["unknown"], json!(["ghost"]));
    assert_eq!(r["ambiguous"], json!(["kiosk"]));
    let (ok, q) = judge().await;
    assert!(ok.contains("edr") && q.is_none(), "{ok:?} {q:?}");
    let (_, devs) = owner.get("/api/devices").await;
    let lap = devs
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "laptop")
        .unwrap();
    assert_eq!(lap["signals"][0]["source"], "edr-server", "{lap}");
    let sp = lap["server_posture"].as_array().unwrap();
    assert!(
        sp.iter().any(|r| r["name"] == "office"
            && r["ok"] == false
            && r["detail"].as_str().unwrap().contains("203.0.113.7")),
        "{sp:?}"
    );

    // repeating a report changes nothing in the audit trail
    for _ in 0..2 {
        owner
            .post(
                "/api/device-signals",
                json!({ "source": "edr-server", "devices": [{ "device": laptop.to_string(), "attributes": { "edr_healthy": true } }] }),
            )
            .await;
    }
    let (_, log) = owner.get("/api/audit?limit=200").await;
    let n = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "device.signals")
        .count();
    assert_eq!(n, 1, "{log}");

    // stale and negative reports fail the check
    sqlx::query("UPDATE device_signals SET at = at - 7200")
        .execute(&pool)
        .await
        .unwrap();
    assert!(!judge().await.0.contains("edr"));
    owner
        .post(
            "/api/device-signals",
            json!({ "source": "edr-server", "devices": [{ "device": "laptop", "attributes": { "edr_healthy": false } }] }),
        )
        .await;
    let (ok, q) = judge().await;
    assert!(!ok.contains("edr"));
    assert!(q.is_some());

    for bad in [
        json!({ "source": "", "devices": [] }),
        json!({ "source": "x", "devices": [{ "device": "laptop", "attributes": {} }] }),
        json!({ "source": "x", "devices": [{ "device": "laptop", "attributes": { "a b": true } }] }),
    ] {
        assert_eq!(
            owner.post("/api/device-signals", bad.clone()).await.0,
            400,
            "{bad}"
        );
    }
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_person_approval_for_policy_changes() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let (mut owner, _) = sign_in_with_new_totp(&ctl, "owner", "correct horse 123").await;
    let (_, mut st) = owner.get("/api/settings").await;
    st["two_person_approval"] = json!(true);
    let (s, e) = owner
        .call("PUT", "/api/settings", Some(st.clone()), true)
        .await;
    assert_eq!(s, 400, "one administrator cannot approve alone: {e}");

    let (_, u) = owner
        .post(
            "/api/users",
            json!({ "username": "alice", "role": "policy_admin" }),
        )
        .await;
    let temp = u["temporary_password"].as_str().unwrap().to_string();
    let mut alice = Client::new(&ctl);
    alice
        .post(
            "/api/login",
            json!({ "username": "alice", "password": temp }),
        )
        .await;
    alice
        .post(
            "/api/me/password",
            json!({ "current": temp, "new": "another phrase 77" }),
        )
        .await;
    let (mut alice, _) = sign_in_with_new_totp(&ctl, "alice", "another phrase 77").await;
    assert_eq!(
        owner
            .call("PUT", "/api/settings", Some(st.clone()), true)
            .await
            .0,
        204
    );

    // a new rule waits for the second administrator
    let rule = json!({ "name": "web", "src": ["*"], "dst": ["tag:web"], "ports": ["tcp:443"] });
    let (s, p) = owner.post("/api/rules", rule.clone()).await;
    assert_eq!(s, 202, "{p}");
    let change = p["pending"].as_str().unwrap().to_string();
    assert_eq!(owner.get("/api/rules").await.1, json!([]));
    assert_eq!(
        owner
            .post(&format!("/api/changes/{change}/approve"), json!({}))
            .await
            .0,
        403,
        "nobody approves their own change"
    );
    let (_, list) = alice.get("/api/changes").await;
    assert_eq!(list[0]["state"], "pending");
    assert_eq!(list[0]["requested_by"], "owner");
    assert_eq!(list[0]["change"]["op"], "rule_create");
    let (s, r) = alice
        .post(
            &format!("/api/changes/{change}/approve"),
            json!({ "note": "ok" }),
        )
        .await;
    assert_eq!(s, 200, "{r}");
    let (_, rules) = owner.get("/api/rules").await;
    assert_eq!(rules[0]["name"], "web");
    let rule_id = rules[0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        alice
            .post(&format!("/api/changes/{change}/approve"), json!({}))
            .await
            .0,
        409,
        "once only"
    );

    // a change to something that changed since fails
    let mut edited = rule.clone();
    edited["ports"] = json!(["tcp:443", "tcp:80"]);
    let (s, p) = owner
        .call("PUT", &format!("/api/rules/{rule_id}"), Some(edited), true)
        .await;
    assert_eq!(s, 202);
    let update = p["pending"].as_str().unwrap().to_string();
    let (s, p) = owner
        .call("DELETE", &format!("/api/rules/{rule_id}"), None, true)
        .await;
    assert_eq!(s, 202);
    let delete = p["pending"].as_str().unwrap().to_string();
    assert_eq!(
        alice
            .post(&format!("/api/changes/{delete}/approve"), json!({}))
            .await
            .0,
        200
    );
    assert_eq!(owner.get("/api/rules").await.1, json!([]));
    let (s, e) = alice
        .post(&format!("/api/changes/{update}/approve"), json!({}))
        .await;
    assert_eq!(s, 409, "{e}");
    let (_, list) = alice.get("/api/changes").await;
    let u = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == update.as_str())
        .unwrap();
    assert_eq!(u["state"], "failed", "{u}");
    assert!(u["before"]["ports"].is_array(), "{u}");

    // rejecting, withdrawing, expiry
    let check = json!({ "name": "fw", "spec": { "kind": "firewall" } });
    let (s, p) = alice.post("/api/posture-checks", check.clone()).await;
    assert_eq!(s, 202);
    let c1 = p["pending"].as_str().unwrap().to_string();
    assert_eq!(
        owner
            .post(
                &format!("/api/changes/{c1}/reject"),
                json!({ "note": "not now" })
            )
            .await
            .0,
        204
    );
    let (_, p) = alice.post("/api/posture-checks", check.clone()).await;
    let c2 = p["pending"].as_str().unwrap().to_string();
    assert_eq!(
        owner
            .post(&format!("/api/changes/{c2}/cancel"), json!({}))
            .await
            .0,
        403
    );
    assert_eq!(
        alice
            .post(&format!("/api/changes/{c2}/cancel"), json!({}))
            .await
            .0,
        204
    );
    let (_, p) = alice.post("/api/posture-checks", check.clone()).await;
    let c3 = p["pending"].as_str().unwrap().to_string();
    sqlx::query(
        "UPDATE change_requests SET created_at = created_at - 8 * 86400 WHERE id = $1::uuid",
    )
    .bind(&c3)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        owner
            .post(&format!("/api/changes/{c3}/approve"), json!({}))
            .await
            .0,
        409
    );
    assert_eq!(owner.get("/api/posture-checks").await.1, json!([]));

    // turning it off is itself a change
    st["two_person_approval"] = json!(false);
    let (s, p) = owner
        .call("PUT", "/api/settings", Some(st.clone()), true)
        .await;
    assert_eq!(s, 202, "{p}");
    assert_eq!(
        owner.get("/api/settings").await.1["two_person_approval"],
        true
    );
    let off = p["pending"].as_str().unwrap().to_string();
    assert_eq!(
        alice
            .post(&format!("/api/changes/{off}/approve"), json!({}))
            .await
            .0,
        200
    );
    assert_eq!(
        owner.get("/api/settings").await.1["two_person_approval"],
        false
    );
    assert_eq!(owner.post("/api/rules", rule).await.0, 200);

    let (_, log) = owner.get("/api/audit?limit=200").await;
    let entries = log.as_array().unwrap();
    for a in [
        "change.request",
        "change.approve",
        "change.reject",
        "change.cancel",
        "change.failed",
    ] {
        assert!(entries.iter().any(|e| e["action"] == a), "{a} missing");
    }
    assert!(
        entries.iter().any(|e| e["action"] == "rule.create"
            && e["actor"].as_str().unwrap().contains("approved by alice")),
        "{log}"
    );
    assert_eq!(
        owner.get("/api/audit/verify").await.1["broken_at"],
        Value::Null
    );
    ctl.abort();
}

/// A raw TLS connection to the admin listener.
async fn raw_tls(
    ctl: &zt_controller::Running,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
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
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap()
}

/// A handler that takes no body must not answer before the body is in: if it
/// did, the connection would close with the body unread and the kernel would
/// reset it, and a client could lose the answer (lab, Windows: headers and
/// body in separate TLS records, POST /api/me/totp/begin with "{}").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_body_is_read_before_the_answer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db).await;
    let mut tls = raw_tls(&ctl).await;
    // logout takes no body; without a session it answers 401
    tls.write_all(
        b"POST /api/logout HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
          x-zentrust: 1\r\ncontent-length: 2\r\nconnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let early =
        tokio::time::timeout(std::time::Duration::from_millis(500), tls.read(&mut buf)).await;
    assert!(
        early.is_err(),
        "answered before the body arrived: {early:?}"
    );
    tls.write_all(b"{}").await.unwrap();
    tls.flush().await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tls.read_to_end(&mut answer),
    )
    .await
    .expect("an answer")
    .expect("read");
    let text = String::from_utf8_lossy(&answer);
    assert!(text.starts_with("HTTP/1.1 401"), "{text}");

    // a body over the limit is refused, not handed on. The client writes and
    // reads at the same time: the answer can come before the last byte goes.
    let tls = raw_tls(&ctl).await;
    let (mut rx, mut tx) = tokio::io::split(tls);
    let big = zt_controller::server::MAX_BODY + 1;
    let writer = tokio::spawn(async move {
        let head = format!(
            "POST /api/logout HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
             x-zentrust: 1\r\ncontent-length: {big}\r\nconnection: close\r\n\r\n"
        );
        let _ = tx.write_all(head.as_bytes()).await;
        let _ = tx.write_all(&vec![b' '; big]).await;
        let _ = tx.flush().await;
        tx
    });
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        rx.read_to_end(&mut answer),
    )
    .await;
    let _ = writer.await;
    let text = String::from_utf8_lossy(&answer);
    assert!(text.starts_with("HTTP/1.1 413"), "{text}");

    // a body that never comes: 408 once BODY_TIMEOUT has passed, before any
    // handler runs
    let mut tls = raw_tls(&ctl).await;
    tls.write_all(
        b"POST /api/logout HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
          x-zentrust: 1\r\ncontent-length: 2\r\nconnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    let t0 = std::time::Instant::now();
    let mut answer = Vec::new();
    let wait = zt_controller::server::BODY_TIMEOUT + std::time::Duration::from_secs(10);
    let _ = tokio::time::timeout(wait, tls.read_to_end(&mut answer)).await;
    let text = String::from_utf8_lossy(&answer);
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    assert!(
        t0.elapsed() >= zt_controller::server::BODY_TIMEOUT - std::time::Duration::from_secs(1)
    );
    ctl.abort();
}

/// Console MFA as a setting (on by default): off lets a user without an
/// authenticator sign in with the password alone, a user with one still
/// needs its code, turning it on again stops password-only sessions at
/// once, and the minimum password length can go down to 8.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_mfa_can_be_switched_off_and_on() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let (_, _owner_secret) = sign_in_with_new_totp(&ctl, "owner", "correct horse 123").await;

    // an upgrade keeps it on: stored settings from before have neither key
    sqlx::query("INSERT INTO settings (key, value) VALUES ('general', '{\"dns_domain\": \"zt.internal\"}') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
        .execute(&ctl.app.db)
        .await
        .unwrap();
    let st = zt_controller::db::settings(&ctl.app.db).await.unwrap();
    assert!(st.require_mfa_for_console);
    assert_eq!(st.min_password_length, 12);

    // 8 characters only once the minimum is lowered, never below 8
    let short = "Shrt@123";
    let e = zt_controller::create_user(&db, "lab", short, Some("owner"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("at least 12"), "{e}");
    assert!(
        zt_controller::cli_set_min_password_length(&db, 7)
            .await
            .is_err()
    );
    assert_eq!(
        zt_controller::cli_set_min_password_length(&db, 8)
            .await
            .unwrap(),
        12
    );
    let lab = zt_controller::create_user(&db, "lab", short, Some("owner"))
        .await
        .unwrap();

    // MFA required (the default): the password alone is a partial session
    let mut c = Client::new(&ctl);
    let (s, me) = c
        .post(
            "/api/login",
            json!({ "username": "lab", "password": short }),
        )
        .await;
    assert_eq!(s, 200, "{me}");
    assert_eq!(me["mfa_required"], true);
    assert_eq!(me["min_password_length"], 8);
    assert_eq!(c.get("/api/devices").await.0, 403);

    // off: the same user is fully signed in with the password alone
    assert!(
        zt_controller::cli_set_console_mfa(&db, false)
            .await
            .unwrap()
    );
    let mut lab_c = Client::new(&ctl);
    let (s, me) = lab_c
        .post(
            "/api/login",
            json!({ "username": "lab", "password": short }),
        )
        .await;
    assert_eq!(s, 200, "{me}");
    assert_eq!(me["mfa_ok"], false, "no second factor was used");
    assert_eq!(me["mfa_required"], false);
    assert_eq!(lab_c.get("/api/devices").await.0, 200);
    // the earlier partial session is now enough too
    assert_eq!(c.get("/api/devices").await.0, 200);
    // and no MFA was recorded for rules that need recent MFA
    let mfa_at: Option<i64> = sqlx::query_scalar("SELECT mfa_at FROM users WHERE id = $1")
        .bind(lab)
        .fetch_one(&ctl.app.db)
        .await
        .unwrap();
    assert_eq!(mfa_at, None);

    // a user who has an authenticator still needs its code
    let (s, _) = Client::new(&ctl)
        .post(
            "/api/login",
            json!({ "username": "owner", "password": "correct horse 123" }),
        )
        .await;
    assert_eq!(s, 401);
    assert_eq!(
        half_signed_in(&ctl, "owner")
            .await
            .get("/api/devices")
            .await
            .0,
        403
    );

    // only in a console session: an owner's API token cannot change it
    let token = testing::api_token(&ctl.app, owner, "owner").await;
    let mut bot = Client::with_token(&ctl, token.trim_start_matches("Bearer "));
    let (s, mut settings) = bot.get("/api/settings").await;
    assert_eq!(s, 200);
    settings["require_mfa_for_console"] = json!(true);
    assert_eq!(
        bot.call("PUT", "/api/settings", Some(settings.clone()), true)
            .await
            .0,
        403
    );
    // a minimum below 8 is refused
    let mut low = settings.clone();
    low["require_mfa_for_console"] = json!(false);
    low["min_password_length"] = json!(7);
    assert_eq!(
        lab_c.call("PUT", "/api/settings", Some(low), true).await.0,
        400
    );

    // on again, from the console: open password-only sessions stop at once
    // and can set up an authenticator
    let (s, body) = lab_c
        .call("PUT", "/api/settings", Some(settings), true)
        .await;
    assert!(s == 200 || s == 204, "{s} {body}");
    assert_eq!(lab_c.get("/api/devices").await.0, 403);
    let (s, me) = lab_c.get("/api/me").await;
    assert_eq!((s, me["mfa_required"].clone()), (200, json!(true)));
    assert_eq!(lab_c.post("/api/me/totp/begin", json!({})).await.0, 200);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'settings.%' ORDER BY seq",
    )
    .fetch_all(&ctl.app.db)
    .await
    .unwrap();
    assert!(
        actions
            .iter()
            .filter(|a| *a == "settings.console_mfa")
            .count()
            >= 2,
        "{actions:?}"
    );

    // recovery from the command line: new password, authenticator removed,
    // sessions ended
    let mut owner_c = half_signed_in(&ctl, "owner").await;
    zt_controller::cli_set_password(&db, "owner", "Recov@12", true)
        .await
        .unwrap();
    assert_eq!(owner_c.get("/api/me").await.0, 401, "sessions end");
    let mut o = Client::new(&ctl);
    let (s, me) = o
        .post(
            "/api/login",
            json!({ "username": "owner", "password": "Recov@12" }),
        )
        .await;
    assert_eq!(s, 200, "{me}");
    assert_eq!(me["totp_enabled"], false);
    assert!(
        zt_controller::cli_set_password(&db, "nobody", "Whatever@1", false)
            .await
            .is_err()
    );
    assert!(
        zt_controller::cli_set_password(&db, "owner", "short", false)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_access_is_for_owners_in_a_console_session() {
    const PATH: &str = "/api/v1/appliance/local-access";
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let password = "correct horse 123";
    for (name, role) in [
        ("owner", "owner"),
        ("net", "network_admin"),
        ("rules", "policy_admin"),
        ("help", "helpdesk"),
        ("aud", "auditor"),
    ] {
        zt_controller::create_user(&db, name, password, Some(role))
            .await
            .unwrap();
    }
    let rule = json!({ "source": "192.168.50.0/24", "port": "", "https": true, "ssh": false, "ping": true, "enabled": true });
    let stage = json!({ "action": "stage", "revision": "a".repeat(64), "rules": [rule] });
    let revert = json!({ "action": "revert", "revision": "a".repeat(64) });

    let mut nobody = Client::new(&ctl);
    assert_eq!(nobody.get(PATH).await.0, 401);
    assert_eq!(nobody.post(PATH, stage.clone()).await.0, 401);
    for user in ["net", "rules", "help", "aud"] {
        let (mut c, _) = sign_in_with_new_totp(&ctl, user, password).await;
        assert_eq!(c.get(PATH).await.0, 403, "{user}");
        assert_eq!(c.post(PATH, stage.clone()).await.0, 403, "{user}");
        assert_eq!(c.post(PATH, revert.clone()).await.0, 403, "{user}");
    }
    let (mut owner, _) = sign_in_with_new_totp(&ctl, "owner", password).await;
    let (_, t) = owner
        .post(
            "/api/tokens",
            json!({ "name": "bot", "role": "owner", "expires_in_days": 1 }),
        )
        .await;
    let mut bot = Client::with_token(&ctl, t["token"].as_str().unwrap());
    assert_eq!(bot.get(PATH).await.0, 403, "a token is not a session");
    assert_eq!(bot.post(PATH, stage.clone()).await.0, 403);
    assert_eq!(
        owner.call("POST", PATH, Some(stage.clone()), false).await.0,
        403,
        "needs the CSRF header"
    );

    // malformed requests stop here and never reach the appliance service
    let with = |key: &str, value: Value| {
        let mut r = rule.clone();
        r[key] = value;
        json!({ "action": "stage", "revision": "a".repeat(64), "rules": [r] })
    };
    for bad in [
        json!({ "action": "stage", "revision": "a".repeat(64) }),
        json!({ "action": "stage", "revision": "short", "rules": [rule] }),
        json!({ "action": "stage", "revision": "a".repeat(64), "rules": vec![rule.clone(); 49] }),
        json!({ "action": "confirm", "revision": "a".repeat(64), "rules": [rule] }),
        json!({ "action": "flush", "revision": "a".repeat(64) }),
        json!({ "action": "revert", "revision": "a".repeat(64), "command": "x" }),
        with("source", json!("1".repeat(33))),
        with("port", json!("a-name-that-is-too-long")),
        with("https", json!("yes")),
        with("note", json!("x")),
    ] {
        let (status, answer) = owner.post(PATH, bad.clone()).await;
        assert!(matches!(status, 400 | 422), "{status} {bad} {answer}");
    }

    // there is no appliance here: refused, and both the request and its outcome are audited
    assert_eq!(owner.get(PATH).await.0, 409);
    let (status, answer) = owner.post(PATH, stage).await;
    assert_eq!(status, 409, "{answer}");
    let (_, log) = owner.get("/api/audit?limit=50").await;
    let mine: Vec<_> = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["action"]
                .as_str()
                .unwrap()
                .starts_with("appliance.access")
        })
        .collect();
    assert_eq!(mine.len(), 2, "{mine:?}");
    let request = mine
        .iter()
        .find(|e| e["action"] == "appliance.access.request")
        .unwrap();
    assert_eq!(request["actor"], "user:owner");
    assert_eq!(
        request["detail"]["request"]["rules"][0]["source"],
        "192.168.50.0/24"
    );
    assert_eq!(request["detail"]["request"]["from"], "127.0.0.1");
    let refused = mine
        .iter()
        .find(|e| e["action"] == "appliance.access.refused")
        .unwrap();
    assert_eq!(refused["detail"]["reason"], answer["error"]);
}

/// A handler can end the connection its request came in on. What the
/// connection carries is finished first, over HTTP/2 as over HTTP/1.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_can_be_retired() {
    use axum::{Extension, Router, routing::get};
    use zt_controller::server::{Connection, serve};
    let (cert, key) = zt_tls::controller_identity(vec!["localhost".into()]).unwrap();
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let chain = vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()];
    let pin = zt_tls::pin_of(&chain[0]).unwrap();
    let tls = zt_tls::admin_server_config(
        chain,
        PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
    )
    .unwrap();
    let router = Router::new()
        .route(
            "/age",
            get(async |Extension(c): Extension<Connection>| c.age().as_millis().to_string()),
        )
        .route(
            "/retire",
            get(async |Extension(c): Extension<Connection>| {
                c.retire();
                "bye"
            }),
        )
        .route(
            "/slow",
            get(async || {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                "done"
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, Arc::new(tls), router));

    let connect = async |protocol: &str| {
        let mut cfg = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(zt_tls::PinnedServer::new(pin.clone()))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![protocol.as_bytes().to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        TokioIo::new(tls)
    };
    let request = |path: &str| {
        hyper::Request::builder()
            .uri(format!("https://localhost{path}"))
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let text = async |res: hyper::Response<hyper::body::Incoming>| {
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    };
    let soon = std::time::Duration::from_secs(5);

    // what browsers use: one connection for everything
    let (mut tx, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        connect("h2").await,
    )
    .await
    .unwrap();
    let conn = tokio::spawn(conn);
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let age: u64 = text(tx.send_request(request("/age")).await.unwrap())
        .await
        .parse()
        .unwrap();
    assert!((60..5000).contains(&age), "{age}");
    let mut other = tx.clone();
    let slow = tokio::spawn(other.send_request(request("/slow")));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        text(tx.send_request(request("/retire")).await.unwrap()).await,
        "bye"
    );
    assert_eq!(text(slow.await.unwrap().unwrap()).await, "done");
    tokio::time::timeout(soon, conn)
        .await
        .expect("the connection ends")
        .unwrap()
        .unwrap();
    assert!(tx.send_request(request("/age")).await.is_err());

    let (mut tx, conn) = hyper::client::conn::http1::handshake(connect("http/1.1").await)
        .await
        .unwrap();
    let conn = tokio::spawn(conn);
    assert_eq!(
        text(tx.send_request(request("/retire")).await.unwrap()).await,
        "bye"
    );
    tokio::time::timeout(soon, conn)
        .await
        .expect("the connection ends")
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_verification_is_bound_and_consumed() {
    use uuid::Uuid;
    use zt_controller::{db, util::now, verification};
    let Some(url) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(url.clone()).await;
    let pool = &ctl.app.db;
    let pw = Uuid::new_v4().to_string();
    for (user, role) in [("lead", Some("owner")), ("member", None)] {
        zt_controller::create_user(&url, user, &pw, role)
            .await
            .unwrap();
    }
    let (mut owner, _) = sign_in_with_new_totp(&ctl, "lead", &pw).await;
    let (mut member, secret) = sign_in_with_new_totp(&ctl, "member", &pw).await;
    let uid = db::user_by_name(pool, "member").await.unwrap().unwrap().id;
    let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    for (i, id) in ids.iter().enumerate() {
        sqlx::query("INSERT INTO devices(id,name,user_id,wg_key,disco_key,identity_key,overlay_ip,state,created_at,setup_key_id) VALUES($1,$2,$3,$4,$4,$5,$6,'approved',0,$7)")
 .bind(id).bind(format!("station{i}")).bind((i<2).then_some(uid)).bind(vec![i as u8+1;32]).bind(vec![i as u8+10;32]).bind(0x64400010_i64+i as i64).bind((i==2).then(Uuid::new_v4)).execute(pool).await.unwrap();
    }
    assert_eq!(member.get("/api/device-mfa").await.0, 403);
    assert_eq!(
        owner
            .call(
                "PUT",
                "/api/device-mfa",
                Some(json!({"mode":"adaptive","minutes":0})),
                true
            )
            .await
            .0,
        400
    );
    assert_eq!(
        owner
            .call(
                "PUT",
                "/api/device-mfa",
                Some(json!({"mode":"adaptive","minutes":60})),
                true
            )
            .await
            .0,
        200
    );
    assert_eq!(owner.get("/api/device-mfa").await.0, 200);
    let snap = db::snapshot(pool).await.unwrap();
    assert_eq!(snap.devices[&ids[0]].state, db::ENDED);
    assert_eq!(snap.devices[&ids[2]].state, "approved");
    let prompts = verification::challenges(
        &ctl.app,
        &snap,
        &ids.into_iter().collect(),
        "https://example.com",
    )
    .await
    .unwrap();
    assert_eq!(prompts.len(), 2);
    let path = "/api/me/device-verification";
    let c = json!({"code":prompts[&ids[0]].code});
    let b = json!({"code":prompts[&ids[1]].code});
    assert_eq!(owner.post(path, c.clone()).await.0, 403);
    assert_eq!(member.post(path, c.clone()).await.0, 200);
    assert_eq!(member.post(path, c).await.0, 403);
    assert_eq!(member.post(path, b).await.0, 403);
    let snap = db::snapshot(pool).await.unwrap();
    assert_eq!(snap.devices[&ids[0]].state, "approved");
    assert_eq!(snap.devices[&ids[1]].state, db::ENDED);
    sqlx::query("UPDATE device_verifications SET expires_at=$1")
        .bind(now() - 1)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        db::snapshot(pool).await.unwrap().devices[&ids[0]].state,
        db::ENDED
    );
    let revoke = format!("/api/device-mfa/{}/revoke", ids[0]);
    assert_eq!(member.post(&revoke, json!({})).await.0, 403);
    assert_eq!(owner.post(&revoke, json!({})).await.0, 200);
    assert_eq!(
        db::snapshot(pool).await.unwrap().verification.decisions[&ids[0]].state,
        "revoked"
    );
    let codes = "/api/me/recovery-codes";
    assert_eq!(member.post(codes, json!({})).await.0, 403);
    assert_eq!(
        member
            .post("/api/me/totp/verify", json!({"code":code(&secret,1)}))
            .await
            .0,
        200
    );
    let (st, r) = member.post(codes, json!({})).await;
    assert_eq!(st, 200);
    let login = json!({"username":"member","password":pw,"totp":r["codes"][0]});
    assert_eq!(member.post("/api/login", login.clone()).await.0, 200);
    assert_eq!(member.post(codes, json!({})).await.0, 403);
    assert_eq!(member.post("/api/login", login).await.0, 401);
}

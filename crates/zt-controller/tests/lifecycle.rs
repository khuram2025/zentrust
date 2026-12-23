//! Access that ends, temporary devices, notices over a webhook and email,
//! the flow log at the SIEM and the overview's history. Needs
//! `ZT_TEST_DATABASE_URL`.

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;
use zt_controller::lifecycle::{self, Offline, REMOVE_AFTER};
use zt_controller::{notices, overview_history, testing};
use zt_tls::rustls;
use zt_tls::rustls::pki_types::pem::PemObject;
use zt_wire::control::ControllerMsg;

const DAY: i64 = 86_400;

async fn device(app: &zt_controller::App, n: u8, name: &str, user: Option<Uuid>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, name, user_id, wg_key, disco_key, identity_key, overlay_ip, state, created_at)
         VALUES ($1, $2, $3, $4, $4, $5, $6, 'approved', 0)",
    )
    .bind(id)
    .bind(name)
    .bind(user)
    .bind(vec![n; 32])
    .bind(vec![n + 100; 32])
    .bind(0x6440_0010_i64 + i64::from(n))
    .execute(&app.db)
    .await
    .unwrap();
    id
}

async fn access(app: &zt_controller::App, id: Uuid) -> (Option<i64>, bool) {
    sqlx::query_as("SELECT access_until, access_unlimited FROM devices WHERE id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await
        .unwrap()
}

async fn connect(
    app: &zt_controller::App,
    id: Uuid,
) -> (u64, tokio::sync::mpsc::Receiver<ControllerMsg>) {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    (app.hub.register(id, tx, vec![]).await, rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_ends_for_people_and_not_for_servers() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let mut cookies = Vec::new();
    let mut users = Vec::new();
    for (name, role) in [
        ("owner", Some("owner")),
        ("dana", None),
        ("auditor", Some("auditor")),
    ] {
        let id = zt_controller::create_user(&db, name, "correct horse 123", role)
            .await
            .unwrap();
        cookies.push(testing::session_cookie(app, id).await);
        users.push(id);
    }
    let [owner, dana, auditor] = &cookies[..] else {
        unreachable!()
    };
    let call = |cookie: &str, m: &str, p: String, b: Option<Value>| {
        let (cookie, m, ctl) = (cookie.to_string(), m.to_string(), &ctl);
        async move { testing::admin_call(ctl, &m, &p, Some(&cookie), b).await }
    };
    // enrolled before access could end: they keep it
    let laptop = device(app, 1, "laptop", Some(users[1])).await;
    let server = device(app, 2, "server", None).await;
    let gateway = device(app, 3, "gateway", Some(users[1])).await;
    let exempt = device(app, 4, "exempt", Some(users[1])).await;
    sqlx::query("UPDATE devices SET approved_routes = '{10.1.0.0/16}' WHERE id = $1")
        .bind(gateway)
        .execute(&app.db)
        .await
        .unwrap();
    let path = |id: Uuid| format!("/api/devices/{id}/access");
    let (s, r) = call(owner, "PUT", path(exempt), Some(json!({"unlimited": true}))).await;
    assert_eq!((s, &r["access_until"]), (200, &Value::Null), "{r}");
    // nothing to renew while there is no end
    let renew = format!("/api/me/devices/{laptop}/renew");
    assert_eq!(call(dana, "POST", renew.clone(), None).await.0, 409);

    // an owner gives everybody's devices an end; an auditor may not
    let all = "/api/devices/access".to_string();
    assert_eq!(call(auditor, "POST", all.clone(), None).await.0, 403);
    let t = zt_controller::util::now();
    let (s, r) = call(owner, "POST", all.clone(), None).await;
    assert_eq!((s, &r["devices"]), (200, &json!(1)), "{r}");
    let (end, _) = access(app, laptop).await;
    assert!((end.unwrap() - t - 180 * DAY).abs() < 60);
    for id in [server, gateway, exempt] {
        assert_eq!(access(app, id).await.0, None);
    }

    // it ends; the device is told apart from an active one
    sqlx::query("UPDATE devices SET access_until = $2 WHERE id = $1")
        .bind(laptop)
        .bind(t - 10)
        .execute(&app.db)
        .await
        .unwrap();
    let (_, r) = call(dana, "GET", "/api/me/devices".into(), None).await;
    let mine = r
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == json!(laptop))
        .unwrap()
        .clone();
    assert_eq!(mine["access_ended"], json!(true), "{mine}");
    assert_eq!(mine["state"], json!("approved"));
    // only its user, signed in to the console, or an administrator renews it
    assert_eq!(call(auditor, "POST", renew.clone(), None).await.0, 404);
    assert_eq!(
        call(
            auditor,
            "PUT",
            path(laptop),
            Some(json!({"unlimited": false}))
        )
        .await
        .0,
        403
    );
    let token = testing::api_token(app, users[0], "device_admin").await;
    let (s, _) = testing::admin_raw(
        &ctl,
        "POST",
        &renew,
        &[("authorization", &token)],
        String::new(),
    )
    .await;
    assert_eq!(s, 403);
    let (s, r) = call(dana, "POST", renew.clone(), None).await;
    assert_eq!(s, 200, "{r}");
    assert!(access(app, laptop).await.0.unwrap() >= t + 180 * DAY);
    // turned off, a renewal has no end and giving one is refused
    let mut set = zt_controller::db::settings(&app.db).await.unwrap();
    set.device_access_days = 0;
    zt_controller::db::save_settings(&app.db, &set)
        .await
        .unwrap();
    assert_eq!(call(owner, "POST", all, None).await.0, 400);
    call(
        owner,
        "PUT",
        path(laptop),
        Some(json!({"unlimited": false})),
    )
    .await;
    assert_eq!(access(app, laptop).await, (None, false));
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temporary_devices_go_after_an_hour_away() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(app, owner).await;
    let (s, key) = testing::admin_call(
        &ctl,
        "POST",
        "/api/setup-keys",
        Some(&cookie),
        Some(
            json!({"name": "ci", "tags": [], "reusable": true, "expires_in_hours": 24, "temporary": true}),
        ),
    )
    .await;
    assert_eq!(s, 200, "{key}");
    let (_, keys) = testing::admin_call(&ctl, "GET", "/api/setup-keys", Some(&cookie), None).await;
    assert_eq!(keys[0]["temporary"], json!(true), "{keys}");
    let gone = device(app, 1, "gone", None).await;
    let back = device(app, 2, "back", None).await;
    let kept = device(app, 3, "kept", None).await;
    sqlx::query("UPDATE devices SET temporary = true WHERE id = ANY($1)")
        .bind(vec![gone, back])
        .execute(&app.db)
        .await
        .unwrap();
    let t = zt_controller::util::now();
    let mut seen = Offline::default();
    assert_eq!(lifecycle::sweep(app, &mut seen, t).await.unwrap(), 0);
    let (conn, _rx) = connect(app, back).await;
    assert_eq!(
        lifecycle::sweep(app, &mut seen, t + REMOVE_AFTER - 1)
            .await
            .unwrap(),
        0
    );
    app.hub.unregister(back, conn).await;
    assert_eq!(
        lifecycle::sweep(app, &mut seen, t + REMOVE_AFTER)
            .await
            .unwrap(),
        1
    );
    let left: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM devices ORDER BY name")
        .fetch_all(&app.db)
        .await
        .unwrap();
    assert_eq!(left, vec![back, kept]);
    let (target, detail): (String, Value) =
        sqlx::query_as("SELECT target, detail FROM audit_log WHERE action = 'device.delete'")
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(
        (target, &detail["name"]),
        (gone.to_string(), &json!("gone"))
    );
    ctl.abort();
}

/// What a webhook got, and whether it takes anything.
#[derive(Default)]
struct Hook {
    got: Mutex<Vec<Value>>,
    down: Mutex<bool>,
}

async fn take(State(h): State<Arc<Hook>>, Json(v): Json<Value>) -> StatusCode {
    if *h.down.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    h.got.lock().unwrap().push(v);
    StatusCode::OK
}

/// A webhook over TLS: its state, address and certificate.
async fn start_hook() -> (Arc<Hook>, String, String) {
    let (cert_pem, key_pem) = zt_tls::controller_identity(vec!["localhost".into()]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hook = Arc::new(Hook::default());
    let app = Router::new()
        .route("/hook/s3cret", post(take))
        .with_state(hook.clone());
    let cert = rustls::pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let cfg = zt_tls::admin_server_config(vec![cert], key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, app) = (acceptor.clone(), app.clone());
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
    let url = format!("https://localhost:{port}/hook/s3cret");
    (hook, url, cert_pem)
}

/// A mail server that upgrades to TLS and wants a sign-in. Collects
/// everything it is told.
async fn start_mail() -> (Arc<Mutex<Vec<String>>>, u16, String) {
    let (cert_pem, key_pem) = zt_tls::controller_identity(vec!["localhost".into()]).unwrap();
    let cert = rustls::pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let cfg = zt_tls::admin_server_config(vec![cert], key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let told = Arc::new(Mutex::new(Vec::new()));
    let log = told.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let mut plain = BufReader::new(tcp);
            plain.write_all(b"220 mail\r\n").await.unwrap();
            let mut line = String::new();
            plain.read_line(&mut line).await.unwrap();
            plain
                .write_all(b"250-mail\r\n250 STARTTLS\r\n")
                .await
                .unwrap();
            line.clear();
            plain.read_line(&mut line).await.unwrap();
            assert_eq!(line, "STARTTLS\r\n");
            plain.write_all(b"220 go\r\n").await.unwrap();
            let Ok(tls) = acceptor.accept(plain.into_inner()).await else {
                continue;
            };
            let mut c = BufReader::new(tls);
            let mut data = false;
            loop {
                let mut line = String::new();
                if c.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                log.lock().unwrap().push(line.clone());
                let out: &[u8] = match line.as_str() {
                    "." => {
                        data = false;
                        b"250 queued\r\n"
                    }
                    _ if data => continue,
                    "DATA" => {
                        data = true;
                        b"354 go\r\n"
                    }
                    l if l.starts_with("EHLO") => b"250-mail\r\n250 AUTH LOGIN PLAIN\r\n",
                    l if l.starts_with("AUTH") => b"235 in\r\n",
                    _ => b"250 ok\r\n",
                };
                if c.write_all(out).await.is_err() || c.flush().await.is_err() {
                    break;
                }
            }
        }
    });
    (told, port, cert_pem)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn administrators_hear_of_what_needs_them() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(app, owner).await;
    let call = |m: &str, p: &str, b: Option<Value>| {
        let (cookie, m, p, ctl) = (cookie.clone(), m.to_string(), p.to_string(), &ctl);
        async move { testing::admin_call(ctl, &m, &p, Some(&cookie), b).await }
    };
    let (hook, url, hook_ca) = start_hook().await;
    let (mail, port, mail_ca) = start_mail().await;

    // settings: refused when they cannot work, and never shown whole
    let set = "/api/notices/settings";
    assert_eq!(
        call(
            "POST",
            "/api/notices/test",
            Some(json!({"channel": "webhook"}))
        )
        .await
        .0,
        400
    );
    let bad = json!({"webhook": {"url": "http://localhost/hook"}});
    assert_eq!(call("PUT", set, Some(bad)).await.0, 400);
    let settings = json!({
        "webhook": {"url": url, "ca_pem": hook_ca},
        "email": {
            "host": "localhost", "port": port, "security": "starttls", "username": "zentrust",
            "password": "mail s3cret", "from": "zentrust@example.com", "to": ["ops@example.com"],
            "ca_pem": mail_ca,
        },
    });
    let (s, r) = call("PUT", set, Some(settings)).await;
    assert_eq!(s, 200, "{r}");
    let (_, r) = call("GET", set, None).await;
    assert!(!r.to_string().contains("s3cret"), "{r}");
    assert_eq!(r["email"]["has_password"], json!(true));
    assert_eq!(r["kinds"].as_array().unwrap().len(), 11, "{r}");
    // saving what is shown keeps the secrets
    let mut again = r.clone();
    again["webhook"].as_object_mut().unwrap().remove("host");
    again["email"]
        .as_object_mut()
        .unwrap()
        .remove("has_password");
    assert_eq!(call("PUT", set, Some(again.clone())).await.0, 200);
    for channel in ["webhook", "email"] {
        let (s, r) = call(
            "POST",
            "/api/notices/test",
            Some(json!({"channel": channel})),
        )
        .await;
        assert_eq!(s, 204, "{channel}: {r}");
    }
    assert!(
        hook.got.lock().unwrap()[0]["text"]
            .as_str()
            .unwrap()
            .contains("test, asked for by owner")
    );
    {
        use base64::Engine as _;
        let told = mail.lock().unwrap();
        let secret = base64::engine::general_purpose::STANDARD.encode("\0zentrust\0mail s3cret");
        assert!(told.contains(&format!("AUTH PLAIN {secret}")), "{told:?}");
        assert!(told.contains(&"RCPT TO:<ops@example.com>".to_string()));
    }
    // a password does not follow to another server
    let mut other = again.clone();
    other["email"]["host"] = json!("mail.example.net");
    assert_eq!(call("PUT", set, Some(other)).await.0, 400);
    let text: String = sqlx::query_scalar(
        "SELECT string_agg(detail::text, ' ') FROM audit_log WHERE action = 'settings.notices'",
    )
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert!(!text.contains("s3cret"), "{text}");
    hook.got.lock().unwrap().clear();
    mail.lock().unwrap().clear();

    // a gateway that is offline, a new device, a rule and access that end
    let t = zt_controller::util::now();
    let gw = device(app, 1, "office-gw", None).await;
    sqlx::query("UPDATE devices SET advertised_routes = '{10.1.0.0/16}', approved_routes = '{10.1.0.0/16}' WHERE id = $1")
        .bind(gw)
        .execute(&app.db)
        .await
        .unwrap();
    let phone = device(app, 2, "phone", None).await;
    testing::set_device_state(app, phone, "pending").await;
    let laptop = device(app, 3, "laptop", Some(owner)).await;
    sqlx::query("UPDATE devices SET access_until = $2 WHERE id = $1")
        .bind(laptop)
        .bind(t + 3 * DAY)
        .execute(&app.db)
        .await
        .unwrap();
    let rule = testing::add_rule(app, &["*"], &["*"], &["any"]).await;
    sqlx::query("UPDATE rules SET name = 'Contractors', valid_until = $2 WHERE id = $1")
        .bind(rule)
        .bind(t + 2 * DAY)
        .execute(&app.db)
        .await
        .unwrap();
    let mut seen = Offline::default();
    let texts = || -> Vec<String> {
        let mut got = hook.got.lock().unwrap();
        got.drain(..)
            .map(|v| v["text"].as_str().unwrap().to_string())
            .collect()
    };
    notices::look(app, &mut seen, t).await.unwrap();
    let got = texts();
    assert_eq!(got.len(), 1, "one message for all of it: {got:?}");
    for part in [
        "phone waits for approval as a new device.",
        "The access of laptop of owner ends on",
        "The rule Contractors ends on",
    ] {
        assert!(got[0].contains(part), "{part} not in {got:?}");
    }
    assert!(!got[0].contains("office-gw"), "it may come right back");
    assert!(
        mail.lock()
            .unwrap()
            .contains(&"Subject: ZenTrust: 3 notices".to_string())
    );
    // nothing new, nothing sent
    notices::look(app, &mut seen, t + 30).await.unwrap();
    assert!(texts().is_empty());

    // the gateway stays away while the webhook is down: told once it is back
    *hook.down.lock().unwrap() = true;
    notices::look(app, &mut seen, t + 120).await.unwrap();
    let (_, r) = call("GET", "/api/notices", None).await;
    let error = r["webhook"]["error"].as_str().unwrap();
    assert!(error.contains("503") && !error.contains("s3cret"), "{r}");
    assert_eq!(r["email"]["error"], Value::Null, "{r}");
    *hook.down.lock().unwrap() = false;
    notices::look(app, &mut seen, t + 150).await.unwrap();
    assert!(texts().is_empty(), "waits a minute after a failure");
    notices::look(app, &mut seen, t + 180).await.unwrap();
    let got = texts();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].contains("The gateway office-gw is offline. It carries 10.1.0.0/16."),
        "{got:?}"
    );

    // back for a moment and away again is the same matter
    let (conn, _rx) = connect(app, gw).await;
    notices::look(app, &mut seen, t + 210).await.unwrap();
    app.hub.unregister(gw, conn).await;
    for at in [240, 360, 1200] {
        notices::look(app, &mut seen, t + at).await.unwrap();
        assert!(texts().is_empty(), "after {at} seconds");
    }
    // back for good is news, after a while
    let (_conn, _rx) = connect(app, gw).await;
    notices::look(app, &mut seen, t + 1230).await.unwrap();
    assert!(texts().is_empty());
    notices::look(app, &mut seen, t + 1830).await.unwrap();
    let got = texts();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].contains("Over: The gateway office-gw is offline."),
        "{got:?}"
    );
    notices::look(app, &mut seen, t + 1860).await.unwrap();
    assert!(texts().is_empty());

    // a kind that is off is recorded and not sent
    again["kinds"] = json!(["gateway_down"]);
    assert_eq!(call("PUT", set, Some(again)).await.0, 200);
    let tablet = device(app, 4, "tablet", None).await;
    testing::set_device_state(app, tablet, "pending").await;
    notices::look(app, &mut seen, t + 1890).await.unwrap();
    assert!(texts().is_empty());
    let (_, r) = call("GET", "/api/notices", None).await;
    assert!(r["notices"].to_string().contains("tablet waits"), "{r}");
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn administrators_hear_what_the_appliance_needs() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let mut cookies = Vec::new();
    for role in ["owner", "auditor"] {
        let id = zt_controller::create_user(&db, role, "correct horse 123", Some(role))
            .await
            .unwrap();
        cookies.push(testing::session_cookie(app, id).await);
    }
    let call = |who: usize, m: &str, p: &str, b: Option<Value>| {
        let (cookie, m, p, ctl) = (cookies[who].clone(), m.to_string(), p.to_string(), &ctl);
        async move { testing::admin_call(ctl, &m, &p, Some(&cookie), b).await }
    };
    let publish = |file: &str, v: &Value| {
        std::fs::write(app.cfg.appliance_dir.join(file), v.to_string()).unwrap();
    };
    let t = zt_controller::util::now();
    let mut seen = Offline::default();
    // off an appliance there is nothing to say
    notices::look(app, &mut seen, t).await.unwrap();
    let (_, r) = call(1, "GET", "/api/v1/appliance", None).await;
    assert_eq!(r, json!({"available": false, "upkeep": []}));

    // settings from before these kinds existed: they are on all the same
    let (hook, url, ca) = start_hook().await;
    let old =
        json!({"webhook": {"url": url, "ca_pem": ca}, "email": null, "kinds": ["license_ending"]});
    sqlx::query("INSERT INTO settings (key, value) VALUES ('notices', $1)")
        .bind(&old)
        .execute(&app.db)
        .await
        .unwrap();
    let kinds = notices::config(&app.db).await.unwrap().kinds;
    assert_eq!(kinds.len(), 6, "{kinds:?}");
    assert!(!kinds.contains(&notices::Kind::GatewayDown));

    let gib: u64 = 1 << 30;
    let mut health = json!({
        "schema": 1, "time": t, "version": "0.0.60-1", "boot": t - 9 * DAY,
        "backups": {"expected": true, "configured": true, "since": t - 90 * DAY, "timer": true,
            "newest": t - 7200, "last": {"at": t - 7199, "ok": true, "result": "success"}},
        "volumes": [{"name": "system", "free": 20 * gib, "total": 40 * gib, "low": 6 * gib, "critical": 2 * gib}],
    });
    let mut jobs = json!({"state": "ready", "checked": t, "core":
        {"version": "0.0.61-1", "available": true, "expires": t + 7 * DAY + 3650}});
    let mut cloud = json!({"until": t + 14 * DAY + 3650, "plan": "Trial", "seen": t});
    let texts = || -> Vec<String> {
        let mut got = hook.got.lock().unwrap();
        got.drain(..)
            .map(|v| v["text"].as_str().unwrap().to_string())
            .collect()
    };
    // one look `at` seconds in, with a report that is as old as that
    macro_rules! look {
        ($at:expr) => {{
            health["time"] = json!(t + $at);
            publish("health.json", &health);
            publish("maintenance.json", &jobs);
            publish("directory-state.json", &cloud);
            notices::look(app, &mut seen, t + $at).await.unwrap();
            texts()
        }};
    }
    assert!(look!(30).is_empty(), "all is well");

    // a failed backup while the webhook is down: told once, when it is back
    health["backups"]["last"] = json!({"at": t + 50, "ok": false, "result": "exit-code"});
    *hook.down.lock().unwrap() = true;
    assert!(look!(60).is_empty());
    *hook.down.lock().unwrap() = false;
    assert!(look!(90).is_empty(), "waits a minute after a failure");
    let got = look!(120);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].contains("failed: it reported an error."), "{got:?}");
    // the next run fails too, and it is still the same matter
    health["backups"]["last"] = json!({"at": t + 140, "ok": false, "result": "timeout"});
    assert!(look!(150).is_empty());
    // it is on record and says what to do, for whoever may look
    let (_, r) = call(1, "GET", "/api/v1/appliance", None).await;
    let run = r["upkeep"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "backup_run")
        .unwrap()
        .clone();
    assert_eq!(run["state"], json!("critical"), "{r}");
    assert!(run["fix"].as_str().unwrap().contains("journalctl"), "{r}");

    // the report is damaged: unknown, which is neither well nor over
    let file = app.cfg.appliance_dir.join("health.json");
    for at in [180, 210] {
        std::fs::write(&file, b"{").unwrap();
        notices::look(app, &mut seen, t + at).await.unwrap();
        assert!(texts().is_empty(), "it may be written right now");
    }
    notices::look(app, &mut seen, t + 300).await.unwrap();
    let got = texts();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].contains("report cannot be read"), "{got:?}");
    for at in [600, 1000] {
        notices::look(app, &mut seen, t + at).await.unwrap();
        assert!(texts().is_empty(), "the failed backup is not over");
    }
    let open: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM notices WHERE ended_at IS NULL ORDER BY kind")
            .fetch_all(&app.db)
            .await
            .unwrap();
    assert_eq!(open, ["appliance_silent", "backup_failed"]);

    // it reports again, with a backup that worked: both are over, once
    health["backups"]["newest"] = json!(t + 1020);
    health["backups"]["last"] = json!({"at": t + 1021, "ok": true, "result": "success"});
    assert!(look!(1030).is_empty());
    let got = look!(1630);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].matches("Over: ").count(), 2, "{got:?}");
    assert!(look!(1660).is_empty());

    // storage gets low, then critical, moves around the limit and recovers
    let free = |n: u64, health: &mut Value| health["volumes"][0]["free"] = json!(n * gib);
    free(5, &mut health);
    let got = look!(1690);
    assert!(
        got[0].contains("Storage is low: 5.0 GiB of 40.0 GiB"),
        "{got:?}"
    );
    free(1, &mut health);
    let got = look!(1720);
    assert!(got[0].contains("Storage is almost full"), "{got:?}");
    for (at, n) in [(1750, 3), (2400, 7), (3000, 1), (3030, 20)] {
        free(n, &mut health);
        let got = look!(at);
        assert!(got.is_empty(), "{n} GiB: {got:?}");
    }
    let got = look!(3640);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].matches("Over: ").count(), 1, "{got:?}");
    assert!(got[0].contains("Over: Storage is almost full"), "{got:?}");

    // a missed schedule, and the license and the update that come closer
    health["backups"]["newest"] = json!(t + 3700 - 27 * 3600);
    let got = look!(3700);
    assert_eq!(got.len(), 1, "{got:?}");
    for part in [
        "No backup was made in the last 26 hours.",
        "The trial license ends on",
        "The signed update 0.0.61-1 waits to be installed. It expires on",
    ] {
        assert!(got[0].contains(part), "{part} not in {got:?}");
    }
    // the next stage of an ending is told, and does not end the one before
    let next = 11 * DAY + 3700;
    health["backups"]["newest"] = json!(t + next);
    let got = look!(next);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].contains("expired on"), "{got:?}");
    assert!(got[0].contains("The trial license ends on"), "{got:?}");
    let got = look!(next + 600);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].starts_with("Over: No backup was made"), "{got:?}");
    assert!(
        !got[0].contains("Renewed") && !got[0].contains("Installed"),
        "{got:?}"
    );
    // renewed and installed
    cloud["until"] = json!(t + 400 * DAY);
    jobs["core"]["available"] = json!(false);
    assert!(look!(next + 630).is_empty());
    let got = look!(next + 1230);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].matches("Renewed or changed: ").count(), 1, "{got:?}");
    assert_eq!(
        got[0].matches("Installed or replaced: ").count(),
        1,
        "{got:?}"
    );

    // what the services write beside these values goes nowhere
    let (_, r) = call(1, "GET", "/api/notices", None).await;
    assert!(
        !r.to_string().contains("hooks") && !r.to_string().contains("s3cret"),
        "{r}"
    );

    // a kind that is turned off stays off, and an older controller can
    // still read what was saved
    let set = "/api/notices/settings";
    let (_, mut r) = call(0, "GET", set, None).await;
    r["webhook"].as_object_mut().unwrap().remove("host");
    r["kinds"] = json!(["gateway_down", "backup_failed"]);
    assert_eq!(call(0, "PUT", set, Some(r)).await.0, 200);
    let kinds = notices::config(&app.db).await.unwrap().kinds;
    assert_eq!(
        kinds.into_iter().collect::<Vec<_>>(),
        [notices::Kind::GatewayDown, notices::Kind::BackupFailed]
    );
    let stored: Value = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'notices'")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(stored["kinds"], json!(["gateway_down"]));

    // for monitoring from outside: values that are known, and no others
    health["time"] = json!(zt_controller::util::now());
    health["backups"]["last"] = Value::Null;
    publish("health.json", &health);
    let as_auditor = [("cookie", cookies[1].as_str())];
    let (_, m) = testing::admin_raw(&ctl, "GET", "/metrics", &as_auditor, String::new()).await;
    let m = String::from_utf8(m).unwrap();
    assert!(
        m.contains("zentrust_storage_free_bytes{volume=\"system\"}"),
        "{m}"
    );
    assert!(
        m.contains("zentrust_backup_newest_timestamp_seconds"),
        "{m}"
    );
    assert!(!m.contains("zentrust_backup_last_run_ok"), "{m}");

    // a monitor elsewhere needs no sign-in to see that the controller runs,
    // and gets no answer once it has stopped
    let (status, _) = testing::admin_call(&ctl, "GET", "/api/oidc/info", None, None).await;
    assert_eq!(status, 200);
    ctl.abort();
    let mut answers = true;
    for _ in 0..50 {
        answers = tokio::net::TcpStream::connect(ctl.admin_addr).await.is_ok();
        if !answers {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!answers, "a stopped controller still answers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flows_reach_the_siem_from_when_they_are_wanted() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let laptop = device(app, 1, "laptop", None).await;
    let flow = async |port: i32, at: i64| {
        sqlx::query(
            "INSERT INTO flow_log (at, first_at, reporter, src_device, src_ip, dst_ip, proto, port, action, decided_by, count)
             VALUES ($1, $1, $2, $2, '100.64.0.17', '100.64.0.18', 'tcp', $3, 'deny', 'default_deny', 1)",
        )
        .bind(at)
        .bind(laptop)
        .bind(port)
        .execute(&app.db)
        .await
        .unwrap();
    };
    let t = zt_controller::util::now();
    flow(1111, t - 100).await;
    let siem = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut s = zt_controller::db::settings(&app.db).await.unwrap();
    s.siem = Some(zt_controller::siem::SiemConfig {
        host: "127.0.0.1".into(),
        port: siem.local_addr().unwrap().port(),
        tls: false,
        ca_pem: None,
        flows: true,
    });
    zt_controller::db::save_settings(&app.db, &s).await.unwrap();
    // it has noticed that flows are wanted
    for i in 0.. {
        let cursor: Option<Value> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = 'siem_flow_cursor'")
                .fetch_optional(&app.db)
                .await
                .unwrap();
        if cursor.is_some() {
            break;
        }
        assert!(i < 100, "the flow log was never picked up");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    flow(2222, t - 50).await;
    flow(3333, t - 40).await;
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut conn, _) = siem.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        while !String::from_utf8_lossy(&got).contains("port=\"3333\"") {
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed");
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("flows at the SIEM");
    let text = String::from_utf8_lossy(&got);
    assert_eq!(text.matches("port=\"2222\"").count(), 1, "{text}");
    assert!(!text.contains("port=\"1111\""), "from before: {text}");
    assert!(text.contains("\"src_name\":\"laptop\""), "{text}");
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_overview_remembers_two_weeks() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let app = &ctl.app;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(app, owner).await;
    let up = device(app, 1, "up", None).await;
    device(app, 2, "away", None).await;
    let (_conn, _rx) = connect(app, up).await;
    let hour = {
        let t = zt_controller::util::now();
        t - t.rem_euclid(3600)
    };
    let mut traffic = overview_history::Traffic::default();
    for i in 0..3 {
        overview_history::sample(app, &mut traffic, true, hour + i)
            .await
            .unwrap();
    }
    let get = async |hours: i64| {
        let path = format!("/api/overview/history?hours={hours}");
        testing::admin_call(&ctl, "GET", &path, Some(&cookie), None).await
    };
    let (s, r) = get(24).await;
    assert_eq!(s, 200, "{r}");
    let h = &r["hours"][0];
    assert_eq!(h["at"], json!(hour), "{r}");
    assert_eq!(h["online"], json!(1.0), "{r}");
    assert_eq!((&h["bytes"], &h["denied"]), (&json!(0), &json!(0)));
    assert_eq!(get(337).await.0, 400);
    overview_history::sample(app, &mut traffic, true, hour + 15 * DAY)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM overview_history")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(left, 1);
    ctl.abort();
}

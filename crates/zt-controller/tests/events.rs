//! The live update stream: authenticated, delivers typed events as they
//! happen, and bounds what a slow client can hold.
//!
//! Needs `ZT_TEST_DATABASE_URL`; see `zt_controller::testing`.

use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;
use zt_controller::events::{BUFFER, Event, MAX_STREAMS};
use zt_controller::testing;

/// An open event stream and the bytes read from it but not yet parsed.
struct Stream {
    body: Incoming,
    buf: String,
    _conn: tokio::task::JoinHandle<()>,
}

async fn open(ctl: &zt_controller::Running, cookie: Option<&str>) -> Result<Stream, u16> {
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
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
        .await
        .unwrap();
    let conn = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut req = hyper::Request::builder()
        .uri("/api/events")
        .header("host", "localhost")
        .header("accept", "text/event-stream");
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    let res = tx
        .send_request(req.body(Empty::<Bytes>::new()).unwrap())
        .await
        .unwrap();
    if res.status() != 200 {
        return Err(res.status().as_u16());
    }
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    Ok(Stream {
        body: res.into_body(),
        buf: String::new(),
        _conn: conn,
    })
}

impl Drop for Stream {
    fn drop(&mut self) {
        self._conn.abort();
    }
}

impl Stream {
    /// The next event as (name, data); comments (heartbeats) are skipped.
    async fn next(&mut self) -> Option<(String, Value)> {
        timeout(Duration::from_secs(20), self.next_inner())
            .await
            .ok()
            .flatten()
    }

    async fn next_inner(&mut self) -> Option<(String, Value)> {
        loop {
            if let Some(end) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..end + 2).collect();
                let mut name = String::from("message");
                let mut data = String::new();
                for line in block.lines() {
                    if let Some(v) = line.strip_prefix("event:") {
                        name = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        data.push_str(v.trim());
                    }
                }
                if data.is_empty() {
                    continue;
                }
                return Some((name, serde_json::from_str(&data).unwrap()));
            }
            let frame = self.body.frame().await?.ok()?;
            if let Ok(d) = frame.into_data() {
                self.buf.push_str(std::str::from_utf8(&d).unwrap());
            }
        }
    }

    /// Reads until an event matches; panics after 20 seconds of others.
    async fn until(&mut self, what: &str, f: impl Fn(&str, &Value) -> bool) -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut seen = Vec::new();
        while tokio::time::Instant::now() < deadline {
            let Some((n, v)) = self.next().await else {
                break;
            };
            if f(&n, &v) {
                return v;
            }
            seen.push(n);
        }
        panic!("never saw {what}; saw {seen:?}");
    }
}

async fn insert_device(app: &zt_controller::App, name: &str, n: u8, state: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, name, wg_key, disco_key, identity_key, overlay_ip, tags, state, created_at)
         VALUES ($1, $2, $3, $3, $4, $5, $6, $7, 0)",
    )
    .bind(id)
    .bind(name)
    .bind(vec![n; 32])
    .bind(vec![n + 100; 32])
    .bind(0x6440_0200_i64 + i64::from(n))
    .bind(vec!["fleet".to_string()])
    .bind(state)
    .execute(&app.db)
    .await
    .unwrap();
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_need_a_session_and_arrive_as_things_change() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;

    // no session, no stream
    assert_eq!(open(&ctl, None).await.err(), Some(401));
    assert_eq!(open(&ctl, Some("zt_session=forged")).await.err(), Some(401));

    let a = insert_device(&ctl.app, "alpha", 1, "approved").await;
    let b = insert_device(&ctl.app, "bravo", 2, "approved").await;
    let mut s = open(&ctl, Some(&cookie)).await.unwrap();
    let (name, hello) = s.next().await.unwrap();
    assert_eq!(name, "hello");
    assert!(hello["generation"].as_u64().is_some());
    assert_eq!(
        hello["pending"],
        json!({"devices": 0, "members": 0, "requests": 0, "routes": 0})
    );
    assert_eq!(ctl.app.hub.events.streams(), 1);

    // a device connects
    let (tx, _keep) = tokio::sync::mpsc::channel(64);
    let conn = ctl.app.hub.register(a, tx, vec![]).await;
    s.until("a online", |n, v| {
        n == "device_online" && v == &json!({"type":"device_online","device":a})
    })
    .await;
    s.until("snapshot invalidated", |n, v| {
        n == "snapshot_invalidated" && v["generation"].as_u64().is_some()
    })
    .await;

    // policy: a rule lets the two reach each other
    testing::add_rule(&ctl.app, &["tag:fleet"], &["tag:fleet"], &["any"]).await;
    ctl.app.hub.mark_dirty();
    let mut changed = std::collections::BTreeSet::new();
    while changed.len() < 2 {
        let v = s
            .until("policy changed", |n, _| n == "policy_changed")
            .await;
        changed.insert(v["device"].as_str().unwrap().to_string());
    }
    assert_eq!(
        changed,
        [a.to_string(), b.to_string()].into_iter().collect()
    );

    // health: an administrator quarantines b
    let (st, _) = testing::admin_call(
        &ctl,
        "POST",
        &format!("/api/devices/{b}/quarantine"),
        Some(&cookie),
        Some(json!({"reason": "lost laptop"})),
    )
    .await;
    assert_eq!(st, 204);
    let v = s
        .until("b quarantined", |n, v| {
            n == "health_changed" && v["device"] == json!(b)
        })
        .await;
    assert_eq!(v["quarantined"], json!(true));
    assert!(
        !v.to_string().contains("lost laptop"),
        "events carry no detail: {v}"
    );

    // approvals: a new device waits for an administrator
    insert_device(&ctl.app, "charlie", 3, "pending").await;
    let v = s
        .until("approval pending", |n, _| n == "approval_pending")
        .await;
    assert_eq!(
        v,
        json!({"type":"approval_pending","devices":1,"members":0,"requests":0,"routes":0})
    );

    // a gateway offers a route: it waits for approval too
    sqlx::query("UPDATE devices SET advertised_routes = $2 WHERE id = $1")
        .bind(b)
        .bind(vec!["198.51.100.0/24".to_string()])
        .execute(&ctl.app.db)
        .await
        .unwrap();
    let v = s
        .until("route approval pending", |n, v| {
            n == "approval_pending" && v["routes"] == json!(1)
        })
        .await;
    assert_eq!(v["devices"], json!(1));
    // rejected, it no longer waits
    let (st, e) = testing::admin_call(
        &ctl,
        "POST",
        "/api/route-approvals/reject",
        Some(&cookie),
        Some(json!({"gateway": b, "prefix": "198.51.100.0/24"})),
    )
    .await;
    assert_eq!(st, 204, "{e}");
    s.until("route approval gone", |n, v| {
        n == "approval_pending" && v["routes"] == json!(0)
    })
    .await;

    // networks: created, updated and deleted
    let (st, n) = testing::admin_call(
        &ctl,
        "POST",
        "/api/networks",
        Some(&cookie),
        Some(json!({"name": "lab"})),
    )
    .await;
    assert_eq!(st, 200, "{n}");
    let net = n["id"].as_str().unwrap().to_string();
    let changed = |what: &'static str| {
        let net = net.clone();
        move |n: &str, v: &Value| {
            n == "network_changed"
                && v == &json!({"type":"network_changed","network":net,"change":what})
        }
    };
    s.until("network created", changed("created")).await;
    let (st, e) = testing::admin_call(
        &ctl,
        "PUT",
        &format!("/api/networks/{net}"),
        Some(&cookie),
        Some(json!({"name": "lab two"})),
    )
    .await;
    assert_eq!(st, 204, "{e}");
    s.until("network updated", changed("updated")).await;
    let (st, e) = testing::admin_call(
        &ctl,
        "DELETE",
        &format!("/api/networks/{net}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(st, 204, "{e}");
    s.until("network deleted", changed("deleted")).await;

    // the device leaves
    ctl.app.hub.unregister(a, conn).await;
    s.until("a offline", |n, v| {
        n == "device_offline" && v["device"] == json!(a)
    })
    .await;

    // a closed stream gives its place back
    drop(s);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while ctl.app.hub.events.streams() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "stream not released"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // a viewer without the view permission is refused
    let user = zt_controller::create_user(&db, "someone", "correct horse 123", None)
        .await
        .unwrap();
    let plain = testing::session_cookie(&ctl.app, user).await;
    assert_eq!(open(&ctl, Some(&plain)).await.err(), Some(403));
    ctl.abort();
}

/// A client that stops reading holds at most the ring: what it missed is
/// replaced by one `resync` event. The runtime is single threaded, so the
/// burst below is published before the stream can send anything.
#[tokio::test]
async fn a_slow_client_is_bounded_and_told_to_resync() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let mut s = open(&ctl, Some(&cookie)).await.unwrap();
    assert_eq!(s.next().await.unwrap().0, "hello");
    let burst = BUFFER as u64 * 4;
    for i in 0..burst {
        ctl.app.hub.events.publish(Event::SnapshotInvalidated {
            generation: 1_000_000 + i,
        });
    }
    let (name, v) = s.next().await.unwrap();
    assert_eq!(name, "resync");
    let missed = v["missed"].as_u64().unwrap();
    assert!(missed >= burst - BUFFER as u64, "{v}");
    // then the newest events, never more than the ring
    let mut got = 0u64;
    let mut last = 0;
    while last != 1_000_000 + burst - 1 {
        let (n, v) = s.next().await.unwrap();
        if n != "snapshot_invalidated" {
            continue;
        }
        let g = v["generation"].as_u64().unwrap();
        if g < 1_000_000 {
            continue;
        }
        assert!(g > last);
        last = g;
        got += 1;
    }
    assert!(got <= BUFFER as u64);
    assert_eq!(last, 1_000_000 + burst - 1);

    // the number of streams is capped
    let mut open_streams = vec![s];
    while open_streams.len() < MAX_STREAMS {
        open_streams.push(open(&ctl, Some(&cookie)).await.unwrap());
    }
    assert_eq!(open(&ctl, Some(&cookie)).await.err(), Some(503));
    open_streams.pop();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while ctl.app.hub.events.streams() >= MAX_STREAMS {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(open(&ctl, Some(&cookie)).await.is_ok());
    ctl.abort();
}

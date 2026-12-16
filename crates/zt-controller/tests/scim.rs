//! Directory sync over SCIM 2.0, as Entra ID and Okta drive it.

use base64::Engine as _;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use serde_json::{Value, json};
use zt_controller::testing;

struct Scim<'a> {
    ctl: &'a zt_controller::Running,
    auth: String,
}

impl Scim<'_> {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let pin = zt_tls::pin_of(&self.ctl.app.keys.admin_chain[0]).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(zt_tls::PinnedServer::new(pin))
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(self.ctl.admin_addr)
            .await
            .unwrap();
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let (mut tx, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(conn);
        let req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/scim+json")
            .header("authorization", &self.auth)
            .body(Full::new(Bytes::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            )))
            .unwrap();
        let res = tx.send_request(req).await.unwrap();
        let status = res.status().as_u16();
        if status != 204 {
            let ct = res.headers()["content-type"].to_str().unwrap().to_string();
            assert!(
                ct.starts_with("application/scim+json") || status == 401 || status == 403,
                "{path}: {ct}"
            );
        }
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

async fn token(ctl: &zt_controller::Running, owner: uuid::Uuid, role: &str) -> String {
    let raw = zt_controller::util::random::<32>();
    sqlx::query(
        "INSERT INTO api_tokens (id, name, token_hash, role, created_by, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, 0, $6)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(format!("scim-{role}"))
    .bind(zt_controller::auth::sha256(&raw))
    .bind(role)
    .bind(owner)
    .bind(zt_controller::util::now() + 3600)
    .execute(&ctl.app.db)
    .await
    .unwrap();
    format!(
        "Bearer ztk_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_provisions_users_and_groups() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let pool = ctl.app.db.clone();
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let scim = Scim {
        ctl: &ctl,
        auth: token(&ctl, owner, "network_admin").await,
    };
    let auditor = Scim {
        ctl: &ctl,
        auth: token(&ctl, owner, "auditor").await,
    };
    assert_eq!(auditor.call("GET", "/scim/v2/Users", None).await.0, 403);
    // console cookies are not accepted
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let (s, _) = testing::admin_call(&ctl, "GET", "/scim/v2/Users", Some(&cookie), None).await;
    assert_eq!(s, 403);

    let (s, cfg) = scim
        .call("GET", "/scim/v2/ServiceProviderConfig", None)
        .await;
    assert_eq!(s, 200);
    assert_eq!(cfg["patch"]["supported"], true);

    // Entra looks the user up first, then creates it
    let (s, l) = scim
        .call(
            "GET",
            "/scim/v2/Users?filter=userName%20eq%20%22ann%40corp.example%22",
            None,
        )
        .await;
    assert_eq!(s, 200, "{l}");
    assert_eq!(l["totalResults"], 0);
    let (s, ann) = scim
        .call(
            "POST",
            "/scim/v2/Users",
            Some(json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "ann@corp.example", "externalId": "00u1",
                "name": { "givenName": "Ann", "familyName": "Lee" },
                "emails": [{ "value": "ann@corp.example", "primary": true }],
                "active": true,
            })),
        )
        .await;
    assert_eq!(s, 201, "{ann}");
    assert_eq!(ann["displayName"], "Ann Lee");
    let ann_id = ann["id"].as_str().unwrap().to_string();
    let (s, _) = scim
        .call(
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "ANN@corp.example" })),
        )
        .await;
    assert_eq!(s, 409);
    let (_, bob) = scim
        .call(
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "bob@corp.example", "displayName": "Bob" })),
        )
        .await;
    let bob_id = bob["id"].as_str().unwrap().to_string();
    let (_, l) = scim
        .call(
            "GET",
            "/scim/v2/Users?filter=externalId%20eq%20%2200u1%22",
            None,
        )
        .await;
    assert_eq!(l["Resources"][0]["id"], ann_id.as_str());
    let (_, l) = scim
        .call("GET", "/scim/v2/Users?startIndex=2&count=1", None)
        .await;
    assert_eq!(l["totalResults"], 3);
    assert_eq!(l["itemsPerPage"], 1);
    assert_eq!(
        scim.call("GET", "/scim/v2/Users?filter=userName%20co%20%22a%22", None)
            .await
            .1["scimType"],
        "invalidFilter"
    );

    // a group with a name rules can use
    let (s, g) = scim
        .call(
            "POST",
            "/scim/v2/Groups",
            Some(json!({ "displayName": "Engineering Team", "members": [{ "value": ann_id }] })),
        )
        .await;
    assert_eq!(s, 201, "{g}");
    let gid = g["id"].as_str().unwrap().to_string();
    assert_eq!(
        g["urn:zentrust:params:scim:group"]["ruleName"],
        "group:engineering-team"
    );
    assert_eq!(g["members"][0]["display"], "ann@corp.example");
    let groups_of = |user: &str| {
        let pool = pool.clone();
        let user: uuid::Uuid = user.parse().unwrap();
        async move {
            let snap = zt_controller::db::snapshot(&pool).await.unwrap();
            snap.groups_of.get(&user).cloned().unwrap_or_default()
        }
    };
    assert!(groups_of(&ann_id).await.contains("engineering-team"));

    // Entra's PATCH: add bob, remove ann, rename; the rule name stays
    let (s, g) = scim
        .call(
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [
                    { "op": "Add", "path": "members", "value": [{ "value": bob_id }] },
                    { "op": "Remove", "path": format!("members[value eq \"{ann_id}\"]") },
                    { "op": "Replace", "path": "displayName", "value": "Platform Engineering" },
                ],
            })),
        )
        .await;
    assert_eq!(s, 200, "{g}");
    assert_eq!(g["displayName"], "Platform Engineering");
    assert_eq!(
        g["urn:zentrust:params:scim:group"]["ruleName"],
        "group:engineering-team"
    );
    assert!(groups_of(&bob_id).await.contains("engineering-team"));
    assert!(!groups_of(&ann_id).await.contains("engineering-team"));
    let (_, l) = scim
        .call(
            "GET",
            "/scim/v2/Groups?filter=displayName%20eq%20%22Platform%20Engineering%22",
            None,
        )
        .await;
    assert_eq!(l["totalResults"], 1);
    let (s, _) = scim
        .call(
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({ "Operations": [{ "op": "add", "path": "members", "value": [{ "value": uuid::Uuid::new_v4() }] }] })),
        )
        .await;
    assert_eq!(s, 400, "unknown members are refused");

    // a leaver: Entra sends active "False" as a string; devices drop out
    sqlx::query(
        "INSERT INTO devices (id, name, user_id, wg_key, disco_key, identity_key, overlay_ip, state, created_at)
         VALUES ($1, 'bob-laptop', $2, $3, $3, $4, 1684013072, 'approved', 0)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(bob_id.parse::<uuid::Uuid>().unwrap())
    .bind(vec![7u8; 32])
    .bind(vec![8u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    let bob_session = testing::session_cookie(&ctl.app, bob_id.parse().unwrap()).await;
    let (s, u) = scim
        .call(
            "PATCH",
            &format!("/scim/v2/Users/{bob_id}"),
            Some(
                json!({ "Operations": [{ "op": "Replace", "path": "active", "value": "False" }] }),
            ),
        )
        .await;
    assert_eq!(s, 200, "{u}");
    assert_eq!(u["active"], false);
    let snap = zt_controller::db::snapshot(&pool).await.unwrap();
    assert!(snap.devices.values().all(|d| d.name != "bob-laptop"));
    let (s, _) = testing::admin_call(&ctl, "GET", "/api/me", Some(&bob_session), None).await;
    assert_eq!(s, 401, "sessions end");

    // the last owner can be neither disabled nor deleted
    let (s, e) = scim
        .call(
            "PATCH",
            &format!("/scim/v2/Users/{owner}"),
            Some(json!({ "Operations": [{ "op": "replace", "value": { "active": false } }] })),
        )
        .await;
    assert_eq!(s, 409, "{e}");

    // PUT replaces; DELETE removes the user and their devices
    let (s, u) = scim
        .call(
            "PUT",
            &format!("/scim/v2/Users/{ann_id}"),
            Some(json!({ "userName": "ann.lee@corp.example", "displayName": "Ann Lee" })),
        )
        .await;
    assert_eq!(s, 200, "{u}");
    assert_eq!(u["userName"], "ann.lee@corp.example");
    assert_eq!(u["active"], true);
    assert_eq!(
        scim.call("DELETE", &format!("/scim/v2/Users/{bob_id}"), None)
            .await
            .0,
        204
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE name = 'bob-laptop'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        scim.call("GET", &format!("/scim/v2/Users/{bob_id}"), None)
            .await
            .0,
        404
    );
    assert_eq!(
        scim.call("DELETE", &format!("/scim/v2/Groups/{gid}"), None)
            .await
            .0,
        204
    );

    let (s, log) =
        testing::admin_call(&ctl, "GET", "/api/audit?limit=200", Some(&cookie), None).await;
    assert_eq!(s, 200);
    let actions: Vec<&str> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for a in [
        "scim.user.create",
        "scim.user.update",
        "scim.user.delete",
        "scim.group.create",
        "scim.group.update",
        "scim.group.delete",
    ] {
        assert!(actions.contains(&a), "{a} missing");
    }
    ctl.abort();
}

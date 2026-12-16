//! Custom administrator roles (ADR 0013). Needs ZT_TEST_DATABASE_URL.

use serde_json::{Value, json};
use zt_controller::testing;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_roles_grant_exactly_their_permissions() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner_id = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let owner = testing::session_cookie(&ctl.app, owner_id).await;
    let call = |cookie: &str, m: &'static str, p: String, b: Option<Value>| {
        let cookie = cookie.to_string();
        let ctl = &ctl;
        async move { testing::admin_call(ctl, m, &p, Some(&cookie), b).await }
    };

    // names and permissions are checked; admins is never grantable
    for (body, want) in [
        (json!({ "name": "owner", "permissions": [] }), 400),
        (json!({ "name": "Ops Team", "permissions": [] }), 400),
        (json!({ "name": "ops", "permissions": ["admins"] }), 400),
        (json!({ "name": "ops", "permissions": ["root"] }), 400),
        (
            json!({ "name": "vpn-helpdesk", "description": "First line", "permissions": ["devices", "users", "view", "devices"] }),
            201,
        ),
        (json!({ "name": "vpn-helpdesk", "permissions": [] }), 409),
        (
            json!({ "name": "policy-team", "permissions": ["rules", "groups"] }),
            201,
        ),
        (json!({ "name": "readers", "permissions": [] }), 201),
    ] {
        let (s, r) = call(&owner, "POST", "/api/roles".into(), Some(body.clone())).await;
        assert_eq!(s, want, "{body} {r}");
    }
    let (s, roles) = call(&owner, "GET", "/api/roles".into(), None).await;
    assert_eq!(s, 200);
    let role = |name: &str| {
        roles
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        role("vpn-helpdesk")["permissions"],
        json!(["view", "devices", "users"])
    );
    assert_eq!(role("vpn-helpdesk")["description"], "First line");
    assert_eq!(role("owner")["built_in"], true);
    assert_eq!(role("owner")["users"], 1);

    // a user with the custom role
    let (s, u) = call(
        &owner,
        "POST",
        "/api/users".into(),
        Some(json!({ "username": "hd", "role": "vpn-helpdesk" })),
    )
    .await;
    assert_eq!(s, 200, "{u}");
    let hd_id: uuid::Uuid = u["id"].as_str().unwrap().parse().unwrap();
    let (s, _) = call(
        &owner,
        "POST",
        "/api/users".into(),
        Some(json!({ "username": "nobody", "role": "no-such-role" })),
    )
    .await;
    assert_eq!(s, 400);
    // as if hd had set a password at first sign-in
    sqlx::query("UPDATE users SET password_reset = FALSE WHERE id = $1")
        .bind(hd_id)
        .execute(&ctl.app.db)
        .await
        .unwrap();
    let hd = testing::session_cookie(&ctl.app, hd_id).await;
    let (_, me) = call(&hd, "GET", "/api/me".into(), None).await;
    assert_eq!(me["role"], "vpn-helpdesk");
    assert_eq!(me["permissions"], json!(["view", "devices", "users"]));
    assert_eq!(call(&hd, "GET", "/api/devices".into(), None).await.0, 200);
    assert_eq!(call(&hd, "GET", "/api/rules".into(), None).await.0, 200);
    let (s, _) = call(
        &hd,
        "POST",
        "/api/users".into(),
        Some(json!({ "username": "eve" })),
    )
    .await;
    assert_eq!(s, 200, "users permission");
    let (s, _) = call(
        &hd,
        "POST",
        "/api/groups".into(),
        Some(json!({ "name": "ops" })),
    )
    .await;
    assert_eq!(s, 403, "no groups permission");
    let (_, st) = call(&hd, "GET", "/api/settings".into(), None).await;
    assert_eq!(
        call(&hd, "PUT", "/api/settings".into(), Some(st)).await.0,
        403
    );
    // no way up: not to owner, not by editing a role
    let (s, _) = call(
        &hd,
        "PATCH",
        format!("/api/users/{hd_id}"),
        Some(json!({ "role": "owner" })),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &hd,
        "PUT",
        "/api/roles/vpn-helpdesk".into(),
        Some(json!({ "permissions": ["devices", "users", "rules"] })),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &hd,
        "POST",
        "/api/roles".into(),
        Some(json!({ "name": "mine", "permissions": ["rules"] })),
    )
    .await;
    assert_eq!(s, 403);

    // changing the role applies at once
    let (s, _) = call(
        &owner,
        "PUT",
        "/api/roles/vpn-helpdesk".into(),
        Some(json!({ "description": "Devices only", "permissions": ["devices"] })),
    )
    .await;
    assert_eq!(s, 204);
    let (_, me) = call(&hd, "GET", "/api/me".into(), None).await;
    assert_eq!(me["permissions"], json!(["view", "devices"]));
    let (s, _) = call(
        &hd,
        "POST",
        "/api/users".into(),
        Some(json!({ "username": "eve2" })),
    )
    .await;
    assert_eq!(s, 403);
    assert_eq!(
        call(
            &owner,
            "PUT",
            "/api/roles/owner".into(),
            Some(json!({ "permissions": [] }))
        )
        .await
        .0,
        400
    );

    // a role in use cannot be deleted
    let (s, e) = call(&owner, "DELETE", "/api/roles/vpn-helpdesk".into(), None).await;
    assert_eq!(s, 409, "{e}");

    // API tokens can carry custom roles too
    let (s, t) = call(
        &owner,
        "POST",
        "/api/tokens".into(),
        Some(json!({ "name": "reporting", "role": "readers", "expires_in_days": 7 })),
    )
    .await;
    assert_eq!(s, 200, "{t}");
    let bearer = format!("Bearer {}", t["token"].as_str().unwrap());
    let auth = [("authorization", bearer.as_str())];
    assert_eq!(
        testing::admin_raw(&ctl, "GET", "/api/devices", &auth, String::new())
            .await
            .0,
        200
    );
    let (s, _) = testing::admin_raw(
        &ctl,
        "POST",
        "/api/groups",
        &auth,
        json!({ "name": "x" }).to_string(),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(&owner, "DELETE", "/api/roles/readers".into(), None).await;
    assert_eq!(s, 409, "a live token has it");

    // custom roles with the rules permission count as approvers
    let (_, mut st) = call(&owner, "GET", "/api/settings".into(), None).await;
    st["two_person_approval"] = json!(true);
    let (s, _) = call(&owner, "PUT", "/api/settings".into(), Some(st.clone())).await;
    assert_eq!(s, 400, "one approver only");
    let (_, u) = call(
        &owner,
        "POST",
        "/api/users".into(),
        Some(json!({ "username": "pt", "role": "policy-team" })),
    )
    .await;
    assert!(u["id"].is_string(), "{u}");
    let (s, e) = call(&owner, "PUT", "/api/settings".into(), Some(st)).await;
    assert_eq!(s, 204, "{e}");

    // move hd elsewhere, then the role can go
    let (s, _) = call(
        &owner,
        "PATCH",
        format!("/api/users/{hd_id}"),
        Some(json!({ "role": "auditor" })),
    )
    .await;
    assert_eq!(s, 204);
    let (s, _) = call(&owner, "DELETE", "/api/roles/vpn-helpdesk".into(), None).await;
    assert_eq!(s, 204);
    let (_, audit) = call(&owner, "GET", "/api/audit?limit=200".into(), None).await;
    let text = audit.to_string();
    for a in ["role.create", "role.update", "role.delete"] {
        assert!(text.contains(a), "{a} missing");
    }
    ctl.abort();
}

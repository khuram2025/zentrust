//! LDAP sync against a real OpenLDAP server over TLS (lab/ldap/test-server.sh).
//! Skipped unless ZT_TEST_LDAP_URL is set; ZT_REQUIRE_LDAP=1 makes a missing
//! server fail instead.

use ldap3::{LdapConnAsync, LdapConnSettings, Mod};
use rustls::pki_types::pem::PemObject as _;
use serde_json::{Value, json};
use std::collections::HashSet;
use zt_controller::testing;

const BASE: &str = "dc=corp,dc=example";

fn env() -> Option<(String, String, String)> {
    let url = std::env::var("ZT_TEST_LDAP_URL").ok();
    let starttls = std::env::var("ZT_TEST_LDAP_STARTTLS_URL").ok();
    let ca = std::env::var("ZT_TEST_LDAP_CA").ok();
    match (url, starttls, ca) {
        (Some(u), Some(s), Some(c)) => Some((u, s, std::fs::read_to_string(c).unwrap())),
        _ => {
            assert!(
                std::env::var("ZT_REQUIRE_LDAP").is_err(),
                "ZT_REQUIRE_LDAP is set but ZT_TEST_LDAP_URL is not"
            );
            eprintln!("skipped: run lab/ldap/test-server.sh to test LDAP sync");
            None
        }
    }
}

/// The directory administrator, to change entries during the test.
async fn admin(url: &str, ca: &str) -> ldap3::Ldap {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls::pki_types::CertificateDer::pem_slice_iter(ca.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (conn, mut ldap) = LdapConnAsync::with_settings(
        LdapConnSettings::new().set_config(std::sync::Arc::new(cfg)),
        url,
    )
    .await
    .unwrap();
    ldap3::drive!(conn);
    ldap.simple_bind(&format!("cn=admin,{BASE}"), "admin-secret")
        .await
        .unwrap()
        .success()
        .unwrap();
    ldap
}

fn by_name<'a>(list: &'a Value, key: &str, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|u| u[key] == name)
        .unwrap_or_else(|| panic!("{name} missing in {list}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_users_and_groups_follow_ldap() {
    let Some((ldaps, starttls, ca)) = env() else {
        return;
    };
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let call = |m: &'static str, p: String, b: Option<Value>| {
        let cookie = cookie.clone();
        let ctl = &ctl;
        async move { testing::admin_call(ctl, m, &p, Some(&cookie), b).await }
    };
    let ldap_cfg = |url: &str, starttls: bool, password: &str| {
        json!({
            "enabled": false,
            "url": url,
            "starttls": starttls,
            "bind_dn": format!("cn=zentrust-sync,ou=service,{BASE}"),
            "bind_password": password,
            "ca_pem": ca,
            "user_base": format!("ou=people,{BASE}"),
            "user_filter": "(objectClass=inetOrgPerson)",
            "username_attr": "uid",
            "display_name_attr": "displayName",
            "id_attr": "entryUUID",
            "group_base": format!("ou=groups,{BASE}"),
            "group_filter": "(objectClass=groupOfNames)",
            "group_name_attr": "cn",
            "member_attr": "member",
            "interval_minutes": 15,
        })
    };
    let (_, mut st) = call("GET", "/api/settings".into(), None).await;

    // plaintext is refused outright
    st["ldap"] = ldap_cfg(&starttls, false, "sync-secret");
    let (s, e) = call("PUT", "/api/settings".into(), Some(st.clone())).await;
    assert_eq!(s, 400, "{e}");
    assert!(e["error"].as_str().unwrap().contains("StartTLS"), "{e}");

    st["ldap"] = ldap_cfg(&starttls, true, "sync-secret");
    let (s, e) = call("PUT", "/api/settings".into(), Some(st.clone())).await;
    assert_eq!(s, 204, "{e}");
    let (_, got) = call("GET", "/api/settings".into(), None).await;
    assert_eq!(
        got["ldap"]["bind_password"], "",
        "the password never comes back"
    );

    // a preview changes nothing
    let (s, r) = call(
        "POST",
        "/api/ldap/sync".into(),
        Some(json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["applied"], false);
    assert_eq!(r["created"], 2, "{r}");
    assert_eq!(r["groups_created"], 2, "{r}");
    assert_eq!(r["skipped"], 1, "the local owner's name is taken: {r}");
    let (_, users) = call("GET", "/api/users".into(), None).await;
    assert_eq!(users.as_array().unwrap().len(), 1);

    // the real run
    let (_, r) = call("POST", "/api/ldap/sync".into(), Some(json!({}))).await;
    assert_eq!(r["applied"], true, "{r}");
    assert_eq!(r["memberships_added"], 2, "{r}");
    let (_, users) = call("GET", "/api/users".into(), None).await;
    let ann = by_name(&users, "username", "ann").clone();
    assert_eq!(ann["ldap"], true);
    assert_eq!(ann["display_name"], "Ann Lee");
    assert_eq!(ann["groups"], json!(["finance-team"]));
    assert_eq!(
        ann["role"],
        Value::Null,
        "no admin roles from the directory"
    );
    let local = by_name(&users, "username", "owner");
    assert_eq!(local["ldap"], false);
    assert_eq!(
        local["groups"],
        json!([]),
        "the local owner is not taken over"
    );
    let (_, groups) = call("GET", "/api/groups".into(), None).await;
    let fin = by_name(&groups, "name", "finance-team");
    assert_eq!(fin["display_name"], "Finance Team");
    assert_eq!(fin["ldap"], true);

    // membership of directory groups is the directory's; local groups are not
    let ann_id = ann["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        "POST",
        "/api/groups".into(),
        Some(json!({ "name": "vpn-pilot", "description": "" })),
    )
    .await;
    assert_eq!(s, 201);
    let (s, e) = call(
        "PATCH",
        format!("/api/users/{ann_id}"),
        Some(json!({ "groups": [] })),
    )
    .await;
    assert_eq!(s, 400, "{e}");
    let (s, e) = call(
        "PATCH",
        format!("/api/users/{ann_id}"),
        Some(json!({ "groups": ["finance-team", "vpn-pilot"] })),
    )
    .await;
    assert_eq!(s, 204, "{e}");

    // SCIM does not see LDAP users
    let token = testing::api_token(&ctl.app, owner, "network_admin").await;
    let (s, body) = testing::admin_raw(
        &ctl,
        "GET",
        "/scim/v2/Users",
        &[("authorization", &token)],
        String::new(),
    )
    .await;
    assert_eq!(s, 200);
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["totalResults"], 1, "{body}");

    // the directory changes: a new name, a leaver, a group emptied
    let mut dir = admin(&ldaps, &ca).await;
    dir.modify(
        &format!("uid=ann,ou=people,{BASE}"),
        vec![Mod::Replace(
            "displayName",
            HashSet::from(["Ann Lee-Smith"]),
        )],
    )
    .await
    .unwrap()
    .success()
    .unwrap();
    dir.modify(
        &format!("cn=Engineers,ou=groups,{BASE}"),
        vec![Mod::Replace(
            "member",
            HashSet::from([format!("uid=ann,ou=people,{BASE}").as_str()]),
        )],
    )
    .await
    .unwrap()
    .success()
    .unwrap();
    dir.delete(&format!("uid=bob,ou=people,{BASE}"))
        .await
        .unwrap()
        .success()
        .unwrap();

    // over LDAPS this time; an empty password keeps the stored one
    st["ldap"] = ldap_cfg(&ldaps, false, "");
    let (s, e) = call("PUT", "/api/settings".into(), Some(st.clone())).await;
    assert_eq!(s, 204, "{e}");
    let (_, r) = call("POST", "/api/ldap/sync".into(), Some(json!({}))).await;
    assert_eq!(r["applied"], true, "{r}");
    assert_eq!(r["disabled"], 1, "{r}");
    let (_, users) = call("GET", "/api/users".into(), None).await;
    let ann = by_name(&users, "username", "ann");
    assert_eq!(ann["display_name"], "Ann Lee-Smith");
    let mut g: Vec<String> = serde_json::from_value(ann["groups"].clone()).unwrap();
    g.sort();
    assert_eq!(g, ["engineers", "finance-team", "vpn-pilot"]);
    let bob = by_name(&users, "username", "bob");
    assert_eq!(bob["disabled"], true, "a leaver is disabled, not deleted");
    assert_eq!(bob["groups"], json!([]));

    // a wrong password changes nothing and says why
    st["ldap"] = ldap_cfg(&ldaps, false, "wrong");
    call("PUT", "/api/settings".into(), Some(st.clone())).await;
    let (_, r) = call("POST", "/api/ldap/sync".into(), Some(json!({}))).await;
    assert_eq!(r["ok"], false, "{r}");
    assert!(r["error"].as_str().unwrap().contains("bind"), "{r}");
    let (_, status) = call("GET", "/api/ldap/status".into(), None).await;
    assert_eq!(status["users"], 2, "{status}");
    assert_eq!(status["last"]["ok"], false, "{status}");

    // everything is audited under the sync's name
    let (_, audit) = call("GET", "/api/audit?limit=200".into(), None).await;
    let text = audit.to_string();
    for action in [
        "ldap.user.create",
        "ldap.user.disable",
        "ldap.group.create",
        "ldap.sync",
    ] {
        assert!(text.contains(action), "{action} missing");
    }
    assert!(text.contains("ldap sync"));
    assert!(
        !text.contains("sync-secret"),
        "the bind password is never audited"
    );
    ctl.abort();
}

//! SAML sign-in end to end: the console's request is read, an identity
//! provider's answer is signed with xmlsec1 (an independent XML signature
//! implementation) and posted back cross-site, as a browser would.
//! Skipped unless xmlsec1 is installed; ZT_REQUIRE_XMLSEC=1 makes a
//! missing xmlsec1 fail instead.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::io::Read as _;
use std::process::Command;
use zt_controller::testing;

const IDP: &str = "https://idp.example.test/saml";
const SP: &str = "https://zt.example.test/api/saml/metadata";
const ACS: &str = "https://zt.example.test/api/saml/acs";

fn have_xmlsec() -> bool {
    let ok = Command::new("xmlsec1")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        assert!(
            std::env::var("ZT_REQUIRE_XMLSEC").is_err(),
            "ZT_REQUIRE_XMLSEC is set but xmlsec1 is not installed"
        );
        eprintln!("skipped: install xmlsec1 to test SAML sign-in");
    }
    ok
}

fn query(url: &str, key: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    let v = q
        .split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .unwrap();
    url::form_urlencoded::parse(format!("v={v}").as_bytes())
        .next()
        .unwrap()
        .1
        .into_owned()
}

fn instant(t: i64) -> String {
    jiff::Timestamp::from_second(t).unwrap().to_string()
}

/// A response for `request_id`, signed on the assertion by `key`.
fn signed_response(
    dir: &std::path::Path,
    key: &str,
    request_id: &str,
    name_id: &str,
    groups: &[&str],
) -> String {
    let t = jiff::Timestamp::now().as_second();
    let groups: String = groups
        .iter()
        .map(|g| format!("<saml:AttributeValue>{g}</saml:AttributeValue>"))
        .collect();
    let tmpl = format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r{t}" Version="2.0" IssueInstant="{now}" Destination="{ACS}" InResponseTo="{request_id}">
  <saml:Issuer>{IDP}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="_a{t}" Version="2.0" IssueInstant="{now}">
    <saml:Issuer>{IDP}</saml:Issuer>
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><ds:Reference URI="#_a{t}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:KeyName>idp</ds:KeyName></ds:KeyInfo></ds:Signature>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{name_id}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{later}" Recipient="{ACS}" InResponseTo="{request_id}"/></saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{before}" NotOnOrAfter="{later}"><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{now}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="username"><saml:AttributeValue>Ann</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="name"><saml:AttributeValue>Ann Example</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups">{groups}</saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
"##,
        now = instant(t),
        before = instant(t - 60),
        later = instant(t + 300),
    );
    std::fs::write(dir.join("tmpl.xml"), tmpl).unwrap();
    std::fs::write(dir.join("key.pem"), key).unwrap();
    let out = Command::new("xmlsec1")
        // a named key: xmlsec1 1.3 only uses keys that KeyInfo names
        .args(["--sign", "--privkey-pem:idp"])
        .arg(dir.join("key.pem"))
        .args([
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
            "--output",
        ])
        .arg(dir.join("signed.xml"))
        .arg(dir.join("tmpl.xml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "xmlsec1: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    STANDARD.encode(std::fs::read(dir.join("signed.xml")).unwrap())
}

/// Starts a sign-in as a browser: returns (state cookie, request ID,
/// RelayState).
async fn start(ctl: &zt_controller::Running) -> (String, String, String) {
    let (status, hs, _) =
        testing::admin_request(ctl, "GET", "/api/saml/login", &[], String::new()).await;
    assert_eq!(status, 302);
    let to = hs["location"].to_str().unwrap().to_string();
    assert!(
        to.starts_with("https://idp.example.test/sso?SAMLRequest="),
        "{to}"
    );
    let cookie = hs["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("SameSite=None") && cookie.contains("HttpOnly"));
    let cookie = cookie.split(';').next().unwrap().to_string();
    let req = STANDARD.decode(query(&to, "SAMLRequest")).unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(req.as_slice())
        .read_to_string(&mut xml)
        .unwrap();
    assert!(
        xml.contains(&format!("AssertionConsumerServiceURL=\"{ACS}\"")),
        "{xml}"
    );
    assert!(
        xml.contains(&format!("<saml:Issuer>{SP}</saml:Issuer>")),
        "{xml}"
    );
    let id = xml
        .split("ID=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    (cookie, id, query(&to, "RelayState"))
}

/// Posts the answer cross-site, without the console's X-ZenTrust header.
async fn post(
    ctl: &zt_controller::Running,
    cookie: &str,
    relay: &str,
    resp: &str,
) -> (u16, String, Option<String>) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", resp)
        .append_pair("RelayState", relay)
        .finish();
    let (status, hs, _) = testing::admin_request(
        ctl,
        "POST",
        "/api/saml/acs",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("sec-fetch-site", "cross-site"),
            ("cookie", cookie),
        ],
        body,
    )
    .await;
    let to = hs
        .get("location")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let session = hs
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("zt_session="))
        .map(|v| v.split(';').next().unwrap().to_string());
    (status, to, session)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saml_sign_in_end_to_end() {
    if !have_xmlsec() {
        return;
    }
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let admin = testing::session_cookie(&ctl.app, owner).await;
    let call = |m: &'static str, p: &'static str, b: Option<Value>| {
        let admin = admin.clone();
        let ctl = &ctl;
        async move { testing::admin_call(ctl, m, p, Some(&admin), b).await }
    };
    let dir = testing::temp_dir("saml");
    let (cert, key) = zt_tls::controller_identity(vec!["idp.example.test".into()]).unwrap();

    assert_eq!(
        call("GET", "/api/saml/info", None).await.1["enabled"],
        false
    );
    let (_, mut settings) = call("GET", "/api/settings", None).await;
    settings["saml"] = json!({
        "idp_entity_id": IDP,
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_certificate": "not a certificate",
        "sp_entity_id": SP,
        "acs_url": ACS,
        "username_attribute": "username",
        "display_name_attribute": "name",
        "groups_attribute": "groups",
        "auto_create": false,
        "trust_idp_mfa": true,
    });
    let (status, body) = call("PUT", "/api/settings", Some(settings.clone())).await;
    assert_eq!(status, 400, "{body}");
    settings["saml"]["idp_certificate"] = json!(cert);
    let (status, body) = call("PUT", "/api/settings", Some(settings.clone())).await;
    assert_eq!(status, 204, "{body}");
    let (_, info) = call("GET", "/api/saml/info", None).await;
    assert_eq!(
        info,
        json!({ "enabled": true, "label": "Sign in with SAML" })
    );
    let (status, _, md) =
        testing::admin_request(&ctl, "GET", "/api/saml/metadata", &[], String::new()).await;
    assert_eq!(status, 200);
    let md = String::from_utf8(md).unwrap();
    assert!(
        md.contains(&format!("entityID=\"{SP}\"")) && md.contains(ACS),
        "{md}"
    );

    // no account and no auto-create: refused, and the refusal is audited
    let (c, id, relay) = start(&ctl).await;
    let resp = signed_response(&dir, &key, &id, "ann-1", &[]);
    let (status, to, session) = post(&ctl, &c, &relay, &resp).await;
    assert_eq!(status, 303);
    assert!(
        to.starts_with("/?sso_error=") && to.contains("no%20ZenTrust%20account"),
        "{to}"
    );
    assert!(session.is_none());

    // with an account: signed in, display name kept, groups follow
    zt_controller::create_user(&db, "ann", "another horse 456", None)
        .await
        .unwrap();
    for g in ["finance", "staff"] {
        let (s, b) = testing::admin_call(
            &ctl,
            "POST",
            "/api/groups",
            Some(&admin),
            Some(json!({ "name": g })),
        )
        .await;
        assert!(s == 200 || s == 201, "{b}");
    }
    let (c, id, relay) = start(&ctl).await;
    let resp = signed_response(&dir, &key, &id, "ann-1", &["finance", "unknown"]);
    let (status, to, session) = post(&ctl, &c, &relay, &resp).await;
    assert_eq!((status, to.as_str()), (303, "/"));
    let session = session.expect("a session cookie");
    let (status, me) = testing::admin_call(&ctl, "GET", "/api/me", Some(&session), None).await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["username"], "ann");
    let (_, users) = call("GET", "/api/users", None).await;
    let ann = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "ann")
        .unwrap();
    assert_eq!(ann["groups"], json!(["finance"]), "{ann}");

    // the same answer again: the request was used up
    let (status, to, session) = post(&ctl, &c, &relay, &resp).await;
    assert_eq!(status, 303);
    assert!(to.contains("sso_error") && session.is_none(), "{to}");

    // an answer to another browser's request
    let (_, id, relay) = start(&ctl).await;
    let (other, _, _) = start(&ctl).await;
    let resp = signed_response(&dir, &key, &id, "ann-1", &[]);
    let (_, to, session) = post(&ctl, &other, &relay, &resp).await;
    assert!(
        to.contains("not%20started%20in%20this%20browser") && session.is_none(),
        "{to}"
    );

    // signed by someone else's key
    let (c, id, relay) = start(&ctl).await;
    let (_, stranger) = zt_tls::controller_identity(vec!["evil.test".into()]).unwrap();
    let resp = signed_response(&dir, &stranger, &id, "ann-1", &[]);
    let (_, to, session) = post(&ctl, &c, &relay, &resp).await;
    assert!(
        to.contains("does%20not%20match") && session.is_none(),
        "{to}"
    );

    // the link holds: a different NameID claiming ann is refused
    let (c, id, relay) = start(&ctl).await;
    let resp = signed_response(&dir, &key, &id, "someone-else", &[]);
    let (_, to, session) = post(&ctl, &c, &relay, &resp).await;
    assert!(
        to.contains("linked%20to%20a%20different%20account") && session.is_none(),
        "{to}"
    );

    let (_, audit) = call("GET", "/api/audit?limit=200", None).await;
    let text = audit.to_string();
    assert!(text.contains("session.sso_refused"), "{text}");
    assert!(text.contains("\"saml\""), "{text}");
    assert!(text.contains("user.sso_linked"), "{text}");
    ctl.abort();
}

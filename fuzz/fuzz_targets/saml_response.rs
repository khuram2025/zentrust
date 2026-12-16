//! SAML responses posted by browsers, against a fixed certificate: the XML
//! reader and canonicalization never panic, and nothing made up passes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zt_controller::saml::{SamlConfig, check_response};
use zt_controller::xmldsig::{Doc, keys_from_pem};

const CERT: &str = include_str!("../../crates/zt-controller/src/testdata/saml/idp-rsa.crt");

fuzz_target!(|data: &[u8]| {
    let Ok(xml) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(doc) = Doc::parse(xml) {
        let _ = doc.exc_c14n(doc.root(), None, &["#default".into(), "xs".into()]);
    }
    let cfg = SamlConfig {
        idp_entity_id: "https://idp.example.test/saml".into(),
        idp_sso_url: "https://idp.example.test/sso".into(),
        idp_certificate: CERT.into(),
        sp_entity_id: "https://zt.example.test/api/saml/metadata".into(),
        acs_url: "https://zt.example.test/api/saml/acs".into(),
        username_attribute: None,
        display_name_attribute: None,
        groups_attribute: None,
        auto_create: false,
        trust_idp_mfa: false,
        label: String::new(),
    };
    let keys = keys_from_pem(CERT).unwrap();
    assert!(
        check_response(xml, &cfg, &keys, "_req1", 1_800_000_000).is_err(),
        "made-up response accepted"
    );
});

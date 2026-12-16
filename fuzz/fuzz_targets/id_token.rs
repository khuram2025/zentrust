//! ID tokens from the identity provider, against a fixed key set: parsing
//! never panics and nothing made up passes.
#![no_main]
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use libfuzzer_sys::fuzz_target;
use zt_controller::oidc::{Jwks, verify_id_token};

fuzz_target!(|data: &[u8]| {
    let Ok(token) = std::str::from_utf8(data) else {
        return;
    };
    let ed = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
    let jwks: Jwks = serde_json::from_value(serde_json::json!({ "keys": [
        { "kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": URL_SAFE_NO_PAD.encode(ed.verifying_key().to_bytes()) },
        { "kty": "EC", "crv": "P-256", "kid": "ec", "x": URL_SAFE_NO_PAD.encode([1u8; 32]), "y": URL_SAFE_NO_PAD.encode([2u8; 32]) },
        { "kty": "RSA", "kid": "rsa", "n": URL_SAFE_NO_PAD.encode([0xc5u8; 256]), "e": "AQAB" },
    ]}))
    .unwrap();
    assert!(
        verify_id_token(token, &jwks, "https://idp", "zt", "n1", 1_800_000_000).is_err(),
        "made-up token accepted"
    );
    // the key set itself comes from the network too
    let _ = serde_json::from_slice::<Jwks>(data);
});

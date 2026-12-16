//! Passkey answers from the browser: CBOR, authenticator data and the whole
//! assertion check against a fixed credential.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zt_controller::webauthn::{CredKey, cbor_decode, parse_auth_data, verify_assertion};

fuzz_target!(|data: &[u8]| {
    if let Some((_, used)) = cbor_decode(data) {
        assert!(used <= data.len());
    }
    let _ = parse_auth_data(data);
    // split into client data, authenticator data and signature
    let (a, rest) = data.split_at(data.len() / 3);
    let (b, c) = rest.split_at(rest.len() / 2);
    let key = CredKey {
        alg: -8,
        key: ed25519_dalek::SigningKey::from_bytes(&[5; 32])
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    assert!(
        verify_assertion(
            &key,
            0,
            a,
            b,
            c,
            b"challenge",
            "https://zt.example",
            "zt.example"
        )
        .is_err(),
        "forged assertion accepted"
    );
});

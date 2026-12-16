//! Everything that arrives on the WireGuard socket: frame classification,
//! relay frames, relay tokens and sealed discovery frames.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zt_wire::control::RelayToken;
use zt_wire::disco::DiscoKey;
use zt_wire::{Key32, classify, relay};

fuzz_target!(|data: &[u8]| {
    let _ = classify(data);
    if let Some((key, token)) = relay::decode_register(data) {
        // a token out of thin air never verifies
        let map_key = Key32(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(token.verify(&map_key, &key, 0).is_err());
    }
    if let Some((dst, payload)) = relay::decode_forward(data) {
        assert_eq!(
            relay::decode_forward(&relay::encode_forward(&dst, payload)),
            Some((dst, payload))
        );
    }
    let _ = relay::decode_deliver(data);
    let _ = RelayToken::from_bytes(data);
    if let Some(sender) = DiscoKey::sender(data) {
        // without the sender's key nothing opens
        let me = DiscoKey::from_secret_bytes([7; 32]);
        assert!(me.open(&sender, data).is_none());
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Key32::from_base64(s);
    }
});

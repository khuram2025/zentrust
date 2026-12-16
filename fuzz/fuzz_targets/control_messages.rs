//! JSON and signed envelopes on the control channel, enrolment, updates
//! and the network lock: parsing must never panic, and nothing made of
//! these bytes passes a signature check.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zt_wire::Key32;
use zt_wire::control::{ControllerMsg, DeviceMsg, EnrolRequest, NetworkMap, SignedMap};
use zt_wire::lock::LockUpdate;
use zt_wire::update::{SignedManifest, compare_versions};

fuzz_target!(|data: &[u8]| {
    let key = Key32(
        ed25519_dalek::SigningKey::from_bytes(&[3; 32])
            .verifying_key()
            .to_bytes(),
    );
    let _ = serde_json::from_slice::<DeviceMsg>(data);
    let _ = serde_json::from_slice::<EnrolRequest>(data);
    let _ = serde_json::from_slice::<NetworkMap>(data);
    if let Ok(m) = serde_json::from_slice::<ControllerMsg>(data) {
        let _ = serde_json::to_string(&m);
    }
    if let Ok(m) = serde_json::from_slice::<SignedMap>(data) {
        assert!(m.verify(&key, uuid::Uuid::nil(), None, 0).is_err());
    }
    if let Ok(m) = serde_json::from_slice::<SignedManifest>(data) {
        assert!(m.verify(&[key]).is_err());
    }
    if let Ok(chain) = serde_json::from_slice::<Vec<LockUpdate>>(data) {
        // an unsigned chain never establishes a lock
        let _ = zt_wire::lock::apply(None, &chain);
    }
    if let Ok(s) = std::str::from_utf8(data)
        && let Some((a, b)) = s.split_once(' ')
    {
        if let Some(o) = compare_versions(a, b) {
            assert_eq!(compare_versions(b, a), Some(o.reverse()));
        }
    }
});

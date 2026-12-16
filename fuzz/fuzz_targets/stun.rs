//! STUN messages from anyone on the internet (edge) or the path (node).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = zt_stun::is_stun(data);
    if let Some(tx) = zt_stun::decode_binding_request(data) {
        // what the edge sends back must parse as a response to it
        let resp = zt_stun::encode_binding_response(&tx, "203.0.113.7:41641".parse().unwrap());
        assert_eq!(
            zt_stun::decode_binding_response(&resp).map(|r| r.0),
            Some(tx)
        );
    }
    let _ = zt_stun::decode_binding_response(data);
});

//! The node's private DNS answers whatever arrives on its tunnel address.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zt_wire::control::{DnsConfig, DnsRecord};

fuzz_target!(|data: &[u8]| {
    let cfg = DnsConfig {
        domain: "zt.internal".into(),
        records: vec![DnsRecord {
            name: "laptop.zt.internal".into(),
            ip: "100.64.0.2".parse().unwrap(),
        }],
    };
    if let Some(a) = zt_node::dns::answer(data, &cfg) {
        // an answer keeps the query's id and is marked as a response
        assert!(a.len() >= 12 && a[..2] == data[..2] && a[2] & 0x80 != 0);
    }
    let _ = zt_node::dns::handle_packet(data, &cfg);
});

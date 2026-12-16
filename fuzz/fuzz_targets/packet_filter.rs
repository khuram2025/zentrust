//! The stateful filter on every overlay packet: a sequence of packets, each
//! either sent or received, must never panic, and with no access list
//! nothing is ever allowed (default deny).
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use zt_policy::filter::{PacketFilter, PeerAcl};
use zt_policy::{Ipv4Net, Port};

fuzz_target!(|data: &[u8]| {
    let me: Ipv4Net = "100.64.0.1/32".parse().unwrap();
    let peer: Ipv4Net = "100.64.0.2/32".parse().unwrap();
    let lan: Ipv4Net = "10.0.0.0/24".parse().unwrap();
    let ports = |s: &[&str]| s.iter().map(|p| p.parse().unwrap()).collect::<Vec<Port>>();
    let mut f = PacketFilter::new();
    f.set_acls(HashMap::from([(
        1u8,
        PeerAcl {
            outbound: vec![(peer, ports(&["tcp:22", "udp:53", "icmp"]))],
            inbound: vec![(me, ports(&["tcp:443"])), (lan, ports(&["udp:1000-2000"]))],
        },
    )]));
    let mut closed: PacketFilter<u8> = PacketFilter::new();
    let t0 = Instant::now();
    // records: [flags][len][bytes...]
    let mut i = 0;
    let mut step = 0u64;
    while i + 2 <= data.len() {
        let (flags, len) = (data[i], usize::from(data[i + 1]));
        i += 2;
        let pkt = &data[i..(i + len).min(data.len())];
        i += len;
        step += u64::from(flags >> 2);
        let now = t0 + Duration::from_secs(step);
        let peer_id = if flags & 2 == 0 { 1 } else { 2 };
        if flags & 1 == 0 {
            let _ = f.outbound(&peer_id, pkt, now);
            assert!(closed.outbound(&peer_id, pkt, now).is_err(), "default deny");
        } else {
            let _ = f.inbound(&peer_id, pkt, now);
            assert!(closed.inbound(&peer_id, pkt, now).is_err(), "default deny");
        }
    }
    assert!(f.flow_count() <= zt_policy::filter::MAX_FLOWS);
});

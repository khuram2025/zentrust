//! Stateful packet filter run by the client on every overlay packet.
//!
//! Each peer has an access list for each direction, built from the signed
//! network map. A packet that a list allows opens a flow; packets of an open
//! flow pass in both directions, which is how replies get through without a
//! rule of their own. Everything else is dropped. The filter is sans-IO: the
//! caller passes the packet and the current time.

use crate::{Ipv4Net, Port, Proto};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Most flows tracked at once. New flows beyond this are refused (fail
/// closed); flows already open keep working.
pub const MAX_FLOWS: usize = 65_536;

const TCP_IDLE: Duration = Duration::from_secs(2 * 60 * 60);
const TCP_CLOSING: Duration = Duration::from_secs(10);
const UDP_IDLE: Duration = Duration::from_secs(120);
const ICMP_IDLE: Duration = Duration::from_secs(30);
const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// What a peer may send or receive: destination prefixes and ports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerAcl {
    /// Destinations this device may open towards the peer.
    pub outbound: Vec<(Ipv4Net, Vec<Port>)>,
    /// Destinations on this device's side the peer may open.
    pub inbound: Vec<(Ipv4Net, Vec<Port>)>,
}

/// Why a packet was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    /// Not IPv4 or too short to parse.
    Malformed,
    /// No access list allows it and no flow matches.
    NotAllowed,
    /// The flow table is full.
    TableFull,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: Proto,
    local: Ipv4Addr,
    local_port: u16,
    remote: Ipv4Addr,
    remote_port: u16,
}

/// The parts of an IPv4 packet the filter looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Meta {
    proto: Proto,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    /// Source and destination ports, or ICMP echo id twice. `None` for
    /// non-first fragments and protocols without ports.
    ports: Option<(u16, u16)>,
    tcp_fin_or_rst: bool,
    echo_request: bool,
    /// For ICMP errors: the flow key of the packet that caused the error,
    /// seen from the side that sent that packet.
    icmp_error_of: Option<FlowKey>,
}

fn parse(p: &[u8]) -> Option<Meta> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if ihl < 20 || p.len() < ihl {
        return None;
    }
    let proto = Proto::from_number(p[9]);
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let frag_offset = u16::from_be_bytes([p[6], p[7]]) & 0x1fff;
    let l4 = &p[ihl..];
    let mut m = Meta {
        proto,
        src,
        dst,
        ports: None,
        tcp_fin_or_rst: false,
        echo_request: false,
        icmp_error_of: None,
    };
    if frag_offset != 0 {
        return Some(m);
    }
    match proto {
        Proto::Tcp | Proto::Udp => {
            if l4.len() < 4 {
                return None;
            }
            m.ports = Some((
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
            ));
            if proto == Proto::Tcp {
                if l4.len() < 14 {
                    return None;
                }
                m.tcp_fin_or_rst = l4[13] & 0x05 != 0;
            }
        }
        Proto::Icmp => {
            if l4.len() < 8 {
                return None;
            }
            match l4[0] {
                // echo request / reply: the identifier pairs them
                0 | 8 => {
                    let id = u16::from_be_bytes([l4[4], l4[5]]);
                    m.echo_request = l4[0] == 8;
                    m.ports = Some((id, id));
                }
                // destination unreachable, time exceeded: carry the header
                // of the packet that caused them
                3 | 11 => {
                    let inner =
                        parse(&l4[8..]).filter(|i| i.ports.is_some() || i.proto != Proto::Icmp)?;
                    let (sp, dp) = inner.ports.unwrap_or((0, 0));
                    m.icmp_error_of = Some(FlowKey {
                        proto: inner.proto,
                        local: inner.src,
                        local_port: sp,
                        remote: inner.dst,
                        remote_port: dp,
                    });
                }
                _ => {}
            }
        }
        Proto::Other(_) => {}
    }
    Some(m)
}

fn allowed(acl: &[(Ipv4Net, Vec<Port>)], m: &Meta) -> bool {
    let dport = m.ports.map(|(_, d)| d);
    acl.iter().any(|(net, ports)| {
        net.covers(m.dst)
            && ports.iter().any(|p| {
                if m.ports.is_none() && matches!(m.proto, Proto::Tcp | Proto::Udp) {
                    // a later fragment: only "any" can vouch for it
                    *p == Port::Any
                } else {
                    p.matches(m.proto, dport)
                }
            })
    })
}

/// Most flow events held between two [`PacketFilter::take_events`] calls;
/// later ones are only counted.
pub const MAX_EVENTS: usize = 4096;

/// A connection the filter opened or a packet it refused, for the flow
/// log. Packets of a flow that is already open are not events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowEvent<K> {
    /// The peer the packet goes to or comes from.
    pub peer: K,
    /// This device sends it.
    pub outbound: bool,
    /// Protocol.
    pub proto: Proto,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// Destination port (TCP and UDP).
    pub port: Option<u16>,
    /// Let through (a new flow) or refused.
    pub allowed: bool,
}

/// Protocol, source, destination and destination port of an IPv4 packet,
/// as the filter reads them.
pub fn describe(pkt: &[u8]) -> Option<(Proto, Ipv4Addr, Ipv4Addr, Option<u16>)> {
    let m = parse(pkt)?;
    let port = match m.proto {
        Proto::Tcp | Proto::Udp => m.ports.map(|(_, d)| d),
        _ => None,
    };
    Some((m.proto, m.src, m.dst, port))
}

/// The per-device packet filter.
#[derive(Debug)]
pub struct PacketFilter<K> {
    acl: HashMap<K, PeerAcl>,
    flows: HashMap<(K, FlowKey), Instant>,
    last_sweep: Option<Instant>,
    /// Flow events since the last take, while recording.
    events: Option<Vec<FlowEvent<K>>>,
    /// Events not kept because the buffer was full.
    events_lost: u64,
}

impl<K: Hash + Eq + Clone> Default for PacketFilter<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Hash + Eq + Clone> PacketFilter<K> {
    /// An empty filter: everything is dropped.
    pub fn new() -> Self {
        Self {
            acl: HashMap::new(),
            flows: HashMap::new(),
            last_sweep: None,
            events: None,
            events_lost: 0,
        }
    }

    /// Starts or stops recording flow events. Off by default.
    pub fn record_flows(&mut self, on: bool) {
        match (on, self.events.is_some()) {
            (true, false) => self.events = Some(Vec::new()),
            (false, true) => {
                self.events = None;
                self.events_lost = 0;
            }
            _ => {}
        }
    }

    /// Flow events since the last call, and how many were not kept.
    pub fn take_events(&mut self) -> (Vec<FlowEvent<K>>, u64) {
        let lost = std::mem::take(&mut self.events_lost);
        (
            self.events.as_mut().map(std::mem::take).unwrap_or_default(),
            lost,
        )
    }

    fn event(&mut self, peer: &K, out: bool, m: &Meta, allowed: bool) {
        let Some(ev) = self.events.as_mut() else {
            return;
        };
        if ev.len() >= MAX_EVENTS {
            self.events_lost += 1;
            return;
        }
        ev.push(FlowEvent {
            peer: peer.clone(),
            outbound: out,
            proto: m.proto,
            src: m.src,
            dst: m.dst,
            port: match m.proto {
                Proto::Tcp | Proto::Udp => m.ports.map(|(_, d)| d),
                _ => None,
            },
            allowed,
        });
    }

    /// Replaces the access lists, for example after a new network map.
    /// Open flows that the new lists no longer allow are closed, so revoking
    /// access also cuts connections that are already established.
    pub fn set_acls(&mut self, acl: HashMap<K, PeerAcl>) {
        self.acl = acl;
        let acl = &self.acl;
        self.flows.retain(|(peer, k), _| {
            let Some(a) = acl.get(peer) else {
                return false;
            };
            let m = Meta {
                proto: k.proto,
                src: k.local,
                dst: k.remote,
                ports: Some((k.local_port, k.remote_port)),
                tcp_fin_or_rst: false,
                echo_request: false,
                icmp_error_of: None,
            };
            let rev = Meta {
                src: k.remote,
                dst: k.local,
                ports: Some((k.remote_port, k.local_port)),
                ..m
            };
            allowed(&a.outbound, &m) || allowed(&a.inbound, &rev)
        });
    }

    /// Number of open flows.
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Whether the rules let this device open what `pkt` opens to `peer`.
    /// Opens and records nothing.
    pub fn permits(&self, peer: &K, pkt: &[u8]) -> bool {
        parse(pkt)
            .zip(self.acl.get(peer))
            .is_some_and(|(m, acl)| allowed(&acl.outbound, &m))
    }

    /// Checks a packet this device wants to send to `peer`.
    pub fn outbound(&mut self, peer: &K, pkt: &[u8], now: Instant) -> Result<(), Drop> {
        self.check(peer, pkt, now, true)
    }

    /// Checks a packet that arrived from `peer`. The caller has already
    /// checked that the source address belongs to that peer.
    pub fn inbound(&mut self, peer: &K, pkt: &[u8], now: Instant) -> Result<(), Drop> {
        self.check(peer, pkt, now, false)
    }

    fn check(&mut self, peer: &K, pkt: &[u8], now: Instant, out: bool) -> Result<(), Drop> {
        self.sweep(now);
        let m = parse(pkt).ok_or(Drop::Malformed)?;
        let (local, remote) = if out { (m.src, m.dst) } else { (m.dst, m.src) };
        let (lp, rp) = match m.ports {
            Some((s, d)) if out => (s, d),
            Some((s, d)) => (d, s),
            None => (0, 0),
        };
        let key = FlowKey {
            proto: m.proto,
            local,
            local_port: lp,
            remote,
            remote_port: rp,
        };
        let ttl = |m: &Meta| match m.proto {
            Proto::Tcp if m.tcp_fin_or_rst => TCP_CLOSING,
            Proto::Tcp => TCP_IDLE,
            Proto::Icmp => ICMP_IDLE,
            _ => UDP_IDLE,
        };

        // an ICMP error about a flow we know passes, and only towards the
        // host that sent the packet it is about: otherwise a peer with any
        // open flow could aim ICMP errors (with any payload) at hosts its
        // rules do not reach, such as a gateway's LAN
        if let Some(orig) = m.icmp_error_of {
            if m.dst != orig.local {
                return Err(Drop::NotAllowed);
            }
            let orig = if out {
                // we report an error about a packet the peer sent us
                FlowKey {
                    local: orig.remote,
                    local_port: orig.remote_port,
                    remote: orig.local,
                    remote_port: orig.local_port,
                    ..orig
                }
            } else {
                orig
            };
            return if self
                .flows
                .get(&(peer.clone(), orig))
                .is_some_and(|exp| *exp > now)
            {
                Ok(())
            } else {
                Err(Drop::NotAllowed)
            };
        }

        // Each echo request must be authorized in its own direction. An
        // established echo flow admits replies, never a new reverse request.
        if !m.echo_request
            && m.ports.is_some()
            && let Some(exp) = self.flows.get_mut(&(peer.clone(), key))
            && *exp > now
        {
            *exp = now + ttl(&m);
            return Ok(());
        }
        let permitted = self.acl.get(peer).is_some_and(|acl| {
            let list = if out { &acl.outbound } else { &acl.inbound };
            allowed(list, &m)
        });
        if !permitted {
            self.event(peer, out, &m, false);
            return Err(Drop::NotAllowed);
        }
        if m.ports.is_some() && !m.tcp_fin_or_rst {
            let k = (peer.clone(), key);
            if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&k) {
                return Err(Drop::TableFull);
            }
            // a flow that had expired but was not swept yet opens anew
            if self
                .flows
                .insert(k, now + ttl(&m))
                .is_none_or(|exp| exp <= now)
            {
                self.event(peer, out, &m, true);
            }
        }
        Ok(())
    }

    fn sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|t| now.saturating_duration_since(t) < SWEEP_EVERY)
            && self.flows.len() < MAX_FLOWS
        {
            return;
        }
        self.last_sweep = Some(now);
        self.flows.retain(|_, exp| *exp > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

    fn ip(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        let total = (20 + l4.len()) as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p.extend_from_slice(l4);
        p
    }

    fn tcp(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16, flags: u8) -> Vec<u8> {
        let mut l4 = vec![0u8; 20];
        l4[0..2].copy_from_slice(&sp.to_be_bytes());
        l4[2..4].copy_from_slice(&dp.to_be_bytes());
        l4[12] = 0x50;
        l4[13] = flags;
        ip(6, src, dst, &l4)
    }

    fn udp(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16) -> Vec<u8> {
        let mut l4 = vec![0u8; 8];
        l4[0..2].copy_from_slice(&sp.to_be_bytes());
        l4[2..4].copy_from_slice(&dp.to_be_bytes());
        ip(17, src, dst, &l4)
    }

    fn echo(src: Ipv4Addr, dst: Ipv4Addr, reply: bool, id: u16) -> Vec<u8> {
        let mut l4 = vec![0u8; 8];
        l4[0] = if reply { 0 } else { 8 };
        l4[4..6].copy_from_slice(&id.to_be_bytes());
        ip(1, src, dst, &l4)
    }

    fn filter(out: &[&str], inb: &[&str]) -> PacketFilter<u8> {
        let ports = |v: &[&str]| v.iter().map(|s| s.parse().unwrap()).collect::<Vec<Port>>();
        let mut f = PacketFilter::new();
        f.set_acls(HashMap::from([(
            7u8,
            PeerAcl {
                outbound: vec![(Ipv4Net::host(PEER), ports(out))],
                inbound: vec![(Ipv4Net::host(ME), ports(inb))],
            },
        )]));
        f
    }

    #[test]
    fn outbound_grant_lets_replies_back_only() {
        let now = Instant::now();
        let mut f = filter(&["tcp:5432"], &[]);
        assert_eq!(
            f.outbound(&7, &tcp(ME, 40000, PEER, 5432, 0x02), now),
            Ok(())
        );
        assert_eq!(
            f.inbound(&7, &tcp(PEER, 5432, ME, 40000, 0x12), now),
            Ok(())
        );
        // the peer may not open its own connection back
        assert_eq!(
            f.inbound(&7, &tcp(PEER, 5432, ME, 22, 0x02), now),
            Err(Drop::NotAllowed)
        );
        // nor may we reach other ports
        assert_eq!(
            f.outbound(&7, &tcp(ME, 40001, PEER, 22, 0x02), now),
            Err(Drop::NotAllowed)
        );
        // unknown peer
        assert_eq!(
            f.outbound(&9, &tcp(ME, 40000, PEER, 5432, 0x02), now),
            Err(Drop::NotAllowed)
        );
    }

    #[test]
    fn inbound_grant_lets_replies_out() {
        let now = Instant::now();
        let mut f = filter(&[], &["udp:53"]);
        assert_eq!(f.inbound(&7, &udp(PEER, 5555, ME, 53), now), Ok(()));
        assert_eq!(f.outbound(&7, &udp(ME, 53, PEER, 5555), now), Ok(()));
        assert_eq!(
            f.outbound(&7, &udp(ME, 53, PEER, 5556), now),
            Err(Drop::NotAllowed)
        );
    }

    #[test]
    fn flows_expire() {
        let now = Instant::now();
        let mut f = filter(&["udp:9"], &[]);
        f.outbound(&7, &udp(ME, 1000, PEER, 9), now).unwrap();
        let later = now + UDP_IDLE + Duration::from_secs(1);
        assert_eq!(
            f.inbound(&7, &udp(PEER, 9, ME, 1000), later),
            Err(Drop::NotAllowed)
        );
    }

    #[test]
    fn icmp_echo_and_errors() {
        let now = Instant::now();
        let mut f = filter(&["icmp", "udp:9"], &[]);
        f.outbound(&7, &echo(ME, PEER, false, 77), now).unwrap();
        assert_eq!(f.inbound(&7, &echo(PEER, ME, true, 77), now), Ok(()));
        assert_eq!(
            f.inbound(&7, &echo(PEER, ME, false, 77), now),
            Err(Drop::NotAllowed)
        );
        let mut receiving = filter(&[], &["icmp"]);
        assert_eq!(
            receiving.inbound(&7, &echo(PEER, ME, false, 77), now),
            Ok(())
        );
        assert_eq!(
            receiving.outbound(&7, &echo(ME, PEER, true, 77), now),
            Ok(())
        );
        assert_eq!(
            receiving.outbound(&7, &echo(ME, PEER, false, 77), now),
            Err(Drop::NotAllowed)
        );
        assert_eq!(
            f.inbound(&7, &echo(PEER, ME, false, 78), now),
            Err(Drop::NotAllowed),
            "peer may not ping us"
        );
        // port unreachable for a UDP flow we opened
        let sent = udp(ME, 1000, PEER, 9);
        f.outbound(&7, &sent, now).unwrap();
        let mut l4 = vec![3u8, 3, 0, 0, 0, 0, 0, 0];
        l4.extend_from_slice(&sent[..28]);
        assert_eq!(f.inbound(&7, &ip(1, PEER, ME, &l4), now), Ok(()));
        // an error about a flow that never existed
        let mut l4 = vec![3u8, 3, 0, 0, 0, 0, 0, 0];
        l4.extend_from_slice(&udp(ME, 1001, PEER, 9)[..28]);
        assert_eq!(
            f.inbound(&7, &ip(1, PEER, ME, &l4), now),
            Err(Drop::NotAllowed)
        );
        // an error about a real flow, aimed at someone other than the host
        // that sent the packet (a LAN host behind this gateway)
        let mut l4 = vec![3u8, 4, 0, 0, 0, 0, 0, 0];
        l4.extend_from_slice(&sent[..28]);
        let lan = Ipv4Addr::new(10, 0, 0, 5);
        assert_eq!(
            f.inbound(&7, &ip(1, PEER, lan, &l4), now),
            Err(Drop::NotAllowed)
        );
    }

    #[test]
    fn icmp_errors_we_send_go_to_the_sender_only() {
        let now = Instant::now();
        let mut f = filter(&[], &["udp:53"]);
        let got = udp(PEER, 5555, ME, 53);
        f.inbound(&7, &got, now).unwrap();
        // a router on our side reports that the peer's packet went nowhere
        let mut l4 = vec![3u8, 1, 0, 0, 0, 0, 0, 0];
        l4.extend_from_slice(&got[..28]);
        let router = Ipv4Addr::new(10, 0, 0, 1);
        assert_eq!(f.outbound(&7, &ip(1, router, PEER, &l4), now), Ok(()));
        // the same error addressed to another host on the peer's side
        let other = Ipv4Addr::new(100, 64, 0, 3);
        assert_eq!(
            f.outbound(&7, &ip(1, router, other, &l4), now),
            Err(Drop::NotAllowed)
        );
    }

    #[test]
    fn new_acls_cut_existing_flows() {
        let now = Instant::now();
        let mut f = filter(&["tcp:22"], &[]);
        f.outbound(&7, &tcp(ME, 40000, PEER, 22, 0x02), now)
            .unwrap();
        assert_eq!(f.flow_count(), 1);
        f.set_acls(HashMap::new());
        assert_eq!(f.flow_count(), 0);
        assert_eq!(
            f.inbound(&7, &tcp(PEER, 22, ME, 40000, 0x12), now),
            Err(Drop::NotAllowed)
        );
    }

    #[test]
    fn flow_events_count_new_flows_and_refusals_only() {
        let now = Instant::now();
        let mut f = filter(&["tcp:22"], &[]);
        // not recording: nothing is kept
        f.outbound(&7, &tcp(ME, 40000, PEER, 22, 0x02), now)
            .unwrap();
        assert_eq!(f.take_events(), (vec![], 0));
        f.record_flows(true);
        f.outbound(&7, &tcp(ME, 40001, PEER, 22, 0x02), now)
            .unwrap();
        // the reply and later packets ride on the open flow
        f.inbound(&7, &tcp(PEER, 22, ME, 40001, 0x12), now).unwrap();
        f.outbound(&7, &tcp(ME, 40001, PEER, 22, 0x10), now)
            .unwrap();
        let _ = f.outbound(&7, &tcp(ME, 40002, PEER, 23, 0x02), now);
        let _ = f.inbound(&9, &udp(PEER, 5, ME, 53), now);
        let (ev, lost) = f.take_events();
        assert_eq!(lost, 0);
        assert_eq!(
            ev.iter()
                .map(|e| (e.peer, e.outbound, e.port, e.allowed))
                .collect::<Vec<_>>(),
            vec![
                (7, true, Some(22), true),
                (7, true, Some(23), false),
                (9, false, Some(53), false)
            ]
        );
        assert_eq!(ev[0].dst, PEER);
        // asking what is allowed opens and records nothing
        let open = f.flow_count();
        assert!(f.permits(&7, &tcp(ME, 40003, PEER, 22, 0x02)));
        assert!(!f.permits(&7, &tcp(ME, 40003, PEER, 23, 0x02)));
        assert!(!f.permits(&9, &tcp(ME, 40003, PEER, 22, 0x02)));
        assert_eq!(f.flow_count(), open);
        assert!(f.take_events().0.is_empty(), "taking empties the buffer");
        // the buffer is bounded; the rest is counted
        for i in 0..(MAX_EVENTS as u16 + 10) {
            let _ = f.outbound(&7, &tcp(ME, 1000 + i, PEER, 80, 0x02), now);
        }
        let (ev, lost) = f.take_events();
        assert_eq!((ev.len(), lost), (MAX_EVENTS, 10));
        assert_eq!(
            describe(&udp(ME, 1, PEER, 53)),
            Some((Proto::Udp, ME, PEER, Some(53)))
        );
    }

    #[test]
    fn fragments_and_junk() {
        let now = Instant::now();
        let mut f = filter(&["tcp:22"], &[]);
        let mut frag = tcp(ME, 40000, PEER, 22, 0x02);
        frag[6..8].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(f.outbound(&7, &frag, now), Err(Drop::NotAllowed));
        assert_eq!(f.outbound(&7, &[0x60; 40], now), Err(Drop::Malformed));
        assert_eq!(f.outbound(&7, &[0x45; 10], now), Err(Drop::Malformed));
        let mut f = filter(&["any"], &[]);
        assert_eq!(f.outbound(&7, &frag, now), Ok(()));
    }
}

//! Connection reports for the controller's flow log and rule counters.
//!
//! The packet filter records each connection it opens and each packet it
//! refuses (see `zt_policy::filter::FlowEvent`); the runtime also counts
//! packets towards mesh addresses that are no peer of this device, which
//! is how a deny that removes a peer entirely shows up. This module
//! aggregates them by ends, protocol, port and verdict until the control
//! client sends a report. Only controllers whose map asks for reports
//! ([`zt_wire::control::NetworkMap::flows`]) get them.
//!
//! Memory is bounded: at most [`MAX_KEYS`] distinct records are held; the
//! rest are counted as lost and reported as such.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zt_wire::control::FlowRecord;

/// Most distinct records held between two reports.
pub const MAX_KEYS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    outbound: bool,
    peer: Option<Uuid>,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    port: Option<u16>,
    allowed: bool,
}

/// Connections seen since the last report.
#[derive(Debug, Default)]
pub struct Tally {
    seen: BTreeMap<Key, (u32, u64, u64)>,
    lost: u64,
}

/// The tally shared by the runtime and the control client.
pub type Shared = Arc<Mutex<Tally>>;

/// One connection or refused packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// This device sent the first packet.
    pub outbound: bool,
    /// The peer, if known.
    pub peer: Option<Uuid>,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// IP protocol number.
    pub proto: u8,
    /// Destination port.
    pub port: Option<u16>,
    /// Let through.
    pub allowed: bool,
}

impl Tally {
    /// Counts one connection at `now` (Unix seconds).
    pub fn add(&mut self, s: Seen, now: u64) {
        let key = Key {
            outbound: s.outbound,
            peer: s.peer,
            src: s.src,
            dst: s.dst,
            proto: s.proto,
            port: s.port,
            allowed: s.allowed,
        };
        if let Some((n, _, last)) = self.seen.get_mut(&key) {
            *n = n.saturating_add(1);
            *last = now;
            return;
        }
        if self.seen.len() >= MAX_KEYS {
            self.lost += 1;
            return;
        }
        self.seen.insert(key, (1, now, now));
    }

    /// Counts events the filter could not keep.
    pub fn add_lost(&mut self, n: u64) {
        self.lost = self.lost.saturating_add(n);
    }

    /// Takes up to `max` records, refusals first (they are rarer and matter
    /// more), and the count of everything else as lost. Empties the tally.
    pub fn drain(&mut self, max: usize) -> (Vec<FlowRecord>, u64) {
        let mut all: Vec<(Key, (u32, u64, u64))> =
            std::mem::take(&mut self.seen).into_iter().collect();
        all.sort_by_key(|(k, (n, _, _))| (k.allowed, std::cmp::Reverse(*n)));
        let mut lost = std::mem::take(&mut self.lost);
        if all.len() > max {
            lost += all[max..]
                .iter()
                .map(|(_, (n, _, _))| u64::from(*n))
                .sum::<u64>();
            all.truncate(max);
        }
        let records = all
            .into_iter()
            .map(|(k, (count, first, last))| FlowRecord {
                outbound: k.outbound,
                peer: k.peer,
                src: k.src,
                dst: k.dst,
                proto: k.proto,
                port: k.port,
                allowed: k.allowed,
                count,
                first,
                last,
            })
            .collect();
        (records, lost)
    }

    /// Whether there is anything to report.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty() && self.lost == 0
    }
}

/// The IP protocol number of a filter protocol.
pub fn proto_number(p: zt_policy::Proto) -> u8 {
    match p {
        zt_policy::Proto::Icmp => 1,
        zt_policy::Proto::Tcp => 6,
        zt_policy::Proto::Udp => 17,
        zt_policy::Proto::Other(n) => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(port: u16, allowed: bool) -> Seen {
        Seen {
            outbound: true,
            peer: None,
            src: Ipv4Addr::new(100, 64, 0, 1),
            dst: Ipv4Addr::new(100, 64, 0, 2),
            proto: 6,
            port: Some(port),
            allowed,
        }
    }

    #[test]
    fn aggregates_bounds_and_puts_refusals_first() {
        let mut t = Tally::default();
        assert!(t.is_empty());
        t.add(seen(22, true), 10);
        t.add(seen(22, true), 15);
        t.add(seen(23, false), 12);
        let (r, lost) = t.drain(10);
        assert_eq!(lost, 0);
        assert_eq!(r.len(), 2);
        assert!(!r[0].allowed && r[0].port == Some(23));
        assert_eq!((r[1].count, r[1].first, r[1].last), (2, 10, 15));
        assert!(t.is_empty(), "draining empties it");
        // a report holds at most `max`; the rest is counted
        for p in 1..=5 {
            t.add(seen(p, true), 1);
        }
        t.add(seen(1, true), 2);
        t.add_lost(4);
        let (r, lost) = t.drain(2);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].port, Some(1), "busiest first among equals");
        assert_eq!(lost, 4 + 3);
        // memory is bounded too
        for p in 0..(MAX_KEYS as u16 + 3) {
            t.add(seen(p, false), 1);
        }
        let (r, lost) = t.drain(usize::MAX);
        assert_eq!((r.len(), lost), (MAX_KEYS, 3));
    }
}

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Transport protocol of a packet, as the filter sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    /// ICMP.
    Icmp,
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// Any other IP protocol number.
    Other(u8),
}

impl Proto {
    /// From the IPv4 protocol field.
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Proto::Icmp,
            6 => Proto::Tcp,
            17 => Proto::Udp,
            n => Proto::Other(n),
        }
    }
}

/// What a rule allows: all traffic, ICMP, or a TCP or UDP port range.
///
/// Written as `any`, `icmp`, `tcp:22`, `tcp:8000-8100`, `udp:53` or
/// `tcp:*` / `udp:*` for every port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Port {
    /// Every protocol and port.
    Any,
    /// ICMP (echo and errors).
    Icmp,
    /// TCP destination ports `lo..=hi`.
    Tcp(u16, u16),
    /// UDP destination ports `lo..=hi`.
    Udp(u16, u16),
}

impl Port {
    /// Whether a packet with this protocol and destination port matches.
    pub fn matches(&self, proto: Proto, dst_port: Option<u16>) -> bool {
        match (self, proto) {
            (Port::Any, _) => true,
            (Port::Icmp, Proto::Icmp) => true,
            (Port::Tcp(lo, hi), Proto::Tcp) | (Port::Udp(lo, hi), Proto::Udp) => {
                dst_port.is_some_and(|p| (*lo..=*hi).contains(&p))
            }
            _ => false,
        }
    }

    /// Whether `self` allows everything `other` allows.
    pub fn covers(&self, other: &Port) -> bool {
        match (self, other) {
            (Port::Any, _) => true,
            (Port::Icmp, Port::Icmp) => true,
            (Port::Tcp(a, b), Port::Tcp(c, d)) | (Port::Udp(a, b), Port::Udp(c, d)) => {
                a <= c && d <= b
            }
            _ => false,
        }
    }

    /// Sorts, removes duplicates and drops entries another entry covers.
    pub fn normalise(ports: &mut Vec<Port>) {
        ports.sort();
        ports.dedup();
        if ports.contains(&Port::Any) {
            *ports = vec![Port::Any];
            return;
        }
        let all = ports.clone();
        ports.retain(|p| !all.iter().any(|q| q != p && q.covers(p)));
    }

    /// What `have` allows that `deny` does not, as ports that every client
    /// can parse. `any` minus anything loses IP protocols other than ICMP,
    /// TCP and UDP, which a port list cannot name: the result is narrower,
    /// never wider, than the exact difference.
    pub fn subtract(have: &[Port], deny: &[Port]) -> Vec<Port> {
        let mut set = PortSet::of(have);
        set.remove(&PortSet::of(deny));
        set.ports()
    }

    /// Whether the two share any traffic.
    pub fn intersects(&self, other: &Port) -> bool {
        let mut a = PortSet::of(std::slice::from_ref(self));
        let before = a.clone();
        a.remove(&PortSet::of(std::slice::from_ref(other)));
        a != before
    }
}

/// Ports as sets of ranges, for subtraction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PortSet {
    /// IP protocols other than ICMP, TCP and UDP (only `any` has them).
    other: bool,
    icmp: bool,
    tcp: Vec<(u32, u32)>,
    udp: Vec<(u32, u32)>,
}

const ALL_PORTS: (u32, u32) = (0, u16::MAX as u32);

fn minus_ranges(have: &[(u32, u32)], cut: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut cur: Vec<(u32, u32)> = have.to_vec();
    for &(c, d) in cut {
        let mut next = Vec::new();
        for (a, b) in cur {
            if d < a || c > b {
                next.push((a, b));
                continue;
            }
            if a < c {
                next.push((a, c - 1));
            }
            if d < b {
                next.push((d + 1, b));
            }
        }
        cur = next;
    }
    cur.sort();
    // merge touching ranges
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (a, b) in cur {
        match out.last_mut() {
            Some((_, e)) if a <= *e + 1 => *e = (*e).max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

impl PortSet {
    fn of(ports: &[Port]) -> Self {
        let mut s = PortSet::default();
        for p in ports {
            match *p {
                Port::Any => {
                    s.other = true;
                    s.icmp = true;
                    s.tcp.push(ALL_PORTS);
                    s.udp.push(ALL_PORTS);
                }
                Port::Icmp => s.icmp = true,
                Port::Tcp(lo, hi) => s.tcp.push((u32::from(lo), u32::from(hi))),
                Port::Udp(lo, hi) => s.udp.push((u32::from(lo), u32::from(hi))),
            }
        }
        s.tcp = minus_ranges(&s.tcp, &[]);
        s.udp = minus_ranges(&s.udp, &[]);
        s
    }

    fn remove(&mut self, cut: &PortSet) {
        self.other &= !cut.other;
        self.icmp &= !cut.icmp;
        self.tcp = minus_ranges(&self.tcp, &cut.tcp);
        self.udp = minus_ranges(&self.udp, &cut.udp);
    }

    fn ports(&self) -> Vec<Port> {
        if self.other && self.icmp && self.tcp == [ALL_PORTS] && self.udp == [ALL_PORTS] {
            return vec![Port::Any];
        }
        let mut out = Vec::new();
        if self.icmp {
            out.push(Port::Icmp);
        }
        // Port 0 is not a destination port, and "tcp:0-N" does not parse:
        // ranges start at 1 unless they cover every port ("tcp:*").
        let range = |&(a, b): &(u32, u32)| -> Option<(u16, u16)> {
            if (a, b) == ALL_PORTS {
                return Some((0, u16::MAX));
            }
            let a = a.max(1);
            (a <= b).then_some((a as u16, b as u16))
        };
        out.extend(
            self.tcp
                .iter()
                .filter_map(range)
                .map(|(a, b)| Port::Tcp(a, b)),
        );
        out.extend(
            self.udp
                .iter()
                .filter_map(range)
                .map(|(a, b)| Port::Udp(a, b)),
        );
        out
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let range = |f: &mut fmt::Formatter<'_>, proto: &str, lo: u16, hi: u16| {
            if lo == 0 && hi == u16::MAX {
                write!(f, "{proto}:*")
            } else if lo == hi {
                write!(f, "{proto}:{lo}")
            } else {
                write!(f, "{proto}:{lo}-{hi}")
            }
        };
        match *self {
            Port::Any => f.write_str("any"),
            Port::Icmp => f.write_str("icmp"),
            Port::Tcp(lo, hi) => range(f, "tcp", lo, hi),
            Port::Udp(lo, hi) => range(f, "udp", lo, hi),
        }
    }
}

impl FromStr for Port {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim().to_ascii_lowercase();
        match s.as_str() {
            "any" | "*" => return Ok(Port::Any),
            "icmp" => return Ok(Port::Icmp),
            _ => {}
        }
        let (proto, range) = s
            .split_once(':')
            .ok_or_else(|| format!("{s:?}: expected any, icmp, tcp:PORT or udp:PORT"))?;
        let (lo, hi) = if range == "*" {
            (0, u16::MAX)
        } else {
            let (a, b) = range.split_once('-').unwrap_or((range, range));
            let lo: u16 = a.parse().map_err(|_| format!("{s:?}: bad port"))?;
            let hi: u16 = b.parse().map_err(|_| format!("{s:?}: bad port"))?;
            if lo > hi || lo == 0 {
                return Err(format!("{s:?}: bad port range"));
            }
            (lo, hi)
        };
        match proto {
            "tcp" => Ok(Port::Tcp(lo, hi)),
            "udp" => Ok(Port::Udp(lo, hi)),
            _ => Err(format!("{s:?}: unknown protocol")),
        }
    }
}

impl Serialize for Port {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Port {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_display_round_trip() {
        for s in ["any", "icmp", "tcp:22", "tcp:8000-8100", "udp:53", "udp:*"] {
            assert_eq!(s.parse::<Port>().unwrap().to_string(), s);
        }
        for bad in ["tcp", "tcp:0", "tcp:9-3", "sctp:1", "tcp:70000"] {
            assert!(bad.parse::<Port>().is_err(), "{bad}");
        }
    }

    #[test]
    fn matching() {
        let p: Port = "tcp:20-22".parse().unwrap();
        assert!(p.matches(Proto::Tcp, Some(22)));
        assert!(!p.matches(Proto::Tcp, Some(23)));
        assert!(!p.matches(Proto::Udp, Some(22)));
        assert!(!p.matches(Proto::Tcp, None));
        assert!(Port::Icmp.matches(Proto::Icmp, None));
        assert!(Port::Any.matches(Proto::Other(47), None));
    }

    #[test]
    fn normalise_drops_covered() {
        let mut v = vec![
            Port::Tcp(22, 22),
            Port::Tcp(1, 100),
            Port::Udp(53, 53),
            Port::Tcp(22, 22),
        ];
        Port::normalise(&mut v);
        assert_eq!(v, vec![Port::Tcp(1, 100), Port::Udp(53, 53)]);
        let mut v = vec![Port::Icmp, Port::Any];
        Port::normalise(&mut v);
        assert_eq!(v, vec![Port::Any]);
    }

    fn ps(s: &str) -> Vec<Port> {
        if s.is_empty() {
            return Vec::new();
        }
        s.split(',').map(|p| p.parse().unwrap()).collect()
    }

    fn show(v: &[Port]) -> String {
        v.iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }

    #[test]
    fn subtraction() {
        let sub = |a: &str, b: &str| show(&Port::subtract(&ps(a), &ps(b)));
        assert_eq!(sub("tcp:1-100", "tcp:22"), "tcp:1-21,tcp:23-100");
        assert_eq!(sub("tcp:22", "tcp:22"), "");
        assert_eq!(sub("tcp:22", "udp:22"), "tcp:22");
        assert_eq!(sub("tcp:*", "tcp:1-65535"), "", "port 0 is not kept");
        assert_eq!(sub("tcp:*", "tcp:22"), "tcp:1-21,tcp:23-65535");
        assert_eq!(sub("any", "tcp:22"), "icmp,tcp:1-21,tcp:23-65535,udp:*");
        assert_eq!(
            sub("any", "icmp"),
            "tcp:*,udp:*",
            "other protocols are lost"
        );
        assert_eq!(sub("any", "any"), "");
        assert_eq!(sub("any", ""), "any");
        assert_eq!(sub("icmp,udp:53", "any"), "");
        assert_eq!(sub("tcp:80,tcp:81-90", "tcp:85"), "tcp:80-84,tcp:86-90");
        // every result is a port any client parses back to the same value
        for (a, b) in [
            ("any", "tcp:1"),
            ("any", "tcp:65535"),
            ("tcp:*,udp:*", "udp:1-5"),
            ("udp:*", "udp:2-65535"),
        ] {
            for p in Port::subtract(&ps(a), &ps(b)) {
                assert_eq!(p.to_string().parse::<Port>(), Ok(p), "{a} - {b}");
            }
        }
        assert!(Port::Any.intersects(&Port::Icmp));
        assert!(Port::Tcp(1, 100).intersects(&Port::Tcp(100, 200)));
        assert!(!Port::Tcp(1, 100).intersects(&Port::Udp(1, 100)));
        assert!(!Port::Icmp.intersects(&Port::Tcp(1, 2)));
    }
}

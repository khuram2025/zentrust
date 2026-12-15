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
}

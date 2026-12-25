use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// An IPv4 prefix such as `100.64.0.7/32` or `10.1.0.0/16`. The host bits
/// are always zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    len: u8,
}

impl Ipv4Net {
    /// A prefix. Host bits are cleared. `None` if `len > 32`.
    pub fn new(addr: Ipv4Addr, len: u8) -> Option<Self> {
        (len <= 32).then(|| Self {
            addr: Ipv4Addr::from(u32::from(addr) & mask(len)),
            len,
        })
    }

    /// The /32 for one address.
    pub fn host(addr: Ipv4Addr) -> Self {
        Self { addr, len: 32 }
    }

    /// Network address.
    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// Prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// Whether `ip` is inside this prefix.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.len) == u32::from(self.addr)
    }

    /// Whether traffic to `ip` may use this prefix. The same as
    /// [`contains`](Self::contains), except that the default route
    /// `0.0.0.0/0` (an exit gateway) stands for the public internet only:
    /// it never covers private, shared (100.64.0.0/10, where the overlay
    /// lives), loopback, link-local, multicast or reserved addresses. So a
    /// grant to the internet does not open the exit gateway itself, other
    /// devices, or the networks behind the gateway.
    pub fn covers(&self, ip: Ipv4Addr) -> bool {
        self.contains(ip) && (self.len != 0 || is_public(ip))
    }

    /// Whether the two prefixes share any address.
    pub fn overlaps(&self, other: &Ipv4Net) -> bool {
        let l = self.len.min(other.len);
        u32::from(self.addr) & mask(l) == u32::from(other.addr) & mask(l)
    }

    /// The last address of the prefix.
    pub fn last(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !mask(self.len))
    }

    /// The addresses of this prefix outside `other`, as the fewest prefixes
    /// (at most 32), in address order. Empty when `other` covers all of it.
    pub fn minus(&self, other: &Ipv4Net) -> Vec<Ipv4Net> {
        if !self.overlaps(other) {
            return vec![*self];
        }
        if other.len <= self.len {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cur = *self;
        while cur.len < other.len {
            let len = cur.len + 1;
            let low = Ipv4Net::new(cur.addr, len).expect("len <= 32");
            let high = Ipv4Net::new(
                Ipv4Addr::from(u32::from(cur.addr) | (1u32 << (32 - len))),
                len,
            )
            .expect("len <= 32");
            if low.overlaps(other) {
                out.push(high);
                cur = low;
            } else {
                out.push(low);
                cur = high;
            }
        }
        out.sort();
        out
    }
}

/// Whether `ip` is a public internet address.
pub fn is_public(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && o[1] & 0xc0 == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && o[1] & 0xfe == 18)
        || o[0] >= 240)
}

fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len) }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for Ipv4Net {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, l) = s.split_once('/').unwrap_or((s, "32"));
        let addr: Ipv4Addr = a.parse().map_err(|_| format!("bad address in {s:?}"))?;
        let len: u8 = l
            .parse()
            .map_err(|_| format!("bad prefix length in {s:?}"))?;
        let net = Ipv4Net::new(addr, len).ok_or_else(|| format!("prefix too long in {s:?}"))?;
        if net.addr != addr {
            return Err(format!("{s:?} has host bits set; did you mean {net}?"));
        }
        Ok(net)
    }
}

impl Serialize for Ipv4Net {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Ipv4Net {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_contains_overlap() {
        let n: Ipv4Net = "10.1.0.0/16".parse().unwrap();
        assert!(n.contains("10.1.200.3".parse().unwrap()));
        assert!(!n.contains("10.2.0.1".parse().unwrap()));
        assert!("10.1.0.1/16".parse::<Ipv4Net>().is_err());
        assert!("10.1.0.0/33".parse::<Ipv4Net>().is_err());
        let h: Ipv4Net = "10.1.4.4".parse().unwrap();
        assert_eq!(h.prefix_len(), 32);
        assert!(n.overlaps(&h) && h.overlaps(&n));
        assert!(!n.overlaps(&"10.2.0.0/16".parse().unwrap()));
        let any: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        assert!(any.contains("8.8.8.8".parse().unwrap()));
        assert!(any.covers("8.8.8.8".parse().unwrap()));
        for ip in [
            "10.0.0.1",
            "172.16.4.4",
            "192.168.1.1",
            "100.64.0.7",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "0.1.2.3",
            "198.18.0.1",
        ] {
            assert!(!any.covers(ip.parse().unwrap()), "{ip}");
            let host: Ipv4Net = ip.parse().unwrap();
            assert!(host.covers(ip.parse().unwrap()), "{ip}");
        }
        assert_eq!(serde_json::to_string(&n).unwrap(), "\"10.1.0.0/16\"");
    }

    #[test]
    fn subtracting_prefixes() {
        let p = |s: &str| s.parse::<Ipv4Net>().unwrap();
        let n = p("10.1.0.0/16");
        assert_eq!(n.last(), "10.1.255.255".parse::<Ipv4Addr>().unwrap());
        assert_eq!(n.minus(&p("10.2.0.0/16")), vec![n]);
        assert!(n.minus(&p("10.0.0.0/8")).is_empty());
        assert!(n.minus(&n).is_empty());
        let rest = n.minus(&p("10.1.5.0/24"));
        assert_eq!(rest.len(), 8);
        // the pieces and the hole tile the prefix exactly
        let size = |x: &Ipv4Net| 1u64 << (32 - x.prefix_len());
        assert_eq!(
            rest.iter().map(size).sum::<u64>() + 256,
            size(&n),
            "{rest:?}"
        );
        for r in &rest {
            assert!(!r.overlaps(&p("10.1.5.0/24")) && n.overlaps(r), "{r}");
        }
        assert_eq!(
            p("10.0.0.0/30").minus(&p("10.0.0.1/32")),
            vec![p("10.0.0.0/32"), p("10.0.0.2/31")]
        );
    }
}

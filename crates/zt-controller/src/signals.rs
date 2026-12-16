//! Device health that the controller judges itself, without trusting the
//! device's own report.
//!
//! Client checks (`zt_wire::control::CheckKind`) are run by the device and
//! reported over its control channel, so a device whose administrator is the
//! attacker can lie about them (threat model T27). The checks here never go
//! to devices:
//!
//! - `source_network`: the address the device's control connection comes
//!   from, as the controller's own socket sees it, is in one of the listed
//!   networks (for example the office's public addresses, or the internal
//!   network when the controller is reachable only from inside);
//! - `external`: a system the device cannot control, such as an EDR or MDM
//!   server, has said recently through the API (`POST /api/device-signals`)
//!   that an attribute of the device is true.

use crate::db::DeviceRow;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

/// A network in CIDR form, IPv4 or IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    len: u8,
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = a
            .trim()
            .parse()
            .map_err(|_| format!("{s:?}: not an address"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match l {
            Some(l) => l
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|l| *l <= max)
                .ok_or_else(|| format!("{s:?}: bad prefix length"))?,
            None => max,
        };
        let c = Cidr { addr, len };
        if c.network() != addr {
            return Err(format!("{s:?}: host bits set; did you mean {c}?"));
        }
        Ok(c)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network(), self.len)
    }
}

fn bits(a: IpAddr) -> (u128, u8) {
    match a {
        IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

fn mask(len: u8, width: u8) -> u128 {
    if len == 0 {
        0
    } else {
        let all = if width == 128 {
            u128::MAX
        } else {
            (1u128 << width) - 1
        };
        all & !((1u128 << (width - len)) - 1)
    }
}

impl Cidr {
    fn network(&self) -> IpAddr {
        let (b, w) = bits(self.addr);
        let n = b & mask(self.len, w);
        match self.addr {
            IpAddr::V4(_) => IpAddr::V4((n as u32).into()),
            IpAddr::V6(_) => IpAddr::V6(n.into()),
        }
    }

    /// Whether `ip` is in the network. IPv4-mapped IPv6 addresses (as a
    /// dual-stack socket reports IPv4 peers) count as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let (want, w) = bits(self.addr);
        let (got, gw) = bits(ip);
        w == gw && (want ^ got) & mask(self.len, w) == 0
    }
}

/// A health check the controller judges itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerCheck {
    /// The control connection comes from one of these networks.
    SourceNetwork { networks: Vec<String> },
    /// An outside system reported `attribute` true for the device, within
    /// `max_age_minutes` if given.
    External {
        attribute: String,
        #[serde(default)]
        max_age_minutes: Option<u32>,
    },
}

/// What an outside system last said about one attribute of a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
pub struct Signal {
    pub attribute: String,
    pub value: bool,
    pub source: String,
    pub at: i64,
}

/// Attribute names: letters, digits, `-`, `_` and `.`, at most 64.
pub fn valid_attribute(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl ServerCheck {
    /// The check a stored spec describes, if it is one of these.
    pub fn parse(spec: &serde_json::Value) -> Option<Self> {
        serde_json::from_value(spec.clone()).ok()
    }

    /// Whether a spec names one of these kinds (even if it is malformed).
    pub fn is_server_kind(spec: &serde_json::Value) -> bool {
        matches!(
            spec.get("kind").and_then(|k| k.as_str()),
            Some("source_network" | "external")
        )
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            ServerCheck::SourceNetwork { networks } => {
                if networks.is_empty() || networks.len() > 64 {
                    return Err("give 1 to 64 networks, such as 203.0.113.0/24".into());
                }
                for n in networks {
                    n.parse::<Cidr>()?;
                }
            }
            ServerCheck::External {
                attribute,
                max_age_minutes,
            } => {
                if !valid_attribute(attribute) {
                    return Err(
                        "attribute names use letters, digits, '-', '_' and '.' (at most 64)".into(),
                    );
                }
                if max_age_minutes.is_some_and(|m| !(1..=30 * 24 * 60).contains(&m)) {
                    return Err("the age limit is 1 minute to 30 days".into());
                }
            }
        }
        Ok(())
    }

    /// Whether the device passes, and why not if it does not.
    pub fn judge(
        &self,
        dev: &DeviceRow,
        signals: Option<&Vec<Signal>>,
        now: i64,
    ) -> (bool, String) {
        match self {
            ServerCheck::SourceNetwork { networks } => {
                let Some(addr) = dev
                    .last_addr
                    .as_deref()
                    .and_then(|a| a.parse::<IpAddr>().ok())
                else {
                    return (false, "no control connection seen yet".into());
                };
                let ok = networks
                    .iter()
                    .filter_map(|n| n.parse::<Cidr>().ok())
                    .any(|n| n.contains(addr));
                if ok {
                    (true, format!("connects from {addr}"))
                } else {
                    (
                        false,
                        format!("connects from {addr}, outside the allowed networks"),
                    )
                }
            }
            ServerCheck::External {
                attribute,
                max_age_minutes,
            } => {
                let Some(s) = signals
                    .into_iter()
                    .flatten()
                    .find(|s| s.attribute == *attribute)
                else {
                    return (false, format!("no report of {attribute}"));
                };
                if let Some(m) = max_age_minutes
                    && now - s.at > i64::from(*m) * 60
                {
                    return (
                        false,
                        format!("{attribute} from {} is out of date", s.source),
                    );
                }
                if s.value {
                    (true, format!("{attribute} reported by {}", s.source))
                } else {
                    (false, format!("{} reports {attribute} false", s.source))
                }
            }
        }
    }
}

/// Signals by device.
pub type Signals = BTreeMap<uuid::Uuid, Vec<Signal>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidrs() {
        let n: Cidr = "203.0.113.0/24".parse().unwrap();
        assert!(n.contains("203.0.113.9".parse().unwrap()));
        assert!(n.contains("::ffff:203.0.113.9".parse().unwrap()));
        assert!(!n.contains("203.0.114.9".parse().unwrap()));
        assert!(!n.contains("2001:db8::1".parse().unwrap()));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        let v6: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains("2001:db8:1::5".parse().unwrap()));
        assert!(!v6.contains("2001:db9::5".parse().unwrap()));
        let host: Cidr = "10.1.2.3".parse().unwrap();
        assert_eq!(host.to_string(), "10.1.2.3/32");
        assert!(host.contains("10.1.2.3".parse().unwrap()));
        assert!(
            "10.1.2.3/24"
                .parse::<Cidr>()
                .unwrap_err()
                .contains("10.1.2.0/24")
        );
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("office".parse::<Cidr>().is_err());
        let all6: Cidr = "::/0".parse().unwrap();
        assert!(all6.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn specs() {
        let s = ServerCheck::parse(
            &serde_json::json!({ "kind": "source_network", "networks": ["10.0.0.0/8"] }),
        );
        assert!(s.unwrap().validate().is_ok());
        assert!(ServerCheck::parse(&serde_json::json!({ "kind": "firewall" })).is_none());
        assert!(ServerCheck::is_server_kind(
            &serde_json::json!({ "kind": "external" })
        ));
        let bad = ServerCheck::External {
            attribute: "edr healthy".into(),
            max_age_minutes: None,
        };
        assert!(bad.validate().is_err());
    }
}

use crate::Port;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use uuid::Uuid;

/// Which devices a rule side covers.
///
/// Written as `*`, `group:NAME`, `tag:NAME`, `user:UUID` or `device:UUID`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Selector {
    /// Every device.
    Any,
    /// Devices owned by a member of the group.
    Group(String),
    /// Devices carrying the tag (servers enrolled with a setup key).
    Tag(String),
    /// Devices owned by the user.
    User(Uuid),
    /// One device.
    Device(Uuid),
}

impl Selector {
    /// Whether the selector covers `d`.
    pub fn matches(&self, d: &Device) -> bool {
        match self {
            Selector::Any => true,
            Selector::Group(g) => d.groups.contains(g),
            Selector::Tag(t) => d.tags.contains(t),
            Selector::User(u) => d.user == Some(*u),
            Selector::Device(id) => d.id == *id,
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Selector::Any => f.write_str("*"),
            Selector::Group(g) => write!(f, "group:{g}"),
            Selector::Tag(t) => write!(f, "tag:{t}"),
            Selector::User(u) => write!(f, "user:{u}"),
            Selector::Device(d) => write!(f, "device:{d}"),
        }
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl FromStr for Selector {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        if s == "*" {
            return Ok(Selector::Any);
        }
        let (kind, v) = s
            .split_once(':')
            .ok_or_else(|| format!("{s:?}: expected *, group:, tag:, user: or device:"))?;
        let uuid = |v: &str| Uuid::parse_str(v).map_err(|_| format!("{s:?}: bad id"));
        match kind {
            "group" | "tag" if !valid_name(v) => Err(format!(
                "{s:?}: names use letters, digits, '-', '_' and '.' (at most 64)"
            )),
            "group" => Ok(Selector::Group(v.to_string())),
            "tag" => Ok(Selector::Tag(v.to_string())),
            "user" => Ok(Selector::User(uuid(v)?)),
            "device" => Ok(Selector::Device(uuid(v)?)),
            _ => Err(format!("{s:?}: unknown selector kind")),
        }
    }
}

impl Serialize for Selector {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Selector {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// An allow rule. Everything no rule allows is denied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Rule id.
    pub id: Uuid,
    /// Name shown to administrators.
    pub name: String,
    /// Disabled rules allow nothing.
    pub enabled: bool,
    /// Devices that may start connections.
    pub src: Vec<Selector>,
    /// Devices they may connect to.
    pub dst: Vec<Selector>,
    /// What they may connect on.
    pub ports: Vec<Port>,
}

/// What policy needs to know about a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Device id.
    pub id: Uuid,
    /// Overlay address.
    pub ip: Ipv4Addr,
    /// Owning user, if any. Tagged servers have none.
    pub user: Option<Uuid>,
    /// Groups of the owning user.
    pub groups: BTreeSet<String>,
    /// Device tags.
    pub tags: BTreeSet<String>,
    /// Only active devices (approved, not revoked or quarantined) get peers.
    pub active: bool,
}

/// What may flow between a device and one of its peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAccess {
    /// What this device may open towards the peer.
    pub outbound: Vec<Port>,
    /// What the peer may open towards this device.
    pub inbound: Vec<Port>,
}

/// One device's compiled policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    /// Peers this device may talk to, with access per direction.
    pub peers: BTreeMap<Uuid, PeerAccess>,
}

/// Compiles rules into one view per active device. A device appears as a
/// peer of another only if some enabled rule allows traffic between them in
/// at least one direction. Replies are not listed; the stateful filter allows
/// them.
pub fn compile(rules: &[Rule], devices: &[Device]) -> BTreeMap<Uuid, View> {
    let mut out: BTreeMap<Uuid, View> = devices
        .iter()
        .filter(|d| d.active)
        .map(|d| (d.id, View::default()))
        .collect();
    for rule in rules.iter().filter(|r| r.enabled && !r.ports.is_empty()) {
        let pick = |sel: &[Selector]| -> Vec<&Device> {
            devices
                .iter()
                .filter(|d| d.active && sel.iter().any(|s| s.matches(d)))
                .collect()
        };
        let srcs = pick(&rule.src);
        let dsts = pick(&rule.dst);
        for s in &srcs {
            for d in &dsts {
                if s.id == d.id {
                    continue;
                }
                if let Some(v) = out.get_mut(&s.id) {
                    let acc = v.peers.entry(d.id).or_default();
                    acc.outbound.extend(rule.ports.iter().copied());
                }
                if let Some(v) = out.get_mut(&d.id) {
                    let acc = v.peers.entry(s.id).or_default();
                    acc.inbound.extend(rule.ports.iter().copied());
                }
            }
        }
    }
    for v in out.values_mut() {
        for acc in v.peers.values_mut() {
            Port::normalise(&mut acc.outbound);
            Port::normalise(&mut acc.inbound);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(n: u8, groups: &[&str], tags: &[&str]) -> Device {
        Device {
            id: Uuid::from_u128(n as u128),
            ip: Ipv4Addr::new(100, 64, 0, n),
            user: (!groups.is_empty()).then(|| Uuid::from_u128(1000 + n as u128)),
            groups: groups.iter().map(|s| s.to_string()).collect(),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            active: true,
        }
    }

    fn rule(src: &str, dst: &str, ports: &str) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            name: "r".into(),
            enabled: true,
            src: src.split(',').map(|s| s.parse().unwrap()).collect(),
            dst: dst.split(',').map(|s| s.parse().unwrap()).collect(),
            ports: ports.split(',').map(|s| s.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn default_deny_and_directional_grants() {
        let laptop = dev(1, &["eng"], &[]);
        let other = dev(2, &["sales"], &[]);
        let db = dev(3, &[], &["db"]);
        let devices = vec![laptop.clone(), other.clone(), db.clone()];

        let views = compile(&[], &devices);
        assert!(
            views.values().all(|v| v.peers.is_empty()),
            "no rules, no peers"
        );

        let views = compile(&[rule("group:eng", "tag:db", "tcp:5432")], &devices);
        let l = &views[&laptop.id];
        assert_eq!(l.peers.len(), 1);
        assert_eq!(l.peers[&db.id].outbound, vec![Port::Tcp(5432, 5432)]);
        assert!(l.peers[&db.id].inbound.is_empty());
        let d = &views[&db.id];
        assert_eq!(d.peers[&laptop.id].inbound, vec![Port::Tcp(5432, 5432)]);
        assert!(views[&other.id].peers.is_empty(), "sales sees nothing");
    }

    #[test]
    fn inactive_devices_and_disabled_rules_grant_nothing() {
        let a = dev(1, &["eng"], &[]);
        let mut b = dev(2, &["eng"], &[]);
        b.active = false;
        let mut r = rule("group:eng", "group:eng", "any");
        let views = compile(std::slice::from_ref(&r), &[a.clone(), b.clone()]);
        assert!(views[&a.id].peers.is_empty());
        assert!(!views.contains_key(&b.id));
        b.active = true;
        r.enabled = false;
        let views = compile(&[r], &[a.clone(), b]);
        assert!(views[&a.id].peers.is_empty());
    }

    #[test]
    fn ports_merge_across_rules() {
        let a = dev(1, &["eng"], &[]);
        let s = dev(2, &[], &["web"]);
        let views = compile(
            &[
                rule("group:eng", "tag:web", "tcp:443"),
                rule("*", "tag:web", "tcp:1-1000,icmp"),
                rule("tag:web", "group:eng", "udp:53"),
            ],
            &[a.clone(), s.clone()],
        );
        let acc = &views[&a.id].peers[&s.id];
        assert_eq!(acc.outbound, vec![Port::Icmp, Port::Tcp(1, 1000)]);
        assert_eq!(acc.inbound, vec![Port::Udp(53, 53)]);
    }

    #[test]
    fn selector_syntax() {
        assert!("group:eng".parse::<Selector>().is_ok());
        assert!("group:".parse::<Selector>().is_err());
        assert!("group:a b".parse::<Selector>().is_err());
        assert!("device:nope".parse::<Selector>().is_err());
        assert!("host:x".parse::<Selector>().is_err());
        let u = Uuid::from_u128(5);
        assert_eq!(
            format!("{}", Selector::User(u)).parse::<Selector>(),
            Ok(Selector::User(u))
        );
    }
}

#[cfg(test)]
mod scale {
    use super::*;

    /// The appliance limit is 2,000 devices. Compile a realistic policy for
    /// that many and make sure it stays fast.
    #[test]
    fn two_thousand_devices() {
        let devices: Vec<Device> = (0..2000u32)
            .map(|i| Device {
                id: Uuid::from_u128(u128::from(i) + 1),
                ip: Ipv4Addr::from(0x6440_0000 + i + 1),
                user: (i >= 100).then(|| Uuid::from_u128(10_000 + u128::from(i))),
                groups: if i >= 100 {
                    [format!("team{}", i % 20)].into_iter().collect()
                } else {
                    BTreeSet::new()
                },
                tags: if i < 100 {
                    [format!("svc{}", i % 10)].into_iter().collect()
                } else {
                    BTreeSet::new()
                },
                active: true,
            })
            .collect();
        let mut rules: Vec<Rule> = (0..20)
            .map(|t| Rule {
                id: Uuid::new_v4(),
                name: format!("team{t}"),
                enabled: true,
                src: vec![Selector::Group(format!("team{t}"))],
                dst: vec![Selector::Tag(format!("svc{}", t % 10))],
                ports: vec![Port::Tcp(443, 443), Port::Icmp],
            })
            .collect();
        // one broad rule: every user device may reach every service on 53
        rules.push(Rule {
            id: Uuid::new_v4(),
            name: "dns".into(),
            enabled: true,
            src: vec![Selector::Any],
            dst: vec![Selector::Tag("svc0".into())],
            ports: vec![Port::Udp(53, 53)],
        });
        let t = std::time::Instant::now();
        let views = compile(&rules, &devices);
        let took = t.elapsed();
        eprintln!("compiled 2000 devices, {} rules in {took:?}", rules.len());
        assert_eq!(views.len(), 2000);
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }
}

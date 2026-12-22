use crate::Ipv4Net;
use crate::Port;
use crate::When;
use crate::when::healthy_enough;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use uuid::Uuid;

/// Which devices a rule side covers.
///
/// Written as `*`, `group:NAME`, `tag:NAME`, `user:UUID`, `device:UUID` or
/// `net:CIDR`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Selector {
    /// Every device.
    Any,
    /// Devices owned by a member of the group.
    Group(String),
    /// Devices carrying the tag (servers enrolled with a setup key).
    Tag(String),
    /// Approved membership. The internal tag contains a colon, which cannot
    /// occur in a tag supplied by a user or a setup key.
    Network(String),
    /// Devices owned by the user.
    User(Uuid),
    /// One device.
    Device(Uuid),
    /// A network behind a gateway (destinations only).
    Net(Ipv4Net),
}

impl Selector {
    /// Whether the selector covers `d`.
    pub fn matches(&self, d: &Device) -> bool {
        match self {
            Selector::Any => true,
            Selector::Group(g) => d.groups.contains(g),
            Selector::Tag(t) => d.tags.contains(t),
            Selector::Network(id) => d.tags.contains(&format!("network:{id}")),
            Selector::User(u) => d.user == Some(*u),
            Selector::Device(id) => d.id == *id,
            // networks are reached through gateways, not matched as devices
            Selector::Net(_) => false,
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Selector::Any => f.write_str("*"),
            Selector::Group(g) => write!(f, "group:{g}"),
            Selector::Tag(t) => write!(f, "tag:{t}"),
            Selector::Network(id) => write!(f, "network:{id}"),
            Selector::User(u) => write!(f, "user:{u}"),
            Selector::Device(d) => write!(f, "device:{d}"),
            Selector::Net(n) => write!(f, "net:{n}"),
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
        let (kind, v) = s.split_once(':').ok_or_else(|| {
            format!("{s:?}: expected *, group:, tag:, network:, user:, device: or net:")
        })?;
        let uuid = |v: &str| Uuid::parse_str(v).map_err(|_| format!("{s:?}: bad id"));
        match kind {
            "group" | "tag" if !valid_name(v) => Err(format!(
                "{s:?}: names use letters, digits, '-', '_' and '.' (at most 64)"
            )),
            "group" => Ok(Selector::Group(v.to_string())),
            "tag" => Ok(Selector::Tag(v.to_string())),
            "network" if v.len() == 16 && v.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Ok(Selector::Network(v.to_ascii_lowercase()))
            }
            "network" => Err("network IDs have 16 hex digits".into()),
            "user" => Ok(Selector::User(uuid(v)?)),
            "device" => Ok(Selector::Device(uuid(v)?)),
            "net" => Ok(Selector::Net(v.parse().map_err(|e| format!("{s:?}: {e}"))?)),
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

/// What a rule does.
///
/// Evaluation does not depend on rule order: the allow rules of every
/// section together grant access, then deny and isolate rules of every
/// section take away what they match. A deny or isolate rule always wins
/// over an allow rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Allows traffic from `src` to `dst` on `ports`.
    #[default]
    Allow,
    /// Blocks all traffic between `src` and `dst`, in both directions,
    /// whatever allow rules say. Used to isolate clients from each other.
    Isolate,
    /// Removes traffic from `src` to `dst` on `ports` that allow rules
    /// grant, whatever section granted it. One direction, like an allow.
    Deny,
}

/// A rule. Everything no allow rule allows is denied.
///
/// A rule belongs to the global section (`network` is `None`) or to one
/// network's rule set. A network rule only matches approved members of its
/// network, on both sides, and of routed networks only routes scoped to its
/// network; its selectors narrow that further. A member whose health limits
/// its use of the network (see [`NetworkLimit`]) is not matched by that
/// network's allow rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Rule id.
    pub id: Uuid,
    /// Name shown to administrators.
    pub name: String,
    /// Disabled rules do nothing. The controller also passes rules that are
    /// outside their schedule as disabled.
    pub enabled: bool,
    /// Devices that may start connections.
    pub src: Vec<Selector>,
    /// Devices or routed networks they may connect to.
    pub dst: Vec<Selector>,
    /// What they may connect on.
    pub ports: Vec<Port>,
    /// Allow or isolate.
    #[serde(default)]
    pub action: Action,
    /// Grants from this rule end at this time (Unix seconds) even if the
    /// device cannot reach the controller for a new map: the end of the
    /// current schedule window, of the rule's validity, or of a just-in-time
    /// grant.
    #[serde(default)]
    pub until: Option<u64>,
    /// Source devices must pass these posture checks.
    #[serde(default)]
    pub require_posture: Vec<String>,
    /// The rule also applies to quarantined devices (on both sides), for
    /// example to reach a patch server.
    #[serde(default)]
    pub remediation: bool,
    /// Only devices of this user are sources (a just-in-time grant).
    #[serde(default)]
    pub for_user: Option<Uuid>,
    /// The network whose rule set holds the rule; `None` for the global
    /// section.
    #[serde(default)]
    pub network: Option<String>,
    /// Connections the rule decides go to the flow log.
    #[serde(default)]
    pub log: bool,
    /// An allow rule of a network: sources must have at least this health
    /// status in the network. A device without a status there (the network
    /// has no health profile, or no fresh result) does not qualify.
    #[serde(default)]
    pub min_health: Option<HealthStatus>,
    /// An allow rule: what source devices must meet.
    #[serde(default)]
    pub src_when: Option<When>,
    /// An allow rule: what destination devices must meet. It says nothing
    /// about routed networks, which are not devices.
    #[serde(default)]
    pub dst_when: Option<When>,
}

impl Rule {
    /// A plain allow rule.
    pub fn allow(name: &str, src: Vec<Selector>, dst: Vec<Selector>, ports: Vec<Port>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            src,
            dst,
            ports,
            action: Action::Allow,
            until: None,
            require_posture: Vec::new(),
            remediation: false,
            for_user: None,
            network: None,
            log: false,
            min_health: None,
            src_when: None,
            dst_when: None,
        }
    }

    /// Whether `d` is inside the rule's section, ignoring health: every
    /// device for a global rule, approved members for a network rule.
    pub fn covers_member(&self, d: &Device) -> bool {
        self.network
            .as_ref()
            .is_none_or(|n| d.tags.contains(&format!("network:{n}")))
    }

    /// Whether a rule side selects `d`: `None` if no selector names it,
    /// otherwise whether it may be used now. A `network:` selector covers a
    /// member only while the member's health allows that network.
    fn selects(&self, side: &[Selector], d: &Device) -> Option<Result<(), Unmet>> {
        let mut limited = None;
        for s in side.iter().filter(|s| s.matches(d)) {
            match s {
                Selector::Network(id) if !d.network_allows(id, self.remediation) => {
                    limited.get_or_insert_with(|| Unmet::NetworkLimited {
                        network: id.clone(),
                        limit: d.network_limits.get(id).copied(),
                    });
                }
                _ => return Some(Ok(())),
            }
        }
        limited.map(Err)
    }

    /// Whether the device is in the section and its membership usable.
    fn section(&self, d: &Device) -> Result<(), Unmet> {
        let Some(n) = &self.network else {
            return Ok(());
        };
        if !self.covers_member(d) {
            return Err(Unmet::NotMember { network: n.clone() });
        }
        if !d.network_allows(n, self.remediation) {
            return Err(Unmet::NetworkLimited {
                network: n.clone(),
                limit: d.network_limits.get(n).copied(),
            });
        }
        Ok(())
    }

    /// For an allow rule: `None` if the sources do not name `d`, otherwise
    /// whether `d` may use the rule as a source now, or the first condition
    /// it does not meet.
    pub fn source_check(&self, d: &Device) -> Option<Result<(), Unmet>> {
        let named = self.selects(&self.src, d)?;
        Some(named.and_then(|()| {
            if !d.active {
                return Err(Unmet::Inactive);
            }
            if d.quarantined && !self.remediation {
                return Err(Unmet::Quarantined);
            }
            self.section(d)?;
            if self.for_user.is_some_and(|u| d.user != Some(u)) {
                return Err(Unmet::OtherUser);
            }
            let missing: Vec<String> = self
                .require_posture
                .iter()
                .filter(|c| !d.posture_ok.contains(*c))
                .cloned()
                .collect();
            if !missing.is_empty() {
                return Err(Unmet::Posture { missing });
            }
            if let Some(required) = self.min_health {
                let network = self.network.clone().unwrap_or_default();
                let actual = d.health.get(&network).copied();
                // unknown and missing statuses never qualify
                if !healthy_enough(actual, required) {
                    return Err(Unmet::Health {
                        network,
                        required,
                        actual,
                    });
                }
            }
            self.meets(&self.src_when, d)
        }))
    }

    /// For an allow rule: `None` if the destinations do not name device
    /// `d`, otherwise whether it may be used as a destination now.
    pub fn destination_check(&self, d: &Device) -> Option<Result<(), Unmet>> {
        let named = self.selects(&self.dst, d)?;
        Some(named.and_then(|()| {
            if !d.active {
                return Err(Unmet::Inactive);
            }
            if d.quarantined && !self.remediation {
                return Err(Unmet::Quarantined);
            }
            self.section(d)?;
            self.meets(&self.dst_when, d)
        }))
    }

    fn meets(&self, when: &Option<When>, d: &Device) -> Result<(), Unmet> {
        match when {
            Some(w) => w.check(d, self.network.as_deref()),
            None => Ok(()),
        }
    }

    /// Whether gateway `gw` may carry `route` for this rule: any gateway
    /// for a global rule, only gateways whose route is scoped to the
    /// rule's network for a network rule.
    pub fn route_in_section(&self, gw: &Device, route: &Ipv4Net) -> bool {
        self.network
            .as_ref()
            .is_none_or(|n| gw.route_scopes.get(route) == Some(n))
    }

    /// For deny and isolate rules: devices a side covers. Health does not
    /// exempt anyone from a deny.
    pub fn restricts(&self, side: &[Selector], d: &Device) -> bool {
        d.active && side.iter().any(|s| s.matches(d)) && self.covers_member(d)
    }
}

/// A condition of a rule that a device does not meet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "condition", rename_all = "snake_case")]
pub enum Unmet {
    /// Not approved, or revoked.
    Inactive,
    /// Quarantined, and the rule is not a remediation rule.
    Quarantined,
    /// Not an approved member of the rule's network.
    NotMember { network: String },
    /// The device's health limits its use of the network.
    NetworkLimited {
        network: String,
        limit: Option<NetworkLimit>,
    },
    /// A just-in-time or MFA copy of the rule for another user.
    OtherUser,
    /// Posture checks the rule requires and the device does not pass.
    Posture { missing: Vec<String> },
    /// The rule needs a better health status in its network.
    Health {
        network: String,
        required: HealthStatus,
        /// `None`: the device has no status in the network.
        actual: Option<HealthStatus>,
    },
    /// The rule is for other systems.
    Os {
        allowed: Vec<String>,
        actual: String,
    },
    /// The rule needs a later client.
    Client { required: String, actual: String },
    /// The device has not been connected to the controller recently enough.
    CheckedIn {
        within_minutes: u32,
        /// `None`: it never was.
        silent_secs: Option<u64>,
    },
    /// None of several conditions, of which one is enough, is met.
    AnyOf { of: Vec<Unmet> },
}

impl fmt::Display for Unmet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unmet::Inactive => f.write_str("the device is not active"),
            Unmet::Quarantined => f.write_str("the device is quarantined"),
            Unmet::NotMember { network } => {
                write!(f, "the device is not a member of network {network}")
            }
            Unmet::NetworkLimited { network, .. } => write!(
                f,
                "the device's health blocks its access through network {network}"
            ),
            Unmet::OtherUser => f.write_str("the grant is for another user"),
            Unmet::Posture { missing } => {
                write!(f, "posture checks not passed: {}", missing.join(", "))
            }
            Unmet::Health {
                network,
                required,
                actual,
            } => write!(
                f,
                "needs health {} or better in network {network}; the device is {}",
                required.as_str(),
                actual.map_or("unknown (no status)", |a| a.as_str())
            ),
            Unmet::Os { allowed, actual } => write!(
                f,
                "for {} only; the device runs {}",
                allowed.join(", "),
                if actual.is_empty() {
                    "an unknown system"
                } else {
                    actual
                }
            ),
            Unmet::Client { required, actual } => write!(
                f,
                "needs client {required} or later; the device has {}",
                if actual.is_empty() {
                    "an unknown version"
                } else {
                    actual
                }
            ),
            Unmet::CheckedIn {
                within_minutes,
                silent_secs,
            } => {
                write!(f, "must have checked in within {within_minutes} min; ")?;
                match silent_secs {
                    Some(s) => write!(f, "the device last did {} min ago", s / 60),
                    None => f.write_str("the device never did"),
                }
            }
            Unmet::AnyOf { of } => {
                f.write_str("meets none of: ")?;
                for (i, u) in of.iter().enumerate() {
                    write!(f, "{}{u}", if i > 0 { "; " } else { "" })?;
                }
                Ok(())
            }
        }
    }
}

/// A device's health in one network, judged against the network's health
/// profile. Ordered from best to worst, so the worst of several is the
/// maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// Every check of the profile that applies passes (or is still within
    /// its grace period).
    Healthy,
    /// A warning check fails.
    AtRisk,
    /// The device has not reported a fresh result for a check of the
    /// profile. Worse than at risk: a missing report may hide a failing
    /// critical check.
    Unknown,
    /// A critical check fails.
    Unhealthy,
}

impl HealthStatus {
    /// The name used in the API and in maps.
    pub fn as_str(&self) -> &'static str {
        match self {
            HealthStatus::Healthy => "healthy",
            HealthStatus::AtRisk => "at_risk",
            HealthStatus::Unknown => "unknown",
            HealthStatus::Unhealthy => "unhealthy",
        }
    }
}

/// What a device may still do through a network whose health requirement
/// it does not meet. Only access the device has because it is a member of
/// that network is limited: rules that select the network
/// (`network:ID`) and gateway routes scoped to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkLimit {
    /// Only remediation rules apply through the network.
    RemediationOnly,
    /// Nothing applies through the network.
    Blocked,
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
    /// Only active devices (approved, not revoked) get peers.
    pub active: bool,
    /// Quarantined devices only take part in remediation rules.
    pub quarantined: bool,
    /// Names of the posture checks the device currently passes.
    pub posture_ok: BTreeSet<String>,
    /// Approved subnet routes the device serves as a gateway.
    pub routes: Vec<Ipv4Net>,
    /// Connected to the controller now. When several gateways serve the
    /// same route, a connected one is preferred.
    pub online: bool,
    /// Health per network ID, for networks that have a health profile.
    /// Allow rules with `min_health` read it.
    pub health: BTreeMap<String, HealthStatus>,
    /// Networks (by ID) through which the device's access is limited
    /// because it does not meet their health requirement.
    pub network_limits: BTreeMap<String, NetworkLimit>,
    /// For a gateway: routes that serve only members of one network, with
    /// that network's ID. A source limited in that network does not reach
    /// them.
    pub route_scopes: BTreeMap<Ipv4Net, String>,
    /// `windows`, `linux`, `macos` or `other`; empty when unknown.
    pub platform: String,
    /// The client version it last reported; empty when unknown.
    pub client_version: String,
    /// Seconds since it was last connected to the controller, 0 while it
    /// is; `None` if it never was.
    pub silent_secs: Option<u64>,
}

impl Device {
    /// Whether a rule may use the device's membership of network `id`.
    pub fn network_allows(&self, id: &str, remediation: bool) -> bool {
        match self.network_limits.get(id) {
            None => true,
            Some(NetworkLimit::RemediationOnly) => remediation,
            Some(NetworkLimit::Blocked) => false,
        }
    }
}

impl Default for Device {
    fn default() -> Self {
        Self {
            id: Uuid::nil(),
            ip: Ipv4Addr::UNSPECIFIED,
            user: None,
            groups: BTreeSet::new(),
            tags: BTreeSet::new(),
            active: false,
            quarantined: false,
            posture_ok: BTreeSet::new(),
            routes: Vec::new(),
            online: false,
            health: BTreeMap::new(),
            network_limits: BTreeMap::new(),
            route_scopes: BTreeMap::new(),
            platform: String::new(),
            client_version: String::new(),
            silent_secs: None,
        }
    }
}

/// A destination prefix, what may be opened to it, and until when.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Grant {
    /// Destination prefix.
    pub net: Ipv4Net,
    /// Allowed protocols and ports.
    pub ports: Vec<Port>,
    /// Unix seconds after which the grant no longer applies. The client
    /// drops it on its own at that time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
}

/// What may flow between a device and one of its peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAccess {
    /// What this device may open towards the peer (the peer's address or
    /// networks it routes).
    pub outbound: Vec<Grant>,
    /// What the peer may open towards this device (its address or networks
    /// it routes).
    pub inbound: Vec<Grant>,
}

impl PeerAccess {
    /// Destination prefixes on the peer's side other than its own address:
    /// routed networks the peer forwards for this device.
    pub fn routed_nets(&self, peer_ip: Ipv4Addr) -> Vec<Ipv4Net> {
        let mut v: Vec<Ipv4Net> = self
            .outbound
            .iter()
            .map(|g| g.net)
            .filter(|n| *n != Ipv4Net::host(peer_ip))
            .collect();
        v.sort();
        v.dedup();
        v
    }
}

/// One device's compiled policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    /// Peers this device may talk to, with access per direction.
    pub peers: BTreeMap<Uuid, PeerAccess>,
}

impl View {
    /// The peer through which this device may open a connection to `ip`
    /// with this protocol and destination port, as the client's filter
    /// decides it, if any.
    pub fn permits(&self, ip: Ipv4Addr, proto: crate::Proto, port: Option<u16>) -> Option<Uuid> {
        self.peers
            .iter()
            .find(|(_, a)| {
                a.outbound
                    .iter()
                    .any(|g| g.net.covers(ip) && g.ports.iter().any(|p| p.matches(proto, port)))
            })
            .map(|(id, _)| *id)
    }
}

fn normalise(grants: &mut Vec<Grant>) {
    let mut by: BTreeMap<(Ipv4Net, Option<u64>), Vec<Port>> = BTreeMap::new();
    for g in grants.drain(..) {
        by.entry((g.net, g.until)).or_default().extend(g.ports);
    }
    let mut out = Vec::new();
    let permanent: BTreeMap<Ipv4Net, Vec<Port>> = by
        .iter()
        .filter(|((_, u), _)| u.is_none())
        .map(|((n, _), p)| (*n, p.clone()))
        .collect();
    for ((net, until), mut ports) in by {
        if until.is_some()
            && let Some(perm) = permanent.get(&net)
        {
            // a timed grant adds nothing where a permanent one covers it
            ports.retain(|p| !perm.iter().any(|q| q.covers(p)));
        }
        Port::normalise(&mut ports);
        if !ports.is_empty() {
            out.push(Grant { net, ports, until });
        }
    }
    *grants = out;
}

/// What a deny rule takes out of the grants towards one peer.
struct Cut<'a> {
    /// Ports denied.
    ports: &'a [Port],
    /// Denied on the peer's own address (it is a destination device).
    host: bool,
    /// Denied routed prefixes behind the peer.
    nets: Vec<Ipv4Net>,
}

/// `g` without what `cut` denies on prefix `net`. A grant to the internet
/// (`0.0.0.0/0`, public addresses only) is never split into narrower
/// prefixes, which would cover private ranges: a deny of any public part of
/// it removes the denied ports from the whole grant, narrower than asked
/// but never wider.
fn cut_grant(g: Grant, net: Ipv4Net, ports: &[Port]) -> Vec<Grant> {
    if g.net.prefix_len() == 0 {
        let public = net.prefix_len() == 0
            || crate::net::is_public(net.addr())
            || crate::net::is_public(net.last());
        if !public {
            return vec![g];
        }
        let left = Port::subtract(&g.ports, ports);
        return if left.is_empty() {
            Vec::new()
        } else {
            vec![Grant { ports: left, ..g }]
        };
    }
    if !g.net.overlaps(&net) {
        return vec![g];
    }
    let inner = if net.prefix_len() >= g.net.prefix_len() {
        net
    } else {
        g.net
    };
    let mut out: Vec<Grant> = g
        .net
        .minus(&inner)
        .into_iter()
        .map(|n| Grant {
            net: n,
            ports: g.ports.clone(),
            until: g.until,
        })
        .collect();
    let left = Port::subtract(&g.ports, ports);
    if !left.is_empty() {
        out.push(Grant {
            net: inner,
            ports: left,
            until: g.until,
        });
    }
    out
}

fn apply_cut(grants: &mut Vec<Grant>, peer_ip: Ipv4Addr, cut: &Cut<'_>) {
    let own = Ipv4Net::host(peer_ip);
    let mut out = Vec::with_capacity(grants.len());
    for g in grants.drain(..) {
        if g.net == own {
            if cut.host {
                let left = Port::subtract(&g.ports, cut.ports);
                if !left.is_empty() {
                    out.push(Grant { ports: left, ..g });
                }
            } else {
                out.push(g);
            }
            continue;
        }
        let mut pieces = vec![g];
        for net in &cut.nets {
            pieces = pieces
                .into_iter()
                .flat_map(|p| cut_grant(p, *net, cut.ports))
                .collect();
        }
        out.extend(pieces);
    }
    *grants = out;
}

/// Takes what deny rules match out of compiled views, on both ends of each
/// pair. Deny rules of every section apply to every grant, whatever rule or
/// section granted it.
fn apply_denies(rules: &[Rule], devices: &[Device], out: &mut BTreeMap<Uuid, View>) {
    let by_id: BTreeMap<Uuid, &Device> = devices.iter().map(|d| (d.id, d)).collect();
    for rule in rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Deny && !r.ports.is_empty())
    {
        let dsts: BTreeSet<Uuid> = devices
            .iter()
            .filter(|d| rule.restricts(&rule.dst, d))
            .map(|d| d.id)
            .collect();
        let nets: Vec<Ipv4Net> = rule
            .dst
            .iter()
            .filter_map(|s| match s {
                Selector::Net(n) => Some(*n),
                _ => None,
            })
            .collect();
        // what the rule takes towards `peer`
        let cut_for = |peer: &Device| -> Cut<'_> {
            let nets = match &rule.network {
                None => nets.clone(),
                // a network's deny reaches routes scoped to the network only
                Some(n) => peer
                    .route_scopes
                    .iter()
                    .filter(|(_, scope)| *scope == n)
                    .flat_map(|(route, _)| {
                        nets.iter().filter(|x| x.overlaps(route)).map(|x| {
                            if x.prefix_len() >= route.prefix_len() {
                                *x
                            } else {
                                *route
                            }
                        })
                    })
                    .collect(),
            };
            Cut {
                ports: &rule.ports,
                host: dsts.contains(&peer.id),
                nets,
            }
        };
        for src in devices.iter().filter(|d| rule.restricts(&rule.src, d)) {
            let peers: Vec<Uuid> = out
                .get(&src.id)
                .map(|v| v.peers.keys().copied().collect())
                .unwrap_or_default();
            for pid in peers {
                let Some(peer) = by_id.get(&pid) else {
                    continue;
                };
                let cut = cut_for(peer);
                if !cut.host && cut.nets.is_empty() {
                    continue;
                }
                if let Some(acc) = out.get_mut(&src.id).and_then(|v| v.peers.get_mut(&pid)) {
                    apply_cut(&mut acc.outbound, peer.ip, &cut);
                }
                if let Some(acc) = out.get_mut(&pid).and_then(|v| v.peers.get_mut(&src.id)) {
                    apply_cut(&mut acc.inbound, peer.ip, &cut);
                }
            }
        }
    }
}

/// Which gateway serves each advertised route. When several gateways
/// advertise the same prefix, a connected one wins, then the lowest id.
pub fn route_owners(devices: &[Device]) -> BTreeMap<Ipv4Net, Uuid> {
    let mut gws: Vec<&Device> = devices
        .iter()
        .filter(|d| d.active && !d.quarantined && !d.routes.is_empty())
        .collect();
    gws.sort_by_key(|d| (!d.online, d.id));
    let mut owners = BTreeMap::new();
    for g in gws {
        for r in &g.routes {
            owners.entry(*r).or_insert(g.id);
        }
    }
    owners
}

/// Priority of a gateway for a route when an administrator has set none.
/// Lower numbers are preferred.
pub const DEFAULT_ROUTE_PRIORITY: i32 = 100;

/// How one gateway ranks as the owner of one route for one source device.
///
/// Fields compare in declaration order and lower is better, so the derived
/// ordering is the selection order: an eligible gateway first, then a route
/// scoped to one of the source's networks before a global one, then the
/// administrator's priority, then a connected gateway, then the lowest id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerRank {
    /// 0: eligible to carry traffic. 1: connected but not eligible (no
    /// recent heartbeat, or recovering within its hold-down). 2: connected,
    /// but the target it checks behind the route does not answer. 3: not
    /// connected. A higher number is a worse fallback.
    pub ineligible: u8,
    /// 0 for a route scoped to one of the source's networks, 1 for a
    /// global route.
    pub scope: u8,
    /// Administrator priority; [`DEFAULT_ROUTE_PRIORITY`] when unset.
    pub priority: i32,
    /// Not connected to the controller.
    pub offline: bool,
    /// The gateway's id, the final tie-break.
    pub id: Uuid,
}

impl OwnerRank {
    /// The rank of a gateway without settings or health information:
    /// eligible when connected, default priority. Ranking only such
    /// gateways picks the same owner as [`route_owners`].
    pub fn plain(gw: &Device) -> Self {
        Self {
            ineligible: if gw.online { 0 } else { 3 },
            scope: 0,
            priority: DEFAULT_ROUTE_PRIORITY,
            offline: !gw.online,
            id: gw.id,
        }
    }
}

/// Whether `d` can serve `route` at all: an active, unquarantined device
/// with the route approved.
fn serves(d: &Device, route: &Ipv4Net) -> bool {
    d.active && !d.quarantined && d.routes.contains(route)
}

/// Every device that advertises `route` (approved), each with its rank for
/// `source`, best first. `None` marks a gateway that cannot serve the
/// source: inactive, quarantined, or not visible to it (`rank` returned
/// `None`). The first entry, if ranked, is the owner the compiler uses.
pub fn rank_owners(
    devices: &[Device],
    source: Uuid,
    route: Ipv4Net,
    rank: impl Fn(Uuid, &Device, Ipv4Net) -> Option<OwnerRank>,
) -> Vec<(&Device, Option<OwnerRank>)> {
    let mut out: Vec<(&Device, Option<OwnerRank>)> = devices
        .iter()
        .filter(|d| d.routes.contains(&route))
        .map(|d| {
            (
                d,
                serves(d, &route).then(|| rank(source, d, route)).flatten(),
            )
        })
        .collect();
    out.sort_by_key(|(d, r)| (r.is_none(), *r, d.id));
    out
}

/// Compiles rules into one view per active device. A device appears as a
/// peer of another only if some enabled rule allows traffic between them in
/// at least one direction and no isolation rule separates them. Replies are
/// not listed; the stateful filter allows them.
pub fn compile(rules: &[Rule], devices: &[Device]) -> BTreeMap<Uuid, View> {
    compile_scoped(rules, devices, |_, _, _| true)
}

/// Apply the gateway's distribution boundary before emitting either side
/// of a grant. Pass the advertised prefix even for narrower service rules.
pub fn compile_scoped(
    rules: &[Rule],
    devices: &[Device],
    visible: impl Fn(Uuid, Uuid, Ipv4Net) -> bool,
) -> BTreeMap<Uuid, View> {
    compile_ranked(rules, devices, |source, gw, prefix| {
        visible(source, gw.id, prefix).then(|| OwnerRank::plain(gw))
    })
}

/// Like [`compile_scoped`], but the caller ranks the gateways of each route
/// for each source device (`rank(source, gateway, advertised prefix)`;
/// `None` hides the route on that gateway from the source). Each source
/// uses the best-ranked gateway it can see, so a network-scoped route can
/// override a global one for that network's members only.
///
/// When a rule names addresses that lie in several routes, the most
/// specific route carries them. A gateway is never sent to another gateway
/// for a network it serves itself: it stays on its own connection, which a
/// standby needs to take over.
pub fn compile_ranked(
    rules: &[Rule],
    devices: &[Device],
    rank: impl Fn(Uuid, &Device, Ipv4Net) -> Option<OwnerRank>,
) -> BTreeMap<Uuid, View> {
    let mut out: BTreeMap<Uuid, View> = devices
        .iter()
        .filter(|d| d.active)
        .map(|d| (d.id, View::default()))
        .collect();
    // every gateway that can serve each route; the owner is picked per source
    let mut candidates: BTreeMap<Ipv4Net, Vec<&Device>> = BTreeMap::new();
    for d in devices {
        for r in &d.routes {
            if serves(d, r) {
                candidates.entry(*r).or_default().push(d);
            }
        }
    }

    let isolation: Vec<(HashSet<Uuid>, HashSet<Uuid>)> = rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Isolate)
        .map(|r| {
            let set = |sel: &[Selector]| -> HashSet<Uuid> {
                devices
                    .iter()
                    // a network's isolation rule separates its members only
                    .filter(|d| sel.iter().any(|s| s.matches(d)) && r.covers_member(d))
                    .map(|d| d.id)
                    .collect()
            };
            (set(&r.src), set(&r.dst))
        })
        .collect();
    let isolated = |a: Uuid, b: Uuid| {
        isolation
            .iter()
            .any(|(s, d)| (s.contains(&a) && d.contains(&b)) || (s.contains(&b) && d.contains(&a)))
    };

    for rule in rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Allow && !r.ports.is_empty())
    {
        let usable = |d: &Device| d.active && (rule.remediation || !d.quarantined);
        let srcs: Vec<&Device> = devices
            .iter()
            .filter(|d| rule.source_check(d) == Some(Ok(())))
            .collect();
        if srcs.is_empty() {
            continue;
        }
        // destinations: devices (their overlay address) and routed networks
        // (the gateway that serves them, chosen per source below)
        let hosts: Vec<(&Device, Ipv4Net)> = devices
            .iter()
            .filter(|d| rule.destination_check(d) == Some(Ok(())))
            .map(|d| (d, Ipv4Net::host(d.ip)))
            .collect();
        let mut routed: Vec<(Ipv4Net, Ipv4Net)> = Vec::new();
        for sel in &rule.dst {
            let Selector::Net(want) = sel else { continue };
            for route in candidates.keys() {
                if !route.overlaps(want) {
                    continue;
                }
                // An exit gateway (0.0.0.0/0) serves only rules that name
                // 0.0.0.0/0, never narrower networks that real gateways own.
                if route.prefix_len() == 0 && want.prefix_len() != 0 {
                    continue;
                }
                // the smaller of the two prefixes is what is reachable
                let net = if want.prefix_len() >= route.prefix_len() {
                    *want
                } else {
                    *route
                };
                routed.push((*route, net));
            }
        }
        for s in &srcs {
            let mut owned: BTreeMap<Ipv4Net, (Ipv4Net, &Device)> = BTreeMap::new();
            let served = routed.iter().filter_map(|(route, net)| {
                if route.prefix_len() > 0 && candidates[route].iter().any(|g| g.id == s.id) {
                    return None;
                }
                let gw = candidates[route]
                    .iter()
                    // A route scoped to a network the source may not use now
                    // is not a candidate, so the source is served like a
                    // device outside that network: by a global gateway of
                    // the same destination if one exists, otherwise not.
                    .filter(|g| {
                        g.route_scopes
                            .get(route)
                            .is_none_or(|scope| s.network_allows(scope, rule.remediation))
                            && rule.route_in_section(g, route)
                    })
                    .filter_map(|g| rank(s.id, g, *route).map(|r| (r, *g)))
                    .min_by_key(|(r, _)| *r)?
                    .1;
                usable(gw).then_some((*route, *net, gw))
            });
            for (route, net, gw) in served {
                match owned.get(&net) {
                    Some((other, _)) if other.prefix_len() >= route.prefix_len() => {}
                    _ => {
                        owned.insert(net, (route, gw));
                    }
                }
            }
            let owned = owned.into_iter().map(|(net, (_, gw))| (gw, net));
            for (d, net) in hosts.iter().copied().chain(owned) {
                if s.id == d.id || isolated(s.id, d.id) {
                    continue;
                }
                let grant = Grant {
                    net,
                    ports: rule.ports.clone(),
                    until: rule.until,
                };
                if let Some(v) = out.get_mut(&s.id) {
                    v.peers
                        .entry(d.id)
                        .or_default()
                        .outbound
                        .push(grant.clone());
                }
                if let Some(v) = out.get_mut(&d.id) {
                    v.peers.entry(s.id).or_default().inbound.push(grant);
                }
            }
        }
    }
    apply_denies(rules, devices, &mut out);
    for v in out.values_mut() {
        for acc in v.peers.values_mut() {
            normalise(&mut acc.outbound);
            normalise(&mut acc.inbound);
        }
        v.peers
            .retain(|_, a| !a.outbound.is_empty() || !a.inbound.is_empty());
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
            ..Device::default()
        }
    }

    fn rule(src: &str, dst: &str, ports: &str) -> Rule {
        Rule::allow(
            "r",
            src.split(',').map(|s| s.parse().unwrap()).collect(),
            dst.split(',').map(|s| s.parse().unwrap()).collect(),
            ports.split(',').map(|s| s.parse().unwrap()).collect(),
        )
    }

    fn ports(v: &[Grant]) -> Vec<Port> {
        v.iter().flat_map(|g| g.ports.iter().copied()).collect()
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
        assert_eq!(
            l.peers[&db.id].outbound,
            vec![Grant {
                net: Ipv4Net::host(db.ip),
                ports: vec![Port::Tcp(5432, 5432)],
                until: None
            }]
        );
        assert!(l.peers[&db.id].inbound.is_empty());
        let d = &views[&db.id];
        assert_eq!(d.peers[&laptop.id].inbound[0].net, Ipv4Net::host(db.ip));
        assert_eq!(
            ports(&d.peers[&laptop.id].inbound),
            vec![Port::Tcp(5432, 5432)]
        );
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
        assert_eq!(ports(&acc.outbound), vec![Port::Icmp, Port::Tcp(1, 1000)]);
        assert_eq!(ports(&acc.inbound), vec![Port::Udp(53, 53)]);
    }

    #[test]
    fn timed_grants_keep_their_end_and_yield_to_permanent_ones() {
        let a = dev(1, &["eng"], &[]);
        let s = dev(2, &[], &["web"]);
        let mut timed = rule("group:eng", "tag:web", "tcp:22,tcp:443");
        timed.until = Some(5000);
        let views = compile(
            &[timed, rule("group:eng", "tag:web", "tcp:22")],
            &[a.clone(), s.clone()],
        );
        let out = &views[&a.id].peers[&s.id].outbound;
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].until, None);
        assert_eq!(out[0].ports, vec![Port::Tcp(22, 22)]);
        assert_eq!(out[1].until, Some(5000));
        assert_eq!(
            out[1].ports,
            vec![Port::Tcp(443, 443)],
            "22 is already permanent"
        );
        let inb = &views[&s.id].peers[&a.id].inbound;
        assert_eq!(inb[1].until, Some(5000));
    }

    #[test]
    fn isolation_beats_allow() {
        let a = dev(1, &["contractors"], &[]);
        let b = dev(2, &["contractors"], &[]);
        let srv = dev(3, &[], &["web"]);
        let mut iso = rule("group:contractors", "group:contractors", "any");
        iso.action = Action::Isolate;
        let rules = vec![rule("*", "*", "any"), iso];
        let views = compile(&rules, &[a.clone(), b.clone(), srv.clone()]);
        assert!(!views[&a.id].peers.contains_key(&b.id));
        assert!(!views[&b.id].peers.contains_key(&a.id));
        assert!(views[&a.id].peers.contains_key(&srv.id));
        assert!(views[&srv.id].peers.contains_key(&b.id));
    }

    #[test]
    fn quarantine_leaves_only_remediation() {
        let mut a = dev(1, &["eng"], &[]);
        a.quarantined = true;
        let web = dev(2, &[], &["web"]);
        let patch = dev(3, &[], &["patch"]);
        let mut fix = rule("*", "tag:patch", "tcp:443");
        fix.remediation = true;
        let rules = vec![rule("group:eng", "tag:web", "any"), fix];
        let views = compile(&rules, &[a.clone(), web.clone(), patch.clone()]);
        assert!(!views[&a.id].peers.contains_key(&web.id));
        assert!(!views[&web.id].peers.contains_key(&a.id));
        assert!(views[&a.id].peers.contains_key(&patch.id));
        a.quarantined = false;
        let views = compile(&rules, &[a.clone(), web.clone(), patch]);
        assert!(views[&a.id].peers.contains_key(&web.id));
    }

    #[test]
    fn network_limits_withhold_only_that_networks_grants() {
        let red = "00000000000000aa";
        let blue = "00000000000000bb";
        let mut laptop = dev(1, &["eng"], &[]);
        laptop.tags = [format!("network:{red}"), format!("network:{blue}")].into();
        let mut red_srv = dev(2, &[], &["red-srv"]);
        red_srv.tags.insert(format!("network:{red}"));
        let mut blue_srv = dev(3, &[], &["blue-srv"]);
        blue_srv.tags.insert(format!("network:{blue}"));
        let wiki = dev(4, &[], &["wiki"]);
        let patch = dev(5, &[], &["patch"]);
        let mut red_fix = rule(&format!("network:{red}"), "tag:patch", "tcp:443");
        red_fix.remediation = true;
        let rules = vec![
            rule(
                &format!("network:{red}"),
                &format!("network:{red}"),
                "tcp:22",
            ),
            rule(
                &format!("network:{blue}"),
                &format!("network:{blue}"),
                "tcp:22",
            ),
            rule("group:eng", "tag:wiki", "tcp:443"),
            red_fix,
        ];
        let all = |l: &Device| {
            compile(
                &rules,
                &[
                    l.clone(),
                    red_srv.clone(),
                    blue_srv.clone(),
                    wiki.clone(),
                    patch.clone(),
                ],
            )
        };
        let reach =
            |l: &Device| -> BTreeSet<Uuid> { all(l)[&l.id].peers.keys().copied().collect() };
        let every: BTreeSet<Uuid> = [red_srv.id, blue_srv.id, wiki.id, patch.id].into();
        assert_eq!(reach(&laptop), every);

        // blocked in red: red grants go, blue and global ones stay
        laptop
            .network_limits
            .insert(red.into(), NetworkLimit::Blocked);
        assert_eq!(reach(&laptop), [blue_srv.id, wiki.id].into());
        assert!(
            !all(&laptop)[&red_srv.id].peers.contains_key(&laptop.id),
            "a blocked member is not a destination in that network either"
        );
        assert!(!laptop.quarantined);

        // remediation only in red: red's remediation rule applies again
        laptop
            .network_limits
            .insert(red.into(), NetworkLimit::RemediationOnly);
        assert_eq!(reach(&laptop), [blue_srv.id, wiki.id, patch.id].into());

        // a limit in a network the rule does not use changes nothing
        laptop.network_limits.clear();
        laptop
            .network_limits
            .insert("00000000000000cc".into(), NetworkLimit::Blocked);
        assert_eq!(reach(&laptop), every);
    }

    #[test]
    fn network_limits_cover_scoped_gateway_routes() {
        let red = "00000000000000aa";
        let mut a = dev(1, &["eng"], &[]);
        let mut gw = dev(2, &[], &["gw"]);
        let scoped: Ipv4Net = "10.9.0.0/16".parse().unwrap();
        let global: Ipv4Net = "10.8.0.0/16".parse().unwrap();
        gw.routes = vec![scoped, global];
        gw.route_scopes.insert(scoped, red.into());
        let mut fix = rule("*", "net:10.9.1.0/24", "tcp:443");
        fix.remediation = true;
        let rules = [rule("group:eng", "net:10.0.0.0/8", "any"), fix];
        let nets = |a: &Device| {
            compile(&rules, &[a.clone(), gw.clone()])[&a.id]
                .peers
                .get(&gw.id)
                .map(|p| p.routed_nets(gw.ip))
                .unwrap_or_default()
        };
        let fix_net: Ipv4Net = "10.9.1.0/24".parse().unwrap();
        assert_eq!(nets(&a), vec![global, scoped, fix_net]);
        a.network_limits.insert(red.into(), NetworkLimit::Blocked);
        assert_eq!(nets(&a), vec![global]);
        a.network_limits
            .insert(red.into(), NetworkLimit::RemediationOnly);
        assert_eq!(
            nets(&a),
            vec![global, fix_net],
            "only the remediation rule's part of the scoped route"
        );
    }

    #[test]
    fn a_member_limited_in_a_network_is_routed_like_an_outsider() {
        let red = "00000000000000aa";
        let net: Ipv4Net = "10.1.0.0/16".parse().unwrap();
        let mut member = dev(1, &["eng"], &[]);
        let mut global = dev(3, &[], &["gw"]);
        let mut scoped = dev(4, &[], &["gw"]);
        for g in [&mut global, &mut scoped] {
            g.routes = vec![net];
            g.online = true;
        }
        scoped.route_scopes.insert(net, red.into());
        let r = [rule("group:eng", "net:10.1.0.0/16", "any")];
        // the network's own gateway outranks the global one for its members
        let rank = |_: Uuid, g: &Device, _: Ipv4Net| {
            Some(OwnerRank {
                scope: u8::from(g.id != scoped.id),
                ..OwnerRank::plain(g)
            })
        };
        let go = |m: &Device, gws: &[&Device]| {
            let mut devices = vec![m.clone()];
            devices.extend(gws.iter().map(|g| (*g).clone()));
            via(&compile_ranked(&r, &devices, rank), m, "10.1.0.0/16")
        };
        assert_eq!(go(&member, &[&global, &scoped]), [scoped.id]);
        member
            .network_limits
            .insert(red.into(), NetworkLimit::Blocked);
        assert_eq!(go(&member, &[&global, &scoped]), [global.id]);
        assert!(
            go(&member, &[&scoped]).is_empty(),
            "no global gateway, so the destination is withheld"
        );
    }

    #[test]
    fn health_status_orders_from_best_to_worst() {
        use HealthStatus::*;
        assert!(Healthy < AtRisk && AtRisk < Unknown && Unknown < Unhealthy);
        assert_eq!(
            [AtRisk, Unhealthy, Healthy].into_iter().max(),
            Some(Unhealthy)
        );
        assert_eq!(serde_json::to_value(AtRisk).unwrap(), "at_risk");
        assert_eq!(AtRisk.as_str(), "at_risk");
    }

    #[test]
    fn posture_and_just_in_time() {
        let mut a = dev(1, &["eng"], &[]);
        let b = dev(2, &["eng"], &[]);
        let db = dev(3, &[], &["db"]);
        let mut r = rule("group:eng", "tag:db", "tcp:5432");
        r.require_posture = vec!["disk".into(), "edr".into()];
        let devices = [a.clone(), b.clone(), db.clone()];
        let views = compile(std::slice::from_ref(&r), &devices);
        assert!(views[&a.id].peers.is_empty(), "no posture, no access");
        a.posture_ok = ["disk".to_string(), "edr".to_string()].into();
        let views = compile(
            std::slice::from_ref(&r),
            &[a.clone(), b.clone(), db.clone()],
        );
        assert!(views[&a.id].peers.contains_key(&db.id));
        assert!(views[&b.id].peers.is_empty());

        let mut jit = rule("group:eng", "tag:db", "tcp:22");
        jit.for_user = b.user;
        jit.until = Some(9000);
        let views = compile(&[jit], &[a.clone(), b.clone(), db.clone()]);
        assert!(views[&a.id].peers.is_empty(), "grant is for b's user only");
        assert_eq!(views[&b.id].peers[&db.id].outbound[0].until, Some(9000));
    }

    #[test]
    fn scoped_route_checks_both_peers_and_original_prefix() {
        let a = dev(1, &[], &[]);
        let b = dev(2, &[], &[]);
        let mut gateway = dev(3, &[], &[]);
        let private = "10.1.0.0/16".parse().unwrap();
        let global = "10.2.0.0/16".parse().unwrap();
        gateway.routes = vec![private, global];
        let devices = [a.clone(), b.clone(), gateway.clone()];
        for dst in ["net:10.0.0.0/8", "net:10.1.2.0/24"] {
            let views =
                compile_scoped(&[rule("*", dst, "tcp:443")], &devices, |src, gw, prefix| {
                    gw == gateway.id && (src == a.id || prefix == global)
                });
            assert!(views[&a.id].peers.contains_key(&gateway.id));
            if dst.ends_with("/8") {
                assert_eq!(
                    views[&b.id].peers[&gateway.id].routed_nets(gateway.ip),
                    vec![global]
                );
                assert_eq!(views[&gateway.id].peers[&b.id].inbound.len(), 1);
                assert_eq!(views[&gateway.id].peers[&b.id].inbound[0].net, global);
            } else {
                assert!(!views[&b.id].peers.contains_key(&gateway.id));
                assert!(!views[&gateway.id].peers.contains_key(&b.id));
            }
        }
    }

    #[test]
    fn routed_networks_go_through_one_gateway() {
        let a = dev(1, &["eng"], &[]);
        let mut gw1 = dev(2, &[], &["gw"]);
        gw1.routes = vec!["10.1.0.0/16".parse().unwrap()];
        let mut gw2 = dev(3, &[], &["gw"]);
        gw2.routes = vec!["10.1.0.0/16".parse().unwrap()];
        gw2.online = true;
        let r = rule("group:eng", "net:10.1.2.0/24", "tcp:443");
        let views = compile(
            std::slice::from_ref(&r),
            &[a.clone(), gw1.clone(), gw2.clone()],
        );
        let v = &views[&a.id];
        assert!(
            !v.peers.contains_key(&gw1.id),
            "the offline twin is not used"
        );
        let acc = &v.peers[&gw2.id];
        let want: Ipv4Net = "10.1.2.0/24".parse().unwrap();
        assert_eq!(acc.outbound[0].net, want);
        assert_eq!(acc.routed_nets(gw2.ip), vec![want]);
        assert_eq!(views[&gw2.id].peers[&a.id].inbound[0].net, want);
        // a wider ask is cut down to what the gateway serves
        let r = rule("group:eng", "net:10.0.0.0/8", "any");
        let views = compile(&[r], &[a.clone(), gw2.clone()]);
        assert_eq!(
            views[&a.id].peers[&gw2.id].outbound[0].net,
            "10.1.0.0/16".parse().unwrap()
        );
        // no gateway, no access; a net never matches as a source
        let r = rule("net:10.0.0.0/8", "group:eng", "any");
        assert!(
            compile(&[r], &[a.clone(), gw2])
                .values()
                .all(|v| v.peers.is_empty())
        );
    }

    #[test]
    fn exit_gateway_serves_only_rules_for_the_internet() {
        let a = dev(1, &["eng"], &[]);
        let mut exit = dev(2, &[], &["exit"]);
        exit.routes = vec!["0.0.0.0/0".parse().unwrap()];
        let mut gw = dev(3, &[], &["gw"]);
        gw.routes = vec!["10.1.0.0/16".parse().unwrap()];
        let devices = [a.clone(), exit.clone(), gw.clone()];
        // a rule for a private network uses the real gateway only
        let views = compile(&[rule("group:eng", "net:10.1.0.0/16", "any")], &devices);
        assert!(!views[&a.id].peers.contains_key(&exit.id));
        assert!(views[&a.id].peers.contains_key(&gw.id));
        // a rule for the internet uses the exit gateway
        let views = compile(&[rule("group:eng", "net:0.0.0.0/0", "tcp:443")], &devices);
        let any: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        assert_eq!(views[&a.id].peers[&exit.id].routed_nets(exit.ip), vec![any]);
        assert_eq!(views[&exit.id].peers[&a.id].inbound[0].net, any);
    }

    /// The gateway `src` reaches `net` through, if any.
    fn via(views: &BTreeMap<Uuid, View>, src: &Device, net: &str) -> Vec<Uuid> {
        let net: Ipv4Net = net.parse().unwrap();
        views[&src.id]
            .peers
            .iter()
            .filter(|(_, a)| a.outbound.iter().any(|g| g.net.overlaps(&net)))
            .map(|(id, _)| *id)
            .collect()
    }

    #[test]
    fn plain_ranking_matches_route_owners() {
        let a = dev(1, &["eng"], &[]);
        let mut gws: Vec<Device> = (2..6).map(|n| dev(n, &[], &["gw"])).collect();
        for g in &mut gws {
            g.routes = vec!["10.1.0.0/16".parse().unwrap()];
        }
        let r = rule("group:eng", "net:10.1.0.0/16", "any");
        for online in [
            [false, false, false, false],
            [false, true, true, false],
            [true; 4],
        ] {
            for (g, on) in gws.iter_mut().zip(online) {
                g.online = on;
            }
            let mut devices = vec![a.clone()];
            devices.extend(gws.iter().cloned());
            let owner = route_owners(&devices)[&"10.1.0.0/16".parse().unwrap()];
            let plain = compile(std::slice::from_ref(&r), &devices);
            let ranked = compile_ranked(std::slice::from_ref(&r), &devices, |_, g, _| {
                Some(OwnerRank::plain(g))
            });
            assert_eq!(plain, ranked, "{online:?}");
            assert_eq!(via(&ranked, &a, "10.1.0.0/16"), vec![owner], "{online:?}");
        }
    }

    #[test]
    fn a_standby_gateway_keeps_its_own_network() {
        let a = dev(1, &["eng"], &[]);
        let mut gw1 = dev(2, &["eng"], &["gw"]);
        let mut gw2 = dev(3, &["eng"], &["gw"]);
        for g in [&mut gw1, &mut gw2] {
            g.routes = vec!["10.1.0.0/16".parse().unwrap()];
            g.online = true;
        }
        // the rule names every device as a source, the gateways included
        let r = rule("group:eng", "net:10.0.0.0/8", "any");
        let views = compile(&[r], &[a.clone(), gw1.clone(), gw2.clone()]);
        assert_eq!(via(&views, &a, "10.1.0.0/16"), vec![gw1.id]);
        assert!(via(&views, &gw1, "10.1.0.0/16").is_empty());
        assert!(
            via(&views, &gw2, "10.1.0.0/16").is_empty(),
            "a route through the other gateway would replace its LAN route"
        );
        assert!(!views[&gw1.id].peers.contains_key(&gw2.id));
    }

    #[test]
    fn the_most_specific_route_carries_what_a_rule_names() {
        let a = dev(1, &["eng"], &[]);
        // the wide gateway has the lower id, which must not matter
        let mut wide = dev(2, &[], &["gw"]);
        wide.routes = vec!["10.1.0.0/16".parse().unwrap()];
        let mut narrow = dev(3, &[], &["gw"]);
        narrow.routes = vec!["10.1.5.0/24".parse().unwrap()];
        let devices = [a.clone(), wide.clone(), narrow.clone()];
        for want in ["net:10.1.5.0/24", "net:10.1.5.9/32"] {
            let views = compile(&[rule("group:eng", want, "any")], &devices);
            assert_eq!(via(&views, &a, "10.1.5.0/24"), vec![narrow.id], "{want}");
        }
        // a rule for both gives each gateway its own part
        let views = compile(&[rule("group:eng", "net:10.0.0.0/8", "any")], &devices);
        let nets = |g: &Device| views[&a.id].peers[&g.id].routed_nets(g.ip);
        assert_eq!(nets(&wide), wide.routes);
        assert_eq!(nets(&narrow), narrow.routes);
    }

    #[test]
    fn priority_picks_the_gateway_and_eligibility_comes_first() {
        let a = dev(1, &["eng"], &[]);
        let mut gw1 = dev(2, &[], &["gw"]);
        let mut gw2 = dev(3, &[], &["gw"]);
        for g in [&mut gw1, &mut gw2] {
            g.routes = vec!["10.1.0.0/16".parse().unwrap()];
            g.online = true;
        }
        let devices = [a.clone(), gw1.clone(), gw2.clone()];
        let r = [rule("group:eng", "net:10.1.2.0/24", "tcp:443")];
        let with = |prio: [i32; 2], down: [bool; 2]| {
            compile_ranked(&r, &devices, |_, g, _| {
                let i = usize::from(g.id == gw2.id);
                Some(OwnerRank {
                    ineligible: u8::from(down[i]),
                    priority: prio[i],
                    ..OwnerRank::plain(g)
                })
            })
        };
        // no priority: lowest id, as before
        assert_eq!(
            via(&with([100, 100], [false, false]), &a, "10.1.2.0/24"),
            [gw1.id]
        );
        // a lower number wins
        let v = with([100, 10], [false, false]);
        assert_eq!(via(&v, &a, "10.1.2.0/24"), [gw2.id]);
        assert!(
            v[&gw2.id].peers.contains_key(&a.id),
            "the gateway gets the inbound side"
        );
        assert!(!v[&gw1.id].peers.contains_key(&a.id));
        // the preferred gateway is not eligible: the next one serves
        assert_eq!(
            via(&with([100, 10], [false, true]), &a, "10.1.2.0/24"),
            [gw1.id]
        );
        // nothing eligible: priority still orders the fallbacks
        assert_eq!(
            via(&with([100, 10], [true, true]), &a, "10.1.2.0/24"),
            [gw2.id]
        );
    }

    #[test]
    fn network_route_overrides_global_for_members_only() {
        let member = dev(1, &["eng"], &[]);
        let outsider = dev(2, &["eng"], &[]);
        let mut global = dev(3, &[], &["gw"]);
        let mut scoped = dev(4, &[], &["gw"]);
        for g in [&mut global, &mut scoped] {
            g.routes = vec!["10.1.0.0/16".parse().unwrap()];
            g.online = true;
        }
        let devices = [
            member.clone(),
            outsider.clone(),
            global.clone(),
            scoped.clone(),
        ];
        let r = [rule("group:eng", "net:10.1.0.0/16", "any")];
        let rank = |src: Uuid, g: &Device, _| {
            if g.id == scoped.id {
                // scoped to a network only `member` belongs to, at a worse priority
                (src == member.id).then_some(OwnerRank {
                    scope: 0,
                    priority: 500,
                    ..OwnerRank::plain(g)
                })
            } else {
                Some(OwnerRank {
                    scope: 1,
                    ..OwnerRank::plain(g)
                })
            }
        };
        let v = compile_ranked(&r, &devices, rank);
        assert_eq!(via(&v, &member, "10.1.0.0/16"), [scoped.id]);
        assert_eq!(via(&v, &outsider, "10.1.0.0/16"), [global.id]);
        assert!(v[&scoped.id].peers.contains_key(&member.id));
        assert!(!v[&scoped.id].peers.contains_key(&outsider.id));
        assert!(!v[&global.id].peers.contains_key(&member.id));
        // the ranking the compiler used, as an explanation would show it
        let ranked = rank_owners(&devices, outsider.id, "10.1.0.0/16".parse().unwrap(), rank);
        assert_eq!(ranked[0].0.id, global.id);
        assert!(ranked[0].1.is_some() && ranked[1].1.is_none());
    }

    fn deny(src: &str, dst: &str, ports: &str) -> Rule {
        let mut r = rule(src, dst, ports);
        r.action = Action::Deny;
        r
    }

    fn in_net(mut r: Rule, net: &str) -> Rule {
        r.network = Some(net.into());
        r
    }

    fn member(mut d: Device, nets: &[&str]) -> Device {
        d.tags.extend(nets.iter().map(|n| format!("network:{n}")));
        d
    }

    fn out_ports(views: &BTreeMap<Uuid, View>, a: &Device, b: &Device) -> Vec<String> {
        views[&a.id]
            .peers
            .get(&b.id)
            .map(|acc| {
                acc.outbound
                    .iter()
                    .flat_map(|g| g.ports.iter().map(move |p| format!("{}={p}", g.net)))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn deny_beats_allow_whatever_the_order() {
        let a = dev(1, &["eng"], &[]);
        let db = dev(2, &[], &["db"]);
        let other = dev(3, &["eng"], &[]);
        let devices = [a.clone(), db.clone(), other.clone()];
        let allow = rule("group:eng", "tag:db", "tcp:1-1000,icmp");
        let no_ssh = deny(&format!("device:{}", a.id), "tag:db", "tcp:22");
        for rules in [
            vec![allow.clone(), no_ssh.clone()],
            vec![no_ssh.clone(), allow.clone()],
        ] {
            let v = compile(&rules, &devices);
            assert_eq!(
                out_ports(&v, &a, &db),
                [
                    "100.64.0.2/32=icmp",
                    "100.64.0.2/32=tcp:1-21",
                    "100.64.0.2/32=tcp:23-1000"
                ]
            );
            // the destination enforces the same
            assert_eq!(
                ports(&v[&db.id].peers[&a.id].inbound),
                vec![Port::Icmp, Port::Tcp(1, 21), Port::Tcp(23, 1000)]
            );
            // the deny names `a` only
            assert_eq!(out_ports(&v, &other, &db).len(), 2);
        }
        // a deny of everything the allow grants removes the peer
        let v = compile(
            &[allow.clone(), deny("group:eng", "tag:db", "any")],
            &devices,
        );
        assert!(v[&a.id].peers.is_empty() && v[&db.id].peers.is_empty());
        // a disabled deny does nothing
        let mut off = deny("group:eng", "tag:db", "any");
        off.enabled = false;
        assert_eq!(
            out_ports(&compile(&[allow, off], &devices), &a, &db).len(),
            2
        );
    }

    #[test]
    fn deny_cuts_routed_prefixes_and_spares_the_internet_shape() {
        let a = dev(1, &["eng"], &[]);
        let mut gw = dev(2, &[], &["gw"]);
        gw.routes = vec!["10.1.0.0/16".parse().unwrap()];
        let mut exit = dev(3, &[], &["exit"]);
        exit.routes = vec!["0.0.0.0/0".parse().unwrap()];
        let devices = [a.clone(), gw.clone(), exit.clone()];
        let rules = [
            rule("group:eng", "net:10.1.0.0/16", "any"),
            rule("group:eng", "net:0.0.0.0/0", "tcp:443,tcp:80"),
            rule("group:eng", "tag:gw", "icmp"),
            deny("*", "net:10.1.5.0/24", "tcp:22"),
            deny("*", "net:8.8.8.0/24", "tcp:80"),
            deny("*", "net:10.200.0.0/16", "any"),
        ];
        let v = compile(&rules, &devices);
        let acc = &v[&a.id].peers[&gw.id];
        let hole: Ipv4Net = "10.1.5.0/24".parse().unwrap();
        // the routed /16 is split around the denied /24, which keeps the rest
        let routed = acc.routed_nets(gw.ip);
        assert_eq!(routed.len(), 9, "{routed:?}");
        assert!(routed.contains(&hole));
        let at_hole: Vec<&Grant> = acc.outbound.iter().filter(|g| g.net == hole).collect();
        assert_eq!(at_hole.len(), 1);
        assert!(
            !at_hole[0]
                .ports
                .iter()
                .any(|p| p.covers(&Port::Tcp(22, 22)))
        );
        assert!(at_hole[0].ports.contains(&Port::Icmp));
        // the device's own address is not routed, so the net deny leaves it
        assert!(
            acc.outbound
                .iter()
                .any(|g| g.net == Ipv4Net::host(gw.ip) && g.ports == vec![Port::Icmp])
        );
        // the internet grant stays one 0.0.0.0/0 grant; the public deny
        // removes its port everywhere (narrower than asked, never wider)
        let net = &v[&a.id].peers[&exit.id].outbound;
        assert_eq!(net.len(), 1);
        assert_eq!(net[0].net.prefix_len(), 0);
        assert_eq!(net[0].ports, vec![Port::Tcp(443, 443)]);
        // the gateway enforces the same pieces
        assert_eq!(
            v[&gw.id].peers[&a.id].inbound.len(),
            acc.outbound.len(),
            "both ends hold the same grants"
        );
    }

    #[test]
    fn network_rules_match_members_only() {
        let red = "00000000000000aa";
        let blue = "00000000000000bb";
        let a = member(dev(1, &["eng"], &[]), &[red]);
        let b = member(dev(2, &["eng"], &[]), &[red, blue]);
        let outsider = dev(3, &["eng"], &[]);
        let blue_only = member(dev(4, &["eng"], &[]), &[blue]);
        let devices = [a.clone(), b.clone(), outsider.clone(), blue_only.clone()];
        let rules = [in_net(rule("group:eng", "group:eng", "tcp:22"), red)];
        let v = compile(&rules, &devices);
        assert!(v[&a.id].peers.contains_key(&b.id));
        assert!(v[&b.id].peers.contains_key(&a.id));
        for d in [&outsider, &blue_only] {
            assert!(v[&d.id].peers.is_empty(), "{d:?} is not in red");
            assert!(!v[&a.id].peers.contains_key(&d.id));
        }
        // a network rule's `*` is the network's members, not everyone
        let v = compile(&[in_net(rule("*", "*", "any"), red)], &devices);
        let reach: BTreeSet<Uuid> = v
            .iter()
            .filter(|(_, x)| !x.peers.is_empty())
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(reach, [a.id, b.id].into());
        // its routed destinations are routes scoped to it only
        let mut gw = dev(5, &[], &["gw"]);
        let scoped: Ipv4Net = "10.1.0.0/16".parse().unwrap();
        let global: Ipv4Net = "10.2.0.0/16".parse().unwrap();
        gw.routes = vec![scoped, global];
        gw.route_scopes.insert(scoped, red.into());
        let devices = [a.clone(), gw.clone()];
        let v = compile(&[in_net(rule("*", "net:10.0.0.0/8", "any"), red)], &devices);
        assert_eq!(v[&a.id].peers[&gw.id].routed_nets(gw.ip), vec![scoped]);
    }

    #[test]
    fn global_and_network_sections_combine() {
        let red = "00000000000000aa";
        let a = member(dev(1, &["eng"], &[]), &[red]);
        let b = member(dev(2, &["eng"], &[]), &[red]);
        let c = dev(3, &["eng"], &[]);
        let devices = [a.clone(), b.clone(), c.clone()];
        let global = rule("group:eng", "group:eng", "tcp:22,tcp:443");
        // the network adds access for its members on top of the global section
        let v = compile(
            &[global.clone(), in_net(rule("*", "*", "udp:53"), red)],
            &devices,
        );
        assert_eq!(out_ports(&v, &a, &b).len(), 3);
        assert_eq!(out_ports(&v, &a, &c).len(), 2);
        // a network deny takes from what the global section grants, between
        // its members only
        let v = compile(
            &[global.clone(), in_net(deny("*", "*", "tcp:22"), red)],
            &devices,
        );
        assert_eq!(out_ports(&v, &a, &b), ["100.64.0.2/32=tcp:443"]);
        assert_eq!(out_ports(&v, &a, &c).len(), 2, "c is not in red");
        assert_eq!(out_ports(&v, &c, &a).len(), 2);
        // a global deny applies everywhere
        let v = compile(&[global, deny("*", "*", "tcp:22")], &devices);
        assert_eq!(out_ports(&v, &a, &c), ["100.64.0.3/32=tcp:443"]);
    }

    #[test]
    fn health_conditions_need_a_known_good_status() {
        let red = "00000000000000aa";
        let mut a = member(dev(1, &["eng"], &[]), &[red]);
        let srv = member(dev(2, &[], &["srv"]), &[red]);
        let mut r = in_net(rule("group:eng", "tag:srv", "tcp:443"), red);
        r.min_health = Some(HealthStatus::Healthy);
        let mut lax = r.clone();
        lax.min_health = Some(HealthStatus::AtRisk);
        let reach = |a: &Device, r: &Rule| {
            compile(std::slice::from_ref(r), &[a.clone(), srv.clone()])[&a.id]
                .peers
                .contains_key(&srv.id)
        };
        // no status in the network: unknown fails closed
        assert!(!reach(&a, &r) && !reach(&a, &lax));
        assert_eq!(
            r.source_check(&a),
            Some(Err(Unmet::Health {
                network: red.into(),
                required: HealthStatus::Healthy,
                actual: None
            }))
        );
        for (status, strict, relaxed) in [
            (HealthStatus::Healthy, true, true),
            (HealthStatus::AtRisk, false, true),
            (HealthStatus::Unknown, false, false),
            (HealthStatus::Unhealthy, false, false),
        ] {
            a.health.insert(red.into(), status);
            assert_eq!(reach(&a, &r), strict, "{status:?}");
            assert_eq!(reach(&a, &lax), relaxed, "{status:?}");
        }
        // health in another network does not count
        a.health.clear();
        a.health
            .insert("00000000000000bb".into(), HealthStatus::Healthy);
        assert!(!reach(&a, &r));
    }

    #[test]
    fn conditions_apply_to_either_side() {
        use crate::When;
        let red = "00000000000000aa";
        let mut a = member(dev(1, &["eng"], &[]), &[red]);
        let mut srv = member(dev(2, &[], &["srv"]), &[red]);
        a.platform = "windows".into();
        srv.health.insert(red.into(), HealthStatus::AtRisk);
        let healthy = |least| {
            Some(When::Health {
                least,
                network: None,
            })
        };
        let mut r = in_net(rule("group:eng", "tag:srv", "tcp:443"), red);
        r.src_when = Some(When::Os {
            platforms: vec!["windows".into()],
        });
        r.dst_when = healthy(HealthStatus::AtRisk);
        let reach = |r: &Rule, a: &Device| {
            let v = compile(std::slice::from_ref(r), &[a.clone(), srv.clone()]);
            let out = v[&a.id].peers.contains_key(&srv.id);
            assert_eq!(out, v[&srv.id].peers.contains_key(&a.id), "both ends agree");
            out
        };
        assert!(reach(&r, &a));
        r.dst_when = healthy(HealthStatus::Healthy);
        assert!(!reach(&r, &a), "the destination is only at risk");
        // the same in the global section, in the network the condition names
        r.network = None;
        r.dst_when = Some(When::Health {
            least: HealthStatus::AtRisk,
            network: Some(red.into()),
        });
        assert!(reach(&r, &a));
        a.platform = "linux".into();
        assert!(!reach(&r, &a), "the source runs another system");
    }

    #[test]
    fn network_isolation_separates_members_only() {
        let red = "00000000000000aa";
        let a = member(dev(1, &["guest"], &[]), &[red]);
        let b = member(dev(2, &["guest"], &[]), &[red]);
        let c = dev(3, &["guest"], &[]);
        let mut iso = in_net(rule("group:guest", "group:guest", "any"), red);
        iso.action = Action::Isolate;
        let v = compile(
            &[rule("*", "*", "any"), iso],
            &[a.clone(), b.clone(), c.clone()],
        );
        assert!(!v[&a.id].peers.contains_key(&b.id));
        assert!(v[&a.id].peers.contains_key(&c.id));
        assert!(v[&c.id].peers.contains_key(&b.id));
    }

    /// Every combination of a few devices, rules, addresses and ports:
    /// the explanation agrees with the compiled verdict, and names a deny
    /// whenever one matches a denied connection.
    #[test]
    fn explanations_agree_with_compiled_views() {
        use crate::Proto;
        use crate::explain::{Decision, Query, explain};
        let red = "00000000000000aa";
        let mut a = member(dev(1, &["eng"], &[]), &[red]);
        a.health.insert(red.into(), HealthStatus::AtRisk);
        let b = member(dev(2, &[], &["db"]), &[red]);
        let mut q = member(dev(3, &["eng"], &[]), &[red]);
        q.quarantined = true;
        let mut gw = dev(4, &[], &["gw"]);
        gw.routes = vec!["10.1.0.0/16".parse().unwrap()];
        let devices = vec![a.clone(), b.clone(), q.clone(), gw.clone()];
        let mut healthy_only = in_net(rule("group:eng", "tag:db", "tcp:5432"), red);
        healthy_only.min_health = Some(HealthStatus::Healthy);
        let rules = vec![
            rule("group:eng", "tag:db", "tcp:22,tcp:80,icmp"),
            deny("*", "tag:db", "tcp:80"),
            healthy_only,
            rule("group:eng", "net:10.1.0.0/16", "tcp:443"),
            deny("*", "net:10.1.9.0/24", "any"),
        ];
        let views = compile(&rules, &devices);
        let targets = [
            (b.ip, Some(b.id)),
            ("10.1.2.3".parse().unwrap(), None),
            ("10.1.9.9".parse().unwrap(), None),
        ];
        let packets = [
            (Proto::Tcp, Some(22)),
            (Proto::Tcp, Some(80)),
            (Proto::Tcp, Some(443)),
            (Proto::Tcp, Some(5432)),
            (Proto::Icmp, None),
            (Proto::Udp, Some(53)),
        ];
        let mut seen = BTreeSet::new();
        for src in [&a, &q] {
            for (ip, dst) in targets {
                for (proto, port) in packets {
                    let allowed = views[&src.id].permits(ip, proto, port).is_some();
                    let e = explain(
                        &rules,
                        &devices,
                        &Query {
                            src: src.id,
                            dst_ip: ip,
                            dst_device: dst,
                            proto,
                            port,
                        },
                        allowed,
                        dst.is_none().then_some(&gw),
                    );
                    let what = format!("{} -> {ip} {proto:?} {port:?}: {e:?}", src.id);
                    match &e.decision {
                        Decision::Allow { rule } => {
                            assert!(allowed, "{what}");
                            let r = rules.iter().find(|r| r.id == *rule).unwrap();
                            assert_eq!(r.action, Action::Allow, "{what}");
                        }
                        Decision::Deny { rule } => {
                            assert!(!allowed, "{what}");
                            let r = rules.iter().find(|r| r.id == *rule).unwrap();
                            assert_eq!(r.action, Action::Deny, "{what}");
                        }
                        Decision::Unattributed | Decision::NoGateway { .. } => {
                            panic!("{what}")
                        }
                        _ => assert!(!allowed, "{what}"),
                    }
                    // an allow rule that applies and no deny means allowed
                    let applies = e
                        .steps
                        .iter()
                        .any(|s| s.effect == crate::explain::Effect::Allows);
                    let denied = e
                        .steps
                        .iter()
                        .any(|s| s.effect == crate::explain::Effect::Denies);
                    assert_eq!(allowed, applies && !denied, "{what}");
                    seen.insert(format!("{:?}", std::mem::discriminant(&e.decision)));
                }
            }
        }
        // the cases above reach allow, deny, quarantine, condition and default deny
        assert_eq!(seen.len(), 5, "{seen:?}");
        // the health condition is named
        let e = explain(
            &rules,
            &devices,
            &Query {
                src: a.id,
                dst_ip: b.ip,
                dst_device: Some(b.id),
                proto: Proto::Tcp,
                port: Some(5432),
            },
            false,
            None,
        );
        assert_eq!(e.decision, Decision::Condition { rule: rules[2].id });
        assert!(
            e.steps[0]
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("needs health healthy") && r.contains("at_risk")),
            "{e:?}"
        );

        // a quarantined source: the quarantine is the first step whether or
        // not a rule would allow the connection
        use crate::explain::Effect;
        let ask = |proto, port| {
            explain(
                &rules,
                &devices,
                &Query {
                    src: q.id,
                    dst_ip: b.ip,
                    dst_device: Some(b.id),
                    proto,
                    port,
                },
                false,
                None,
            )
        };
        let quarantine_first = |e: &crate::explain::Explanation| {
            let s = &e.steps[0];
            assert_eq!(s.effect, Effect::Quarantined, "{e:?}");
            assert_eq!(s.rule, Uuid::nil());
            assert_eq!(s.side, Some("source"));
            assert_eq!(s.unmet, Some(Unmet::Quarantined));
            assert_eq!(s.reason.as_deref(), Some("the device is quarantined"));
        };
        // a rule would allow it
        let e = ask(Proto::Tcp, Some(22));
        assert_eq!(e.decision, Decision::Quarantine);
        quarantine_first(&e);
        assert_eq!(e.steps[1].effect, Effect::NotApplied);
        assert_eq!(e.steps[1].rule, rules[0].id);
        // no rule would: the decision stays the default deny
        let e = ask(Proto::Udp, Some(53));
        assert_eq!(e.decision, Decision::DefaultDeny);
        quarantine_first(&e);
        assert_eq!(e.steps.len(), 1, "{e:?}");
        // a source that is not quarantined gets no such step
        let e = explain(
            &rules,
            &devices,
            &Query {
                src: a.id,
                dst_ip: b.ip,
                dst_device: Some(b.id),
                proto: Proto::Udp,
                port: Some(53),
            },
            false,
            None,
        );
        assert_eq!(e.decision, Decision::DefaultDeny);
        assert!(e.steps.is_empty(), "{e:?}");
    }

    #[test]
    fn allow_and_isolate_rules_keep_their_shape() {
        // Without deny rules or sections, grants are exactly what the allow
        // rules name and isolation removes whole pairs, as before.
        let a = dev(1, &["eng"], &[]);
        let b = dev(2, &["eng"], &[]);
        let db = dev(3, &[], &["db"]);
        let mut iso = rule("group:eng", "group:eng", "any");
        iso.action = Action::Isolate;
        let v = compile(
            &[
                rule("*", "tag:db", "tcp:5432"),
                rule("group:eng", "*", "icmp"),
                iso,
            ],
            &[a.clone(), b.clone(), db.clone()],
        );
        assert_eq!(v[&a.id].peers.keys().collect::<Vec<_>>(), vec![&db.id]);
        assert_eq!(
            ports(&v[&a.id].peers[&db.id].outbound),
            vec![Port::Icmp, Port::Tcp(5432, 5432)]
        );
        assert_eq!(
            ports(&v[&db.id].peers[&a.id].outbound),
            Vec::<Port>::new(),
            "db has no rule towards eng except replies"
        );
    }

    #[test]
    fn selector_syntax() {
        assert!("group:eng".parse::<Selector>().is_ok());
        assert!("group:".parse::<Selector>().is_err());
        assert!("group:a b".parse::<Selector>().is_err());
        assert!("device:nope".parse::<Selector>().is_err());
        assert!("host:x".parse::<Selector>().is_err());
        assert!("net:10.0.0.1/8".parse::<Selector>().is_err());
        assert_eq!(
            "net:10.0.0.0/8".parse::<Selector>().unwrap().to_string(),
            "net:10.0.0.0/8"
        );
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
                ..Device::default()
            })
            .collect();
        let mut rules: Vec<Rule> = (0..20)
            .map(|t| {
                Rule::allow(
                    &format!("team{t}"),
                    vec![Selector::Group(format!("team{t}"))],
                    vec![Selector::Tag(format!("svc{}", t % 10))],
                    vec![Port::Tcp(443, 443), Port::Icmp],
                )
            })
            .collect();
        // one broad rule: every user device may reach every service on 53
        rules.push(Rule::allow(
            "dns",
            vec![Selector::Any],
            vec![Selector::Tag("svc0".into())],
            vec![Port::Udp(53, 53)],
        ));
        // and contractors are isolated from each other
        let mut iso = Rule::allow(
            "isolate",
            vec![Selector::Group("team19".into())],
            vec![Selector::Group("team19".into())],
            vec![Port::Any],
        );
        iso.action = Action::Isolate;
        rules.push(iso);
        let t = std::time::Instant::now();
        let views = compile(&rules, &devices);
        let took = t.elapsed();
        eprintln!("compiled 2000 devices, {} rules in {took:?}", rules.len());
        assert_eq!(views.len(), 2000);
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }
}

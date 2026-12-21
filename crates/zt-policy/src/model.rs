use crate::Ipv4Net;
use crate::Port;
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Allows traffic from `src` to `dst` on `ports`.
    #[default]
    Allow,
    /// Blocks all traffic between `src` and `dst`, in both directions,
    /// whatever allow rules say. Used to isolate clients from each other.
    Isolate,
}

/// A rule. Everything no allow rule allows is denied.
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
    /// The compiler does not read it yet; rules that need a health status
    /// will.
    pub health: BTreeMap<String, HealthStatus>,
    /// Networks (by ID) through which the device's access is limited
    /// because it does not meet their health requirement.
    pub network_limits: BTreeMap<String, NetworkLimit>,
    /// For a gateway: routes that serve only members of one network, with
    /// that network's ID. A source limited in that network does not reach
    /// them.
    pub route_scopes: BTreeMap<Ipv4Net, String>,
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
    /// recent heartbeat, or recovering within its hold-down), still a
    /// better fallback than 2: not connected.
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
            ineligible: if gw.online { 0 } else { 2 },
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
                    .filter(|d| sel.iter().any(|s| s.matches(d)))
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
        // a network selector covers a member only while its health allows
        let side = |sel: &[Selector], d: &Device| {
            sel.iter().any(|s| {
                s.matches(d)
                    && match s {
                        Selector::Network(id) => d.network_allows(id, rule.remediation),
                        _ => true,
                    }
            })
        };
        let srcs: Vec<&Device> = devices
            .iter()
            .filter(|d| {
                usable(d)
                    && side(&rule.src, d)
                    && rule.for_user.is_none_or(|u| d.user == Some(u))
                    && rule
                        .require_posture
                        .iter()
                        .all(|c| d.posture_ok.contains(c))
            })
            .collect();
        if srcs.is_empty() {
            continue;
        }
        // destinations: devices (their overlay address) and routed networks
        // (the gateway that serves them, chosen per source below)
        let hosts: Vec<(&Device, Ipv4Net)> = devices
            .iter()
            .filter(|d| usable(d) && side(&rule.dst, d))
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
            let owned = routed.iter().filter_map(|(route, net)| {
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
                    })
                    .filter_map(|g| rank(s.id, g, *route).map(|r| (r, *g)))
                    .min_by_key(|(r, _)| *r)?
                    .1;
                usable(gw).then_some((gw, *net))
            });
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

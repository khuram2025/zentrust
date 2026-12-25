//! Signed per-membership route selection. The legacy address stays inside
//! the encrypted transport for gateway compatibility. It never goes on a NIC
//! in membership mode. Peer packets keep their two membership addresses.
use crate::deliver::Lease;
use crate::routed::{addr_at, rewrite};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use zt_policy::Ipv4Net;
use zt_wire::control::NetworkMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub(crate) leases: BTreeMap<String, Lease>,
    routes: BTreeMap<Ipv4Net, Ipv4Addr>,
    transport: Option<Ipv4Addr>,
}
impl Plan {
    pub fn build(primary: &str, map: &NetworkMap, routed: &[Ipv4Net]) -> Self {
        if !map.adapters.contains_key(primary)
            || map
                .lockdown
                .as_ref()
                .is_some_and(|l| l.kill_switch || l.lan)
        {
            return Self::default();
        }
        let mut leases = BTreeMap::new();
        for (id, &(ip, pool)) in &map.adapters {
            if id.len() != 16
                || !id.bytes().all(|b| b.is_ascii_hexdigit())
                || !map.networks.contains_key(id)
                || !(16..=29).contains(&pool.prefix_len())
                || !pool.addr().is_private()
                || !pool.contains(ip)
                || pool.addr() == ip
                || u32::from(ip) - u32::from(pool.addr()) == (u32::MAX >> pool.prefix_len())
                || map.overlay_net.overlaps(&pool)
                || map
                    .adapters
                    .iter()
                    .any(|(s, (_, n))| s != id && (s.starts_with(&id[..12]) || n.overlaps(&pool)))
            {
                return Self::default();
            }
            leases.insert(id.clone(), (ip, pool));
        }
        let mut routes = BTreeMap::new();
        for net in routed {
            // Reject overlaps, including more-specific routes whose scope is
            // missing. Falling through to the wider network would misroute.
            if net.prefix_len() == 0
                || net.overlaps(&map.overlay_net)
                || leases.values().any(|(_, pool)| pool.overlaps(net))
                || routed.iter().any(|n| n != net && n.overlaps(net))
            {
                continue;
            }
            let Some(scope) = map.route_scopes.get(net) else {
                continue;
            };
            let id = if scope.is_empty() { primary } else { scope };
            if let Some((ip, _)) = leases.get(id) {
                routes.insert(*net, *ip);
            }
        }
        Self {
            leases,
            routes,
            transport: Some(map.overlay_ip),
        }
    }
    pub fn prefixes(&self, id: &str) -> Vec<Ipv4Net> {
        let Some(&(ip, _)) = self.leases.get(id) else {
            return vec![];
        };
        self.routes
            .iter()
            .filter_map(|(n, a)| (*a == ip).then_some(*n))
            .collect()
    }
    pub fn by_interface(&self) -> BTreeMap<String, Vec<Ipv4Net>> {
        self.leases
            .keys()
            .map(|id| {
                (
                    format!("{}{}", crate::node::ADAPTER_PREFIX, &id[..12]),
                    self.prefixes(id),
                )
            })
            .collect()
    }
    fn route(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        self.routes
            .iter()
            .find_map(|(n, a)| n.contains(ip).then_some(*a))
    }
    pub fn outbound(&self, p: &mut [u8]) -> bool {
        let (Some(src), Some(dst), Some(transport)) =
            (addr_at(p, 12), addr_at(p, 16), self.transport)
        else {
            return false;
        };
        if let Some(ip) = self.route(dst) {
            return src == ip && rewrite(p, 12, src, transport, false);
        }
        self.leases
            .values()
            .any(|(ip, pool)| *ip == src && pool.contains(dst))
    }
    pub fn inbound(&self, p: &mut [u8]) -> bool {
        let (Some(src), Some(dst), Some(transport)) =
            (addr_at(p, 12), addr_at(p, 16), self.transport)
        else {
            return false;
        };
        if dst == transport {
            return self
                .route(src)
                .is_some_and(|ip| rewrite(p, 16, transport, ip, false));
        }
        self.leases
            .values()
            .any(|(ip, pool)| *ip == dst && pool.contains(src))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::echo_packet;
    const A: &str = "0123456789abcdef";
    const B: &str = "fedcba9876543210";
    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }
    fn map() -> NetworkMap {
        let now = 100;
        let signer = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let mut map = NetworkMap {
            serial: 1,
            issued_at: now,
            expires_at: now + 300,
            device_id: uuid::Uuid::from_u128(1),
            overlay_ip: "100.64.0.1".parse().unwrap(),
            overlay_net: "100.64.0.0/10".parse().unwrap(),
            peers: vec![],
            edges: vec!["127.0.0.1:9".parse().unwrap()],
            relay_token: zt_wire::control::RelayToken::issue(
                &signer,
                &zt_wire::Key32([0; 32]),
                now + 300,
            ),
            posture: vec![],
            networks: Default::default(),
            split_dns: Default::default(),
            adapters: Default::default(),
            route_scopes: Default::default(),
            controller_endpoints: vec![],
            posture_interval_secs: 300,
            dns: None,
            update: None,
            lock: vec![],
            lockdown: None,
            health: vec![],
            flows: None,
            route_checks: None,
            access_until: None,
            verification: None,
        };
        map.adapters = BTreeMap::from([
            (A.into(), (ip("10.23.0.2"), net("10.23.0.0/24"))),
            (B.into(), (ip("10.24.0.2"), net("10.24.0.0/24"))),
        ]);
        map.networks = BTreeMap::from([(A.into(), "one".into()), (B.into(), "two".into())]);
        map.route_scopes = BTreeMap::from([
            (net("192.0.2.0/24"), B.into()),
            (net("198.51.100.0/24"), String::new()),
        ]);
        map
    }
    #[test]
    fn inherited_and_scoped_routes() {
        let map = map();
        let routes = map.route_scopes.keys().copied().collect::<Vec<_>>();
        let p = Plan::build(A, &map, &routes);
        assert_eq!(p.prefixes(A), vec![net("198.51.100.0/24")]);
        assert_eq!(p.prefixes(B), vec![net("192.0.2.0/24")]);
        let mut request = echo_packet(ip("10.24.0.2"), ip("192.0.2.7"), [1; 4]);
        assert!(p.outbound(&mut request));
        assert_eq!(addr_at(&request, 12), Some(map.overlay_ip));
        assert_eq!(crate::dns::checksum(&request[..20]), 0);
        let mut reply = echo_packet(ip("192.0.2.7"), map.overlay_ip, [1; 4]);
        assert!(p.inbound(&mut reply));
        assert_eq!(addr_at(&reply, 16), Some(ip("10.24.0.2")));
        assert_eq!(crate::dns::checksum(&reply[..20]), 0);
        assert!(!p.outbound(&mut echo_packet(ip("10.23.0.2"), ip("192.0.2.7"), [1; 4])));
        assert!(!p.inbound(&mut echo_packet(ip("203.0.113.7"), map.overlay_ip, [1; 4])));
    }
    #[test]
    fn membership_peers_do_not_cross() {
        let p = Plan::build(A, &map(), &[]);
        let mut echo = echo_packet(ip("10.23.0.2"), ip("10.23.0.4"), [2; 4]);
        let before = echo.clone();
        assert!(p.outbound(&mut echo));
        assert_eq!(before, echo);
        assert!(!p.outbound(&mut echo_packet(ip("10.23.0.2"), ip("10.24.0.4"), [1; 4])));
        assert!(!p.inbound(&mut echo_packet(ip("10.24.0.4"), ip("10.23.0.2"), [1; 4])));
        assert!(!Plan::default().outbound(&mut echo));
    }
    #[test]
    fn unknown_overlap_withdrawn_and_legacy_fail_closed() {
        let mut m = map();
        let sub = net("192.0.2.1/32");
        let n = net("192.0.2.0/24");
        assert!(Plan::build(A, &m, &[n, sub]).prefixes(B).is_empty());
        assert!(Plan::build(A, &m, &[]).prefixes(B).is_empty());
        m.route_scopes.clear();
        assert!(Plan::build(A, &m, &[n]).prefixes(B).is_empty());
        m.route_scopes.insert(n, "other".to_owned());
        assert!(Plan::build(A, &m, &[n]).routes.is_empty());
        m.adapters.remove(A);
        assert_eq!(Plan::build(A, &m, &[n]), Plan::default());
    }
    #[test]
    fn invalid_leases_and_lockdown_are_not_silently_downgraded() {
        let mut m = map();
        m.lockdown = Some(zt_wire::control::Lockdown {
            lan: true,
            kill_switch: false,
        });
        assert_eq!(Plan::build(A, &m, &[]), Plan::default());
        m.lockdown = None;
        m.adapters
            .insert(B.into(), (ip("10.23.0.3"), net("10.23.0.0/24")));
        assert_eq!(Plan::build(A, &m, &[]), Plan::default());
    }
}

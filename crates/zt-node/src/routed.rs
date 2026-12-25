//! Bind the transport identity to the member address on managed network routes.
//! The packet filter always operates on the original authenticated tunnel tuple.
//! No LAN address or port is shared by routed clients.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use zt_policy::Ipv4Net;
use zt_wire::control::MapPeer;

/// A shared destination uses the transport address. A scoped destination
/// requires an approved network ID and its exact pool.
#[derive(Default, Clone, Debug)]
pub struct Routes(BTreeMap<Ipv4Net, Option<(String, Ipv4Net)>>);

impl Routes {
    /// Read only the gateway operator's route plan. Fail closed on a mismatch.
    pub fn parse(raw: &str, advertised: &[Ipv4Net], overlay: Ipv4Net) -> anyhow::Result<Self> {
        let routes = Self(serde_json::from_str(raw)?);
        for (prefix, scope) in &routes.0 {
            anyhow::ensure!(
                prefix.prefix_len() >= 8
                    && advertised.contains(prefix)
                    && !prefix.overlaps(&overlay)
                    && advertised
                        .iter()
                        .all(|p| p == prefix || !p.overlaps(prefix)),
                "invalid routed prefix"
            );
            if let Some((id, pool)) = scope {
                anyhow::ensure!(
                    id.len() == 16
                        && id.bytes().all(|b| b.is_ascii_hexdigit())
                        && pool.addr().is_private()
                        && (16..=29).contains(&pool.prefix_len())
                        && !pool.overlaps(&overlay)
                        && !advertised.iter().any(|p| p.overlaps(pool))
                        && routes
                            .0
                            .values()
                            .flatten()
                            .all(|(other, net)| if id == other {
                                pool == net
                            } else {
                                !pool.overlaps(net)
                            }),
                    "invalid routed client pool"
                );
            }
        }
        Ok(routes)
    }

    /// Local routes for the return path in the isolated namespace.
    pub fn pools(&self) -> BTreeSet<Ipv4Net> {
        self.0.values().flatten().map(|(_, pool)| *pool).collect()
    }

    /// Prefixes explicitly excluded from gateway masquerade.
    pub fn contains(&self, prefix: &Ipv4Net) -> bool {
        self.0.contains_key(prefix)
    }

    pub(crate) fn source_pool(&self, prefix: &Ipv4Net) -> Option<Ipv4Net> {
        self.0.get(prefix)?.as_ref().map(|(_, pool)| *pool)
    }

    fn scope(&self, addr: Ipv4Addr) -> Option<&(String, Ipv4Net)> {
        self.0
            .iter()
            .find(|(prefix, _)| prefix.contains(addr))?
            .1
            .as_ref()
    }

    fn address(peer: &MapPeer, id: &str, pool: Ipv4Net) -> Option<Ipv4Addr> {
        let addr = *peer.network_sources.get(id)?;
        let offset = u32::from(addr).checked_sub(u32::from(pool.addr()))?;
        (pool.contains(addr) && offset > 0 && offset < (u32::MAX >> pool.prefix_len()))
            .then_some(addr)
    }

    pub(crate) fn register(&self, peer: &MapPeer, index: &mut HashMap<Ipv4Addr, Ipv4Addr>) {
        for (id, pool) in self.0.values().flatten() {
            if let Some(ip) = Self::address(peer, id, *pool) {
                index
                    .entry(ip)
                    .and_modify(|prev| {
                        if *prev != peer.overlay_ip {
                            *prev = Ipv4Addr::UNSPECIFIED
                        }
                    })
                    .or_insert(peer.overlay_ip);
            }
        }
    }

    pub(crate) fn route_from_peer(
        &self,
        peer: &MapPeer,
        index: &HashMap<Ipv4Addr, Ipv4Addr>,
        pkt: &mut [u8],
    ) -> bool {
        if self.0.is_empty() {
            return true;
        }
        let Some(dst) = addr_at(pkt, 16) else {
            return false;
        };
        let Some((id, pool)) = self.scope(dst) else {
            return true;
        };
        let Some(ip) = Self::address(peer, id, *pool) else {
            return false;
        };
        index.get(&ip) == Some(&peer.overlay_ip) && rewrite(pkt, 12, peer.overlay_ip, ip, false)
    }

    pub(crate) fn to_peer(&self, index: &HashMap<Ipv4Addr, Ipv4Addr>, pkt: &mut [u8]) -> bool {
        if self.0.is_empty() {
            return true;
        }
        let (Some(src), Some(dst)) = (addr_at(pkt, 12), addr_at(pkt, 16)) else {
            return false;
        };
        if let Some((_, pool)) = self.scope(src)
            && !pool.contains(dst)
        {
            return false;
        }
        if !self
            .0
            .values()
            .flatten()
            .any(|(_, pool)| pool.contains(dst))
        {
            return true;
        }
        let Some(&overlay) = index.get(&dst) else {
            return false;
        };
        !overlay.is_unspecified() && rewrite(pkt, 16, dst, overlay, false)
    }
}

pub(crate) fn addr_at(packet: &[u8], offset: usize) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::from(
        <[u8; 4]>::try_from(packet.get(offset..offset + 4)?).ok()?,
    ))
}

// RFC 1624 incremental checksum adjustment. Leave disabled UDP checksums alone.
fn adjust(field: &mut [u8], old: Ipv4Addr, new: Ipv4Addr, udp: bool) {
    let c = u16::from_be_bytes([field[0], field[1]]);
    if udp && c == 0 {
        return;
    }
    let mut sum = u32::from(!c);
    for word in [!u32::from(old), u32::from(new)] {
        sum += (word >> 16) + (word & 65535);
    }
    while sum > 65535 {
        sum = (sum >> 16) + (sum & 65535);
    }
    let c = !(sum as u16);
    field.copy_from_slice(&if udp && c == 0 { u16::MAX } else { c }.to_be_bytes());
}

pub(crate) fn rewrite(p: &mut [u8], at: usize, old: Ipv4Addr, new: Ipv4Addr, quoted: bool) -> bool {
    if addr_at(p, at) != Some(old) || p.len() < 20 || p[0] >> 4 != 4 {
        return false;
    }
    let h = usize::from(p[0] & 15) * 4;
    if h < 20 || h > p.len() {
        return false;
    }
    let proto = p[9];
    if u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0 {
        match proto {
            6 | 17 => {
                let off = h + if proto == 6 { 16 } else { 6 };
                if let Some(c) = p.get_mut(off..off + 2) {
                    adjust(c, old, new, proto == 17)
                } else if !quoted {
                    return false;
                }
            }
            1 if !quoted && matches!(p.get(h), Some(3 | 11 | 12)) => {
                // Translate one quoted header and repair the outer ICMP checksum.
                if p.len() < h + 28 || !rewrite(&mut p[h + 8..], 28 - at, old, new, true) {
                    return false;
                }
                p[h + 2..h + 4].fill(0);
                let c = crate::dns::checksum(&p[h..]);
                p[h + 2..h + 4].copy_from_slice(&c.to_be_bytes());
            }
            _ => {}
        }
    }
    adjust(&mut p[10..12], old, new, false);
    p[at..at + 4].copy_from_slice(&new.octets());
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::checksum;
    const ID: &str = "0123456789abcdef";
    const CLIENT: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 8);
    const MEMBER: Ipv4Addr = Ipv4Addr::new(10, 201, 0, 5);
    const HOST: Ipv4Addr = Ipv4Addr::new(172, 20, 9, 5);

    fn peer() -> MapPeer {
        MapPeer {
            id: uuid::Uuid::nil(),
            name: "member".into(),
            wg_key: zt_wire::Key32([1; 32]),
            disco_key: zt_wire::Key32([2; 32]),
            overlay_ip: CLIENT,
            network_sources: [(ID.to_string(), MEMBER)].into(),
            allowed_ips: vec![],
            outbound: vec![],
            inbound: vec![],
            lock_sig: None,
            path_policy: Default::default(),
        }
    }

    fn transport(p: &[u8]) -> u16 {
        let mut bytes = p[12..20].to_vec();
        bytes.extend([0, p[9], 0, (p.len() - 20) as u8]);
        bytes.extend(&p[20..]);
        checksum(&bytes)
    }

    fn packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8) -> Vec<u8> {
        let mut p = vec![0; 41];
        p[0] = 0x45;
        p[3] = 41;
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p[20] = 8;
        p[40] = 7;
        let (at, c) = match proto {
            6 => (36, transport(&p)),
            17 => (26, transport(&p)),
            _ => (22, checksum(&p[20..])),
        };
        p[at..at + 2].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn plan() -> Routes {
        Routes::parse(
            r#"{"172.20.9.0/24":["0123456789abcdef","10.201.0.0/24"]}"#,
            &["172.20.9.0/24".parse().unwrap()],
            "100.64.0.0/10".parse().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn checksums_and_return_path() {
        let r = plan();
        let mut index = HashMap::new();
        let peer = peer();
        r.register(&peer, &mut index);
        for proto in [1, 6, 17] {
            let mut p = packet(CLIENT, HOST, proto);
            assert!(r.route_from_peer(&peer, &index, &mut p));
            assert_eq!(p, packet(MEMBER, HOST, proto));
            let mut reply = packet(HOST, MEMBER, proto);
            assert!(r.to_peer(&index, &mut reply));
            assert_eq!(reply, packet(HOST, CLIENT, proto));
            assert!(!r.to_peer(&index, &mut packet(HOST, CLIENT, proto)));
        }
        let mut udp = packet(CLIENT, HOST, 17);
        udp[26..28].fill(0);
        assert!(r.route_from_peer(&peer, &index, &mut udp));
        assert_eq!(udp[26..28], [0, 0]);
        let mut error = packet(HOST, MEMBER, 1);
        error.truncate(28);
        error[20] = 3;
        error.extend(packet(MEMBER, HOST, 17));
        assert!(r.to_peer(&index, &mut error));
        assert_eq!(checksum(&error[20..]), 0);
        assert_eq!(&error[28..], packet(CLIENT, HOST, 17));
    }

    #[test]
    fn missing_ambiguous_and_spoofed_addresses_fail_closed() {
        let r = plan();
        let mut index = HashMap::new();
        let mut a = peer();
        let mut b = peer();
        b.overlay_ip = Ipv4Addr::new(100, 64, 0, 9);
        r.register(&a, &mut index);
        assert!(!r.route_from_peer(&a, &index, &mut packet(b.overlay_ip, HOST, 6)));
        r.register(&b, &mut index);
        assert!(!r.route_from_peer(&a, &index, &mut packet(CLIENT, HOST, 6)));
        assert!(!r.to_peer(&index, &mut packet(HOST, MEMBER, 6)));
        index.clear();
        for addr in ["10.201.0.0", "10.201.0.255", "10.202.0.1"] {
            a.network_sources.insert(ID.into(), addr.parse().unwrap());
            r.register(&a, &mut index);
            assert!(index.is_empty());
        }
        a.network_sources.clear();
        assert!(!r.route_from_peer(&a, &index, &mut packet(CLIENT, HOST, 6)));
        let mut other = packet(CLIENT, Ipv4Addr::new(172, 20, 8, 1), 6);
        let old = other.clone();
        assert!(r.route_from_peer(&a, &index, &mut other));
        assert_eq!(old, other);
    }

    #[test]
    fn reject_overlapping_plan() {
        let nets = [
            "172.20.9.0/24".parse().unwrap(),
            "172.20.9.1/32".parse().unwrap(),
        ];
        assert!(
            Routes::parse(
                r#"{"172.20.9.0/24":null}"#,
                &nets,
                "100.64.0.0/10".parse().unwrap()
            )
            .is_err()
        );
    }
}

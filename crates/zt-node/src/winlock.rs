//! The kill switch and LAN lockdown on Windows, as filters of the Windows
//! Filtering Platform (WFP). Same flags, behaviour and status strings as
//! on Linux ([`crate::lockdown`]); only the mechanism differs.
//!
//! - **Kill switch** (persistent filters, kept across restarts and
//!   reboots until `zt-node lockdown off`): connections to the mesh
//!   networks are refused unless they leave from the device's mesh address,
//!   which exists only while the tunnel is up. With an exit gateway, every
//!   connection outside the local network is refused the same way, IPv6
//!   included, so internet traffic stops rather than leaks when the tunnel
//!   goes.
//! - **LAN lockdown** (filters that last until removed or a reboot; a crash
//!   leaves them, so it fails closed): private, link-local, shared and
//!   multicast addresses are refused both ways unless the traffic uses the
//!   tunnel. DHCP, DNS to a local resolver and IPv6 neighbour discovery
//!   still pass.
//!
//! In both, zt-node.exe itself and loopback traffic always pass: the
//! client must reach the controller, the relay and peers on the LAN.
//!
//! The plan (which filters, in what order) is plain data, tested on every
//! platform; [`apply`] hands it to `zt_winsys::wfp` on Windows.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use zt_policy::Ipv4Net;

/// ZenTrust's WFP sublayer.
pub const SUBLAYER: u128 = 0x5a54_7275_7374_0000_0000_0000_0000_0001;
/// Keys of the kill switch filters: this plus an index.
pub const KILL_SWITCH_KEYS: u128 = 0x5a54_7275_7374_4b53_0000_0000_0000_0000;
/// Keys of the LAN lockdown filters: this plus an index.
pub const LAN_KEYS: u128 = 0x5a54_7275_7374_4c41_0000_0000_0000_0000;
/// How many keys each set may use.
pub const MAX_FILTERS: u32 = 32;

/// Where a rule applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Outgoing, IPv4.
    OutV4,
    /// Incoming, IPv4.
    InV4,
    /// Outgoing, IPv6.
    OutV6,
    /// Incoming, IPv6.
    InV6,
}

/// What a rule matches on (see `zt_winsys::wfp::Condition`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Match {
    /// Remote IPv4 network.
    Remote4(Ipv4Net),
    /// Remote IPv6 network.
    Remote6(Ipv6Addr, u8),
    /// Local IPv4 address.
    Local4(Ipv4Addr),
    /// The tunnel interface (by LUID).
    Tunnel(u64),
    /// zt-node.exe.
    Client(PathBuf),
    /// IP protocol.
    Proto(u8),
    /// Remote port.
    RemotePort(u16),
    /// Local port.
    LocalPort(u16),
    /// Traffic that stays on this machine.
    Loopback,
}

/// One filter of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Name shown by `netsh wfp show filters`.
    pub name: &'static str,
    /// Where it applies.
    pub dir: Dir,
    /// Permit or block.
    pub permit: bool,
    /// Higher weights decide first.
    pub weight: u8,
    /// Conditions (same kind: any; different kinds: all).
    pub matches: Vec<Match>,
}

fn net(s: &str) -> Ipv4Net {
    s.parse().expect("a valid network")
}

/// The local-network ranges, as the Linux lockdown has them.
pub fn private_v4() -> Vec<Ipv4Net> {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ]
    .into_iter()
    .map(net)
    .collect()
}

/// The local-network IPv6 ranges: unique local, link-local, multicast.
pub fn private_v6() -> Vec<(Ipv6Addr, u8)> {
    vec![
        ("fc00::".parse().unwrap(), 7),
        ("fe80::".parse().unwrap(), 10),
        ("ff00::".parse().unwrap(), 8),
    ]
}

fn rule(name: &'static str, dir: Dir, permit: bool, weight: u8, matches: Vec<Match>) -> Rule {
    Rule {
        name,
        dir,
        permit,
        weight,
        matches,
    }
}

/// The kill switch: `nets` only through the tunnel (from `mesh_ip`), and
/// with `exit` nothing outside the local network either.
pub fn kill_switch_plan(
    nets: &[Ipv4Net],
    mesh_ip: Ipv4Addr,
    exit: bool,
    client: PathBuf,
) -> Vec<Rule> {
    use Dir::*;
    let mut v = vec![
        rule(
            "ZenTrust client",
            OutV4,
            true,
            15,
            vec![Match::Client(client.clone())],
        ),
        rule(
            "ZenTrust tunnel",
            OutV4,
            true,
            14,
            vec![Match::Local4(mesh_ip)],
        ),
        rule("ZenTrust loopback", OutV4, true, 13, vec![Match::Loopback]),
        rule(
            "ZenTrust kill switch: mesh only through the tunnel",
            OutV4,
            false,
            10,
            nets.iter().copied().map(Match::Remote4).collect(),
        ),
    ];
    if exit {
        v.push(rule(
            "ZenTrust kill switch: local network",
            OutV4,
            true,
            5,
            private_v4().into_iter().map(Match::Remote4).collect(),
        ));
        v.push(rule(
            "ZenTrust kill switch: internet only through the exit",
            OutV4,
            false,
            1,
            vec![],
        ));
        v.push(rule(
            "ZenTrust client",
            OutV6,
            true,
            15,
            vec![Match::Client(client)],
        ));
        v.push(rule(
            "ZenTrust loopback",
            OutV6,
            true,
            13,
            vec![Match::Loopback],
        ));
        v.push(rule(
            "ZenTrust kill switch: local network",
            OutV6,
            true,
            5,
            private_v6()
                .into_iter()
                .map(|(a, l)| Match::Remote6(a, l))
                .collect(),
        ));
        v.push(rule(
            "ZenTrust kill switch: no IPv6 internet around the exit",
            OutV6,
            false,
            1,
            vec![],
        ));
    }
    v
}

/// The LAN lockdown: the local network only through the tunnel `tun`,
/// both ways, apart from DHCP, DNS and IPv6 neighbour discovery.
pub fn lan_plan(tun: u64, client: PathBuf) -> Vec<Rule> {
    use Dir::*;
    let mut v = Vec::new();
    for dir in [OutV4, InV4, OutV6, InV6] {
        let v6 = matches!(dir, OutV6 | InV6);
        let out = matches!(dir, OutV4 | OutV6);
        v.push(rule(
            "ZenTrust client",
            dir,
            true,
            15,
            vec![Match::Client(client.clone())],
        ));
        v.push(rule(
            "ZenTrust tunnel",
            dir,
            true,
            14,
            vec![Match::Tunnel(tun)],
        ));
        v.push(rule(
            "ZenTrust loopback",
            dir,
            true,
            13,
            vec![Match::Loopback],
        ));
        // DHCP (client ports 68 / 546) and DNS to a local resolver
        let dhcp = if v6 { 546 } else { 68 };
        v.push(rule(
            "ZenTrust LAN lockdown: DHCP",
            dir,
            true,
            12,
            vec![Match::Proto(17), Match::LocalPort(dhcp)],
        ));
        if out {
            v.push(rule(
                "ZenTrust LAN lockdown: DNS",
                dir,
                true,
                12,
                vec![Match::RemotePort(53)],
            ));
        }
        if v6 {
            v.push(rule(
                "ZenTrust LAN lockdown: neighbour discovery",
                dir,
                true,
                12,
                vec![Match::Proto(58)],
            ));
        }
        let block: Vec<Match> = if v6 {
            private_v6()
                .into_iter()
                .map(|(a, l)| Match::Remote6(a, l))
                .collect()
        } else {
            private_v4().into_iter().map(Match::Remote4).collect()
        };
        v.push(rule(
            "ZenTrust LAN lockdown: local network only through the mesh",
            dir,
            false,
            10,
            block,
        ));
    }
    v
}

#[cfg(windows)]
mod apply_windows {
    use super::*;
    use std::io;
    use zt_winsys::wfp::{Condition, Engine, Filter, Layer};

    fn condition(m: &Match) -> Condition {
        match m {
            Match::Remote4(n) => Condition::RemoteV4(n.addr(), n.prefix_len()),
            Match::Remote6(a, l) => Condition::RemoteV6(*a, *l),
            Match::Local4(a) => Condition::LocalV4(*a, 32),
            Match::Tunnel(luid) => Condition::Interface(*luid),
            Match::Client(p) => Condition::App(p.clone()),
            Match::Proto(p) => Condition::Protocol(*p),
            Match::RemotePort(p) => Condition::RemotePort(*p),
            Match::LocalPort(p) => Condition::LocalPort(*p),
            Match::Loopback => Condition::Loopback,
        }
    }

    /// Replaces the filter set at `keys` with `plan` in one transaction,
    /// so there is no moment without filters. An empty plan removes it.
    pub fn replace(keys: u128, plan: &[Rule], persistent: bool) -> io::Result<()> {
        if plan.len() > MAX_FILTERS as usize {
            return Err(io::Error::other("too many filters"));
        }
        let engine = Engine::open()?;
        engine.transaction(|e| {
            e.ensure_sublayer(SUBLAYER, "ZenTrust", 0x7a54)?;
            e.remove_filters(keys, MAX_FILTERS)?;
            for (i, r) in plan.iter().enumerate() {
                e.add_filter(&Filter {
                    key: keys + i as u128,
                    sublayer: SUBLAYER,
                    name: r.name.to_string(),
                    layer: match r.dir {
                        Dir::OutV4 => Layer::ConnectV4,
                        Dir::InV4 => Layer::AcceptV4,
                        Dir::OutV6 => Layer::ConnectV6,
                        Dir::InV6 => Layer::AcceptV6,
                    },
                    permit: r.permit,
                    weight: r.weight,
                    persistent,
                    conditions: r.matches.iter().map(condition).collect(),
                })?;
            }
            Ok(())
        })
    }

    /// Whether the set at `keys` is installed.
    pub fn active(keys: u128) -> bool {
        Engine::open()
            .and_then(|e| e.filter_exists(keys))
            .unwrap_or(false)
    }
}

#[cfg(windows)]
pub use apply_windows::{active, replace};

/// Turns the LAN lockdown on for the tunnel named `tun`.
pub fn lan_on(tun: &str) -> bool {
    #[cfg(windows)]
    {
        let r = zt_winsys::net::interface_luid(tun)
            .and_then(|luid| replace(LAN_KEYS, &lan_plan(luid, client_path()), false));
        match r {
            Ok(()) => {
                tracing::info!(
                    "LAN lockdown on: the local network is reachable only through the mesh"
                );
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not install the LAN lockdown filters");
                false
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = tun;
        false
    }
}

/// Removes the LAN lockdown filters. Returns false if they could not be
/// removed.
pub fn lan_off() -> bool {
    #[cfg(windows)]
    if let Err(e) = replace(LAN_KEYS, &[], false) {
        tracing::warn!(error = %e, "could not remove the LAN lockdown filters");
        return false;
    }
    true
}

/// Whether the LAN lockdown filters are installed.
pub fn lan_active() -> bool {
    #[cfg(windows)]
    {
        active(LAN_KEYS)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Puts the kill switch for `nets` (and the internet, with `exit`) in
/// place for the device enrolled in `state_dir`.
pub fn kill_switch_on(state_dir: &std::path::Path, nets: &[Ipv4Net], exit: bool) -> bool {
    #[cfg(windows)]
    {
        let r = crate::control::Enrolment::load(state_dir)
            .map_err(|e| std::io::Error::other(e.to_string()))
            .and_then(|enr| {
                replace(
                    KILL_SWITCH_KEYS,
                    &kill_switch_plan(nets, enr.overlay_ip, exit, client_path()),
                    true,
                )
            });
        match r {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "could not install the kill switch filters");
                false
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (state_dir, nets, exit);
        false
    }
}

/// Whether the kill switch filters are installed.
pub fn kill_switch_active() -> bool {
    #[cfg(windows)]
    {
        active(KILL_SWITCH_KEYS)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Removes the kill switch filters. Returns false if they could not be
/// removed.
pub fn kill_switch_off() -> bool {
    #[cfg(windows)]
    if let Err(e) = replace(KILL_SWITCH_KEYS, &[], true) {
        tracing::warn!(error = %e, "could not remove the kill switch filters");
        return false;
    }
    true
}

/// This program, for the filters that let the client through.
pub fn client_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("zt-node.exe"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_without_exit_only_closes_the_mesh() {
        let nets = vec![net("100.64.0.0/10"), net("10.9.0.0/24")];
        let p = kill_switch_plan(&nets, "100.64.0.7".parse().unwrap(), false, "zt.exe".into());
        // the client, the tunnel and loopback outrank the block
        let block = p.iter().find(|r| !r.permit).unwrap();
        assert_eq!(block.dir, Dir::OutV4);
        assert_eq!(
            block.matches,
            vec![Match::Remote4(nets[0]), Match::Remote4(nets[1])]
        );
        for r in p.iter().filter(|r| r.permit) {
            assert!(r.weight > block.weight, "{r:?}");
        }
        assert!(p.contains(&rule(
            "ZenTrust tunnel",
            Dir::OutV4,
            true,
            14,
            vec![Match::Local4("100.64.0.7".parse().unwrap())]
        )));
        // nothing else is touched: no IPv6, no catch-all
        assert!(
            p.iter()
                .all(|r| r.dir == Dir::OutV4 && !r.matches.is_empty())
        );
    }

    #[test]
    fn kill_switch_with_exit_closes_the_internet_but_not_the_lan() {
        let nets = vec![net("100.64.0.0/10"), net("10.9.0.0/24")];
        let p = kill_switch_plan(&nets, "100.64.0.7".parse().unwrap(), true, "zt.exe".into());
        let w = |name_part: &str, dir: Dir| {
            p.iter()
                .find(|r| r.name.contains(name_part) && r.dir == dir)
                .unwrap()
                .weight
        };
        // mesh nets (even inside 10/8) > local network > everything else
        assert!(w("mesh only", Dir::OutV4) > w("local network", Dir::OutV4));
        assert!(w("local network", Dir::OutV4) > w("internet only", Dir::OutV4));
        assert!(w("tunnel", Dir::OutV4) > w("mesh only", Dir::OutV4));
        let catch_all = p
            .iter()
            .filter(|r| !r.permit && r.matches.is_empty())
            .count();
        assert_eq!(catch_all, 2, "IPv4 and IPv6 internet closed");
        assert!(p.len() <= MAX_FILTERS as usize);
    }

    #[test]
    fn lan_lockdown_both_ways_with_exceptions() {
        let p = lan_plan(77, "zt.exe".into());
        for dir in [Dir::OutV4, Dir::InV4, Dir::OutV6, Dir::InV6] {
            let rules: Vec<&Rule> = p.iter().filter(|r| r.dir == dir).collect();
            let block = rules.iter().find(|r| !r.permit).unwrap();
            assert!(
                rules
                    .iter()
                    .filter(|r| r.permit)
                    .all(|r| r.weight > block.weight)
            );
            assert!(rules.iter().any(|r| r.matches == vec![Match::Tunnel(77)]));
            assert!(rules.iter().any(|r| r.name.contains("DHCP")));
        }
        let out4 = p.iter().find(|r| r.dir == Dir::OutV4 && !r.permit).unwrap();
        assert!(
            out4.matches
                .contains(&Match::Remote4(net("192.168.0.0/16")))
        );
        assert!(out4.matches.contains(&Match::Remote4(net("100.64.0.0/10"))));
        // DNS out only; neighbour discovery on IPv6 only
        assert!(
            p.iter()
                .any(|r| r.dir == Dir::OutV4 && r.name.contains("DNS"))
        );
        assert!(
            !p.iter()
                .any(|r| r.dir == Dir::InV4 && r.name.contains("DNS"))
        );
        assert!(
            !p.iter()
                .any(|r| r.dir == Dir::OutV4 && r.name.contains("neighbour"))
        );
        assert!(p.len() <= MAX_FILTERS as usize);
        // the two sets never share keys
        assert!(LAN_KEYS.abs_diff(KILL_SWITCH_KEYS) > u128::from(MAX_FILTERS));
    }
}

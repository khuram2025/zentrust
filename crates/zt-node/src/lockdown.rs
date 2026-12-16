//! LAN lockdown and the kill switch (Linux; on Windows the same functions
//! hand over to [`crate::winlock`], which uses the filtering platform).
//!
//! Two optional protections, both off unless `zt-node up` asks for them:
//!
//! - **LAN lockdown** (`--lan-lockdown`): while the client runs, this
//!   device neither reaches nor answers the local network outside the mesh.
//!   Traffic to and from private, link-local, shared (100.64/10) and
//!   multicast addresses is refused unless it goes through the tunnel. The
//!   exceptions keep the device online and the mesh working: the node's own
//!   sockets (they carry the firewall mark [`FWMARK`]: the controller, the
//!   relay, peers on the same LAN, router port mapping), DHCP, IPv6
//!   neighbour discovery, and DNS to a resolver on the local network.
//!   Public addresses are not affected. One nftables table,
//!   [`LAN_TABLE`], holds the rules; it is removed on a clean stop and left
//!   in place if the client dies, so a crash fails closed.
//!
//! - **Kill switch** (`--kill-switch`): traffic meant for the mesh never
//!   leaves outside the tunnel, even while the client is stopped or has
//!   crashed and its routes have gone. Each mesh network (the overlay, the
//!   mesh resolver and every network routed through a gateway) gets an
//!   `unreachable` route with a very low priority ([`FALLBACK_METRIC`]).
//!   While the tunnel is up its own routes win; without it the fallback
//!   answers "no route to host" instead of the default route carrying the
//!   packets to the local router. With `--exit-node` the exit routing table
//!   gets the same fallback, so internet traffic stops rather than leaking
//!   when the tunnel goes. The state is saved in the state directory and
//!   restored at boot by `zentrust-killswitch.service`, before the network
//!   comes up. `zt-node lockdown off` removes both protections.
//!
//! Routes more specific than a mesh network still win, so a device sitting
//! on a LAN that a gateway also publishes keeps reaching that LAN directly.

use crate::os::{EXIT_TABLE, FWMARK};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tracing::{info, warn};
use zt_policy::Ipv4Net;
use zt_wire::control::DNS_IP;

/// The nftables table (family `inet`) that holds the LAN lockdown rules.
pub const LAN_TABLE: &str = "zentrust_lockdown";

/// Priority of the kill switch's fallback routes: lower than anything an
/// administrator or DHCP client would normally set.
pub const FALLBACK_METRIC: u32 = 1_000_000;

/// File in the state directory that keeps the kill switch across restarts.
pub const KILL_SWITCH_FILE: &str = "kill-switch.json";

const PRIVATE_V4: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, \
172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255";
const PRIVATE_V6: &str = "fc00::/7, fe80::/10, ff00::/8";

/// The LAN lockdown ruleset for `nft -f`. Replaces any earlier copy of the
/// table in the same transaction, so there is no moment without rules.
/// `udp_port` is the node's WireGuard port, which peers on the same LAN
/// may reach.
pub fn lan_ruleset(tun: &str, udp_port: u16) -> String {
    let mark = format!("0x{FWMARK:x}");
    format!(
        "table inet {LAN_TABLE} {{}}
delete table inet {LAN_TABLE}
table inet {LAN_TABLE} {{
  set lan4 {{ type ipv4_addr; flags interval; elements = {{ {PRIVATE_V4} }}; }}
  set lan6 {{ type ipv6_addr; flags interval; elements = {{ {PRIVATE_V6} }}; }}
  chain output {{
    type filter hook output priority filter; policy accept;
    oifname {{ \"lo\", \"{tun}\" }} accept
    meta mark {mark} ct mark set {mark} accept
    ct mark {mark} accept
    udp sport 68 udp dport 67 accept
    udp sport 546 udp dport 547 accept
    icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
    ip daddr @lan4 meta l4proto {{ tcp, udp }} th dport 53 accept
    ip6 daddr @lan6 meta l4proto {{ tcp, udp }} th dport 53 accept
    ip daddr @lan4 reject with icmpx admin-prohibited
    ip6 daddr @lan6 reject with icmpx admin-prohibited
  }}
  chain input {{
    type filter hook input priority filter; policy accept;
    iifname {{ \"lo\", \"{tun}\" }} accept
    ct mark {mark} accept
    udp dport {udp_port} accept
    ct state established,related accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect }} accept
    ip saddr @lan4 drop
    ip6 saddr @lan6 drop
  }}
}}
"
    )
}

fn nft(input: &str) -> std::result::Result<(), String> {
    let child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run nft: {e}"))?;
    let mut child = child;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Turns the LAN lockdown on. Returns false if the rules could not be
/// installed (not Linux, no nftables, no CAP_NET_ADMIN).
pub fn lan_on(tun: &str, udp_port: u16) -> bool {
    if cfg!(windows) {
        return crate::winlock::lan_on(tun);
    }
    if !cfg!(target_os = "linux") {
        warn!("LAN lockdown is only supported on Linux and Windows");
        return false;
    }
    match nft(&lan_ruleset(tun, udp_port)) {
        Ok(()) => {
            info!("LAN lockdown on: the local network is reachable only through the mesh");
            true
        }
        Err(e) => {
            warn!(error = %e, "could not install the LAN lockdown rules");
            false
        }
    }
}

/// Turns the LAN lockdown off (nothing happens if it was not on).
pub fn lan_off() {
    if cfg!(windows) {
        crate::winlock::lan_off();
    }
    if cfg!(target_os = "linux") {
        let _ = nft(&format!(
            "table inet {LAN_TABLE} {{}}\ndelete table inet {LAN_TABLE}\n"
        ));
    }
}

/// Whether the LAN lockdown table is installed.
pub fn lan_active() -> bool {
    if cfg!(windows) {
        return crate::winlock::lan_active();
    }
    cfg!(target_os = "linux")
        && Command::new("nft")
            .args(["list", "table", "inet", LAN_TABLE])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// What the kill switch protects.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitch {
    /// Networks that must only ever be reached through the tunnel.
    pub nets: Vec<Ipv4Net>,
    /// Internet traffic goes through an exit gateway, so it must stop
    /// rather than leave another way when the tunnel is down.
    pub exit: bool,
}

impl KillSwitch {
    /// The kill switch for this overlay, the networks routed through the
    /// mesh and whether an exit gateway is in use.
    pub fn new(overlay: Ipv4Net, routes: &[Ipv4Net], exit: bool) -> Self {
        let mut nets = vec![overlay];
        if !overlay.contains(DNS_IP) {
            nets.push(Ipv4Net::new(DNS_IP, 32).expect("a /32"));
        }
        for r in routes {
            if r.prefix_len() != 0 && !nets.contains(r) {
                nets.push(*r);
            }
        }
        nets.sort();
        KillSwitch { nets, exit }
    }

    /// Path of the saved state in `state_dir`.
    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join(KILL_SWITCH_FILE)
    }

    /// The saved kill switch, if one is on.
    pub fn load(state_dir: &Path) -> Option<Self> {
        let s = std::fs::read_to_string(Self::path(state_dir)).ok()?;
        match serde_json::from_str(&s) {
            Ok(k) => Some(k),
            Err(e) => {
                warn!(error = %e, "ignoring an unreadable kill switch file");
                None
            }
        }
    }

    /// Saves the kill switch so it survives restarts and reboots.
    pub fn save(&self, state_dir: &Path) -> Result<()> {
        let p = Self::path(state_dir);
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)
            .with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &p).with_context(|| format!("writing {}", p.display()))?;
        Ok(())
    }

    /// The `ip` commands that put the fallback routes in place (`on`) or
    /// take them away.
    pub fn route_commands(&self, on: bool) -> Vec<Vec<String>> {
        let metric = FALLBACK_METRIC.to_string();
        let verb = if on { "replace" } else { "del" };
        let mut v: Vec<Vec<String>> = self
            .nets
            .iter()
            .map(|n| {
                [
                    "-4",
                    "route",
                    verb,
                    "unreachable",
                    &n.to_string(),
                    "metric",
                    &metric,
                ]
                .map(str::to_string)
                .to_vec()
            })
            .collect();
        if self.exit {
            let table = EXIT_TABLE.to_string();
            v.push(
                [
                    "-4",
                    "route",
                    verb,
                    "unreachable",
                    "default",
                    "metric",
                    &metric,
                    "table",
                    &table,
                ]
                .map(str::to_string)
                .to_vec(),
            );
        }
        v
    }
}

fn ip(args: &[String], quiet: bool) -> bool {
    let out = Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output();
    match out {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            if !quiet {
                warn!(?args, error = %String::from_utf8_lossy(&o.stderr).trim(), "ip failed");
            }
            false
        }
        Err(e) => {
            if !quiet {
                warn!(error = %e, "could not run ip");
            }
            false
        }
    }
}

/// Puts the kill switch `new` in place, removing the fallback routes of
/// `old` that `new` no longer has, and saves it. Returns false if a
/// fallback could not be installed.
pub fn apply(state_dir: &Path, old: Option<&KillSwitch>, new: &KillSwitch) -> bool {
    if cfg!(windows) {
        // one transaction replaces the whole filter set, `old` included
        let ok = crate::winlock::kill_switch_on(state_dir, &new.nets, new.exit);
        if ok && let Err(e) = new.save(state_dir) {
            warn!(error = %e, "could not save the kill switch");
        }
        return ok;
    }
    if !cfg!(target_os = "linux") {
        warn!("the kill switch is only supported on Linux and Windows");
        return false;
    }
    let mut ok = true;
    for c in new.route_commands(true) {
        ok &= ip(&c, false);
    }
    if new.exit {
        ok &= crate::os::exit_rules_on();
    }
    if let Some(old) = old {
        let keep = new.route_commands(true);
        for (c, same) in old
            .route_commands(false)
            .into_iter()
            .zip(old.route_commands(true))
        {
            if !keep.contains(&same) {
                ip(&c, true);
            }
        }
        if old.exit && !new.exit {
            crate::os::set_exit("", false);
        }
    }
    if let Err(e) = new.save(state_dir) {
        warn!(error = %e, "could not save the kill switch; it will not survive a reboot");
    }
    ok
}

/// Removes the fallback routes of `k` and the saved file, leaving exit
/// routing alone (a running client may still use its exit gateway).
pub fn remove_fallbacks(state_dir: &Path, k: &KillSwitch) {
    if cfg!(windows) {
        // the filters are one set; exit routing is separate there too
        crate::winlock::kill_switch_off();
    } else {
        for c in k.route_commands(false) {
            ip(&c, true);
        }
    }
    let _ = std::fs::remove_file(KillSwitch::path(state_dir));
}

/// Removes the kill switch saved in `state_dir`, if any: its fallback
/// routes, the exit routing rules it kept, and the saved file.
pub fn kill_switch_off(state_dir: &Path) {
    if cfg!(windows) {
        if KillSwitch::load(state_dir).is_some() || crate::winlock::kill_switch_active() {
            crate::winlock::kill_switch_off();
            info!("kill switch off");
        }
        let _ = std::fs::remove_file(KillSwitch::path(state_dir));
        return;
    }
    if let Some(k) = KillSwitch::load(state_dir) {
        remove_fallbacks(state_dir, &k);
        if k.exit {
            crate::os::set_exit("", false);
        }
        info!("kill switch off");
    }
    let _ = std::fs::remove_file(KillSwitch::path(state_dir));
}

/// Re-applies a saved kill switch (at boot, before the network is up).
/// Returns `Ok(false)` if none is saved.
pub fn restore(state_dir: &Path) -> Result<bool> {
    let Some(k) = KillSwitch::load(state_dir) else {
        return Ok(false);
    };
    if !apply(state_dir, None, &k) {
        anyhow::bail!("could not restore every kill switch route");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn lan_rules() {
        let r = lan_ruleset("zt0", 41641);
        // replaces itself atomically
        assert!(
            r.starts_with("table inet zentrust_lockdown {}\ndelete table inet zentrust_lockdown\n")
        );
        // the node's own sockets, then the exceptions, then the refusal
        let own = r.find("meta mark 0x5a54").unwrap();
        let dhcp = r.find("udp sport 68 udp dport 67 accept").unwrap();
        let dns = r
            .find("ip daddr @lan4 meta l4proto { tcp, udp } th dport 53 accept")
            .unwrap();
        let block = r.find("ip daddr @lan4 reject").unwrap();
        assert!(own < dhcp && dhcp < dns && dns < block, "{r}");
        assert!(r.contains("udp dport 41641 accept"));
        assert!(r.contains("oifname { \"lo\", \"zt0\" } accept"));
        assert!(r.contains("192.168.0.0/16"));
        if std::env::var_os("ZT_PRINT_RULESET").is_some() {
            println!("{r}");
        }
    }

    #[test]
    fn kill_switch_routes() {
        let k = KillSwitch::new(
            net("100.64.0.0/10"),
            &[net("10.20.0.0/16"), net("0.0.0.0/0"), net("10.20.0.0/16")],
            false,
        );
        // the mesh resolver is inside this overlay; the default route
        // belongs to the exit table, never to the main one
        assert_eq!(k.nets, vec![net("10.20.0.0/16"), net("100.64.0.0/10")]);
        let on: Vec<String> = k.route_commands(true).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            on,
            vec![
                "-4 route replace unreachable 10.20.0.0/16 metric 1000000",
                "-4 route replace unreachable 100.64.0.0/10 metric 1000000",
            ]
        );
        let k = KillSwitch::new(net("10.99.0.0/16"), &[], true);
        assert!(k.nets.contains(&net("100.100.100.100/32")));
        let off: Vec<String> = k
            .route_commands(false)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert!(
            off.contains(&"-4 route del unreachable default metric 1000000 table 5274".to_string())
        );
    }

    #[test]
    fn kill_switch_file() {
        let dir = std::env::temp_dir().join(format!("zt-ks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(KillSwitch::load(&dir).is_none());
        let k = KillSwitch::new(net("100.64.0.0/10"), &[net("10.1.0.0/16")], true);
        k.save(&dir).unwrap();
        assert_eq!(KillSwitch::load(&dir), Some(k));
        std::fs::write(KillSwitch::path(&dir), "not json").unwrap();
        assert!(KillSwitch::load(&dir).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

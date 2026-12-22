//! Operating system integration for the `zt-node` binary: routes to
//! networks behind gateways, split DNS for the mesh domain, and forwarding
//! with NAT when this device is a gateway.
//!
//! These change system state through the platform's own tools (`ip`,
//! `resolvectl` and `nft` on Linux; `netsh` and PowerShell on Windows;
//! `route` and `/etc/resolver` on macOS) and undo it on shutdown. Failures are logged, not fatal: the mesh itself
//! keeps working without them.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tracing::{debug, info, warn};
use zt_policy::Ipv4Net;
use zt_wire::control::DNS_IP;

fn run(program: &str, args: &[&str]) -> bool {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            warn!(
                %program, ?args,
                error = %String::from_utf8_lossy(&o.stderr).trim(),
                "system command failed"
            );
            false
        }
        Err(e) => {
            warn!(%program, error = %e, "could not run system command");
            false
        }
    }
}

fn run_with_input(program: &str, args: &[&str], input: &str) -> bool {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        warn!(%program, "could not run system command");
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    match child.wait_with_output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            warn!(%program, error = %String::from_utf8_lossy(&o.stderr).trim(), "system command failed");
            false
        }
        Err(_) => false,
    }
}

/// The metric of mesh routes on Linux. Routes that differ in it exist side by
/// side, so a mesh route never takes the place of the system's own route to
/// the same network, which would be missing once the mesh route goes away. The
/// kernel gives a network the machine is on 0, so that one is used directly,
/// and the mesh when its port is down. Network managers use 100 and more.
const ROUTE_METRIC: &str = "5";

/// The `ip` arguments that add or remove a mesh route.
fn ip_route<'a>(tun: &'a str, net: &'a str, on: bool) -> [&'a str; 7] {
    let verb = if on { "replace" } else { "del" };
    ["route", verb, net, "dev", tun, "metric", ROUTE_METRIC]
}

/// The routes a device takes from its peers. A gateway reaches a network it
/// offers itself by its own port, not through another gateway of it.
pub fn mesh_routes(from_peers: &[Ipv4Net], offered: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut nets = from_peers.to_vec();
    nets.retain(|n| !offered.contains(n));
    nets
}

/// Points routes for networks behind gateways at the tunnel: adds the new
/// ones and removes the ones that went away.
pub fn sync_routes(tun: &str, old: &[Ipv4Net], new: &[Ipv4Net]) -> Vec<Ipv4Net> {
    // Keep failed Windows changes pending so a transient adapter error
    // cannot permanently hide a missing route from the next reconciliation.
    let mut applied = new.to_vec();
    for n in old.iter().filter(|n| !new.contains(n)) {
        info!(net = %n, "removing route through the mesh");
        let net = n.to_string();
        if cfg!(windows) {
            if !run(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "delete",
                    "route",
                    &format!("prefix={net}"),
                    &format!("interface={tun}"),
                ],
            ) {
                applied.push(*n);
            }
        } else if cfg!(target_os = "macos") {
            run("route", &["-n", "delete", "-net", &net, "-interface", tun]);
        } else {
            run("ip", &ip_route(tun, &net, false));
        }
    }
    for n in new.iter().filter(|n| !old.contains(n)) {
        info!(net = %n, "adding route through the mesh");
        let net = n.to_string();
        if cfg!(windows) {
            if !run(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    &format!("prefix={net}"),
                    &format!("interface={tun}"),
                    "store=active",
                ],
            ) {
                applied.retain(|r| r != n);
            }
        } else if cfg!(target_os = "macos") {
            run("route", &["-n", "add", "-net", &net, "-interface", tun]);
        } else {
            run("ip", &ip_route(tun, &net, true));
        }
    }
    applied
}

const NRPT_COMMENT: &str = "ZenTrust";

/// Sends queries for the mesh domain to the node's resolver, or stops doing
/// so with `None`.
pub fn set_dns(tun: &str, domain: Option<&str>) {
    if cfg!(windows) {
        let clear = format!(
            "Get-DnsClientNrptRule | Where-Object Comment -eq '{NRPT_COMMENT}' | Remove-DnsClientNrptRule -Force"
        );
        run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &clear],
        );
        if let Some(d) = domain {
            let add = format!(
                "Add-DnsClientNrptRule -Namespace '.{d}' -NameServers '{DNS_IP}' -Comment '{NRPT_COMMENT}'"
            );
            if run(
                "powershell",
                &["-NoProfile", "-NonInteractive", "-Command", &add],
            ) {
                info!(domain = d, "split DNS on (NRPT)");
            }
        }
    } else if cfg!(target_os = "macos") {
        set_resolver(Path::new(RESOLVER_DIR), domain);
    } else {
        match domain {
            Some(d) => {
                if run("resolvectl", &["dns", tun, &DNS_IP.to_string()])
                    && run("resolvectl", &["domain", tun, &format!("~{d}")])
                {
                    info!(domain = d, "split DNS on (systemd-resolved)");
                }
            }
            None => {
                run("resolvectl", &["revert", tun]);
            }
        }
    }
}

const RESOLVER_DIR: &str = "/etc/resolver";
const RESOLVER_MARK: &str = "# managed by ZenTrust";

/// Whether `d` is a plain DNS name, safe to use as a file name.
fn dns_name(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// macOS split DNS: one file per domain in `/etc/resolver`. Removes the
/// files this client wrote before (they carry a marker line), then writes
/// the new one.
pub fn set_resolver(dir: &Path, domain: Option<&str>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.filter_map(|e| e.ok()) {
            if std::fs::read_to_string(e.path()).is_ok_and(|c| c.starts_with(RESOLVER_MARK)) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let Some(d) = domain else { return };
    if !dns_name(d) {
        warn!(domain = d, "refusing an odd DNS domain");
        return;
    }
    let path = dir.join(d);
    if path.exists() {
        warn!(path = %path.display(), "a resolver file not written by ZenTrust exists; leaving it");
        return;
    }
    let body = format!("{RESOLVER_MARK}\nnameserver {DNS_IP}\n");
    match std::fs::create_dir_all(dir).and_then(|_| std::fs::write(&path, body)) {
        Ok(()) => info!(domain = d, "split DNS on (/etc/resolver)"),
        Err(e) => warn!(error = %e, "could not write the resolver file"),
    }
}

const NFT_TABLE: &str = "zentrust_gw";

/// Firewall mark on the node's own sockets ("ZT").
pub const FWMARK: u32 = 0x5a54;
/// Routing table with the default route into the tunnel.
pub const EXIT_TABLE: u32 = 5274;

/// The `ip rule` commands for exit routing (Linux): the node's own marked
/// packets use the main table; then the main table without its default
/// routes (the LAN, routes behind gateways); then the exit table.
fn exit_rule_commands(on: bool) -> Vec<Vec<String>> {
    let mark = format!("0x{FWMARK:x}");
    let table = EXIT_TABLE.to_string();
    let verb = if on { "add" } else { "del" };
    let mut v: Vec<Vec<&str>> = Vec::new();
    for fam in ["-4", "-6"] {
        v.push(vec![
            fam, "rule", verb, "pref", "5210", "fwmark", &mark, "lookup", "main",
        ]);
        v.push(vec![
            fam,
            "rule",
            verb,
            "pref",
            "5230",
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
        ]);
        v.push(vec![fam, "rule", verb, "pref", "5250", "lookup", &table]);
    }
    v.into_iter()
        .map(|c| c.into_iter().map(str::to_string).collect())
        .collect()
}

/// The `netsh` commands that send internet traffic into the tunnel
/// (Windows). Two half routes (`/1`) beat any default route without
/// touching it, and stay behind the more specific LAN routes and routes
/// behind gateways, as Linux's `suppress_prefixlength 0` does. IPv6 internet
/// traffic goes into the tunnel too, where the node drops it, rather than
/// leaking around the exit gateway. The node's own sockets are kept on the
/// physical network by `bypass`.
pub fn windows_exit_commands(tun: &str, on: bool) -> Vec<Vec<String>> {
    let verb = if on { "add" } else { "delete" };
    [
        ("ipv4", "0.0.0.0/1"),
        ("ipv4", "128.0.0.0/1"),
        ("ipv6", "::/1"),
        ("ipv6", "8000::/1"),
    ]
    .into_iter()
    .map(|(family, prefix)| {
        let mut c = vec![
            "interface".to_string(),
            family.to_string(),
            verb.to_string(),
            "route".to_string(),
            format!("prefix={prefix}"),
            format!("interface={tun}"),
        ];
        if on {
            c.push("metric=0".into());
            c.push("store=active".into());
        }
        c
    })
    .collect()
}

#[cfg(windows)]
fn set_exit_windows(tun: &str, on: bool) -> bool {
    let quiet = |c: &[String]| {
        let _ = Command::new("netsh")
            .args(c)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    if !on {
        for c in windows_exit_commands(tun, false) {
            quiet(&c);
        }
        crate::bypass::stop();
        return true;
    }
    // start clean in case a previous run did not stop cleanly
    for c in windows_exit_commands(tun, false) {
        quiet(&c);
    }
    let mut ok = true;
    for c in windows_exit_commands(tun, true) {
        let args: Vec<&str> = c.iter().map(String::as_str).collect();
        if run("netsh", &args) {
            continue;
        }
        if c[1] == "ipv6" && !crate::bypass::has_ipv6_default() {
            // no IPv6 internet here, so none can leak
            warn!("could not route IPv6 into the tunnel; this machine has no IPv6 default route");
            continue;
        }
        ok = false;
    }
    if ok {
        info!("internet traffic goes through the exit gateway");
    }
    ok
}

/// The `ip` commands that send internet traffic into the tunnel (Linux):
/// the exit routing rules, a default route into the tunnel in
/// the exit table, and an unreachable IPv6 default there, so IPv6 internet
/// traffic is refused rather than leaked around the exit gateway.
pub fn exit_commands(tun: &str, on: bool) -> Vec<Vec<String>> {
    let table = EXIT_TABLE.to_string();
    let mut v = exit_rule_commands(on);
    let routes: Vec<Vec<&str>> = if on {
        vec![
            vec![
                "-4", "route", "replace", "default", "dev", tun, "table", &table,
            ],
            vec![
                "-6",
                "route",
                "replace",
                "unreachable",
                "default",
                "table",
                &table,
            ],
        ]
    } else {
        vec![
            vec!["-4", "route", "flush", "table", &table],
            vec!["-6", "route", "flush", "table", &table],
        ]
    };
    v.extend(
        routes
            .into_iter()
            .map(|c| c.into_iter().map(str::to_string).collect()),
    );
    v
}

/// Whether the kernel has IPv6. Without it nothing can leak over IPv6 and
/// the IPv6 rules cannot be added; with it, they are as required as the
/// IPv4 ones.
fn has_ipv6() -> bool {
    std::path::Path::new("/proc/net/if_inet6").exists()
}

/// Runs `ip` with `args`; an `add` that finds its rule already there
/// counts as success, so rules are never duplicated or briefly removed.
fn ip_idempotent(args: &[&str]) -> bool {
    match Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) if o.status.success() => true,
        Ok(o) if String::from_utf8_lossy(&o.stderr).contains("File exists") => true,
        Ok(o) => {
            warn!(?args, error = %String::from_utf8_lossy(&o.stderr).trim(), "system command failed");
            false
        }
        Err(e) => {
            warn!(error = %e, "could not run ip");
            false
        }
    }
}

/// Adds the exit routing rules if they are missing (Linux). The kill
/// switch keeps them while the client is stopped, pointing at an exit
/// table that then holds only an unreachable default.
pub fn exit_rules_on() -> bool {
    let v6 = has_ipv6();
    let mut ok = true;
    for c in exit_rule_commands(true) {
        if c[0] == "-6" && !v6 {
            continue;
        }
        let args: Vec<&str> = c.iter().map(String::as_str).collect();
        ok &= ip_idempotent(&args);
    }
    ok
}

/// Sends internet traffic through the tunnel (to the chosen exit gateway),
/// or stops doing so. Linux and Windows (where `bypass::start` must have
/// run first, so the node's own sockets stay off the tunnel). On Linux,
/// turning it on is idempotent and never removes rules first, so a kill
/// switch already in place stays closed throughout.
pub fn set_exit(tun: &str, on: bool) -> bool {
    #[cfg(windows)]
    {
        set_exit_windows(tun, on)
    }
    #[cfg(not(windows))]
    {
        set_exit_linux(tun, on)
    }
}

#[cfg_attr(windows, allow(dead_code))]
fn set_exit_linux(tun: &str, on: bool) -> bool {
    if !cfg!(target_os = "linux") {
        if on {
            warn!("using an exit gateway is supported on Linux and Windows only");
        }
        return false;
    }
    let v6 = has_ipv6();
    let mut ok = true;
    for c in exit_commands(tun, on) {
        if c[0] == "-6" && !v6 {
            continue;
        }
        let args: Vec<&str> = c.iter().map(String::as_str).collect();
        if on {
            ok &= ip_idempotent(&args);
        } else {
            // delete until gone: older clients could add a rule twice
            let tries = if args[1] == "rule" { 4 } else { 1 };
            for _ in 0..tries {
                let deleted = Command::new("ip")
                    .args(&args)
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if !deleted {
                    break;
                }
            }
        }
    }
    if on && ok {
        info!("internet traffic goes through the exit gateway");
    }
    ok
}

/// The nftables rules a Linux gateway needs: forward mesh traffic to the
/// advertised networks and back, and masquerade it so hosts there reply
/// through the gateway without routes of their own.
pub fn gateway_ruleset(tun: &str, overlay: Ipv4Net, routes: &[Ipv4Net]) -> String {
    gateway_rules(tun, overlay, routes, &Default::default())
}

fn gateway_rules(
    tun: &str,
    overlay: Ipv4Net,
    routes: &[Ipv4Net],
    plan: &crate::routed::Routes,
) -> String {
    let list = |nets: &[&Ipv4Net]| {
        nets.iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let nat = list(
        &routes
            .iter()
            .filter(|n| !plan.contains(n))
            .collect::<Vec<_>>(),
    );
    let masquerade = if nat.is_empty() {
        String::new()
    } else {
        format!("ip saddr {overlay} ip daddr {{ {nat} }} oifname != \"{tun}\" masquerade")
    };
    let mut forward = String::new();
    let mut networks = Vec::new();
    for prefix in routes.iter().filter(|r| r.prefix_len() != 0) {
        if let Some(pool) = plan.source_pool(prefix) {
            forward += &format!("    iifname \"{tun}\" ip saddr {pool} ip daddr {prefix} accept\n");
        } else {
            networks.push(prefix);
        }
    }
    if !networks.is_empty() {
        forward += &format!(
            "    iifname \"{tun}\" ip saddr {overlay} ip daddr {{ {} }} accept\n",
            list(&networks)
        );
    }
    if routes.iter().any(|r| r.prefix_len() == 0) {
        // An exit gateway carries traffic to the public internet only. The
        // node's filter already enforces this; the kernel enforces it again.
        forward += &format!(
            "    iifname \"{tun}\" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, \
127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop\n    \
iifname \"{tun}\" ip saddr {overlay} accept\n"
        );
    }
    format!(
        "table ip {NFT_TABLE} {{
  chain forward {{
    type filter hook forward priority filter; policy accept;
{forward}    oifname \"{tun}\" ct state established,related accept
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    {masquerade}
  }}
}}
"
    )
}

/// Turns on forwarding and optional NAT for advertised routes (Linux only). What
/// actually crosses the gateway is still decided by the mesh policy: the
/// node only passes packets that a grant allows.
pub fn enable_gateway(
    tun: &str,
    overlay: Ipv4Net,
    routes: &[Ipv4Net],
    plan: &crate::routed::Routes,
) -> bool {
    if routes.is_empty() {
        return true;
    }
    if !cfg!(target_os = "linux") {
        warn!("gateway mode is only supported on Linux");
        return false;
    }
    if std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").is_err() {
        warn!("could not enable IPv4 forwarding");
        return false;
    }
    disable_gateway();
    for pool in plan.pools() {
        if !run("ip", &["route", "add", &pool.to_string(), "dev", tun]) {
            return false;
        }
    }
    let ok = run_with_input(
        "nft",
        &["-f", "-"],
        &gateway_rules(tun, overlay, routes, plan),
    );
    if ok {
        info!(?routes, "gateway forwarding configured");
    }
    ok
}

/// Removes the gateway rules.
pub fn disable_gateway() {
    if cfg!(target_os = "linux") {
        let _ = Command::new("nft")
            .args(["delete", "table", "ip", NFT_TABLE])
            .stderr(Stdio::null())
            .status();
        debug!("gateway rules removed");
    }
}

/// Waits for Ctrl-C, or SIGTERM (systemd stopping the service).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_routing_rules() {
        let on = exit_commands("zt0", true);
        let flat: Vec<String> = on.iter().map(|c| c.join(" ")).collect();
        assert!(flat.contains(&"-4 rule add pref 5210 fwmark 0x5a54 lookup main".to_string()));
        assert!(
            flat.contains(&"-4 rule add pref 5230 lookup main suppress_prefixlength 0".to_string())
        );
        assert!(flat.contains(&"-4 route replace default dev zt0 table 5274".to_string()));
        assert!(flat.contains(&"-6 route replace unreachable default table 5274".to_string()));
        let off: Vec<String> = exit_commands("zt0", false)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert!(off.iter().all(|c| !c.contains(" add ")));
        assert!(off.contains(&"-4 rule del pref 5250 lookup 5274".to_string()));
    }

    #[test]
    fn mesh_routes_leave_the_systems_own_alone() {
        // without its own metric, `replace` overwrites the route of the port
        for (on, verb) in [(true, "replace"), (false, "del")] {
            assert_eq!(
                ip_route("zt0", "10.1.0.0/16", on).join(" "),
                format!("route {verb} 10.1.0.0/16 dev zt0 metric 5")
            );
        }
        let net = |s: &str| s.parse::<Ipv4Net>().unwrap();
        let peers = [net("10.1.0.0/16"), net("10.1.5.0/24"), net("10.2.0.0/16")];
        assert_eq!(mesh_routes(&peers, &[]), peers);
        // another gateway of the same network; a part of it only that one has
        assert_eq!(
            mesh_routes(&peers, &[net("10.1.0.0/16")]),
            [net("10.1.5.0/24"), net("10.2.0.0/16")]
        );
    }

    #[test]
    fn windows_exit_routes() {
        let on: Vec<String> = windows_exit_commands("zt0", true)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            on,
            [
                "interface ipv4 add route prefix=0.0.0.0/1 interface=zt0 metric=0 store=active",
                "interface ipv4 add route prefix=128.0.0.0/1 interface=zt0 metric=0 store=active",
                "interface ipv6 add route prefix=::/1 interface=zt0 metric=0 store=active",
                "interface ipv6 add route prefix=8000::/1 interface=zt0 metric=0 store=active",
            ]
        );
        let off: Vec<String> = windows_exit_commands("zt0", false)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert!(
            off.iter()
                .all(|c| c.contains(" delete route ") && !c.contains("store"))
        );
        assert_eq!(off.len(), 4);
    }

    #[test]
    fn resolver_files() {
        let dir = std::env::temp_dir().join(format!("zt-resolver-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("corp.example"), "nameserver 10.0.0.53\n").unwrap();
        set_resolver(&dir, Some("mesh.zentrust"));
        let f = std::fs::read_to_string(dir.join("mesh.zentrust")).unwrap();
        assert!(f.contains("nameserver 100.100.100.100"), "{f}");
        // a new domain replaces ours and leaves foreign files alone
        set_resolver(&dir, Some("zt.corp"));
        assert!(!dir.join("mesh.zentrust").exists());
        assert!(dir.join("zt.corp").exists());
        // names that could escape the directory are refused
        set_resolver(&dir, Some("../evil"));
        set_resolver(&dir, Some("corp.example"));
        assert!(!dir.join("zt.corp").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("corp.example")).unwrap(),
            "nameserver 10.0.0.53\n"
        );
        set_resolver(&dir, None);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mixed_gateway_rules() {
        let overlay = "100.64.0.0/10".parse().unwrap();
        let nets = [
            "10.1.0.0/16".parse().unwrap(),
            "10.2.0.0/16".parse().unwrap(),
        ];
        let plan = crate::routed::Routes::parse(r#"{"10.1.0.0/16":null}"#, &nets, overlay).unwrap();
        let rules = gateway_rules("zt0", overlay, &nets, &plan);
        let post = rules.split_once("chain postrouting").unwrap().1;
        assert!(post.contains("{ 10.2.0.0/16 }"));
        assert!(!post.contains("10.1.0.0/16"));
        assert!(!gateway_rules("zt0", overlay, &nets[..1], &plan).contains("masquerade"));
    }

    #[test]
    fn ruleset_text() {
        let r = gateway_ruleset(
            "zt0",
            "100.64.0.0/10".parse().unwrap(),
            &[
                "10.1.0.0/16".parse().unwrap(),
                "192.168.5.0/24".parse().unwrap(),
            ],
        );
        assert!(
            r.contains("ip daddr { 10.1.0.0/16, 192.168.5.0/24 } oifname != \"zt0\" masquerade")
        );
        assert!(r.contains("iifname \"zt0\" ip saddr 100.64.0.0/10"));
        assert!(!r.contains("drop"));
        // an exit gateway that also serves a LAN: the LAN is accepted
        // first, other private ranges are dropped, the internet is accepted
        let r = gateway_ruleset(
            "zt0",
            "100.64.0.0/10".parse().unwrap(),
            &["0.0.0.0/0".parse().unwrap(), "10.1.0.0/16".parse().unwrap()],
        );
        let lan = r.find("ip daddr { 10.1.0.0/16 } accept").unwrap();
        let guard = r.find("192.168.0.0/16, 224.0.0.0/3 } drop").expect(&r);
        let internet = r.find("ip saddr 100.64.0.0/10 accept").unwrap();
        assert!(lan < guard && guard < internet, "{r}");
        assert!(r.contains("ip daddr { 0.0.0.0/0, 10.1.0.0/16 } oifname != \"zt0\" masquerade"));
        if std::env::var_os("ZT_PRINT_RULESET").is_some() {
            println!("{r}");
        }
    }
}

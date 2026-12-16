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

/// Points routes for networks behind gateways at the tunnel: adds the new
/// ones and removes the ones that went away.
pub fn sync_routes(tun: &str, old: &[Ipv4Net], new: &[Ipv4Net]) {
    for n in old.iter().filter(|n| !new.contains(n)) {
        info!(net = %n, "removing route through the mesh");
        let net = n.to_string();
        if cfg!(windows) {
            run(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "delete",
                    "route",
                    &format!("prefix={net}"),
                    &format!("interface={tun}"),
                ],
            );
        } else if cfg!(target_os = "macos") {
            run("route", &["-n", "delete", "-net", &net, "-interface", tun]);
        } else {
            run("ip", &["route", "del", &net, "dev", tun]);
        }
    }
    for n in new.iter().filter(|n| !old.contains(n)) {
        info!(net = %n, "adding route through the mesh");
        let net = n.to_string();
        if cfg!(windows) {
            run(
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
            );
        } else if cfg!(target_os = "macos") {
            run("route", &["-n", "add", "-net", &net, "-interface", tun]);
        } else {
            run("ip", &["route", "replace", &net, "dev", tun]);
        }
    }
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

/// The nftables rules a Linux gateway needs: forward mesh traffic to the
/// advertised networks and back, and masquerade it so hosts there reply
/// through the gateway without routes of their own.
pub fn gateway_ruleset(tun: &str, overlay: Ipv4Net, routes: &[Ipv4Net]) -> String {
    let set = routes
        .iter()
        .map(|r| r.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "table ip {NFT_TABLE} {{
  chain forward {{
    type filter hook forward priority filter; policy accept;
    iifname \"{tun}\" ip saddr {overlay} ip daddr {{ {set} }} accept
    oifname \"{tun}\" ct state established,related accept
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr {overlay} ip daddr {{ {set} }} oifname != \"{tun}\" masquerade
  }}
}}
"
    )
}

/// Turns on forwarding and NAT for advertised routes (Linux only). What
/// actually crosses the gateway is still decided by the mesh policy: the
/// node only passes packets that a grant allows.
pub fn enable_gateway(tun: &str, overlay: Ipv4Net, routes: &[Ipv4Net]) -> bool {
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
    let ok = run_with_input("nft", &["-f", "-"], &gateway_ruleset(tun, overlay, routes));
    if ok {
        info!(?routes, "gateway forwarding and NAT on");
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
    }
}

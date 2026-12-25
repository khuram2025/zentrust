//! `zt-node netcheck`: why does this device connect the way it does?
//!
//! Checks, without changing anything on the device or the router: the
//! controller's name, a TCP connection and a TLS handshake that must match
//! the pinned key (which also proves the relay over TLS can work), UDP to
//! the edge with STUN (the public address, and whether the NAT keeps the
//! local port, which decides how easily direct paths form), what the router
//! offers for port mapping, and what the running client reports.
//!
//! The TLS check uses a throwaway client key, never the device's own
//! (possibly TPM-sealed) keys. Reading the enrolment needs root.

use crate::control::{Enrolment, parse_url, tls_connect};
use rand::RngCore;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use zt_wire::control::{NetworkMap, SignedMap};

/// How one check came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Works.
    Ok,
    /// Works, but limits how the mesh connects.
    Warn,
    /// Does not work.
    Fail,
    /// For information.
    Info,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Outcome::Ok => "ok",
            Outcome::Warn => "warn",
            Outcome::Fail => "FAIL",
            Outcome::Info => "info",
        })
    }
}

/// One line of the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// What was checked.
    pub check: &'static str,
    /// The outcome.
    pub outcome: Outcome,
    /// What was found, in a sentence.
    pub detail: String,
}

fn finding(check: &'static str, outcome: Outcome, detail: impl Into<String>) -> Finding {
    Finding {
        check,
        outcome,
        detail: detail.into(),
    }
}

/// The report as aligned text.
pub fn render(findings: &[Finding]) -> String {
    let w = findings.iter().map(|f| f.check.len()).max().unwrap_or(0);
    findings
        .iter()
        .map(|f| {
            format!(
                "{:<w$}  {:<4}  {}\n",
                f.check,
                f.outcome.to_string(),
                f.detail
            )
        })
        .collect()
}

/// What a STUN answer says about the NAT.
pub fn nat_verdict(local_port: u16, public: SocketAddr, local_ips: &[std::net::IpAddr]) -> Finding {
    if local_ips.contains(&public.ip()) {
        return finding(
            "edge (UDP)",
            Outcome::Ok,
            format!(
                "public address {public}: no NAT in the way, peers can reach this device directly"
            ),
        );
    }
    if public.port() == local_port {
        finding(
            "edge (UDP)",
            Outcome::Ok,
            format!(
                "public address {public}; the NAT keeps the local port, so direct paths usually form"
            ),
        )
    } else {
        finding(
            "edge (UDP)",
            Outcome::Warn,
            format!(
                "public address {public}; the NAT changed local port {local_port}, so peers behind \
                 similar NATs may need router port mapping or the relay"
            ),
        )
    }
}

/// The last network map, if its signature and time are good.
fn cached_map(state_dir: &Path, enr: &Enrolment, now: u64) -> Option<NetworkMap> {
    let raw = std::fs::read(state_dir.join("map.json")).ok()?;
    let signed: SignedMap = serde_json::from_slice(&raw).ok()?;
    signed.verify(&enr.map_key, enr.device_id, None, now).ok()
}

/// The edge to ask: the first one in the cached map, else the controller's
/// host on the default STUN port.
fn edge(state_dir: &Path, enr: &Enrolment, now: u64) -> Option<(SocketAddr, &'static str)> {
    let cached = cached_map(state_dir, enr, now);
    if let Some(e) = cached.and_then(|m| m.edges.first().copied()) {
        return Some((e, "from the network map"));
    }
    let (host, _) = parse_url(&enr.controller).ok()?;
    use std::net::ToSocketAddrs;
    (host.as_str(), 3478)
        .to_socket_addrs()
        .ok()?
        .find(SocketAddr::is_ipv4)
        .map(|a| (a, "assumed on the controller (no valid cached map)"))
}

async fn stun(edge: SocketAddr) -> Result<(u16, SocketAddr, Duration), String> {
    let sock = UdpSocket::bind(("0.0.0.0", 0))
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(target_os = "linux")]
    let _ = socket2::SockRef::from(&sock).set_mark(crate::os::FWMARK);
    let local_port = sock.local_addr().map_err(|e| e.to_string())?.port();
    let mut buf = [0u8; 1500];
    for _ in 0..3 {
        let mut tx = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut tx);
        let start = Instant::now();
        sock.send_to(&zt_stun::encode_binding_request(&tx), edge)
            .await
            .map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while let Ok(r) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
            let (n, from) = r.map_err(|e| e.to_string())?;
            if from == edge
                && let Some((got, mapped)) = zt_stun::decode_binding_response(&buf[..n])
                && got == tx
            {
                return Ok((local_port, mapped, start.elapsed()));
            }
        }
    }
    Err("no STUN answer in 3 s".into())
}

/// Runs every check. `status` is what the running client reported, if
/// it answered.
pub async fn run(state_dir: &Path, status: Option<crate::Status>) -> Vec<Finding> {
    let mut out = Vec::new();
    let enr = match Enrolment::load(state_dir) {
        Ok(e) => e,
        Err(e) => {
            out.push(finding("enrolment", Outcome::Fail, format!("{e:#}")));
            return out;
        }
    };
    out.push(finding(
        "enrolment",
        Outcome::Info,
        format!("{} ({}) with {}", enr.name, enr.overlay_ip, enr.controller),
    ));

    // the controller: name, TCP and TLS with the pinned key
    match parse_url(&enr.controller) {
        Err(e) => out.push(finding("controller", Outcome::Fail, format!("{e:#}"))),
        Ok((host, port)) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(|a| a.collect())
                .unwrap_or_default();
            if addrs.is_empty() {
                out.push(finding(
                    "controller",
                    Outcome::Fail,
                    format!("{host} does not resolve"),
                ));
            } else {
                let mut identity = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut identity);
                let start = Instant::now();
                match tls_connect(&enr.controller, &enr.pin, &identity).await {
                    Ok(_) => out.push(finding(
                        "controller",
                        Outcome::Ok,
                        format!(
                            "{host}:{port} ({}) answers TLS in {} ms with the pinned key; \
                             the relay over TLS can work",
                            addrs[0].ip(),
                            start.elapsed().as_millis()
                        ),
                    )),
                    Err(e) => out.push(finding(
                        "controller",
                        Outcome::Fail,
                        format!("{host}:{port} ({}): {e:#}", addrs[0].ip()),
                    )),
                }
            }
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    // the addresses the controller named in the signed map: anything else
    // on the network is not asked
    let reach = crate::reach::Reach::enrolled();
    if let Some(map) = cached_map(state_dir, &enr, now) {
        reach.learn(&map);
        let mut identity = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut identity);
        for (e, result) in reach.probe(&enr, &identity).await {
            let (outcome, said) = match result {
                Ok(t) => (
                    Outcome::Ok,
                    format!(
                        "the controller answers in {} ms with the pinned key",
                        t.as_millis()
                    ),
                ),
                Err(why) => (
                    Outcome::Warn,
                    crate::report::no_direct_path(why).to_string(),
                ),
            };
            out.push(finding(
                "direct path",
                outcome,
                format!("{}: {said}", e.addr),
            ));
        }
    }

    // UDP to the edge
    match edge(state_dir, &enr, now) {
        None => out.push(finding(
            "edge (UDP)",
            Outcome::Warn,
            "no edge address known yet: start the client once",
        )),
        Some((edge, source)) => match stun(edge).await {
            Ok((local_port, public, rtt)) => {
                let ips: Vec<std::net::IpAddr> = if_addrs::get_if_addrs()
                    .unwrap_or_default()
                    .iter()
                    .map(|i| i.ip())
                    .collect();
                let mut f = nat_verdict(local_port, public, &ips);
                f.detail = format!("{edge} answers in {} ms; {}", rtt.as_millis(), f.detail);
                out.push(f);
            }
            Err(e) => out.push(finding(
                "edge (UDP)",
                Outcome::Warn,
                format!(
                    "{edge} ({source}): {e}. UDP looks blocked: the client relays over TLS \
                     to the controller instead, which works but is slower"
                ),
            )),
        },
    }

    // router port mapping
    let found: Vec<String> = crate::portmap::probe()
        .await
        .into_iter()
        .map(|(proto, r)| match r {
            Ok(d) => format!("{proto}: {d}"),
            Err(e) => format!("{proto}: no ({e})"),
        })
        .collect();
    out.push(finding("port mapping", Outcome::Info, found.join("; ")));

    // the running client
    match status {
        None => out.push(finding(
            "client",
            Outcome::Warn,
            "not running, or not reachable over the control socket",
        )),
        Some(s) => {
            let direct = s
                .peers
                .iter()
                .filter(|p| p.path.starts_with("direct"))
                .count();
            let mut d = format!(
                "{}; {} peer(s): {direct} direct, {} relayed",
                crate::report::state_text(s.state),
                s.peers.len(),
                s.peers.len() - direct
            );
            if s.relay_transport.as_deref() == Some("tcp") {
                d.push_str("; relaying over TLS because UDP is blocked");
            }
            let ok = if s.state == crate::MeshState::Up {
                Outcome::Ok
            } else {
                Outcome::Warn
            };
            out.push(finding("client", ok, d));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_verdicts() {
        let lan: Vec<std::net::IpAddr> = vec!["10.0.1.2".parse().unwrap()];
        let f = nat_verdict(41641, "203.0.113.11:41641".parse().unwrap(), &lan);
        assert_eq!(f.outcome, Outcome::Ok);
        assert!(f.detail.contains("keeps the local port"));
        let f = nat_verdict(41641, "203.0.113.11:58703".parse().unwrap(), &lan);
        assert_eq!(f.outcome, Outcome::Warn);
        assert!(f.detail.contains("changed local port 41641"));
        let f = nat_verdict(41641, "10.0.1.2:41641".parse().unwrap(), &lan);
        assert!(f.detail.contains("no NAT"));
    }

    #[test]
    fn report_is_aligned() {
        let t = render(&[
            finding("controller", Outcome::Ok, "fine"),
            finding("port mapping", Outcome::Info, "none"),
        ]);
        assert_eq!(t, "controller    ok    fine\nport mapping  info  none\n");
    }

    #[tokio::test]
    async fn without_enrolment() {
        let dir = std::env::temp_dir().join(format!("zt-netcheck-{}", std::process::id()));
        let r = run(&dir, None).await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].outcome, Outcome::Fail);
    }
}

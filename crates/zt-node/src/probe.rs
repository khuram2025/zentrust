//! Checks whether a target behind this gateway answers, so the controller
//! can move a route to another gateway when this one is connected but has
//! lost the network it serves.
//!
//! The controller names the targets in the signed map. The gateway checks
//! only targets inside a route it offers itself, whatever the map says, so a
//! map cannot turn it into a scanner of other networks.
//!
//! A check must leave by the network behind the gateway. On Linux the socket
//! is bound to the interface the route table names for the target without
//! the tunnel: otherwise, with the LAN port down, a wider mesh route could
//! carry the check to another gateway and hide the failure.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zt_policy::Ipv4Net;
use zt_wire::control::{RouteCheck, RouteCheckResult, RouteChecks};

/// How long a target has to answer.
const TIMEOUT: Duration = Duration::from_secs(3);
/// Most targets checked, as many as a device may offer routes.
const MAX_CHECKS: usize = 64;

static TUNNEL: OnceLock<String> = OnceLock::new();

/// Names the tunnel interface, which checks never use.
pub fn set_tunnel(name: &str) {
    let _ = TUNNEL.set(name.to_string());
}

/// Time between checks: what the controller asks, within 5 seconds and 5
/// minutes.
pub fn interval(cfg: &RouteChecks) -> Duration {
    Duration::from_secs(cfg.interval_secs.clamp(5, 300))
}

/// Why this gateway does not check `c`, if it does not.
fn refuse(c: &RouteCheck, own: &[Ipv4Net]) -> Option<&'static str> {
    if !own.contains(&c.prefix) || !c.prefix.covers(c.target) {
        return Some("the target is not inside a route this gateway offers");
    }
    // an address of its own always answers, whatever happens to the network
    if !c.target.is_loopback() && std::net::UdpSocket::bind((c.target, 0)).is_ok() {
        return Some("the target is this gateway itself; choose another device on that network");
    }
    None
}

/// Runs every check at once and returns one result for each.
pub async fn run(cfg: &RouteChecks, own: &[Ipv4Net]) -> Vec<RouteCheckResult> {
    let mut seen = BTreeSet::new();
    let checks = cfg
        .checks
        .iter()
        .filter(|c| seen.insert(c.prefix))
        .take(MAX_CHECKS);
    futures_util::future::join_all(checks.map(|c| async move {
        let started = Instant::now();
        let result = match refuse(c, own) {
            Some(why) => Err(why.to_string()),
            None => match c.port {
                Some(port) => connect(c.target, port).await,
                None => ping(c.target).await,
            },
        };
        RouteCheckResult {
            check: c.clone(),
            ok: result.is_ok(),
            rtt_ms: result
                .is_ok()
                .then(|| u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)),
            detail: result.err().unwrap_or_default(),
        }
    }))
    .await
}

fn socket(
    target: Ipv4Addr,
    ty: socket2::Type,
    proto: socket2::Protocol,
) -> std::io::Result<socket2::Socket> {
    let s = socket2::Socket::new(socket2::Domain::IPV4, ty, Some(proto))?;
    crate::bypass::exclude(socket2::SockRef::from(&s), Some(IpAddr::V4(target)));
    // loopback never leaves by an interface of the route table
    #[cfg(target_os = "linux")]
    if !target.is_loopback() {
        let table = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        let tunnel = TUNNEL.get().map_or("", String::as_str);
        match interface(&table, target, tunnel) {
            Some(name) => s.bind_device(Some(name.as_bytes()))?,
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NetworkUnreachable,
                    "no route to the target outside the mesh",
                ));
            }
        }
    }
    Ok(s)
}

/// The interface Linux's main IPv4 table (`/proc/net/route`) sends `target`
/// out of when `skip` does not exist: the longest prefix, then the lowest
/// metric, among routes that are up.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn interface(table: &str, target: Ipv4Addr, skip: &str) -> Option<String> {
    // addresses are printed as the raw network-order word
    let word = |s: &str| {
        u32::from_str_radix(s, 16)
            .ok()
            .map(|w| u32::from(Ipv4Addr::from(w.to_le_bytes())))
    };
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (name, dest, flags) = (*f.first()?, word(f.get(1)?)?, f.get(3)?);
            let (metric, mask) = (f.get(6)?.parse::<u32>().ok()?, word(f.get(7)?)?);
            let up = u32::from_str_radix(flags, 16).ok()? & 1 == 1;
            (up && name != skip && u32::from(target) & mask == dest).then(|| {
                (
                    (std::cmp::Reverse(mask.count_ones()), metric),
                    name.to_string(),
                )
            })
        })
        .min()
        .map(|(_, name)| name)
}

fn words(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock => "no answer".into(),
        HostUnreachable | NetworkUnreachable => "no route to the target".into(),
        PermissionDenied => "the client may not send this check; choose a TCP port".into(),
        _ => {
            let mut s = e.to_string();
            s.truncate(s.char_indices().nth(120).map_or(s.len(), |(i, _)| i));
            s
        }
    }
}

async fn connect(target: Ipv4Addr, port: u16) -> Result<(), String> {
    let s = socket(target, socket2::Type::STREAM, socket2::Protocol::TCP).map_err(|e| words(&e))?;
    s.set_nonblocking(true).map_err(|e| words(&e))?;
    let s = tokio::net::TcpSocket::from_std_stream(s.into());
    let addr = SocketAddr::from((target, port));
    match tokio::time::timeout(TIMEOUT, s.connect(addr)).await {
        Err(_) => Err("no answer".into()),
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
        Ok(Err(e)) => Err(words(&e)),
    }
}

async fn ping(target: Ipv4Addr) -> Result<(), String> {
    tokio::task::spawn_blocking(move || echo(target).map_err(|e| words(&e)))
        .await
        .unwrap_or_else(|_| Err("the check stopped".into()))
}

/// Sends one ICMP echo request and waits for its reply.
fn echo(target: Ipv4Addr) -> std::io::Result<()> {
    use std::io::Read;
    let mut s = socket(target, socket2::Type::RAW, socket2::Protocol::ICMPV4)?;
    s.connect(&SocketAddr::from((target, 0)).into())?;
    let id: [u8; 4] = rand::random();
    s.send(&echo_request(id))?;
    let deadline = Instant::now() + TIMEOUT;
    let mut buf = [0u8; 1500];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        s.set_read_timeout(Some(left))?;
        let n = s.read(&mut buf)?;
        if is_reply(&buf[..n], target, id) {
            return Ok(());
        }
    }
}

/// An echo request whose identifier and sequence number are `id`.
pub(crate) fn echo_request(id: [u8; 4]) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = 8;
    p[4..8].copy_from_slice(&id);
    p[8..].copy_from_slice(b"zentrust");
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

/// The Internet checksum of an even number of bytes.
fn checksum(p: &[u8]) -> u16 {
    let mut sum: u32 = p
        .chunks_exact(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The same request as a whole IPv4 packet, as the system would send it.
pub(crate) fn echo_packet(src: Ipv4Addr, dst: Ipv4Addr, id: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 36, 0, 0, 0, 0, 64, 1, 0, 0];
    p.extend(src.octets());
    p.extend(dst.octets());
    let sum = checksum(&p);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend(echo_request(id));
    p
}

/// Whether an IPv4 packet is `target`'s reply to the request `id`.
pub(crate) fn is_reply(pkt: &[u8], target: Ipv4Addr, id: [u8; 4]) -> bool {
    let header = pkt.first().map_or(0, |b| usize::from(b & 15) * 4);
    header >= 20
        && pkt.get(12..16) == Some(&target.octets()[..])
        && pkt.get(header) == Some(&0)
        && pkt.get(header + 4..header + 8) == Some(&id[..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(prefix: &str, target: &str, port: Option<u16>) -> RouteCheck {
        RouteCheck {
            prefix: prefix.parse().unwrap(),
            target: target.parse().unwrap(),
            port,
        }
    }

    #[test]
    fn only_targets_inside_its_own_routes() {
        let own = ["10.1.0.0/16".parse().unwrap()];
        assert_eq!(refuse(&check("10.1.0.0/16", "10.1.0.1", None), &own), None);
        assert!(refuse(&check("10.1.0.0/16", "10.2.0.1", None), &own).is_some());
        assert!(refuse(&check("10.2.0.0/16", "10.2.0.1", None), &own).is_some());
        // a route it does not offer, even one inside its own
        assert!(refuse(&check("10.1.2.0/24", "10.1.2.1", None), &own).is_some());
    }

    #[test]
    fn checks_leave_by_the_network_behind_the_gateway() {
        // as Linux prints it: a mesh route, the LAN, a downed port, a default
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            zt0\t0005010A\t00000000\t0001\t0\t0\t0\t00FFFFFF\n\
            eth1\t0000010A\t00000000\t0001\t0\t0\t0\t0000FFFF\n\
            eth2\t0005010A\t00000000\t0000\t0\t0\t0\t00FFFFFF\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n";
        let via = |ip: &str| interface(table, ip.parse().unwrap(), "zt0");
        assert_eq!(via("10.1.5.9").as_deref(), Some("eth1"));
        assert_eq!(via("198.51.100.1").as_deref(), Some("eth0"));
        assert_eq!(
            interface("Iface\n", "10.1.5.9".parse().unwrap(), "zt0"),
            None
        );
    }

    #[test]
    fn echo_replies_are_matched() {
        let id = [1, 2, 3, 4];
        let mut req = echo_request(id);
        let sum: u32 = req
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
            .sum();
        assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff, "valid checksum");
        let target: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[12..16].copy_from_slice(&target.octets());
        assert!(
            !is_reply(&[&pkt[..], &req[..]].concat(), target, id),
            "a request"
        );
        req[0] = 0;
        let reply = [&pkt[..], &req[..]].concat();
        assert!(is_reply(&reply, target, id));
        assert!(!is_reply(&reply, target, [9; 4]));
        assert!(!is_reply(&reply, "10.1.0.2".parse().unwrap(), id));
        assert!(!is_reply(&reply[..22], target, id));
        assert!(!is_reply(&[], target, id));
    }

    #[tokio::test]
    async fn a_port_that_answers_or_refuses_is_reached() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let own = ["127.0.0.0/8".parse().unwrap()];
        let cfg = |target: &str| RouteChecks {
            interval_secs: 10,
            checks: vec![check("127.0.0.0/8", target, Some(port))],
        };
        let r = run(&cfg("127.0.0.1"), &own).await;
        assert!(r[0].ok, "{r:?}");
        assert!(r[0].rtt_ms.is_some());
        drop(listener);
        let r = run(&cfg("127.0.0.1"), &own).await;
        assert!(r[0].ok, "a refusal is an answer: {r:?}");
        let r = run(&cfg("10.0.0.1"), &own).await;
        assert!(!r[0].ok && !r[0].detail.is_empty(), "{r:?}");
    }
}

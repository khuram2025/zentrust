//! Port mapping on the local router: PCP (RFC 6887), NAT-PMP (RFC 6886)
//! and UPnP IGD.
//!
//! Two users:
//!
//! * A node's UDP port. Behind a NAT that picks a new public port for every
//!   destination, peers cannot predict where to reach the node, and traffic
//!   goes through the relay. A fixed public port becomes one more candidate
//!   and peers can reach the node directly. It opens one UDP port to anyone
//!   on the internet, where only authenticated discovery and WireGuard
//!   packets get a response. `--port-mapping off` turns it off.
//! * A controller's device API (TCP), only when an owner asked for it, so
//!   that remote devices reach a controller behind a router without a
//!   gateway. The API answers nobody without its pinned TLS and a device
//!   certificate, as on its other addresses.
//!
//! The router is told the mapping is for two hours and it is renewed
//! halfway. When it is no longer wanted the router is asked to remove it;
//! otherwise the lease runs out within two hours.

use anyhow::{Context, Result, anyhow, bail};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, info};

/// What is forwarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    /// The IP protocol number.
    fn number(self) -> u8 {
        match self {
            Transport::Tcp => 6,
            Transport::Udp => 17,
        }
    }
    /// The NAT-PMP operation.
    fn natpmp(self) -> u8 {
        match self {
            Transport::Tcp => 2,
            Transport::Udp => 1,
        }
    }
    fn upnp(self) -> &'static str {
        match self {
            Transport::Tcp => "TCP",
            Transport::Udp => "UDP",
        }
    }
}

type KeepOff = fn(socket2::SockRef<'_>, Option<IpAddr>);
static KEEP_OFF: OnceLock<KeepOff> = OnceLock::new();

/// Sets what is done with each socket before it is used, so that a client
/// which routes everything into a tunnel still talks to the real router.
pub fn keep_off_tunnel(f: KeepOff) {
    let _ = KEEP_OFF.set(f);
}

fn off_tunnel(s: socket2::SockRef<'_>, to: Option<IpAddr>) {
    if let Some(f) = KEEP_OFF.get() {
        f(s, to);
    }
}

/// Which protocols to try.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum PortMapping {
    /// PCP, then NAT-PMP, then UPnP.
    #[default]
    Auto,
    /// No port mapping.
    Off,
    /// PCP only.
    Pcp,
    /// NAT-PMP only.
    NatPmp,
    /// UPnP IGD only.
    Upnp,
}

/// A mapping the router granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// Public address peers can send to.
    pub external: SocketAddrV4,
    /// `pcp`, `nat-pmp` or `upnp`.
    pub protocol: &'static str,
    /// How long the router keeps it without a renewal.
    pub lifetime: Duration,
}

/// The router's own address cannot be reached from the internet: another
/// router or the provider translates once more. No port is held then.
#[derive(Clone, Copy, Debug)]
struct NotPublic(SocketAddrV4);
impl std::fmt::Display for NotPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the router's address {} is not public", self.0.ip())
    }
}
impl std::error::Error for NotPublic {}

const LIFETIME: u32 = 7200;
const PCP_PORT: u16 = 5351;
const RETRY: Duration = Duration::from_secs(300);
const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);

/// What a renewal or removal needs to reuse.
#[derive(Default)]
struct Held {
    nonce: Option<[u8; 12]>,
    upnp: Option<Igd>,
    last: Option<Mapping>,
}

/// Keeps a mapping for `internal_port` while `tx` has receivers, and
/// publishes it (or `None`) there. For TCP, a mapping without a lifetime says
/// that the router would forward the port but has no public address itself.
pub fn spawn(
    mode: PortMapping,
    transport: Transport,
    internal_port: u16,
    tx: watch::Sender<Option<Mapping>>,
) -> Option<tokio::task::JoinHandle<()>> {
    if mode == PortMapping::Off || internal_port == 0 {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut held = Held::default();
        loop {
            let wait = match map_once(mode, transport, internal_port, &mut held).await {
                Ok(m) => {
                    if held.last.as_ref() != Some(&m) {
                        info!(protocol = m.protocol, external = %m.external, "router port mapping");
                    }
                    let wait = (m.lifetime / 2).max(Duration::from_secs(60));
                    held.last = Some(m.clone());
                    tx.send_replace(Some(m));
                    wait
                }
                Err(e) => {
                    if held.last.take().is_some() {
                        info!(error = %e, "router port mapping lost");
                    } else {
                        debug!(error = %e, "no router port mapping");
                    }
                    let private = match transport {
                        Transport::Tcp => e.downcast_ref::<NotPublic>(),
                        Transport::Udp => None,
                    };
                    tx.send_replace(private.map(|n| Mapping {
                        external: n.0,
                        protocol: "none",
                        lifetime: Duration::ZERO,
                    }));
                    RETRY
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = tx.closed() => {
                    if let Some(m) = held.last.take() {
                        let _ = timeout(Duration::from_secs(3), async {
                            let gw = default_gateway().await;
                            unmap(&m, gw, transport, internal_port, &held).await;
                        }).await;
                    }
                    return;
                }
            }
        }
    }))
}

async fn map_once(
    mode: PortMapping,
    transport: Transport,
    port: u16,
    held: &mut Held,
) -> Result<Mapping> {
    let want = held
        .last
        .as_ref()
        .map(|m| m.external.port())
        .unwrap_or(port);
    // a protocol that worked before is tried first
    let last = held.last.as_ref().map(|m| m.protocol);
    let mut order: Vec<&str> = match mode {
        PortMapping::Off => bail!("off"),
        PortMapping::Auto => vec!["pcp", "nat-pmp", "upnp"],
        PortMapping::Pcp => vec!["pcp"],
        PortMapping::NatPmp => vec!["nat-pmp"],
        PortMapping::Upnp => vec!["upnp"],
    };
    if let Some(p) = last {
        order.retain(|x| *x != p);
        order.insert(0, p);
    }
    let gw = default_gateway().await;
    map_by(&order, gw, transport, port, want, held).await
}

async fn map_by(
    order: &[&str],
    gw: Option<Ipv4Addr>,
    transport: Transport,
    port: u16,
    want: u16,
    held: &mut Held,
) -> Result<Mapping> {
    let mut errors = Vec::new();
    let mut private = None;
    for proto in order {
        let proto = *proto;
        let r = match proto {
            "pcp" => match gw {
                Some(g) => {
                    let nonce = *held.nonce.get_or_insert_with(|| {
                        let mut n = [0u8; 12];
                        rand::rngs::OsRng.fill_bytes(&mut n);
                        n
                    });
                    pcp_map(g, transport, port, want, LIFETIME, nonce).await
                }
                None => Err(anyhow!("no default gateway")),
            },
            "nat-pmp" => match gw {
                Some(g) => natpmp_map(g, transport, port, want, LIFETIME).await,
                None => Err(anyhow!("no default gateway")),
            },
            _ => upnp_map(transport, port, want, &mut held.upnp).await,
        };
        match r {
            Ok(m) if usable(*m.external.ip(), transport) => return Ok(m),
            Ok(m) => {
                // granted all the same; nobody would ever give it back
                let back = unmap(&m, gw, transport, port, held);
                let _ = timeout(Duration::from_secs(3), back).await;
                private = Some(NotPublic(m.external));
                errors.push(format!("{proto}: unusable public address {}", m.external));
            }
            Err(e) => {
                private = private.or(e.downcast_ref().copied());
                errors.push(format!("{proto}: {e:#}"));
            }
        }
    }
    let errors = errors.join("; ");
    Err(match private {
        Some(n) => anyhow::Error::new(n).context(errors),
        None => anyhow!(errors),
    })
}

/// A public address worth advertising. Shared address space (100.64/10) is
/// both carrier-grade NAT and the overlay range. A peer in the same building
/// can use a private one, but nobody else.
fn usable(ip: Ipv4Addr, transport: Transport) -> bool {
    !(ip.is_unspecified()
        || (transport == Transport::Tcp && ip.is_private())
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64))
}

async fn unmap(m: &Mapping, gw: Option<Ipv4Addr>, transport: Transport, port: u16, held: &Held) {
    let r = match (m.protocol, gw) {
        ("pcp", Some(g)) => match held.nonce {
            Some(n) => pcp_map(g, transport, port, m.external.port(), 0, n)
                .await
                .map(|_| ()),
            None => Ok(()),
        },
        ("nat-pmp", Some(g)) => natpmp_map(g, transport, port, 0, 0).await.map(|_| ()),
        ("upnp", _) => match &held.upnp {
            Some(igd) => igd.delete(transport, m.external.port()).await,
            None => Ok(()),
        },
        _ => Ok(()),
    };
    match r {
        Ok(()) => info!(external = %m.external, "router port mapping removed"),
        Err(e) => debug!(error = %e, "could not remove the router port mapping"),
    }
}

// ---- probe (zt-node netcheck) -----------------------------------------------

/// What the router offers, for `zt-node netcheck`. Asks without creating
/// any mapping: NAT-PMP's public address request, a PCP ANNOUNCE and UPnP
/// discovery. Each entry is the protocol and what it found, or why not.
pub async fn probe() -> Vec<(&'static str, std::result::Result<String, String>)> {
    let Some(gw) = default_gateway().await else {
        let e = Err("no IPv4 default gateway".to_string());
        return vec![("NAT-PMP", e.clone()), ("PCP", e.clone()), ("UPnP", e)];
    };
    let wait = Duration::from_millis(250);
    let why = |e: anyhow::Error| {
        let e = format!("{e:#}");
        if e.contains("refused") || e.contains("no answer") {
            format!("router {gw} does not offer it")
        } else {
            e
        }
    };
    let natpmp = ask(gw, &[0, 0], wait, 3, |b| {
        b.len() >= 12 && b[0] == 0 && b[1] == 128
    })
    .await
    .map_err(why)
    .and_then(|(b, _)| match u16::from_be_bytes([b[2], b[3]]) {
        0 => Ok(format!(
            "router {gw}, public address {}",
            Ipv4Addr::new(b[8], b[9], b[10], b[11])
        )),
        code => Err(format!("router {gw} answered with error {code}")),
    });
    let pcp = async {
        let probe = marked_udp().await.map_err(|e| e.to_string())?;
        probe
            .connect((gw, PCP_PORT))
            .await
            .map_err(|e| e.to_string())?;
        let client = match probe.local_addr().map_err(|e| e.to_string())? {
            SocketAddr::V4(a) => *a.ip(),
            _ => return Err("not IPv4".to_string()),
        };
        // ANNOUNCE: version 2, opcode 0, lifetime 0, client address
        let mut req = vec![2u8, 0, 0, 0, 0, 0, 0, 0];
        req.extend_from_slice(&v4_mapped(client));
        let (b, _) = ask(gw, &req, wait, 3, |b| {
            b.len() >= 24 && b[0] == 2 && b[1] == 0x80
        })
        .await
        .map_err(why)?;
        match b[3] {
            0 => Ok(format!("router {gw}")),
            code => Err(format!("router {gw} answered with result code {code}")),
        }
    }
    .await;
    let upnp = discover(Transport::Udp)
        .await
        .map(|igd| format!("router {}, {}", igd.host, igd.service))
        .map_err(|e| format!("{e:#}"));
    vec![("NAT-PMP", natpmp), ("PCP", pcp), ("UPnP", upnp)]
}

// ---- default gateway --------------------------------------------------------

/// The IPv4 default gateway, if there is one.
pub async fn default_gateway() -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        // /proc/net is a link to this, which a service that sees only
        // processes in /proc (ProcSubset=pid) does not have
        let table = tokio::fs::read_to_string("/proc/self/net/route")
            .await
            .ok()?;
        parse_proc_route(&table)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (prog, args): (&str, &[&str]) = if cfg!(windows) {
            ("route", &["print", "-4", "0.0.0.0"])
        } else {
            ("route", &["-n", "get", "default"])
        };
        let out = timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                std::process::Command::new(prog)
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .output()
            }),
        )
        .await
        .ok()?
        .ok()?
        .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        if cfg!(windows) {
            parse_route_print(&text)
        } else {
            text.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("gateway:")
                    .and_then(|g| g.trim().parse().ok())
            })
        }
    }
}

/// `/proc/net/route`: the default route's gateway, in little-endian hex.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_route(table: &str) -> Option<Ipv4Addr> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
            return None;
        }
        let gw = u32::from_str_radix(f[2], 16).ok()?;
        (gw != 0).then(|| Ipv4Addr::from(gw.to_le_bytes()))
    })
}

/// `route print -4 0.0.0.0` on Windows: "0.0.0.0  0.0.0.0  <gateway>  <if>  <metric>".
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn parse_route_print(text: &str) -> Option<Ipv4Addr> {
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0")
            .then(|| f[2].parse().ok())
            .flatten()
    })
}

/// A UDP socket for talking to the router, kept off the tunnel. On Linux it
/// carries the node's firewall mark, so exit routing keeps it on the local network and the
/// LAN lockdown lets it through.
async fn marked_udp() -> std::io::Result<UdpSocket> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    off_tunnel(socket2::SockRef::from(&s), None);
    Ok(s)
}

/// A TCP connection to the router, marked like [`marked_udp`].
async fn marked_tcp(host: SocketAddrV4) -> std::io::Result<TcpStream> {
    let s = tokio::net::TcpSocket::new_v4()?;
    off_tunnel(socket2::SockRef::from(&s), Some(IpAddr::V4(*host.ip())));
    s.connect(host.into()).await
}

// ---- PCP and NAT-PMP --------------------------------------------------------

/// Sends `req` to the router and returns the first answer `ok` accepts,
/// retrying with doubling waits.
async fn ask(
    gw: Ipv4Addr,
    req: &[u8],
    first_wait: Duration,
    tries: u32,
    ok: impl Fn(&[u8]) -> bool,
) -> Result<(Vec<u8>, Ipv4Addr)> {
    let sock = marked_udp().await?;
    sock.connect((gw, PCP_PORT)).await?;
    let local = match sock.local_addr()? {
        SocketAddr::V4(a) => *a.ip(),
        _ => bail!("not IPv4"),
    };
    let mut wait = first_wait;
    let mut buf = [0u8; 1100];
    for _ in 0..tries {
        sock.send(req).await?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if ok(&buf[..n]) => return Ok((buf[..n].to_vec(), local)),
                Ok(Ok(_)) => continue,
                // ICMP port unreachable: nothing listens there
                Ok(Err(e)) => return Err(e).context("router"),
                Err(_) => break,
            }
        }
        wait *= 2;
    }
    bail!("no answer from {gw}")
}

fn v4_mapped(ip: Ipv4Addr) -> [u8; 16] {
    ip.to_ipv6_mapped().octets()
}

/// A PCP MAP request (RFC 6887 sections 7.1 and 11.1).
fn pcp_request(
    client: Ipv4Addr,
    transport: Transport,
    port: u16,
    want: u16,
    lifetime: u32,
    nonce: [u8; 12],
) -> Vec<u8> {
    let mut r = Vec::with_capacity(60);
    r.extend_from_slice(&[2, 1, 0, 0]);
    r.extend_from_slice(&lifetime.to_be_bytes());
    r.extend_from_slice(&v4_mapped(client));
    r.extend_from_slice(&nonce);
    r.extend_from_slice(&[transport.number(), 0, 0, 0]);
    r.extend_from_slice(&port.to_be_bytes());
    r.extend_from_slice(&want.to_be_bytes());
    r.extend_from_slice(&v4_mapped(Ipv4Addr::UNSPECIFIED));
    r
}

/// Reads a PCP MAP answer to our request: the external address and lifetime.
fn pcp_response(
    b: &[u8],
    nonce: [u8; 12],
    transport: Transport,
    port: u16,
) -> Result<(SocketAddrV4, u32)> {
    if b.len() < 60 || b[0] != 2 || b[1] != 0x81 {
        bail!("not a PCP MAP answer");
    }
    if b[24..36] != nonce
        || b[36] != transport.number()
        || u16::from_be_bytes([b[40], b[41]]) != port
    {
        bail!("PCP answer for another request");
    }
    if b[3] != 0 {
        bail!("PCP result code {}", b[3]);
    }
    let lifetime = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let ext_port = u16::from_be_bytes([b[42], b[43]]);
    let ip: [u8; 16] = b[44..60].try_into()?;
    let ip = std::net::Ipv6Addr::from(ip)
        .to_ipv4_mapped()
        .ok_or_else(|| anyhow!("PCP gave an IPv6 address"))?;
    Ok((SocketAddrV4::new(ip, ext_port), lifetime))
}

async fn pcp_map(
    gw: Ipv4Addr,
    transport: Transport,
    port: u16,
    want: u16,
    lifetime: u32,
    nonce: [u8; 12],
) -> Result<Mapping> {
    // the client address must be the one the router sees, so it is filled in
    // per socket: send once to learn it, then the real request
    let probe = marked_udp().await?;
    probe.connect((gw, PCP_PORT)).await?;
    let client = match probe.local_addr()? {
        SocketAddr::V4(a) => *a.ip(),
        _ => bail!("not IPv4"),
    };
    drop(probe);
    let req = pcp_request(client, transport, port, want, lifetime, nonce);
    let (b, _) = ask(gw, &req, Duration::from_millis(500), 3, |b| {
        b.len() >= 4 && b[0] == 2 && b[1] == 0x81
    })
    .await?;
    let (external, life) = pcp_response(&b, nonce, transport, port)?;
    Ok(Mapping {
        external,
        protocol: "pcp",
        lifetime: Duration::from_secs(life.into()),
    })
}

/// NAT-PMP mapping request (RFC 6886 section 3.3).
fn natpmp_request(transport: Transport, port: u16, want: u16, lifetime: u32) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[1] = transport.natpmp();
    r[4..6].copy_from_slice(&port.to_be_bytes());
    r[6..8].copy_from_slice(&want.to_be_bytes());
    r[8..12].copy_from_slice(&lifetime.to_be_bytes());
    r
}

fn natpmp_result(b: &[u8]) -> Result<()> {
    // callers check the length first; this parser stays total on its own
    let Some(&[hi, lo]) = b.get(2..4) else {
        bail!("short NAT-PMP answer");
    };
    match u16::from_be_bytes([hi, lo]) {
        0 => Ok(()),
        c => bail!("NAT-PMP result code {c}"),
    }
}

async fn natpmp_map(
    gw: Ipv4Addr,
    transport: Transport,
    port: u16,
    want: u16,
    lifetime: u32,
) -> Result<Mapping> {
    let (b, _) = ask(gw, &[0, 0], Duration::from_millis(250), 3, |b| {
        b.len() >= 12 && b[0] == 0 && b[1] == 128
    })
    .await?;
    natpmp_result(&b)?;
    let ip = Ipv4Addr::new(b[8], b[9], b[10], b[11]);
    let req = natpmp_request(transport, port, want, lifetime);
    let (b, _) = ask(gw, &req, Duration::from_millis(250), 3, |b| {
        b.len() >= 16
            && b[0] == 0
            && b[1] == 128 + transport.natpmp()
            && u16::from_be_bytes([b[8], b[9]]) == port
    })
    .await?;
    natpmp_result(&b)?;
    let ext_port = u16::from_be_bytes([b[10], b[11]]);
    let life = u32::from_be_bytes([b[12], b[13], b[14], b[15]]);
    Ok(Mapping {
        external: SocketAddrV4::new(ip, ext_port),
        protocol: "nat-pmp",
        lifetime: Duration::from_secs(life.into()),
    })
}

// ---- UPnP IGD ---------------------------------------------------------------

/// A router's WAN connection service.
#[derive(Clone, Debug)]
struct Igd {
    /// Router address (the HTTP host).
    host: SocketAddrV4,
    /// Control path.
    path: String,
    /// Service type, such as `urn:schemas-upnp-org:service:WANIPConnection:1`.
    service: String,
    /// This node's address on the router's network.
    local: Ipv4Addr,
}

const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

async fn upnp_map(
    transport: Transport,
    port: u16,
    want: u16,
    igd: &mut Option<Igd>,
) -> Result<Mapping> {
    if igd.is_none() {
        *igd = Some(discover(transport).await?);
    }
    let Some(dev) = igd.clone() else {
        bail!("no UPnP router")
    };
    match dev.map(transport, port, want).await {
        Ok(m) => Ok(m),
        Err(e) => {
            // the router may have restarted or changed; look again next time
            *igd = None;
            Err(e)
        }
    }
}

/// Finds the router with SSDP and reads its description. For TCP, whose
/// public address is told to every device, only the default gateway counts:
/// anything on the network can answer the search.
async fn discover(transport: Transport) -> Result<Igd> {
    let sock = marked_udp().await?;
    let search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    sock.send_to(search.as_bytes(), SSDP).await?;
    // Asked directly as well: a host firewall that only lets answers in does
    // not recognise one to a multicast.
    let gw = default_gateway().await;
    if let Some(gw) = gw {
        let _ = sock.send_to(search.as_bytes(), (gw, SSDP.port())).await;
    }
    if transport == Transport::Tcp && gw.is_none() {
        bail!("no default gateway");
    }
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (n, from) = match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
            Ok(Ok(r)) => r,
            // Windows reports here that nothing listened at the gateway;
            // the answer to the multicast can still come
            Ok(Err(e)) => {
                debug!(error = %e, "waiting for UPnP answers");
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            Err(_) => bail!("no UPnP router answered"),
        };
        let SocketAddr::V4(from) = from else { continue };
        if !answers_for(gw, *from.ip(), transport) {
            debug!(%from, "UPnP answer that is not from the default gateway; ignored");
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        let Some(location) = header(&text, "location") else {
            continue;
        };
        // only the router that answered, over plain HTTP on its own address
        let Some((host, path)) = split_url(&location) else {
            continue;
        };
        if host.ip() != from.ip() {
            debug!(%location, %from, "SSDP answer points elsewhere; ignored");
            continue;
        }
        let (status, body) = http(host, "GET", &path, &[], b"").await?;
        if status != 200 {
            continue;
        }
        let Some((service, control)) = find_service(&body) else {
            continue;
        };
        let control_path = if control.starts_with("http://") {
            match split_url(&control) {
                Some((h, p)) if h.ip() == host.ip() => p,
                _ => continue,
            }
        } else if control.starts_with('/') {
            control
        } else {
            format!("/{control}")
        };
        let local = {
            let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
            s.connect(host).await?;
            match s.local_addr()? {
                SocketAddr::V4(a) => *a.ip(),
                _ => continue,
            }
        };
        return Ok(Igd {
            host,
            path: control_path,
            service,
            local,
        });
    }
}

fn answers_for(gw: Option<Ipv4Addr>, from: Ipv4Addr, transport: Transport) -> bool {
    transport == Transport::Udp || gw == Some(from)
}

impl Igd {
    async fn soap(&self, action: &str, args: &str) -> Result<String> {
        let body = format!(
            "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{}\">{args}</u:{action}></s:Body></s:Envelope>\r\n",
            self.service
        );
        let soap_action = format!("\"{}#{action}\"", self.service);
        let (status, text) = http(
            self.host,
            "POST",
            &self.path,
            &[
                ("Content-Type", "text/xml; charset=\"utf-8\""),
                ("SOAPAction", &soap_action),
            ],
            body.as_bytes(),
        )
        .await?;
        if status != 200 {
            let code = tag(&text, "errorCode").unwrap_or_default();
            bail!("UPnP {action}: HTTP {status}, error {code}");
        }
        Ok(text)
    }

    async fn map(&self, transport: Transport, port: u16, want: u16) -> Result<Mapping> {
        let ip: Ipv4Addr = tag(
            &self.soap("GetExternalIPAddress", "").await?,
            "NewExternalIPAddress",
        )
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| anyhow!("router has no external address"))?;
        if !usable(ip, transport) {
            bail!(NotPublic(SocketAddrV4::new(ip, want)));
        }
        let mut ext = want;
        let mut lease = LIFETIME;
        for _ in 0..4 {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{ext}</NewExternalPort><NewProtocol>{}</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>ZenTrust</NewPortMappingDescription><NewLeaseDuration>{lease}</NewLeaseDuration>",
                transport.upnp(),
                self.local
            );
            match self.soap("AddPortMapping", &args).await {
                Ok(_) => {
                    return Ok(Mapping {
                        external: SocketAddrV4::new(ip, ext),
                        protocol: "upnp",
                        // a permanent lease is still renewed, to notice changes
                        lifetime: Duration::from_secs(
                            if lease == 0 { LIFETIME } else { lease }.into(),
                        ),
                    });
                }
                // 718: that external port is taken; pick another
                Err(e) if e.to_string().ends_with("error 718") => {
                    ext = 1024 + (rand::rngs::OsRng.next_u32() % 64000) as u16;
                }
                // 725: this router only does permanent leases
                Err(e) if e.to_string().ends_with("error 725") && lease != 0 => lease = 0,
                Err(e) => return Err(e),
            }
        }
        bail!("no free external port on the router")
    }

    async fn delete(&self, transport: Transport, ext: u16) -> Result<()> {
        let args = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{ext}</NewExternalPort><NewProtocol>{}</NewProtocol>",
            transport.upnp()
        );
        self.soap("DeletePortMapping", &args).await.map(|_| ())
    }
}

/// A header value from an SSDP or HTTP head, by case-insensitive name.
fn header(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

/// `http://192.168.1.1:5000/rootDesc.xml` into host and path. IPv4
/// literals only: a router announces itself by address.
fn split_url(url: &str) -> Option<(SocketAddrV4, String)> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (hostport, 80),
    };
    let ip: Ipv4Addr = host.parse().ok()?;
    (ip.is_private() || ip.is_link_local()).then_some(())?;
    Some((SocketAddrV4::new(ip, port), path))
}

/// The text inside the first `<name>` element (namespace prefixes allowed).
fn tag(xml: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = xml[from..].find('<') {
        let start = from + i + 1;
        let end = start + xml[start..].find('>')?;
        let t = &xml[start..end];
        let local = t.split_whitespace().next().unwrap_or("");
        let local = local.rsplit(':').next().unwrap_or(local);
        if local == name && !t.starts_with('/') {
            let close = xml[end + 1..].find("</")?;
            return Some(xml[end + 1..end + 1 + close].trim().to_string());
        }
        from = end + 1;
    }
    None
}

/// The best WAN connection service and its control URL in a device
/// description.
fn find_service(xml: &str) -> Option<(String, String)> {
    let mut found: Vec<(usize, String, String)> = Vec::new();
    for block in xml.split("<service>").skip(1) {
        let block = block.split("</service>").next()?;
        let (Some(ty), Some(ctl)) = (tag(block, "serviceType"), tag(block, "controlURL")) else {
            continue;
        };
        if let Some(rank) = SERVICES.iter().position(|s| *s == ty) {
            found.push((rank, ty, ctl));
        }
    }
    found.sort_by_key(|f| f.0);
    found.into_iter().next().map(|(_, t, c)| (t, c))
}

/// A small HTTP/1.0 exchange (no chunked answers) with a router on the
/// local network. Returns the status and the body.
async fn http(
    host: SocketAddrV4,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, String)> {
    let exchange = async {
        let mut s = marked_tcp(host).await?;
        let mut req = format!(
            "{method} {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await?;
        s.write_all(body).await?;
        let mut out = Vec::new();
        s.take(256 * 1024).read_to_end(&mut out).await?;
        anyhow::Ok(out)
    };
    let raw = timeout(Duration::from_secs(5), exchange)
        .await
        .map_err(|_| anyhow!("router at {host} did not answer"))??;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("not an HTTP answer"))?;
    Ok((status, body.to_string()))
}

/// The address a mapping adds to the candidates.
pub fn candidate(m: &Mapping) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(*m.external.ip()), m.external.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_route() {
        let t = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                 eth0\t0002000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                 eth0\t00000000\t0102000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(parse_proc_route(t), Some(Ipv4Addr::new(10, 0, 2, 1)));
        assert_eq!(parse_proc_route("Iface\n"), None);
    }

    #[test]
    fn windows_route_print() {
        let t = "IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.20     25\n";
        assert_eq!(parse_route_print(t), Some(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn pcp_round_trip() {
        let nonce = [7u8; 12];
        let req = pcp_request(
            Ipv4Addr::new(10, 0, 1, 2),
            Transport::Udp,
            41641,
            41641,
            7200,
            nonce,
        );
        assert_eq!(req.len(), 60);
        assert_eq!(&req[..2], &[2, 1]);
        assert_eq!(&req[8..24], &v4_mapped(Ipv4Addr::new(10, 0, 1, 2)));
        // the router's answer: same layout, R bit set, result, epoch
        let mut ans = req.clone();
        ans[1] = 0x81;
        ans[3] = 0;
        ans[4..8].copy_from_slice(&3600u32.to_be_bytes());
        ans[42..44].copy_from_slice(&50000u16.to_be_bytes());
        ans[44..60].copy_from_slice(&v4_mapped(Ipv4Addr::new(203, 0, 113, 11)));
        let (ext, life) = pcp_response(&ans, nonce, Transport::Udp, 41641).unwrap();
        assert_eq!(ext, "203.0.113.11:50000".parse().unwrap());
        assert_eq!(life, 3600);
        assert!(pcp_response(&ans, [8; 12], Transport::Udp, 41641).is_err());
        // a mapping for the other transport is not ours
        assert!(pcp_response(&ans, nonce, Transport::Tcp, 41641).is_err());
        ans[3] = 2;
        assert!(
            pcp_response(&ans, nonce, Transport::Udp, 41641)
                .unwrap_err()
                .to_string()
                .contains("result code 2")
        );
    }

    #[test]
    fn natpmp_request_layout() {
        assert_eq!(
            natpmp_request(Transport::Udp, 41641, 41641, 7200),
            [0, 1, 0, 0, 0xa2, 0xa9, 0xa2, 0xa9, 0, 0, 0x1c, 0x20]
        );
        assert_eq!(natpmp_request(Transport::Tcp, 8443, 8443, 7200)[1], 2);
    }

    #[test]
    fn device_description() {
        let xml = r#"<?xml version="1.0"?><root><device><serviceList>
            <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service>
            <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
        </serviceList></device></root>"#;
        assert_eq!(
            find_service(xml),
            Some((
                "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
                "/ctl/IPConn".into()
            ))
        );
        let soap = r#"<s:Envelope><s:Body><u:GetExternalIPAddressResponse xmlns:u="x"><NewExternalIPAddress>203.0.113.11</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"#;
        assert_eq!(
            tag(soap, "NewExternalIPAddress").as_deref(),
            Some("203.0.113.11")
        );
        let fault =
            "<s:Fault><detail><UPnPError><errorCode>718</errorCode></UPnPError></detail></s:Fault>";
        assert_eq!(tag(fault, "errorCode").as_deref(), Some("718"));
    }

    #[test]
    fn urls_and_headers() {
        assert_eq!(
            split_url("http://10.0.1.1:5000/rootDesc.xml"),
            Some(("10.0.1.1:5000".parse().unwrap(), "/rootDesc.xml".into()))
        );
        assert_eq!(
            split_url("http://192.168.1.1"),
            Some(("192.168.1.1:80".parse().unwrap(), "/".into()))
        );
        // not on the local network, not an address, not plain HTTP
        assert_eq!(split_url("http://8.8.8.8/x"), None);
        assert_eq!(split_url("http://router.lan/x"), None);
        assert_eq!(split_url("https://10.0.0.1/x"), None);
        let ssdp =
            "HTTP/1.1 200 OK\r\nLOCATION: http://10.0.1.1:5000/rootDesc.xml\r\nST: x\r\n\r\n";
        assert_eq!(
            header(ssdp, "location").as_deref(),
            Some("http://10.0.1.1:5000/rootDesc.xml")
        );
    }

    #[test]
    fn usable_addresses() {
        for t in [Transport::Tcp, Transport::Udp] {
            assert!(usable(Ipv4Addr::new(203, 0, 113, 11), t));
            assert!(!usable(Ipv4Addr::new(100, 64, 1, 1), t));
            assert!(!usable(Ipv4Addr::UNSPECIFIED, t));
        }
        // double NAT: still a candidate between peers, of no use to others
        assert!(usable(Ipv4Addr::new(192, 168, 0, 2), Transport::Udp));
        assert!(!usable(Ipv4Addr::new(192, 168, 0, 2), Transport::Tcp));
    }

    #[test]
    fn only_the_default_gateway_may_name_a_public_address() {
        let (gw, other) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 9));
        assert!(answers_for(Some(gw), gw, Transport::Tcp));
        assert!(!answers_for(Some(gw), other, Transport::Tcp));
        assert!(!answers_for(None, other, Transport::Tcp));
        // peers check each other's candidates themselves
        assert!(answers_for(Some(gw), other, Transport::Udp));
    }

    /// A router behind the provider's NAT grants the port with an address
    /// that nobody can reach. That is told, and the port is given back.
    #[tokio::test]
    async fn a_port_behind_provider_nat_is_given_back() {
        let router = UdpSocket::bind((Ipv4Addr::LOCALHOST, PCP_PORT))
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            let (mut lifetimes, mut buf) = (Vec::new(), [0u8; 64]);
            while lifetimes.last() != Some(&0) {
                let (n, from) = router.recv_from(&mut buf).await.unwrap();
                let mut b = vec![0, 128 + buf[1], 0, 0, 0, 0, 0, 1];
                if n == 2 {
                    b.extend([100, 64, 7, 7]);
                } else {
                    let life = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                    b.extend(&buf[4..8]);
                    b.extend(life.to_be_bytes());
                    lifetimes.push(life);
                }
                router.send_to(&b, from).await.unwrap();
            }
            lifetimes
        });
        let e = map_by(
            &["nat-pmp"],
            Some(Ipv4Addr::LOCALHOST),
            Transport::Tcp,
            8443,
            8443,
            &mut Held::default(),
        )
        .await
        .unwrap_err();
        let n = e.downcast_ref::<NotPublic>().expect("says why");
        assert_eq!(n.0, "100.64.7.7:8443".parse().unwrap());
        assert_eq!(task.await.unwrap(), [LIFETIME, 0]);
    }

    /// Router answers come from any host on the local network, so every
    /// parser must refuse, never panic on, malformed and hostile input.
    #[test]
    fn router_answers_survive_malformed_input() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let nonce = [7u8; 12];
        for _ in 0..20_000 {
            let len = (next() % 80) as usize;
            let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if b.len() >= 2 && next() % 2 == 0 {
                b[0] = 2;
                b[1] = 0x81;
            }
            let _ = pcp_response(&b, nonce, Transport::Tcp, 41641);
            let _ = natpmp_result(&b);
        }
        let xml = "<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>";
        let alphabet = [
            '<',
            '>',
            '/',
            ':',
            ' ',
            'a',
            '\u{e9}',
            '\u{1F600}',
            '"',
            '\n',
        ];
        for _ in 0..5_000 {
            let mut t: Vec<char> = xml.chars().collect();
            for _ in 0..(next() % 6) {
                let i = (next() as usize) % t.len();
                match next() % 3 {
                    0 => {
                        t.remove(i);
                    }
                    1 => t.insert(i, alphabet[(next() as usize) % alphabet.len()]),
                    _ => t.truncate(i),
                }
                if t.is_empty() {
                    break;
                }
            }
            let t: String = t.into_iter().collect();
            let _ = find_service(&t);
            let _ = tag(&t, "controlURL");
            let _ = header(&t, "location");
            let _ = split_url(&t);
        }
        for url in [
            "http://",
            "http://:80/x",
            "http://10.0.0.1:99999/",
            "http://10.0.0.1:/",
            "http://8.8.8.8/root.xml",
            "http://[fe80::1]/x",
            "http://10.0.0.1\u{e9}:80/",
        ] {
            assert!(split_url(url).is_none(), "{url}");
        }
        assert!(tag("<a>", "a").is_none());
        assert!(tag("<a", "a").is_none());
    }
}

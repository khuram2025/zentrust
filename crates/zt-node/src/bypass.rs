//! Keeping the node's own traffic off the tunnel while an exit gateway
//! carries the device's internet traffic.
//!
//! The node's own packets (WireGuard, discovery, STUN, the relay and the
//! controller connection) must leave by the physical network, or they would
//! loop into the tunnel they carry.
//!
//! - Linux marks the node's sockets with [`crate::os::FWMARK`]; policy
//!   routing sends marked packets by the main table.
//! - Windows has no marks. While an exit gateway is in use, each socket is
//!   pinned (`IP_UNICAST_IF`) to the interface the route table would use
//!   without the tunnel, as WireGuard for Windows does. A watcher re-reads
//!   the default route every few seconds and the node re-pins its UDP
//!   socket when it moves (Wi-Fi to Ethernet, a new network). Loopback
//!   destinations are never pinned: Windows drops them when pinned.
//! - Elsewhere this does nothing (no exit gateway support).

use std::net::IpAddr;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// A route, as far as choosing an interface goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Destination prefix.
    pub prefix: IpAddr,
    /// Prefix length in bits.
    pub prefix_len: u8,
    /// Interface index.
    pub if_index: u32,
    /// Route plus interface metric.
    pub metric: u32,
}

fn covers(prefix: IpAddr, len: u8, dest: IpAddr) -> bool {
    match (prefix, dest) {
        (IpAddr::V4(p), IpAddr::V4(d)) if len <= 32 => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(p) & mask == u32::from(d) & mask
        }
        (IpAddr::V6(p), IpAddr::V6(d)) if len <= 128 => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(p) & mask == u128::from(d) & mask
        }
        _ => false,
    }
}

/// The interface the table would send `dest` out of if interface `skip`
/// (the tunnel) did not exist: the longest matching prefix, then the lowest
/// metric. `None` when nothing but the tunnel routes it.
pub fn choose(routes: &[Route], dest: IpAddr, skip: u32) -> Option<u32> {
    routes
        .iter()
        .filter(|r| r.if_index != skip && covers(r.prefix, r.prefix_len, dest))
        .min_by_key(|r| (std::cmp::Reverse(r.prefix_len), r.metric))
        .map(|r| r.if_index)
}

/// The interface of the best default route (prefix length 0), ignoring
/// `skip`.
pub fn default_interface(routes: &[Route], skip: u32) -> Option<u32> {
    routes
        .iter()
        .filter(|r| r.if_index != skip && r.prefix_len == 0)
        .min_by_key(|r| r.metric)
        .map(|r| r.if_index)
}

#[cfg(windows)]
static ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static TUN: AtomicU32 = AtomicU32::new(0);
#[cfg(windows)]
static DEFAULT_V4: AtomicU32 = AtomicU32::new(0);
#[cfg(windows)]
static GENERATION: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
fn table(v6: bool) -> Vec<Route> {
    match zt_winsys::net::routes(v6) {
        Ok(rs) => rs
            .into_iter()
            .map(|r| Route {
                prefix: r.prefix,
                prefix_len: r.prefix_len,
                if_index: r.if_index,
                metric: r.metric,
            })
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "could not read the route table");
            Vec::new()
        }
    }
}

/// Starts pinning the node's sockets (Windows, before the node opens
/// them). `tun` is the tunnel's interface index. False when the machine
/// has no IPv4 default route outside the tunnel yet; pinning starts anyway
/// and follows the route once one appears.
#[cfg(windows)]
pub fn start(tun: u32) -> bool {
    TUN.store(tun, Ordering::SeqCst);
    ACTIVE.store(true, Ordering::SeqCst);
    refresh_default();
    DEFAULT_V4.load(Ordering::SeqCst) != 0
}

/// Stops pinning; the UDP socket is unpinned at its next refresh.
#[cfg(windows)]
pub fn stop() {
    ACTIVE.store(false, Ordering::SeqCst);
    DEFAULT_V4.store(0, Ordering::SeqCst);
    GENERATION.fetch_add(1, Ordering::SeqCst);
}

/// Re-reads the IPv4 default route outside the tunnel. When it moved, the
/// node re-pins its UDP socket on its next tick. Keeps the last interface
/// while there is no default route (offline), so nothing goes unpinned.
#[cfg(windows)]
pub fn refresh_default() {
    if !ACTIVE.load(Ordering::SeqCst) {
        return;
    }
    let Some(idx) = default_interface(&table(false), TUN.load(Ordering::SeqCst)) else {
        return;
    };
    if DEFAULT_V4.swap(idx, Ordering::SeqCst) != idx {
        tracing::info!(
            interface = idx,
            "the mesh's own traffic leaves by this interface"
        );
        GENERATION.fetch_add(1, Ordering::SeqCst);
    }
}

/// Whether the machine has an IPv6 default route outside the tunnel.
#[cfg(windows)]
pub fn has_ipv6_default() -> bool {
    default_interface(&table(true), TUN.load(Ordering::SeqCst)).is_some()
}

/// Keeps a socket of the node's own off the tunnel. `dest` is the remote
/// end of a connection; `None` is the shared UDP socket (IPv4).
pub fn exclude(sock: socket2::SockRef<'_>, dest: Option<IpAddr>) {
    #[cfg(target_os = "linux")]
    {
        let _ = dest;
        let _ = sock.set_mark(crate::os::FWMARK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        if !ACTIVE.load(Ordering::SeqCst) {
            return;
        }
        let (v6, idx) = match dest {
            Some(d) if d.is_loopback() => return,
            Some(d) => (
                d.is_ipv6(),
                choose(&table(d.is_ipv6()), d, TUN.load(Ordering::SeqCst)),
            ),
            None => (false, Some(DEFAULT_V4.load(Ordering::SeqCst))),
        };
        let Some(idx) = idx.filter(|&i| i != 0) else {
            return;
        };
        if let Err(e) = zt_winsys::net::set_unicast_interface(sock.as_raw_socket(), v6, idx) {
            tracing::warn!(error = %e, "could not keep a socket off the tunnel");
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (sock, dest);
    }
}

/// Re-pins the shared UDP socket when the default interface changed since
/// `seen` (Windows; nothing elsewhere).
pub fn refresh(sock: socket2::SockRef<'_>, seen: &mut u64) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let g = GENERATION.load(Ordering::SeqCst);
        if g == *seen {
            return;
        }
        *seen = g;
        let idx = if ACTIVE.load(Ordering::SeqCst) {
            DEFAULT_V4.load(Ordering::SeqCst)
        } else {
            0
        };
        if let Err(e) = zt_winsys::net::set_unicast_interface(sock.as_raw_socket(), false, idx) {
            tracing::warn!(error = %e, "could not re-pin the mesh socket");
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (sock, seen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(prefix: &str, len: u8, if_index: u32, metric: u32) -> Route {
        Route {
            prefix: prefix.parse().unwrap(),
            prefix_len: len,
            if_index,
            metric,
        }
    }

    #[test]
    fn longest_prefix_then_metric_ignoring_the_tunnel() {
        let tun = 40;
        let table = vec![
            r("0.0.0.0", 0, 7, 35),      // Ethernet default
            r("0.0.0.0", 0, 9, 50),      // Wi-Fi default, worse metric
            r("192.168.1.0", 24, 9, 50), // the Wi-Fi LAN
            r("10.8.0.0", 16, 12, 5),    // a site VPN
            r("0.0.0.0", 1, tun, 0),     // the exit routes
            r("128.0.0.0", 1, tun, 0),
            r("100.64.0.0", 10, tun, 0), // the mesh itself
        ];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(choose(&table, ip("8.8.8.8"), tun), Some(7));
        assert_eq!(choose(&table, ip("203.0.113.9"), tun), Some(7));
        assert_eq!(choose(&table, ip("192.168.1.20"), tun), Some(9));
        assert_eq!(choose(&table, ip("10.8.3.4"), tun), Some(12));
        // without skipping, the exit routes would win
        assert_eq!(choose(&table, ip("8.8.8.8"), 0), Some(tun));
        // the mesh range has no route outside the tunnel but the default
        assert_eq!(choose(&table, ip("100.64.0.9"), tun), Some(7));
        assert_eq!(default_interface(&table, tun), Some(7));
        assert_eq!(choose(&table[4..], ip("8.8.8.8"), tun), None);
        assert_eq!(default_interface(&table[2..], tun), None);
        // families never mix
        assert_eq!(choose(&table, ip("2001:db8::1"), tun), None);
    }

    #[test]
    fn ipv6_prefixes() {
        let table = vec![
            r("::", 0, 3, 10),
            r("2001:db8:5::", 48, 4, 10),
            r("::", 1, 40, 0),
            r("8000::", 1, 40, 0),
        ];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(choose(&table, ip("2001:db8:5:1::7"), 40), Some(4));
        assert_eq!(choose(&table, ip("2606:4700::1111"), 40), Some(3));
        assert_eq!(choose(&table, ip("2606:4700::1111"), 0), Some(40));
        assert_eq!(default_interface(&table, 40), Some(3));
    }
}

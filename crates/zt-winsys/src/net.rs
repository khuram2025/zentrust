//! The IP route table and pinning a socket to an interface.
//!
//! Windows has no firewall marks. While internet traffic goes through an
//! exit gateway, the client keeps its own packets (WireGuard, discovery, the
//! controller connection) on the physical network by sending them out of a
//! chosen interface with `IP_UNICAST_IF`, the way WireGuard for Windows
//! does. The route table tells it which interface that is.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::RawSocket;
use std::ptr;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
};

/// One route from the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Destination prefix.
    pub prefix: IpAddr,
    /// Prefix length in bits.
    pub prefix_len: u8,
    /// Interface index.
    pub if_index: u32,
    /// Route metric plus interface metric, as Windows compares them.
    pub metric: u32,
}

struct Table(*mut MIB_IPFORWARD_TABLE2);

impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful GetIpForwardTable2 and
        // is freed once, here.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

/// The interface metric of `row`'s interface, or `None` when the interface
/// is not connected (its routes are not used).
fn interface_metric(row: &MIB_IPFORWARD_ROW2, family: u16) -> Option<u32> {
    let mut ifrow = MIB_IPINTERFACE_ROW::default();
    // SAFETY: ifrow is a valid, writable row; the call only fills defaults.
    unsafe { InitializeIpInterfaceEntry(&mut ifrow) };
    ifrow.Family = family;
    ifrow.InterfaceLuid = row.InterfaceLuid;
    // SAFETY: ifrow carries the family and LUID the call needs and is
    // writable for its answer.
    let rc = unsafe { GetIpInterfaceEntry(&mut ifrow) };
    (rc == NO_ERROR && ifrow.Connected).then_some(ifrow.Metric)
}

fn prefix(row: &MIB_IPFORWARD_ROW2, v6: bool) -> IpAddr {
    let p = &row.DestinationPrefix.Prefix;
    if v6 {
        // SAFETY: the table was asked for AF_INET6, so every prefix is a
        // SOCKADDR_IN6.
        let a = unsafe { p.Ipv6 };
        // SAFETY: both union views are plain bytes of the same address.
        IpAddr::V6(Ipv6Addr::from(unsafe { a.sin6_addr.u.Byte }))
    } else {
        // SAFETY: the table was asked for AF_INET, so every prefix is a
        // SOCKADDR_IN.
        let a = unsafe { p.Ipv4 };
        // SAFETY: S_addr is the address as a u32 in network byte order;
        // every view of the union is plain bytes.
        let raw = unsafe { a.sin_addr.S_un.S_addr };
        IpAddr::V4(Ipv4Addr::from(u32::from_be(raw)))
    }
}

/// The IPv4 or IPv6 routes on connected interfaces.
pub fn routes(v6: bool) -> io::Result<Vec<Route>> {
    let family = if v6 { AF_INET6 } else { AF_INET };
    let mut raw: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    // SAFETY: raw is a valid out pointer; on success the call allocates the
    // table, which Table frees.
    let rc = unsafe { GetIpForwardTable2(family, &mut raw) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let table = Table(raw);
    // SAFETY: on success the pointer is a table header written by the call.
    let n = unsafe { (*table.0).NumEntries } as usize;
    // SAFETY: as above; this only takes the address of the first row.
    let first: *const MIB_IPFORWARD_ROW2 = unsafe { (&raw const (*table.0).Table).cast() };
    // SAFETY: the call allocated NumEntries rows contiguously from the first
    // one; the slice is used only while `table` keeps them alive.
    let rows = unsafe { std::slice::from_raw_parts(first, n) };
    Ok(rows
        .iter()
        .filter_map(|r| {
            let im = interface_metric(r, family)?;
            Some(Route {
                prefix: prefix(r, v6),
                prefix_len: r.DestinationPrefix.PrefixLength,
                if_index: r.InterfaceIndex,
                metric: r.Metric.saturating_add(im),
            })
        })
        .collect())
}

/// Sends the socket's unicast packets out of interface `if_index`
/// (`IP_UNICAST_IF`, or `IPV6_UNICAST_IF` for an IPv6 socket); 0 lets
/// routing choose again.
pub fn set_unicast_interface(sock: RawSocket, v6: bool, if_index: u32) -> io::Result<()> {
    // IPv4 wants the index in network byte order, IPv6 in host order.
    let (level, name, value) = if v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
    };
    // SAFETY: value outlives the call and the length is its size; an
    // invalid socket only makes the call fail.
    let rc = unsafe {
        setsockopt(
            sock as SOCKET,
            level,
            name,
            (&raw const value).cast(),
            size_of::<u32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The LUID of the interface named `alias` (such as `zt0`).
pub fn interface_luid(alias: &str) -> io::Result<u64> {
    let name: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: name is NUL-terminated and outlives the call; luid is
    // writable.
    let rc = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    // SAFETY: every bit pattern of the union is a valid u64.
    Ok(unsafe { luid.Value })
}

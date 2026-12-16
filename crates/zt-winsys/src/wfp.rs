//! Windows Filtering Platform filters: the kill switch and the LAN
//! lockdown on Windows.
//!
//! ZenTrust keeps its filters in one sublayer of its own. Each filter has a
//! fixed key (a base GUID plus an index), so a set can be replaced or
//! removed without enumerating the system's filters. Filters are added in
//! the ALE connect and receive-accept layers, which decide per connection
//! (and per first UDP packet) for every process on the machine.
//!
//! In WFP, within one filter, conditions on the same field match if any of
//! them does, and conditions on different fields must all match. Within a
//! sublayer the matching filter with the highest weight decides.

use std::ffi::{OsStr, c_void};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_EMPTY,
    FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
    FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmFilterGetByKey0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

/// The ALE layer a filter sits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    /// Outgoing connections (and first UDP packets), IPv4.
    ConnectV4,
    /// Outgoing, IPv6.
    ConnectV6,
    /// Incoming connections (and first UDP packets), IPv4.
    AcceptV4,
    /// Incoming, IPv6.
    AcceptV6,
}

impl Layer {
    fn key(self) -> GUID {
        match self {
            Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }
}

/// One filter condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// The remote address is in this IPv4 network.
    RemoteV4(Ipv4Addr, u8),
    /// The remote address is in this IPv6 network.
    RemoteV6(Ipv6Addr, u8),
    /// The local address is in this IPv4 network.
    LocalV4(Ipv4Addr, u8),
    /// The traffic uses the interface with this LUID.
    Interface(u64),
    /// The traffic belongs to this program.
    App(std::path::PathBuf),
    /// IP protocol number (6 TCP, 17 UDP, 58 ICMPv6).
    Protocol(u8),
    /// Remote port.
    RemotePort(u16),
    /// Local port.
    LocalPort(u16),
    /// The traffic stays on this machine.
    Loopback,
}

/// A filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    /// Its key.
    pub key: u128,
    /// The sublayer it belongs to.
    pub sublayer: u128,
    /// Name shown by `netsh wfp show filters`.
    pub name: String,
    /// Where it applies.
    pub layer: Layer,
    /// Permit (true) or block.
    pub permit: bool,
    /// Weight within the sublayer (0 to 15).
    pub weight: u8,
    /// Kept across reboots.
    pub persistent: bool,
    /// All must match (see the module notes for same-field conditions).
    pub conditions: Vec<Condition>,
}

/// A WFP error code.
fn wfp_error(call: &'static str, rc: u32) -> io::Error {
    io::Error::other(format!("{call} failed with 0x{rc:08x}"))
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// An open session with the filter engine. Objects added are not tied to
/// it: they stay until removed (or, unless persistent, until a reboot).
pub struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    /// Opens the local filter engine (administrators and SYSTEM only).
    pub fn open() -> io::Result<Self> {
        let mut h: HANDLE = ptr::null_mut();
        // SAFETY: null server, identity and session are allowed (local
        // engine, caller's identity, default non-dynamic session); h is an
        // out pointer.
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                ptr::null(),
                &mut h,
            )
        };
        if rc != 0 {
            return Err(wfp_error("FwpmEngineOpen0", rc));
        }
        Ok(Self(h))
    }

    /// Runs `f` in one transaction: all of it takes effect, or none.
    pub fn transaction<T>(&self, f: impl FnOnce(&Engine) -> io::Result<T>) -> io::Result<T> {
        // SAFETY: the engine handle is open; flags 0 is a read-write
        // transaction.
        let rc = unsafe { FwpmTransactionBegin0(self.0, 0) };
        if rc != 0 {
            return Err(wfp_error("FwpmTransactionBegin0", rc));
        }
        match f(self) {
            Ok(v) => {
                // SAFETY: a transaction is open on this handle.
                let rc = unsafe { FwpmTransactionCommit0(self.0) };
                if rc != 0 {
                    return Err(wfp_error("FwpmTransactionCommit0", rc));
                }
                Ok(v)
            }
            Err(e) => {
                // SAFETY: a transaction is open on this handle.
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }

    /// Adds the sublayer if it is not there yet (persistent).
    pub fn ensure_sublayer(&self, key: u128, name: &str, weight: u16) -> io::Result<()> {
        let mut name = wide(OsStr::new(name));
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: GUID::from_u128(key),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: ptr::null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: ptr::null_mut(),
            },
            weight,
        };
        // SAFETY: sublayer and the name it points to live until the call
        // returns; a null descriptor takes the default.
        let rc = unsafe { FwpmSubLayerAdd0(self.0, &sublayer, ptr::null_mut()) };
        if rc == 0 || rc == FWP_E_ALREADY_EXISTS as u32 {
            Ok(())
        } else {
            Err(wfp_error("FwpmSubLayerAdd0", rc))
        }
    }

    /// Removes the filters with keys `base` to `base + count - 1` that
    /// exist. Returns how many were removed.
    pub fn remove_filters(&self, base: u128, count: u32) -> io::Result<u32> {
        let mut removed = 0;
        for i in 0..count {
            let key = GUID::from_u128(base + u128::from(i));
            // SAFETY: key lives until the call returns.
            let rc = unsafe { FwpmFilterDeleteByKey0(self.0, &key) };
            match rc {
                0 => removed += 1,
                x if x == FWP_E_FILTER_NOT_FOUND as u32 => {}
                x => return Err(wfp_error("FwpmFilterDeleteByKey0", x)),
            }
        }
        Ok(removed)
    }

    /// Whether a filter with this key exists.
    pub fn filter_exists(&self, key: u128) -> io::Result<bool> {
        let key = GUID::from_u128(key);
        let mut f: *mut FWPM_FILTER0 = ptr::null_mut();
        // SAFETY: key lives until the call returns; f is an out pointer.
        let rc = unsafe { FwpmFilterGetByKey0(self.0, &key, &mut f) };
        if rc == 0 {
            let mut p: *mut c_void = f.cast();
            // SAFETY: f was allocated by the engine and is freed once.
            unsafe { FwpmFreeMemory0(&mut p) };
            Ok(true)
        } else if rc == FWP_E_FILTER_NOT_FOUND as u32 || rc == FWP_E_SUBLAYER_NOT_FOUND as u32 {
            Ok(false)
        } else {
            Err(wfp_error("FwpmFilterGetByKey0", rc))
        }
    }

    /// Adds a filter.
    pub fn add_filter(&self, f: &Filter) -> io::Result<()> {
        // Everything a condition points at lives in these until the call.
        let mut luids: Vec<Box<u64>> = Vec::new();
        let mut v4s: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6s: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
        let mut apps: Vec<AppId> = Vec::new();
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        for c in &f.conditions {
            let (field, match_type, value) = match c {
                Condition::RemoteV4(a, len) | Condition::LocalV4(a, len) => {
                    if *len > 32 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "IPv4 prefix over 32",
                        ));
                    }
                    let mask = u32::MAX.checked_shl(32 - u32::from(*len)).unwrap_or(0);
                    v4s.push(Box::new(FWP_V4_ADDR_AND_MASK {
                        addr: u32::from(*a),
                        mask,
                    }));
                    let p: *mut FWP_V4_ADDR_AND_MASK = &mut **v4s.last_mut().expect("pushed");
                    let field = if matches!(c, Condition::LocalV4(..)) {
                        FWPM_CONDITION_IP_LOCAL_ADDRESS
                    } else {
                        FWPM_CONDITION_IP_REMOTE_ADDRESS
                    };
                    (
                        field,
                        FWP_MATCH_EQUAL,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: p },
                        },
                    )
                }
                Condition::RemoteV6(a, len) => {
                    v6s.push(Box::new(FWP_V6_ADDR_AND_MASK {
                        addr: a.octets(),
                        prefixLength: (*len).min(128),
                    }));
                    let p: *mut FWP_V6_ADDR_AND_MASK = &mut **v6s.last_mut().expect("pushed");
                    (
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_MATCH_EQUAL,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: p },
                        },
                    )
                }
                Condition::Interface(luid) => {
                    luids.push(Box::new(*luid));
                    let p: *mut u64 = &mut **luids.last_mut().expect("pushed");
                    (
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_MATCH_EQUAL,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: p },
                        },
                    )
                }
                Condition::App(path) => {
                    apps.push(AppId::for_file(path)?);
                    let p = apps.last().expect("pushed").0;
                    (
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_MATCH_EQUAL,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_BLOB_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: p },
                        },
                    )
                }
                Condition::Protocol(p) => (
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: *p },
                    },
                ),
                Condition::RemotePort(p) => (
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *p },
                    },
                ),
                Condition::LocalPort(p) => (
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *p },
                    },
                ),
                Condition::Loopback => (
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                        },
                    },
                ),
            };
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: match_type,
                conditionValue: value,
            });
        }
        let mut name = wide(OsStr::new(&f.name));
        let filter = FWPM_FILTER0 {
            filterKey: GUID::from_u128(f.key),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: if f.persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                0
            },
            providerKey: ptr::null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: ptr::null_mut(),
            },
            layerKey: f.layer.key(),
            subLayerKey: GUID::from_u128(f.sublayer),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: f.weight.min(15),
                },
            },
            numFilterConditions: conds.len() as u32,
            filterCondition: if conds.is_empty() {
                ptr::null_mut()
            } else {
                conds.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: if f.permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            Anonymous: Default::default(),
            reserved: ptr::null_mut(),
            filterId: 0,
            effectiveWeight: FWP_VALUE0 {
                r#type: FWP_EMPTY,
                Anonymous: FWP_VALUE0_0 { uint8: 0 },
            },
        };
        let mut id = 0u64;
        // SAFETY: filter, its conditions and everything they point to
        // (name, luids, v4s, v6s, apps) live until the call returns; a null
        // descriptor takes the default.
        let rc = unsafe { FwpmFilterAdd0(self.0, &filter, ptr::null_mut(), &mut id) };
        drop((luids, v4s, v6s, apps));
        if rc != 0 {
            return Err(wfp_error("FwpmFilterAdd0", rc));
        }
        Ok(())
    }
}

/// A program's WFP application id, freed on drop.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn for_file(path: &Path) -> io::Result<Self> {
        let name = wide(path.as_os_str());
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: name is NUL-terminated and lives until the call returns;
        // blob is an out pointer.
        let rc = unsafe { FwpmGetAppIdFromFileName0(name.as_ptr(), &mut blob) };
        if rc != 0 {
            return Err(wfp_error("FwpmGetAppIdFromFileName0", rc));
        }
        Ok(Self(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        let mut p: *mut c_void = self.0.cast();
        // SAFETY: the blob was allocated by the engine and is freed once.
        unsafe { FwpmFreeMemory0(&mut p) };
    }
}

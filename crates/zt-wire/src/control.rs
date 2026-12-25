//! Control plane: what devices and the controller say to each other.
//!
//! Enrolment is one HTTPS request ([`EnrolRequest`]) over a TLS connection on
//! which the device presents a certificate for its Ed25519 identity key;
//! that is the device's proof of possession. After enrolment the device holds
//! a WebSocket open on the same mutually authenticated TLS ([`DeviceMsg`] up,
//! [`ControllerMsg`] down).
//!
//! The controller signs every [`NetworkMap`] with its map key, which the
//! device pins at enrolment. A map carries an expiry, so a device that loses
//! the controller keeps working until then and then fails closed. Relay
//! registrations carry a [`RelayToken`] signed with the same key, so the edge
//! relays only for enrolled devices without holding any policy itself.
//!
//! Every signature covers a fixed context string followed by the payload, so
//! a signature for one purpose can never be replayed as another.

use crate::Key32;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};
use uuid::Uuid;
use zt_policy::Ipv4Net;

/// Context for network map signatures.
pub const MAP_CONTEXT: &[u8] = b"zentrust network map v1\0";
/// Context for relay token signatures.
pub const RELAY_TOKEN_CONTEXT: &[u8] = b"zentrust relay token v1\0";
/// Protocol version string sent in [`DeviceMsg::Hello`].
pub const PROTOCOL_VERSION: &str = "zentrust/1";

/// Errors verifying signed control data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Not valid base64 or JSON, or the wrong length.
    Malformed,
    /// The signature does not verify under the pinned key.
    BadSignature,
    /// The map is for another device.
    WrongDevice,
    /// The map or token has expired.
    Expired,
    /// The map is older than one already applied.
    Stale,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            VerifyError::Malformed => "malformed",
            VerifyError::BadSignature => "bad signature",
            VerifyError::WrongDevice => "map is for another device",
            VerifyError::Expired => "expired",
            VerifyError::Stale => "older than the map in use",
        })
    }
}

impl std::error::Error for VerifyError {}

pub(crate) fn sign_ctx(key: &SigningKey, ctx: &[u8], payload: &[u8]) -> [u8; 64] {
    let mut m = Vec::with_capacity(ctx.len() + payload.len());
    m.extend_from_slice(ctx);
    m.extend_from_slice(payload);
    key.sign(&m).to_bytes()
}

pub(crate) fn verify_ctx(pk: &Key32, ctx: &[u8], payload: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(&pk.0) else {
        return false;
    };
    let mut m = Vec::with_capacity(ctx.len() + payload.len());
    m.extend_from_slice(ctx);
    m.extend_from_slice(payload);
    vk.verify_strict(&m, &Signature::from_bytes(sig)).is_ok()
}

/// The public half of an Ed25519 signing key, as a [`Key32`].
pub fn public_key(key: &SigningKey) -> Key32 {
    Key32(key.verifying_key().to_bytes())
}

/// A destination, the ports allowed to it and when that ends.
pub use zt_policy::Grant as Access;

/// Address of the resolver each node answers on inside its own tunnel
/// interface. It is inside the overlay range and never given to a device.
pub const DNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// What a posture check looks at on the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckKind {
    /// ZenTrust client at least this version.
    ClientVersion {
        /// Minimum version, such as `0.3.0`.
        min: String,
    },
    /// Operating system at least this version.
    OsVersion {
        /// Minimum Windows build number, such as 19045.
        #[serde(default)]
        min_windows_build: Option<u32>,
        /// Minimum Linux kernel, such as `6.8`.
        #[serde(default)]
        min_linux_kernel: Option<String>,
        /// Minimum macOS version, such as `14.5`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_macos: Option<String>,
    },
    /// The host firewall is on.
    Firewall,
    /// Microsoft Defender antivirus and real-time protection are active.
    Defender,
    /// The system disk is encrypted (BitLocker, LUKS, FileVault).
    DiskEncryption,
    /// At least one of these processes runs (an EDR agent, for example).
    Process {
        /// Process names, without path.
        names: Vec<String>,
    },
    /// A file exists, optionally with this SHA-256.
    File {
        /// Absolute path.
        path: String,
        /// Hex SHA-256 the file must have.
        #[serde(default)]
        sha256: Option<String>,
    },
    /// The screen locks by itself when idle, within this many minutes if
    /// given. Clients from 0.0.4.
    ScreenLock {
        /// Longest idle time before the lock, in minutes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_idle_minutes: Option<u32>,
    },
    /// The device booted with UEFI Secure Boot on. Windows and Linux;
    /// clients from 0.0.4.
    SecureBoot,
    /// A TPM 2.0 is present. Windows and Linux; clients from 0.0.4.
    Tpm,
    /// The device is joined to a directory: Active Directory or Entra ID on
    /// Windows, a realm (SSSD or winbind) on Linux, Active Directory on
    /// macOS. Clients from 0.0.4.
    Domain {
        /// Domain the device must be joined to, compared without case. Any
        /// domain when absent. (Not `name`: that is the check's own name.)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
    },
    /// A value under `HKEY_LOCAL_MACHINE` exists, optionally with this
    /// data. Windows only; clients from 0.0.4.
    Registry {
        /// Key, such as `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`.
        key: String,
        /// Value name.
        value: String,
        /// Data the value must have. Numbers compare by value, so `1` and
        /// `0x1` are the same; text compares without case.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        equals: Option<String>,
    },
    /// A certificate issued by the organisation's certificate authority is
    /// installed for the device, valid now, with its private key. Windows
    /// looks in the machine's personal store (`LocalMachine\My`); Linux and
    /// macOS read the file at `path`. Clients from 0.0.13.
    DeviceCertificate {
        /// The issuing CA certificates, PEM. The device certificate must
        /// chain to one of them; an intermediate CA is enough.
        ca_pem: String,
        /// Linux and macOS: the device certificate, PEM (any intermediate
        /// certificates may follow it in the same file).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Linux and macOS: the certificate's private key, PEM (PKCS #8, or
        /// PKCS #1 for RSA). When given, the key must match the
        /// certificate; otherwise only the certificate is checked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_path: Option<String>,
    },
    /// The device is enrolled in mobile device management. Windows (the
    /// enrolments under `HKLM\SOFTWARE\Microsoft\Enrollments`) and macOS
    /// (`profiles status`). Clients from 0.0.13.
    Mdm {
        /// Text the enrolment's provider must contain, compared without
        /// case, such as `MS DM Server` (Intune). Windows only. Any
        /// provider when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
    },
    /// Machine-wide Windows software, matched by display name.
    Software {
        /// Distinct from the outer PostureCheck name in flattened maps.
        /// The admin API stores standalone specs with the field name "name".
        #[serde(rename = "product", alias = "name")]
        name: String,
        /// Optional dotted minimum version.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<String>,
    },
    /// A kind this build does not know, from a newer controller. It cannot
    /// pass. Administrators cannot create it.
    #[serde(other)]
    Unsupported,
}

impl CheckKind {
    /// The first client version that can run this kind. Older clients
    /// cannot read a map that lists it, so the controller leaves it out of
    /// their maps and counts it as failed.
    pub fn min_client_version(&self) -> &'static str {
        match self {
            CheckKind::Defender => "0.0.28",
            CheckKind::Software { .. } => "0.0.23",
            CheckKind::ClientVersion { .. }
            | CheckKind::OsVersion { .. }
            | CheckKind::Firewall
            | CheckKind::DiskEncryption
            | CheckKind::Process { .. }
            | CheckKind::File { .. } => "0.0.1",
            CheckKind::ScreenLock { .. }
            | CheckKind::SecureBoot
            | CheckKind::Tpm
            | CheckKind::Domain { .. }
            | CheckKind::Registry { .. }
            | CheckKind::Unsupported => "0.0.4",
            CheckKind::DeviceCertificate { .. } | CheckKind::Mdm { .. } => "0.0.13",
        }
    }

    /// The kind's name, as in the `kind` field.
    pub fn name(&self) -> &'static str {
        match self {
            CheckKind::Software { .. } => "software",
            CheckKind::ClientVersion { .. } => "client_version",
            CheckKind::OsVersion { .. } => "os_version",
            CheckKind::Firewall => "firewall",
            CheckKind::Defender => "defender",
            CheckKind::DiskEncryption => "disk_encryption",
            CheckKind::Process { .. } => "process",
            CheckKind::File { .. } => "file",
            CheckKind::ScreenLock { .. } => "screen_lock",
            CheckKind::SecureBoot => "secure_boot",
            CheckKind::Tpm => "tpm",
            CheckKind::Domain { .. } => "domain",
            CheckKind::Registry { .. } => "registry",
            CheckKind::DeviceCertificate { .. } => "device_certificate",
            CheckKind::Mdm { .. } => "mdm",
            CheckKind::Unsupported => "unsupported",
        }
    }
}

/// A posture check the device must run and report on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureCheck {
    /// Name that rules refer to.
    pub name: String,
    /// What to check.
    #[serde(flatten)]
    pub kind: CheckKind,
}

/// The outcome of one posture check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureResult {
    /// Check name.
    pub name: String,
    /// Passed.
    pub ok: bool,
    /// What was found, for the administrator.
    pub detail: String,
}

/// One name the node's resolver answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// Fully qualified name, lower case, without the trailing dot.
    pub name: String,
    /// Address.
    pub ip: Ipv4Addr,
}

/// Private DNS for the mesh.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Domain the node answers for, such as `zt.internal`.
    pub domain: String,
    /// Names of this device and of its peers. Other names in the domain do
    /// not exist for this device.
    pub records: Vec<DnsRecord>,
}

/// One peer in a network map.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapPeer {
    /// Peer device id.
    pub id: Uuid,
    /// Peer name.
    pub name: String,
    /// WireGuard public key.
    pub wg_key: Key32,
    /// Discovery public key.
    pub disco_key: Key32,
    /// Peer overlay address.
    pub overlay_ip: Ipv4Addr,
    /// Approved network addresses for this appliance gateway. These never grant access.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub network_sources: std::collections::BTreeMap<String, Ipv4Addr>,
    /// Source addresses the peer may use inside the tunnel.
    pub allowed_ips: Vec<Ipv4Net>,
    /// What this device may open towards the peer.
    pub outbound: Vec<Access>,
    /// What the peer may open towards this device.
    pub inbound: Vec<Access>,
    /// Network lock signature on the peer's keys, if one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_sig: Option<crate::lock::DeviceSignature>,
    /// The path policy for this pair, resolved by the controller across the
    /// networks both devices are in. Left out when automatic, so maps
    /// without a policy keep their old shape.
    #[serde(default, skip_serializing_if = "PathPolicy::is_automatic")]
    pub path_policy: PathPolicy,
}

/// Everything a device needs to take part in the mesh.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMap {
    /// Increases with every map issued to this device.
    pub serial: u64,
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds. After this the device drops every peer.
    pub expires_at: u64,
    /// The device this map is for.
    pub device_id: Uuid,
    /// The device's overlay address.
    pub overlay_ip: Ipv4Addr,
    /// Overlay prefix, for the interface route.
    pub overlay_net: Ipv4Net,
    /// Peers the device may talk to. Every other device is unreachable.
    pub peers: Vec<MapPeer>,
    /// STUN and relay servers.
    pub edges: Vec<SocketAddr>,
    /// Lets the device register with the relay.
    pub relay_token: RelayToken,
    /// Approved membership names by ID, scoped to this recipient.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub networks: std::collections::BTreeMap<String, String>,
    /// Domain suffixes and IPv4 resolvers for approved networks only.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub split_dns: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Ipv4Addr>>,
    /// Approved virtual adapters keyed by network ID. Address and subnet.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub adapters: std::collections::BTreeMap<String, (Ipv4Addr, Ipv4Net)>,
    /// Effective gateway prefixes and their network constraint for this recipient.
    /// An empty constraint is an inherited route. Missing means no authorization
    /// to install the prefix on a membership interface.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub route_scopes: std::collections::BTreeMap<Ipv4Net, String>,
    /// Posture checks to run and report.
    #[serde(default)]
    pub posture: Vec<PostureCheck>,
    /// How often to run them, in seconds.
    #[serde(default)]
    pub posture_interval_secs: u64,
    /// Private DNS.
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    /// A newer client release the administrator offers, signed by a
    /// release key. The device checks that signature against the keys built
    /// into it, never against the map key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<crate::update::SignedManifest>,
    /// The network lock chain from its genesis (empty: never enabled).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lock: Vec<crate::lock::LockUpdate>,
    /// Lockdown the administrator requires on this device. Absent when
    /// nothing is required, so maps of other devices do not change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<Lockdown>,
    /// The device's health in each of its networks that requires a health
    /// profile. Absent when none does. Informational: what the device may
    /// reach is already in `peers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health: Vec<NetworkHealth>,
    /// Present when the controller accepts connection reports
    /// ([`DeviceMsg::Flows`]). Older controllers leave it out, so a client
    /// never sends them a message they do not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flows: Option<FlowReporting>,
    /// Targets this gateway checks behind the routes it offers, and reports
    /// with [`DeviceMsg::RouteChecks`]. Absent when it has none to check, so
    /// maps of other devices do not change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_checks: Option<RouteChecks>,
    /// When the device's access ends unless its user or an administrator
    /// renews it (Unix seconds). In a map for a device whose access ended,
    /// this time has passed and there are no peers. Absent: no end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
    /// Where this device may reach the controller's device API without a
    /// gateway. Valid as long as the map. An address here is only a place to
    /// look: the device uses it after the pinned TLS handshake succeeds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller_endpoints: Vec<ControllerEndpoint>,
}

/// Most controller addresses a device tries.
pub const MAX_CONTROLLER_ENDPOINTS: usize = 4;

/// How a device reaches the controller at a [`ControllerEndpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointKind {
    /// A private address on the same network or behind a private route.
    Lan,
    /// A public address an administrator approved.
    Wan,
    /// From a newer controller; not used.
    #[serde(other)]
    Unknown,
}

/// An address of the controller's device API, literal so that no name
/// service can redirect it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ControllerEndpoint {
    /// How it is reached. Lower kinds are preferred.
    pub kind: EndpointKind,
    /// IPv4 address and port.
    pub addr: SocketAddr,
}

impl ControllerEndpoint {
    /// Whether the address is one the kind allows. Both ends check: the
    /// controller before it publishes, the device before it connects.
    pub fn is_safe(&self) -> bool {
        let SocketAddr::V4(a) = self.addr else {
            return false;
        };
        a.port() != 0
            && match self.kind {
                EndpointKind::Lan => a.ip().is_private(),
                EndpointKind::Wan => is_public(*a.ip()),
                EndpointKind::Unknown => false,
            }
    }
}

/// How a device reaches the controller. This is about the control channel
/// only; how it reaches each peer is in [`LinkSample`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPath {
    /// Directly, at a private address.
    Lan,
    /// Directly, at an approved public address.
    Wan,
    /// Through a gateway that carries the encrypted connection.
    Gateway,
    /// At the address the device was enrolled with.
    Enrolled,
    /// From a newer client.
    #[serde(other)]
    Unknown,
}

/// Why a device does not use a direct path to the controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    /// The controller published no direct address.
    NoAddress,
    /// Nothing listens there.
    Refused,
    /// No route there.
    Unreachable,
    /// No answer in time.
    TimedOut,
    /// Something answered that does not hold the controller's key.
    WrongIdentity,
    /// The way there leads through the mesh itself.
    InsideTunnel,
    /// It answered but did not complete the connection.
    Failed,
    /// It kept breaking, so it has to prove itself first.
    Unstable,
    /// From a newer client.
    #[serde(other)]
    Unknown,
}

/// What a device says about its control channel. Informational: the
/// controller sees for itself from which address a device connects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReport {
    /// The path in use.
    pub path: ControlPath,
    /// Host name of the gateway, when it goes through one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// Round trip to the controller on this path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    /// Since when (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// Why it is not a direct one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<FallbackReason>,
}

/// Whether `ip` is reachable over the internet: not private, shared
/// (100.64.0.0/10, which the overlay uses), loopback, link-local,
/// documentation, benchmarking, relay anycast, multicast or reserved.
pub fn is_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19)))
}

/// User verification delivered only to the enrolled device inside its signed map.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub state: String,
    pub portal: String,
    pub code: String,
    pub code_until: i64,
    pub until: Option<i64>,
    pub method: String,
}

/// What a gateway checks to tell whether it still reaches the networks it
/// offers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteChecks {
    /// Seconds between checks.
    pub interval_secs: u64,
    /// One target per route.
    pub checks: Vec<RouteCheck>,
}

/// One target behind a route. A gateway only checks targets inside a route
/// it offers itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCheck {
    /// The route, as the gateway offers it.
    pub prefix: Ipv4Net,
    /// The address that has to answer.
    pub target: Ipv4Addr,
    /// A TCP port to connect to; without one the target is pinged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// What one route check found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCheckResult {
    /// The check this answers.
    #[serde(flatten)]
    pub check: RouteCheck,
    /// The target answered. A refused connection is an answer: the network
    /// behind the gateway is there.
    pub ok: bool,
    /// How long the answer took.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    /// Why it failed, in a few words.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// How the client reports the connections its filter sees.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowReporting {
    /// Seconds between reports.
    pub interval_secs: u64,
    /// Most records in one report; the rest are counted as lost.
    pub max_records: u32,
}

/// Connections with the same ends, protocol, port and verdict that the
/// client's filter saw during one report interval. Only the first packet of
/// a connection counts (later packets ride on the open flow); a refused
/// packet counts each time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRecord {
    /// This device opened the connection (otherwise the peer did).
    pub outbound: bool,
    /// The peer device, when the filter knows it (a refused packet towards
    /// an address that is no peer has none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<Uuid>,
    /// Source address of the first packet.
    pub src: Ipv4Addr,
    /// Destination address of the first packet.
    pub dst: Ipv4Addr,
    /// IP protocol number.
    pub proto: u8,
    /// Destination port (TCP and UDP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The filter let it through.
    pub allowed: bool,
    /// How many times.
    pub count: u32,
    /// First and last time in the interval (Unix seconds).
    pub first: u64,
    /// Last time.
    pub last: u64,
}

/// The device's health in one network, as the controller judges it.
/// Values are strings so that older clients can show values they do not
/// know yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkHealth {
    /// Network ID.
    pub network_id: String,
    /// `healthy`, `at_risk`, `unknown` or `unhealthy`.
    pub status: String,
    /// What applies now: `warn`, `remediation`, `block_network` or
    /// `quarantine`.
    pub consequence: String,
    /// Checks that fail or have no fresh result, including failures still
    /// within their grace period.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<HealthCheck>,
}

/// A check behind a network health status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheck {
    /// Check name.
    pub name: String,
    /// `critical` or `warning`.
    pub severity: String,
    /// `fail` or `unknown`.
    pub outcome: String,
    /// When the controller first saw the check fail (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<u64>,
    /// Set while the failure is within its grace period: when it starts to
    /// count against the device (Unix seconds). Warn the user before then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_until: Option<u64>,
}

/// Lockdown the appliance requires of a device. The client applies the
/// stricter of this and its own local settings: an administrator can
/// require lockdown, never relax what the device's owner turned on. When a
/// later map no longer carries it, the client falls back to its local
/// settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lockdown {
    /// Block the local network (other than the mesh and what the device
    /// needs to reach the controller) while connected.
    #[serde(default)]
    pub lan: bool,
    /// Block all traffic outside the mesh while the tunnel is down or the
    /// map has expired.
    #[serde(default)]
    pub kill_switch: bool,
}

/// A network map and the controller's signature over it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMap {
    /// Base64 of the map's JSON encoding.
    pub body: String,
    /// Base64 Ed25519 signature over [`MAP_CONTEXT`] followed by the JSON.
    pub sig: String,
}

impl SignedMap {
    /// Signs a map.
    pub fn sign(map: &NetworkMap, key: &SigningKey) -> Self {
        let json = serde_json::to_vec(map).expect("map serialises");
        let sig = sign_ctx(key, MAP_CONTEXT, &json);
        Self {
            body: STANDARD.encode(&json),
            sig: STANDARD.encode(sig),
        }
    }

    /// Checks the signature and that the map is for `device`, newer than
    /// `last_serial` and not expired at `now` (Unix seconds). Only then is
    /// the JSON parsed.
    pub fn verify(
        &self,
        map_key: &Key32,
        device: Uuid,
        last_serial: Option<u64>,
        now: u64,
    ) -> Result<NetworkMap, VerifyError> {
        let json = STANDARD
            .decode(&self.body)
            .map_err(|_| VerifyError::Malformed)?;
        let sig: [u8; 64] = STANDARD
            .decode(&self.sig)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(VerifyError::Malformed)?;
        if !verify_ctx(map_key, MAP_CONTEXT, &json, &sig) {
            return Err(VerifyError::BadSignature);
        }
        let map: NetworkMap = serde_json::from_slice(&json).map_err(|_| VerifyError::Malformed)?;
        if map.device_id != device {
            return Err(VerifyError::WrongDevice);
        }
        if last_serial.is_some_and(|s| map.serial <= s) {
            return Err(VerifyError::Stale);
        }
        if map.expires_at <= now {
            return Err(VerifyError::Expired);
        }
        Ok(map)
    }
}

/// Permission for one WireGuard key to register with the relay until a time.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RelayToken {
    /// Unix seconds.
    pub expires_at: u64,
    /// Signature over [`RELAY_TOKEN_CONTEXT`], the key and the expiry.
    pub sig: [u8; 64],
}

impl std::fmt::Debug for RelayToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RelayToken(expires {})", self.expires_at)
    }
}

/// Encoded length of a [`RelayToken`].
pub const RELAY_TOKEN_LEN: usize = 8 + 64;

impl RelayToken {
    fn payload(wg_key: &Key32, expires_at: u64) -> [u8; 40] {
        let mut p = [0u8; 40];
        p[..32].copy_from_slice(&wg_key.0);
        p[32..].copy_from_slice(&expires_at.to_be_bytes());
        p
    }

    /// Issues a token for `wg_key`.
    pub fn issue(key: &SigningKey, wg_key: &Key32, expires_at: u64) -> Self {
        Self {
            expires_at,
            sig: sign_ctx(key, RELAY_TOKEN_CONTEXT, &Self::payload(wg_key, expires_at)),
        }
    }

    /// Checks the token for `wg_key` at `now` (Unix seconds).
    pub fn verify(&self, map_key: &Key32, wg_key: &Key32, now: u64) -> Result<(), VerifyError> {
        if !verify_ctx(
            map_key,
            RELAY_TOKEN_CONTEXT,
            &Self::payload(wg_key, self.expires_at),
            &self.sig,
        ) {
            return Err(VerifyError::BadSignature);
        }
        if self.expires_at <= now {
            return Err(VerifyError::Expired);
        }
        Ok(())
    }

    /// Wire form: expiry (big-endian u64) then signature.
    pub fn to_bytes(&self) -> [u8; RELAY_TOKEN_LEN] {
        let mut b = [0u8; RELAY_TOKEN_LEN];
        b[..8].copy_from_slice(&self.expires_at.to_be_bytes());
        b[8..].copy_from_slice(&self.sig);
        b
    }

    /// Parses the wire form.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != RELAY_TOKEN_LEN {
            return None;
        }
        Some(Self {
            expires_at: u64::from_be_bytes(b[..8].try_into().ok()?),
            sig: b[8..].try_into().ok()?,
        })
    }
}

impl Serialize for RelayToken {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(self.to_bytes()))
    }
}

impl<'de> Deserialize<'de> for RelayToken {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD
            .decode(s)
            .ok()
            .and_then(|b| Self::from_bytes(&b))
            .ok_or_else(|| serde::de::Error::custom("bad relay token"))
    }
}

/// How a device proves it may join.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum EnrolMethod {
    /// First contact via a trusted discovery directory. The ID confers no trust.
    Network {
        /// Public identifier.
        network_id: String,
        /// Optional one-time invitation, transported inside the TLS request only.
        #[serde(default)]
        invitation: Option<String>,
    },
    /// A setup key an administrator created, for servers.
    SetupKey {
        /// The key as shown once at creation.
        key: String,
    },
    /// A user signs in.
    Password {
        /// Username.
        username: String,
        /// Password.
        password: String,
        /// Current TOTP code, if the user has TOTP.
        totp: Option<String>,
    },
    /// The device shows a code; a user signed in to the console (with SSO,
    /// a passkey or a password and code) enters it to claim the device.
    Browser,
}

/// Controller to device: browser enrolment waits for a user to enter this
/// code in the console. The device polls `/v1/enrol/poll` on the same TLS
/// identity until then.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolPending {
    /// Code to show the user, such as `K7QM-2XPA`.
    pub code: String,
    /// Unix seconds.
    pub expires_at: u64,
}

/// Device to controller: please enrol me. The device's identity key is the
/// key of the TLS client certificate the request arrives on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolRequest {
    /// Device name.
    pub name: String,
    /// Operating system and version.
    pub os: String,
    /// WireGuard public key.
    pub wg_key: Key32,
    /// Discovery public key.
    pub disco_key: Key32,
    /// Credentials.
    #[serde(flatten)]
    pub auth: EnrolMethod,
}

/// Enrolment state of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    /// Waiting for an administrator to approve.
    Pending,
    /// May join the mesh.
    Approved,
    /// Removed. Cannot come back without enrolling again.
    Revoked,
}

/// Controller to device: enrolment result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolResponse {
    /// Assigned id.
    pub device_id: Uuid,
    /// Assigned overlay address.
    pub overlay_ip: Ipv4Addr,
    /// Overlay prefix.
    pub overlay_net: Ipv4Net,
    /// Whether the device may join now.
    pub state: DeviceState,
    /// Public key that signs network maps. The device pins it.
    pub map_key: Key32,
}

/// Live path observations. No LAN endpoints or packet contents are reported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSample {
    /// Remote enrolled peer.
    pub peer: Uuid,
    /// Whether authenticated discovery currently selects a direct path.
    pub direct: bool,
    /// Discovery round trip for the chosen direct candidate.
    pub rtt_us: Option<u64>,
    /// Age of the last successful tunnel handshake.
    pub handshake_secs: Option<u64>,
    /// Tunnel transmit byte counter.
    pub tx: u64,
    /// Tunnel receive byte counter.
    pub rx: u64,
    /// Why the peer is on the relay. Absent while direct, and from older
    /// clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_reason: Option<RelayReason>,
    /// The path policy the client enforces for this peer. Absent from older
    /// clients, which do not enforce one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PathPolicy>,
}

/// What the administrator allows for the path between two devices. A pair
/// that shares several networks gets the most restrictive policy of those
/// networks ([`PathPolicy::strictest`]); a pair that shares none gets
/// [`PathPolicy::Automatic`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PathPolicy {
    /// Probe more persistently before settling on the relay: learned
    /// peer-reflexive addresses are kept longer and other candidates are
    /// probed more often while a direct path is in use.
    DirectPreferred,
    /// Start on the relay and move to a direct path once an authenticated
    /// pong proves it works. The default.
    #[default]
    Automatic,
    /// Never send to this peer on a direct path and never probe one.
    /// A policy this client does not know is read as this one, so a newer
    /// controller's stricter setting is never relaxed by an older client.
    #[serde(other)]
    RelayOnly,
}

impl PathPolicy {
    /// The most restrictive of `policies`: relay only, then automatic, then
    /// direct preferred. [`PathPolicy::Automatic`] when there are none.
    pub fn strictest(policies: impl IntoIterator<Item = PathPolicy>) -> PathPolicy {
        policies.into_iter().max().unwrap_or_default()
    }

    /// True for the default, which maps leave out.
    pub fn is_automatic(&self) -> bool {
        *self == PathPolicy::Automatic
    }

    /// The wire name, such as `relay_only`.
    pub fn as_str(&self) -> &'static str {
        match self {
            PathPolicy::DirectPreferred => "direct_preferred",
            PathPolicy::Automatic => "automatic",
            PathPolicy::RelayOnly => "relay_only",
        }
    }

    /// Parses exactly a wire name. Unlike deserialisation, an unknown name
    /// is an error, for administrator input.
    pub fn parse(s: &str) -> Option<PathPolicy> {
        [
            PathPolicy::DirectPreferred,
            PathPolicy::Automatic,
            PathPolicy::RelayOnly,
        ]
        .into_iter()
        .find(|p| p.as_str() == s)
    }
}

/// Why traffic to a peer goes through the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayReason {
    /// The administrator's path policy for this pair is relay only.
    PolicyRelayOnly,
    /// The client itself was started relay only.
    LocalRelayOnly,
    /// UDP to the relay is blocked, so relayed traffic goes over TLS and
    /// no direct UDP path can work either.
    UdpBlocked,
    /// The peer advertises no address this client can try.
    NoCandidates,
    /// Probing started recently; no authenticated answer yet.
    Probing,
    /// A direct path worked recently but stopped answering.
    DirectLost,
    /// Probes have gone unanswered for a while.
    NoResponse,
    /// Probes go unanswered and this side's NAT maps each destination to a
    /// different public port (seen with two or more relays).
    SymmetricNatSuspected,
    /// Controller view: the peer is not connected to the controller.
    PeerOffline,
    /// Controller view: probes go unanswered and both sides report a NAT
    /// that maps each destination to a different public port.
    SymmetricNatBoth,
    /// A reason this build does not know.
    #[serde(other)]
    Unknown,
}

/// How the device's NAT maps its UDP socket, as far as its STUN answers
/// show. Only answers from relays at different addresses can tell mapping
/// behaviours apart; with fewer the type is [`NatType::Unknown`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    /// STUN saw the socket's own address: no translation.
    NoNat,
    /// The same public address and port towards every relay.
    EndpointIndependent,
    /// A different public address or port towards different relays.
    EndpointDependent,
    /// Not enough evidence (or a type this build does not know).
    #[default]
    #[serde(other)]
    Unknown,
}

/// What came of asking the local router for a port mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortMapState {
    /// Port mapping is turned off on this client (or it is relay only).
    #[default]
    None,
    /// Asked, no answer yet.
    Pending,
    /// The router refused, or there is no router that speaks a protocol.
    Failed,
    /// Mapped with PCP.
    Pcp,
    /// Mapped with NAT-PMP.
    NatPmp,
    /// Mapped with UPnP IGD.
    Upnp,
    /// A state this build does not know.
    #[serde(other)]
    Unknown,
}

/// Address family of the public endpoint STUN reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

/// The device's own network situation. No addresses are reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetReport {
    /// NAT mapping behaviour.
    #[serde(default)]
    pub nat: NatType,
    /// How many relays at distinct addresses answered STUN recently; the
    /// evidence behind `nat`.
    #[serde(default)]
    pub nat_evidence: u8,
    /// Router port mapping.
    #[serde(default)]
    pub port_mapping: PortMapState,
    /// Family of the public endpoint, when STUN answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_family: Option<IpFamily>,
    /// Round trip to the relay in use, over UDP. The times of both devices
    /// together are about the round trip between them through the relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_rtt_us: Option<u64>,
}

/// Which kind of address of a peer a connection test tried. The address
/// itself is never reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressKind {
    /// A private address: works on the same local network.
    Local,
    /// A public address the peer knows of itself.
    Public,
    /// Seen only when a probe of the peer arrived from it.
    Learned,
    /// A kind this build does not know.
    #[serde(other)]
    Unknown,
}

/// Probes sent, answered, and the best round trip.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeTally {
    /// Probes sent.
    pub sent: u32,
    /// Authenticated answers.
    pub answered: u32,
    /// Best round trip of the answered ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
}

impl ProbeTally {
    /// Counts an answer that took `rtt`.
    pub fn answer(&mut self, rtt: std::time::Duration) {
        let us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
        self.answered += 1;
        self.rtt_us = Some(self.rtt_us.map_or(us, |b| b.min(us)));
    }
}

/// One address of the peer in a connection test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressTest {
    /// Kind of address.
    pub kind: AddressKind,
    /// What became of the probes.
    pub probes: ProbeTally,
}

/// What one device found when it tested its connection to a peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathTest {
    /// Whether traffic goes directly after the test.
    pub direct: bool,
    /// Why not, if it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_reason: Option<RelayReason>,
    /// Probes through the relay, answered by the peer itself. A peer whose
    /// client is too old does not answer them.
    pub relay: ProbeTally,
    /// Each address of the peer that was tried; empty when none may be.
    pub addresses: Vec<AddressTest>,
    /// Pings of the peer's system through the tunnel, as a program on this
    /// device would send them. The other probes are answered by the peer's
    /// client, so these tell a connection that does not work from a system
    /// that does not answer. None sent: no rule allows ping. Absent from
    /// older clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping: Option<ProbeTally>,
}

/// What a client reports about its paths: per-peer samples and its own
/// network situation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkReport {
    /// One sample per peer.
    pub samples: Vec<LinkSample>,
    /// Absent until the client has looked.
    pub net: Option<NetReport>,
}

/// Device to controller on the WebSocket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceMsg {
    /// Result of a controller-requested check of the built-in Connect feed.
    PortalResult { request: Uuid, status: PortalStatus },
    /// Latest observed peer paths, only on controllers that request them.
    Links {
        samples: Vec<LinkSample>,
        /// The client's own network situation. Absent from older clients.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        net: Option<NetReport>,
        /// How the client reaches the controller. Absent from older clients.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        control: Option<ControlReport>,
    },
    /// Attributed response to an immediate health request.
    Rechecked {
        request: Uuid,
        results: Vec<PostureResult>,
    },
    /// First message.
    Hello {
        /// [`PROTOCOL_VERSION`].
        version: String,
        /// Client software version.
        client_version: String,
        /// Serial of the map the device already holds, if any.
        have_serial: Option<u64>,
        /// Current candidate addresses.
        candidates: Vec<SocketAddr>,
        /// Networks this device offers to route for others. An
        /// administrator must approve each one.
        #[serde(default)]
        routes: Vec<Ipv4Net>,
        /// Platform the client was built for, such as `linux-x86_64`
        /// ([`crate::update::this_platform`]), so the controller offers
        /// the right update.
        #[serde(default)]
        platform: String,
        /// Only the managed Windows Connect service can act on these requests.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        connect_updates: bool,
        /// The client runs connection tests ([`ControllerMsg::TestPath`])
        /// and answers those of its peers.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        path_tests: bool,
    },
    /// Result of a requested connection test; nothing when the peer is not
    /// in the device's map.
    PathTested {
        /// The request it answers.
        request: Uuid,
        /// What the test found.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<PathTest>,
    },
    /// Results of the posture checks in the current map.
    Posture {
        /// One result per check.
        results: Vec<PostureResult>,
    },
    /// Candidate addresses changed.
    Candidates {
        /// The full new list.
        candidates: Vec<SocketAddr>,
    },
    /// Connections seen since the last report. Sent only to controllers
    /// whose map asks for them ([`NetworkMap::flows`]).
    Flows {
        /// Aggregated connections.
        records: Vec<FlowRecord>,
        /// Records dropped because the report was full.
        #[serde(default)]
        lost: u64,
    },
    /// Whether the targets behind this gateway's routes answer. Sent only
    /// to controllers whose map asks for it ([`NetworkMap::route_checks`]).
    RouteChecks {
        /// One result per check in the map.
        results: Vec<RouteCheckResult>,
    },
}

/// Where one peer can currently be reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpoints {
    /// Peer device id.
    pub id: Uuid,
    /// Candidate addresses (may be empty).
    pub candidates: Vec<SocketAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalStatus {
    Checking,
    Current,
    Available,
    Installing,
    Failed,
    Restricted,
    RestartPending,
}

/// Controller to device on the WebSocket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControllerMsg {
    /// A hint only. No URLs, package names or installer arguments are accepted.
    PortalUpdate { request: Uuid },
    /// This controller accepts path observations.
    Observe,
    /// Rerun the signed map's existing health checks now.
    Recheck { request: Uuid },
    /// Test the connection to one peer of the map now. Sent only to clients
    /// that said they can.
    TestPath { request: Uuid, peer: Uuid },
    /// A new network map.
    Map {
        /// The signed map.
        map: SignedMap,
    },
    /// Candidate addresses of some peers changed. Peers not listed keep
    /// their previous candidates.
    Endpoints {
        /// Updated peers.
        peers: Vec<PeerEndpoints>,
    },
    /// The device is enrolled but not approved yet.
    Pending,
    /// The device was revoked. It should stop and forget its enrolment.
    Revoked,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    #[test]
    fn lockdown_is_left_out_unless_required() {
        let k = key(1);
        let mut m = map(1, 1000, Uuid::from_u128(1), &k);
        let json = serde_json::to_value(&m).unwrap();
        assert!(
            json.get("lockdown").is_none(),
            "maps without lockdown keep their old shape"
        );
        m.lockdown = Some(Lockdown {
            lan: true,
            kill_switch: false,
        });
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(
            json["lockdown"],
            serde_json::json!({ "lan": true, "kill_switch": false })
        );
        let back: NetworkMap = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back.lockdown, m.lockdown);
        // a partial object fills in false
        let mut j = json;
        j["lockdown"] = serde_json::json!({ "kill_switch": true });
        let back: NetworkMap = serde_json::from_value(j).unwrap();
        assert_eq!(
            back.lockdown,
            Some(Lockdown {
                lan: false,
                kill_switch: true
            })
        );
    }

    fn json_of(v: &impl Serialize) -> serde_json::Value {
        serde_json::to_value(v).unwrap()
    }

    fn map(serial: u64, expires_at: u64, device: Uuid, signer: &SigningKey) -> NetworkMap {
        NetworkMap {
            serial,
            issued_at: 100,
            expires_at,
            device_id: device,
            overlay_ip: "100.64.0.1".parse().unwrap(),
            overlay_net: "100.64.0.0/10".parse().unwrap(),
            peers: vec![MapPeer {
                id: Uuid::from_u128(2),
                name: "db".into(),
                wg_key: Key32([2; 32]),
                disco_key: Key32([3; 32]),
                network_sources: Default::default(),
                overlay_ip: "100.64.0.2".parse().unwrap(),
                allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
                outbound: vec![Access {
                    net: "100.64.0.2/32".parse().unwrap(),
                    ports: vec!["tcp:5432".parse().unwrap()],
                    until: None,
                }],
                inbound: vec![],
                lock_sig: None,
                path_policy: Default::default(),
            }],
            edges: vec!["192.0.2.1:3478".parse().unwrap()],
            relay_token: RelayToken::issue(signer, &Key32([1; 32]), expires_at),
            posture: vec![PostureCheck {
                name: "edr".into(),
                kind: CheckKind::Process {
                    names: vec!["falcon-sensor".into()],
                },
            }],
            networks: Default::default(),
            split_dns: Default::default(),
            adapters: Default::default(),
            route_scopes: Default::default(),
            posture_interval_secs: 300,
            dns: None,
            update: None,
            lock: vec![],
            lockdown: None,
            health: vec![],
            flows: None,
            route_checks: None,
            access_until: None,
            verification: None,
            controller_endpoints: vec![],
        }
    }

    #[test]
    fn controller_endpoints_are_additive_signed_and_checked() {
        let k = key(1);
        let device = Uuid::from_u128(1);
        let mut m = map(1, 1000, device, &k);
        assert!(
            json_of(&m).get("controller_endpoints").is_none(),
            "maps without them keep their old shape"
        );
        let at = |kind, addr: &str| ControllerEndpoint {
            kind,
            addr: addr.parse().unwrap(),
        };
        m.controller_endpoints = vec![
            at(EndpointKind::Lan, "192.168.1.95:8443"),
            at(EndpointKind::Wan, "8.8.4.4:8443"),
        ];
        let signed = SignedMap::sign(&m, &k);
        let pinned = public_key(&k);
        let back = signed.verify(&pinned, device, None, 500).unwrap();
        assert_eq!(back.controller_endpoints, m.controller_endpoints);

        // an address nobody signed, one signed by another controller, one
        // for another device and one whose map expired are all refused
        let mut forged = m.clone();
        forged.controller_endpoints[0].addr = "192.168.1.66:8443".parse().unwrap();
        let mut spliced = signed.clone();
        spliced.body = STANDARD.encode(serde_json::to_vec(&forged).unwrap());
        assert_eq!(
            spliced.verify(&pinned, device, None, 500),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            SignedMap::sign(&forged, &key(2)).verify(&pinned, device, None, 500),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            signed.verify(&pinned, Uuid::from_u128(9), None, 500),
            Err(VerifyError::WrongDevice)
        );
        assert_eq!(
            signed.verify(&pinned, device, None, 1000),
            Err(VerifyError::Expired)
        );

        // a kind from a newer controller does not spoil the map
        let mut j = json_of(&m);
        j["controller_endpoints"][0]["kind"] = "satellite".into();
        let later: NetworkMap = serde_json::from_value(j).unwrap();
        assert_eq!(later.controller_endpoints[0].kind, EndpointKind::Unknown);
        assert!(!later.controller_endpoints[0].is_safe());
    }

    #[test]
    fn unsafe_controller_endpoints_are_recognised() {
        let safe = |kind, addr: &str| {
            ControllerEndpoint {
                kind,
                addr: addr.parse().unwrap(),
            }
            .is_safe()
        };
        for a in ["10.0.0.5:8443", "172.16.3.4:8443", "192.168.1.95:8443"] {
            assert!(safe(EndpointKind::Lan, a), "{a}");
            assert!(!safe(EndpointKind::Wan, a), "{a} is not public");
        }
        for a in [
            "127.0.0.1:8443",
            "0.0.0.0:8443",
            "169.254.169.254:8443",
            "100.64.0.1:8443",
            "100.100.100.100:8443",
            "224.0.0.1:8443",
            "255.255.255.255:8443",
            "192.0.0.8:8443",
            "192.0.2.1:8443",
            "192.88.99.1:8443",
            "198.18.0.1:8443",
            "203.0.113.4:8443",
            "[fd00::1]:8443",
            "[::1]:8443",
        ] {
            assert!(!safe(EndpointKind::Lan, a), "{a}");
            assert!(!safe(EndpointKind::Wan, a), "{a}");
        }
        assert!(safe(EndpointKind::Wan, "8.8.4.4:8443"));
        assert!(!safe(EndpointKind::Lan, "8.8.4.4:8443"));
        assert!(!safe(EndpointKind::Lan, "192.168.1.95:0"));
        assert!(!safe(EndpointKind::Unknown, "192.168.1.95:8443"));
    }

    #[test]
    fn flow_reports_are_additive() {
        let k = key(1);
        let mut m = map(1, 1000, Uuid::from_u128(1), &k);
        let json = serde_json::to_value(&m).unwrap();
        assert!(json.get("flows").is_none(), "old map shape without them");
        m.flows = Some(FlowReporting {
            interval_secs: 60,
            max_records: 512,
        });
        let json = serde_json::to_value(&m).unwrap();
        let back: NetworkMap = serde_json::from_value(json).unwrap();
        assert_eq!(back.flows, m.flows);
        assert!(json_of(&m).get("route_checks").is_none());
        let check = RouteCheck {
            prefix: "10.1.0.0/16".parse().unwrap(),
            target: "10.1.0.1".parse().unwrap(),
            port: None,
        };
        m.route_checks = Some(RouteChecks {
            interval_secs: 10,
            checks: vec![check.clone()],
        });
        let back: NetworkMap = serde_json::from_value(json_of(&m)).unwrap();
        assert_eq!(back.route_checks, m.route_checks);
        let msg = DeviceMsg::RouteChecks {
            results: vec![RouteCheckResult {
                check,
                ok: false,
                rtt_ms: None,
                detail: "no answer".into(),
            }],
        };
        let json = json_of(&msg);
        assert_eq!(json["type"], "route_checks");
        assert_eq!(json["results"][0]["target"], "10.1.0.1");
        assert_eq!(serde_json::from_value::<DeviceMsg>(json).unwrap(), msg);
        let msg = DeviceMsg::Flows {
            records: vec![FlowRecord {
                outbound: true,
                peer: None,
                src: "100.64.0.1".parse().unwrap(),
                dst: "100.64.0.9".parse().unwrap(),
                proto: 6,
                port: Some(22),
                allowed: false,
                count: 3,
                first: 10,
                last: 12,
            }],
            lost: 0,
        };
        let text = serde_json::to_string(&msg).unwrap();
        assert!(text.starts_with(r#"{"type":"flows""#), "{text}");
        assert_eq!(serde_json::from_str::<DeviceMsg>(&text).unwrap(), msg);
    }

    #[test]
    fn health_is_additive_in_maps() {
        let k = key(1);
        let mut m = map(1, 1000, Uuid::from_u128(1), &k);
        let json = serde_json::to_value(&m).unwrap();
        assert!(
            json.get("health").is_none(),
            "maps without health keep their old shape"
        );
        m.health = vec![NetworkHealth {
            network_id: "0123456789abcdef".into(),
            status: "at_risk".into(),
            consequence: "warn".into(),
            checks: vec![HealthCheck {
                name: "patch".into(),
                severity: "warning".into(),
                outcome: "fail".into(),
                failing_since: Some(100),
                grace_until: Some(700),
            }],
        }];
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["health"][0]["checks"][0]["grace_until"], 700);
        let back: NetworkMap = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back.health, m.health);
        // a map from an older controller has no health
        let mut old = json;
        old.as_object_mut().unwrap().remove("health");
        let back: NetworkMap = serde_json::from_value(old).unwrap();
        assert!(back.health.is_empty());
        // a signed map with health verifies
        let signed = SignedMap::sign(&m, &k);
        assert_eq!(
            signed.verify(&public_key(&k), m.device_id, None, 500),
            Ok(m)
        );
    }

    #[test]
    fn peer_path_policy_is_signed_and_omitted_when_automatic() {
        let k = key(7);
        let dev = Uuid::from_u128(1);
        let mut m = map(1, 1000, dev, &k);
        let plain = serde_json::to_value(&m.peers[0]).unwrap();
        assert!(plain.get("path_policy").is_none(), "old shape kept");
        let back: MapPeer = serde_json::from_value(plain).unwrap();
        assert_eq!(back.path_policy, PathPolicy::Automatic);
        m.peers[0].path_policy = PathPolicy::RelayOnly;
        let v = serde_json::to_value(&m.peers[0]).unwrap();
        assert_eq!(v["path_policy"], "relay_only");
        // a signed map carries the policy: changing it breaks the signature
        let signed = SignedMap::sign(&m, &k);
        let body = STANDARD.decode(&signed.body).unwrap();
        let mut tampered: serde_json::Value = serde_json::from_slice(&body).unwrap();
        tampered["peers"][0]["path_policy"] = "direct_preferred".into();
        let forged = SignedMap {
            body: STANDARD.encode(serde_json::to_vec(&tampered).unwrap()),
            sig: signed.sig.clone(),
        };
        assert!(forged.verify(&public_key(&k), dev, None, 500).is_err());
        let got = signed.verify(&public_key(&k), dev, None, 500).unwrap();
        assert_eq!(got.peers[0].path_policy, PathPolicy::RelayOnly);
    }

    #[test]
    fn map_signature_binds_everything() {
        let k = key(7);
        let pk = public_key(&k);
        let dev = Uuid::from_u128(1);
        let m = map(5, 1000, dev, &k);
        let signed = SignedMap::sign(&m, &k);
        assert_eq!(signed.verify(&pk, dev, Some(4), 500), Ok(m.clone()));
        assert_eq!(signed.verify(&pk, dev, None, 500), Ok(m.clone()));
        assert_eq!(
            signed.verify(&public_key(&key(8)), dev, None, 500),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            signed.verify(&pk, Uuid::from_u128(9), None, 500),
            Err(VerifyError::WrongDevice)
        );
        assert_eq!(
            signed.verify(&pk, dev, Some(5), 500),
            Err(VerifyError::Stale)
        );
        assert_eq!(
            signed.verify(&pk, dev, None, 1000),
            Err(VerifyError::Expired)
        );

        // flip one byte of the body
        let mut json = STANDARD.decode(&signed.body).unwrap();
        let i = json.iter().position(|b| *b == b'5').unwrap();
        json[i] = b'6';
        let tampered = SignedMap {
            body: STANDARD.encode(json),
            sig: signed.sig.clone(),
        };
        assert_eq!(
            tampered.verify(&pk, dev, None, 500),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn relay_token_is_bound_to_key_and_purpose() {
        let k = key(7);
        let pk = public_key(&k);
        let wg = Key32([1; 32]);
        let t = RelayToken::issue(&k, &wg, 1000);
        assert_eq!(t.verify(&pk, &wg, 999), Ok(()));
        assert_eq!(t.verify(&pk, &wg, 1000), Err(VerifyError::Expired));
        assert_eq!(
            t.verify(&pk, &Key32([2; 32]), 5),
            Err(VerifyError::BadSignature)
        );
        let back = RelayToken::from_bytes(&t.to_bytes()).unwrap();
        assert_eq!(back, t);
        // a map signature over the same bytes is not a token signature
        let forged = RelayToken {
            expires_at: 1000,
            sig: sign_ctx(&k, MAP_CONTEXT, &RelayToken::payload(&wg, 1000)),
        };
        assert_eq!(forged.verify(&pk, &wg, 5), Err(VerifyError::BadSignature));
    }

    #[test]
    fn message_json_shapes() {
        let req = EnrolRequest {
            name: "laptop".into(),
            os: "linux".into(),
            wg_key: Key32([1; 32]),
            disco_key: Key32([2; 32]),
            auth: EnrolMethod::SetupKey {
                key: "ztsk_x".into(),
            },
        };
        let s = serde_json::to_string(&req).unwrap();
        assert!(s.contains(r#""method":"setup_key","key":"ztsk_x""#), "{s}");
        assert_eq!(serde_json::from_str::<EnrolRequest>(&s).unwrap(), req);
        let c = PostureCheck {
            name: "disk".into(),
            kind: CheckKind::DiskEncryption,
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"name":"disk","kind":"disk_encryption"}"#
        );
        let b = EnrolRequest {
            auth: EnrolMethod::Browser,
            ..req
        };
        let s = serde_json::to_string(&b).unwrap();
        assert!(s.contains(r#""method":"browser""#), "{s}");
        assert_eq!(serde_json::from_str::<EnrolRequest>(&s).unwrap(), b);
        let m = serde_json::to_string(&ControllerMsg::Pending).unwrap();
        assert_eq!(m, r#"{"type":"pending"}"#);
    }

    #[test]
    fn software_check_keeps_both_names_in_a_signed_map() {
        let kind: CheckKind = serde_json::from_value(
            serde_json::json!({"kind":"software","name":"Example App","min":"1.0"}),
        )
        .unwrap();
        let check = PostureCheck {
            name: "app-installed".into(),
            kind,
        };
        let encoded = serde_json::to_vec(&check).unwrap();
        assert_eq!(
            serde_json::from_slice::<PostureCheck>(&encoded).unwrap(),
            check
        );
        let wire: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(wire["name"], "app-installed");
        assert_eq!(wire["product"], "Example App");
    }

    #[test]
    fn new_check_kinds_round_trip() {
        for kind in [
            CheckKind::ScreenLock {
                max_idle_minutes: Some(10),
            },
            CheckKind::SecureBoot,
            CheckKind::Tpm,
            CheckKind::Domain {
                domain: Some("corp.example".into()),
            },
        ] {
            let check = PostureCheck {
                name: "c".into(),
                kind: kind.clone(),
            };
            let text = serde_json::to_string(&check).unwrap();
            assert_eq!(serde_json::from_str::<PostureCheck>(&text).unwrap(), check);
            assert_eq!(kind.min_client_version(), "0.0.4");
        }
        let ad: PostureCheck =
            serde_json::from_str(r#"{"name":"ad","kind":"domain","domain":"corp.example"}"#)
                .unwrap();
        assert_eq!(ad.name, "ad");
        let reg = CheckKind::Registry {
            key: r"HKLM\SOFTWARE\Policies\X".into(),
            value: "Enabled".into(),
            equals: Some("1".into()),
        };
        let spec = serde_json::to_value(&reg).unwrap();
        assert_eq!(spec["kind"], "registry");
        assert_eq!(serde_json::from_value::<CheckKind>(spec).unwrap(), reg);
        assert_eq!(CheckKind::Firewall.min_client_version(), "0.0.1");
    }

    #[test]
    fn device_certificate_and_mdm_kinds() {
        let cert: CheckKind = serde_json::from_str(
            r#"{"kind":"device_certificate","ca_pem":"-----BEGIN CERTIFICATE-----"}"#,
        )
        .unwrap();
        assert_eq!(
            cert,
            CheckKind::DeviceCertificate {
                ca_pem: "-----BEGIN CERTIFICATE-----".into(),
                path: None,
                key_path: None,
            }
        );
        let mdm: CheckKind = serde_json::from_str(r#"{"kind":"mdm"}"#).unwrap();
        assert_eq!(mdm, CheckKind::Mdm { provider: None });
        for k in [cert, mdm] {
            assert_eq!(k.min_client_version(), "0.0.13");
            let spec = serde_json::to_value(&k).unwrap();
            assert_eq!(spec["kind"], k.name());
            // unset fields stay out of the map
            assert_eq!(
                spec.as_object().unwrap().len(),
                1 + usize::from(k.name() != "mdm")
            );
            assert_eq!(serde_json::from_value::<CheckKind>(spec).unwrap(), k);
        }
    }

    #[test]
    fn link_reports_round_trip_and_stay_compatible() {
        let sample = LinkSample {
            peer: Uuid::from_u128(2),
            direct: false,
            rtt_us: None,
            handshake_secs: Some(3),
            tx: 10,
            rx: 20,
            relay_reason: Some(RelayReason::NoResponse),
            policy: Some(PathPolicy::Automatic),
        };
        let msg = DeviceMsg::Links {
            samples: vec![sample.clone()],
            net: Some(NetReport {
                nat: NatType::EndpointDependent,
                nat_evidence: 2,
                port_mapping: PortMapState::NatPmp,
                public_family: Some(IpFamily::Ipv6),
                relay_rtt_us: Some(21_000),
            }),
            control: None,
        };
        let text = serde_json::to_string(&msg).unwrap();
        assert!(text.contains(r#""relay_reason":"no_response""#), "{text}");
        assert!(text.contains(r#""nat":"endpoint_dependent""#), "{text}");
        assert!(text.contains(r#""port_mapping":"nat_pmp""#), "{text}");
        assert!(text.contains(r#""public_family":"ipv6""#), "{text}");
        assert_eq!(serde_json::from_str::<DeviceMsg>(&text).unwrap(), msg);
        // an older client sends neither the reason nor the net report
        let old = r#"{"type":"links","samples":[{"peer":"00000000-0000-0000-0000-000000000002","direct":true,"rtt_us":900,"handshake_secs":1,"tx":1,"rx":2}]}"#;
        match serde_json::from_str::<DeviceMsg>(old).unwrap() {
            DeviceMsg::Links { samples, net, .. } => {
                assert!(net.is_none());
                assert_eq!(samples[0].relay_reason, None);
                assert_eq!(samples[0].policy, None);
            }
            other => panic!("{other:?}"),
        }
        // a direct sample without a reason keeps the old shape
        let direct = LinkSample {
            direct: true,
            relay_reason: None,
            policy: None,
            ..sample
        };
        let v = serde_json::to_value(&direct).unwrap();
        assert!(v.get("relay_reason").is_none() && v.get("policy").is_none());
        // values from a newer build
        let r: RelayReason = serde_json::from_str(r#""cosmic_rays""#).unwrap();
        assert_eq!(r, RelayReason::Unknown);
        let n: NetReport =
            serde_json::from_str(r#"{"nat":"weird","port_mapping":"carrier_pigeon"}"#).unwrap();
        assert_eq!(n.nat, NatType::Unknown);
        assert_eq!(n.port_mapping, PortMapState::Unknown);
    }

    #[test]
    fn connection_tests_round_trip_and_stay_compatible() {
        let mut relay = ProbeTally {
            sent: 5,
            ..Default::default()
        };
        relay.answer(std::time::Duration::from_micros(900));
        relay.answer(std::time::Duration::from_micros(700));
        assert_eq!((relay.answered, relay.rtt_us), (2, Some(700)));
        let msg = DeviceMsg::PathTested {
            request: Uuid::from_u128(7),
            result: Some(PathTest {
                direct: false,
                relay_reason: Some(RelayReason::NoResponse),
                relay,
                addresses: vec![AddressTest {
                    kind: AddressKind::Local,
                    probes: ProbeTally::default(),
                }],
                ping: Some(relay),
            }),
        };
        let text = serde_json::to_string(&msg).unwrap();
        assert!(text.contains(r#""kind":"local""#), "{text}");
        assert_eq!(serde_json::from_str::<DeviceMsg>(&text).unwrap(), msg);
        let ask = ControllerMsg::TestPath {
            request: Uuid::from_u128(7),
            peer: Uuid::from_u128(8),
        };
        let text = serde_json::to_string(&ask).unwrap();
        assert!(text.contains(r#""type":"test_path""#), "{text}");
        assert_eq!(serde_json::from_str::<ControllerMsg>(&text).unwrap(), ask);
        let kind: AddressKind = serde_json::from_str(r#""satellite""#).unwrap();
        assert_eq!(kind, AddressKind::Unknown);
        // an older client says nothing about tests, so it is never asked
        let hello = r#"{"type":"hello","version":"1","client_version":"0.0.54","have_serial":null,"candidates":[]}"#;
        match serde_json::from_str::<DeviceMsg>(hello).unwrap() {
            DeviceMsg::Hello { path_tests, .. } => assert!(!path_tests),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn path_policy_order_and_unknown_values_fail_closed() {
        use PathPolicy::*;
        assert_eq!(PathPolicy::strictest([]), Automatic);
        assert_eq!(PathPolicy::strictest([DirectPreferred]), DirectPreferred);
        assert_eq!(
            PathPolicy::strictest([DirectPreferred, Automatic]),
            Automatic
        );
        assert_eq!(
            PathPolicy::strictest([DirectPreferred, RelayOnly, Automatic]),
            RelayOnly
        );
        for p in [DirectPreferred, Automatic, RelayOnly] {
            let s = serde_json::to_string(&p).unwrap();
            assert_eq!(s, format!("\"{}\"", p.as_str()));
            assert_eq!(PathPolicy::parse(p.as_str()), Some(p));
            assert_eq!(serde_json::from_str::<PathPolicy>(&s).unwrap(), p);
        }
        // a stricter policy from a newer controller is never relaxed
        assert_eq!(
            serde_json::from_str::<PathPolicy>(r#""relay_only_v2""#).unwrap(),
            RelayOnly
        );
        // administrator input is parsed strictly
        assert_eq!(PathPolicy::parse("relay_only_v2"), None);
        assert_eq!(PathPolicy::parse("Relay_Only"), None);
    }

    #[test]
    fn unknown_check_kinds_do_not_break_a_map() {
        let c: PostureCheck =
            serde_json::from_str(r#"{"name":"x","kind":"from_the_future","depth":3}"#).unwrap();
        assert_eq!(c.kind, CheckKind::Unsupported);
    }
}

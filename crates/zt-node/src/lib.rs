//! ZenTrust node library.
//!
//! - [`control`]: enrolment and the control channel to the controller.
//! - [`node`]: the runtime that owns the shared UDP socket, the WireGuard
//!   sessions, discovery, STUN, the relay client and the packet filter.
//! - [`deliver`]: hands decrypted packets to the mesh interface and to the
//!   virtual adapter of each network.
//! - [`path`]: sans-IO path selection per peer (direct or relay).
//! - [`keys`]: device key storage, optionally sealed to a TPM.
//! - [`posture`]: posture checks the controller asks for.
//! - [`dns`]: the resolver for device names inside the mesh.
//! - [`bypass`]: keeps the node's own traffic off the tunnel when an exit
//!   gateway carries the device's internet traffic.
//! - [`lockdown`]: LAN lockdown and the kill switch (Linux), with
//!   [`winlock`] doing the same on Windows through the filtering platform.
//! - [`report`]: readable status and peer tables for the CLI.
//! - [`netcheck`]: connectivity diagnostics (`zt-node netcheck`).
//! - [`reach`]: choosing between direct paths to the controller and a gateway.
//! - [`tray`]: what the Windows tray icon (`zt-tray`) shows.

pub mod bypass;
pub mod control;
pub mod deliver;
pub mod dns;
pub mod flows;
pub mod ipc;
pub mod keys;
pub mod lockdown;
pub mod membership;
pub mod netcheck;
pub mod node;
pub mod os;
pub mod path;
pub mod portmap;
pub mod posture;
pub mod probe;
pub mod reach;
pub mod report;
pub mod routed;
pub mod tray;
pub mod updater;
pub mod winlock;

pub use node::{MeshState, NodeConfig, NodeHandle, PeerStatus, Status, Update};

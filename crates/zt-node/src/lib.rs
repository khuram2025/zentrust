//! ZenTrust node library (Phase 0 spike).
//!
//! - [`path`]: sans-IO path selection per peer (direct or relay).
//! - [`node`]: the runtime that owns the shared UDP socket, the WireGuard
//!   sessions, discovery, STUN and the relay client.
//! - [`keys`]: device key storage (file based in Phase 0).

pub mod keys;
pub mod node;
pub mod path;

pub use node::{NodeConfig, NodeHandle, PeerStatus, Status};

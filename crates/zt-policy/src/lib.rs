//! ZenTrust policy.
//!
//! Policy is **default deny**. An administrator writes [`Rule`]s that allow
//! traffic from a set of devices to another set on given ports. [`compile`]
//! turns the rules and the current devices into one [`View`] per device: the
//! peers it may talk to and, per peer, what may flow in each direction. The
//! controller puts the view into the device's signed network map, and the
//! client enforces it packet by packet with [`filter::PacketFilter`]. Both
//! ends of a connection enforce, so a tampered client cannot open access that
//! its peer's map does not also allow.
//!
//! Rules belong to a global section or to one network's rule set. Allow
//! rules of every section together grant access; deny and isolate rules
//! then take it away again, so they always win and rule order never
//! matters. A deny is applied by the compiler, which removes what it denies
//! from the allow lists: clients only ever see what is allowed, and a client
//! that knows nothing of deny rules enforces them all the same.
//! [`explain`] says which rule, default or condition decides a connection.

mod covers;
pub mod explain;
pub mod filter;
mod model;
mod net;
mod port;
mod when;

pub use model::{
    Action, DEFAULT_ROUTE_PRIORITY, Device, Grant, HealthStatus, NetworkLimit, OwnerRank,
    PeerAccess, Rule, Selector, Unmet, View, compile, compile_ranked, compile_scoped, rank_owners,
    route_owners,
};
pub use net::Ipv4Net;
pub use port::{Port, Proto};
pub use when::When;

//! Windows system interfaces for ZenTrust.
//!
//! Every other ZenTrust crate forbids `unsafe`. The Windows service control
//! manager, the CNG key storage API and the IP helper and socket options
//! are C interfaces, so the calls live
//! here, in one small crate that a reviewer can read in full (ADR 0008).
//! The rules: one unsafe operation per block, each with a `SAFETY` comment;
//! buffers are sized from the API's own length answer; handles are freed by
//! `Drop`. On other platforms the crate is empty.

#[cfg(windows)]
pub mod ncrypt;
#[cfg(windows)]
pub mod net;
#[cfg(windows)]
pub mod service;

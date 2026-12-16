//! Device secret protection.
//!
//! WireGuard keys are X25519, which TPM 2.0 chips do not implement. So the
//! node cannot keep its WireGuard key *inside* the TPM. Instead it **seals**
//! the key to the TPM: the TPM encrypts it under a storage key that never
//! leaves the chip, and only that chip can decrypt it again. A copied key file
//! is useless on any other machine. This is the same model Tailscale uses for
//! node state on Windows and Linux. See `docs/adr/0003-device-key-storage.md`.
//!
//! Backends:
//! - [`tpm::TpmSealer`] (feature `tpm`): TPM 2.0 through the TCG TSS.
//! - [`cng::Cng`] (Windows): a TPM-resident RSA key through the CNG Platform
//!   Crypto Provider wraps an [`envelope`] key.
//! - macOS (Secure Enclave) and mobile follow behind the same [`Sealer`]
//!   trait.

#[cfg(windows)]
pub mod cng;
pub mod envelope;
#[cfg(feature = "tpm")]
pub mod tpm;

/// Errors from a sealing backend.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The blob is not one this backend produced, or it was altered.
    #[error("sealed blob is malformed")]
    Malformed,
    /// The hardware refused the operation, for example because the blob was
    /// sealed by a different TPM.
    #[error("hardware key store refused: {0}")]
    Refused(String),
    /// The hardware could not be reached.
    #[error("hardware key store unavailable: {0}")]
    Unavailable(String),
}

/// Something that can bind a secret to this device.
pub trait Sealer {
    /// Encrypts `secret` so that only this device can recover it.
    fn seal(&mut self, secret: &[u8]) -> Result<Vec<u8>, Error>;
    /// Recovers a secret sealed by [`Sealer::seal`] on this device.
    fn unseal(&mut self, blob: &[u8]) -> Result<Vec<u8>, Error>;
    /// Short name for logs and status, such as `"tpm2"`.
    fn name(&self) -> &'static str;
}

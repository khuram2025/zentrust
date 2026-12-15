//! Windows backend: an RSA key in the TPM through the CNG Platform Crypto
//! Provider wraps the file key of an [`Envelope`](crate::envelope::Envelope).
//! The key cannot leave the TPM, so a copied key file is useless on another
//! machine (ADR 0008).

use crate::Error;
use crate::envelope::{Envelope, KeyWrap};
pub use zt_winsys::ncrypt::Provider;
use zt_winsys::ncrypt::RsaKey;

/// Name of the machine key in the provider.
pub const KEY_NAME: &str = "ZenTrust Device Key";

/// The CNG key wrapper.
pub struct Cng {
    key: RsaKey,
    provider: Provider,
}

impl Cng {
    /// Opens (or creates) the key in `provider`.
    pub fn open(provider: Provider, name: &str) -> Result<Envelope<Self>, Error> {
        let key = RsaKey::open_or_create(provider, name)
            .map_err(|e| Error::Unavailable(e.to_string()))?;
        Ok(Envelope(Self { key, provider }))
    }
}

impl KeyWrap for Cng {
    fn wrap(&mut self, key: &[u8; 32]) -> Result<Vec<u8>, Error> {
        self.key
            .encrypt(key)
            .map_err(|e| Error::Refused(e.to_string()))
    }

    fn unwrap(&mut self, wrapped: &[u8]) -> Result<Vec<u8>, Error> {
        self.key
            .decrypt(wrapped)
            .map_err(|e| Error::Refused(e.to_string()))
    }

    fn name(&self) -> &'static str {
        match self.provider {
            Provider::Tpm => "cng-tpm",
            Provider::Software => "cng-software",
        }
    }
}

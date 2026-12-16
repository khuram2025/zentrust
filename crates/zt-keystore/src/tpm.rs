//! TPM 2.0 sealing backend.
//!
//! - Storage key: an ECC P-256 primary key under the owner hierarchy, created
//!   from the TPM's seed with a fixed template. It is regenerated identically
//!   on every use, so nothing about it is stored on disk.
//! - Sealed object: a keyed-hash object with `fixedTPM` and `fixedParent`
//!   holding the secret. Its private part is encrypted by the storage key and
//!   can only be loaded into this TPM.
//! - Blob on disk: `"ZTK1" | len(public) u16 | public | len(private) u16 | private`.
//!
//! Phase 1 additions: bind the sealed object to a policy on PCRs (Secure Boot
//! state) and add a non-exportable P-256 signing key for device attestation.

use crate::{Error, Sealer};
use std::str::FromStr;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::structures::{
    Digest, EccPoint, KeyedHashScheme, Private, Public, PublicBuilder, PublicEccParametersBuilder,
    PublicKeyedHashParameters, SensitiveData, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::{Context, TctiNameConf};

const MAGIC: &[u8; 4] = b"ZTK1";

/// Seals secrets to a TPM 2.0.
pub struct TpmSealer {
    ctx: Context,
}

fn refused(e: tss_esapi::Error) -> Error {
    Error::Refused(e.to_string())
}

impl TpmSealer {
    /// Opens the TPM named by a TCTI string, for example
    /// `device:/dev/tpmrm0` or `swtpm:host=127.0.0.1,port=2321`.
    pub fn open(tcti: &str) -> Result<Self, Error> {
        let conf = TctiNameConf::from_str(tcti).map_err(|e| Error::Unavailable(e.to_string()))?;
        let ctx = Context::new(conf).map_err(|e| Error::Unavailable(e.to_string()))?;
        Ok(Self { ctx })
    }

    /// Opens the TPM through the kernel resource manager.
    pub fn open_default() -> Result<Self, Error> {
        Self::open("device:/dev/tpmrm0")
    }

    fn storage_key(&mut self) -> Result<KeyHandle, Error> {
        let attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_decrypt(true)
            .with_restricted(true)
            .build()
            .map_err(refused)?;
        let params = PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build()
        .map_err(refused)?;
        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_ecc_parameters(params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(refused)?;
        self.ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
            })
            .map(|r| r.key_handle)
            .map_err(refused)
    }

    fn sealed_template() -> Result<Public, Error> {
        let attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .build()
            .map_err(refused)?;
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build()
            .map_err(refused)
    }

    fn flush(&mut self, h: KeyHandle) {
        let _ = self.ctx.flush_context(h.into());
    }
}

impl Sealer for TpmSealer {
    fn seal(&mut self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        let data = SensitiveData::try_from(secret.to_vec()).map_err(refused)?;
        let template = Self::sealed_template()?;
        let parent = self.storage_key()?;
        let created = self.ctx.execute_with_nullauth_session(|ctx| {
            ctx.create(parent, template, None, Some(data), None, None)
        });
        self.flush(parent);
        let created = created.map_err(refused)?;
        let public = created.out_public.marshall().map_err(refused)?;
        let private = created.out_private.value().to_vec();
        let mut out = Vec::with_capacity(8 + public.len() + private.len());
        out.extend_from_slice(MAGIC);
        for part in [&public, &private] {
            let len = u16::try_from(part.len()).map_err(|_| Error::Malformed)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(part);
        }
        Ok(out)
    }

    fn unseal(&mut self, blob: &[u8]) -> Result<Vec<u8>, Error> {
        let (public, private) = split_blob(blob).ok_or(Error::Malformed)?;
        let public = Public::unmarshall(public).map_err(|_| Error::Malformed)?;
        let private = Private::try_from(private.to_vec()).map_err(|_| Error::Malformed)?;
        let parent = self.storage_key()?;
        let loaded = self
            .ctx
            .execute_with_nullauth_session(|ctx| ctx.load(parent, private, public));
        self.flush(parent);
        let handle = loaded.map_err(refused)?;
        let out = self
            .ctx
            .execute_with_nullauth_session(|ctx| ctx.unseal(handle.into()));
        self.flush(handle);
        Ok(out.map_err(refused)?.value().to_vec())
    }

    fn name(&self) -> &'static str {
        "tpm2"
    }
}

fn split_blob(blob: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = blob.strip_prefix(MAGIC.as_slice())?;
    let (a, rest) = take(rest)?;
    let (b, rest) = take(rest)?;
    rest.is_empty().then_some((a, b))
}

fn take(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u16::from_be_bytes([*b.first()?, *b.get(1)?]) as usize;
    let body = b.get(2..2 + len)?;
    Some((body, &b[2 + len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_framing_rejects_garbage() {
        assert!(split_blob(b"").is_none());
        assert!(split_blob(b"ZTK1").is_none());
        assert!(split_blob(b"ZTK1\x00\x01a\x00\x01b").is_some());
        assert!(
            split_blob(b"ZTK1\x00\x01a\x00\x01bX").is_none(),
            "trailing bytes"
        );
        assert!(split_blob(b"ZTK1\x00\x05a").is_none(), "short body");
        assert!(
            split_blob(b"ZTK2\x00\x01a\x00\x01b").is_none(),
            "wrong magic"
        );
    }
}

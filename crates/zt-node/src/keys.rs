//! Device key storage.
//!
//! The node's WireGuard, discovery and identity secrets live in one file
//! readable only by its owner. The identity key (Ed25519) authenticates the
//! device to the controller over mutual TLS. With a hardware [`Sealer`] (TPM 2.0 on Linux in Phase 0) the
//! file holds a sealed blob that only this device's TPM can open, so copying
//! the file to another machine gives an attacker nothing. See ADR 0003.

use anyhow::{Context, Result, bail};
use rand::RngCore;
use std::fs;
use std::io::Write;
use std::path::Path;
use zt_keystore::Sealer;

/// The secrets a node needs.
pub struct DeviceKeys {
    /// WireGuard static secret.
    pub wg_secret: [u8; 32],
    /// Discovery secret.
    pub disco_secret: [u8; 32],
    /// Ed25519 identity seed (control channel client certificate).
    pub identity_secret: [u8; 32],
}

const LEN: usize = 96;

impl DeviceKeys {
    /// Fresh random keys.
    pub fn generate() -> Self {
        let mut k = Self {
            wg_secret: [0; 32],
            disco_secret: [0; 32],
            identity_secret: [0; 32],
        };
        rand::rngs::OsRng.fill_bytes(&mut k.wg_secret);
        rand::rngs::OsRng.fill_bytes(&mut k.disco_secret);
        rand::rngs::OsRng.fill_bytes(&mut k.identity_secret);
        k
    }

    /// Loads keys from `path`, creating the file with fresh keys and mode
    /// 0600 if it does not exist. Refuses a file that others can read.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        Self::load_or_create_with(path, None)
    }

    /// Like [`DeviceKeys::load_or_create`], but with `sealer` the file holds
    /// the secrets sealed to this device's hardware.
    pub fn load_or_create_with(path: &Path, mut sealer: Option<&mut dyn Sealer>) -> Result<Self> {
        if !path.exists() {
            let keys = Self::generate();
            let mut plain = Vec::with_capacity(LEN);
            plain.extend_from_slice(&keys.wg_secret);
            plain.extend_from_slice(&keys.disco_secret);
            plain.extend_from_slice(&keys.identity_secret);
            let contents = match sealer.as_deref_mut() {
                Some(s) => s
                    .seal(&plain)
                    .with_context(|| format!("sealing keys with {}", s.name()))?,
                None => plain,
            };
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(path)
                .with_context(|| format!("creating key file {}", path.display()))?;
            f.write_all(&contents)?;
            f.sync_all()?;
            return Ok(keys);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = fs::metadata(path)?.mode();
            if mode & 0o077 != 0 {
                bail!(
                    "key file {} is accessible to other users (mode {:o}); run chmod 600",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let b = match sealer {
            Some(s) => s.unseal(&raw).with_context(|| {
                format!(
                    "unsealing {} with {} (was it created on another device?)",
                    path.display(),
                    s.name()
                )
            })?,
            None => raw,
        };
        if b.len() != LEN {
            bail!(
                "key file {} is corrupt or from an older version; remove it and enrol again",
                path.display()
            );
        }
        let mut k = Self {
            wg_secret: [0; 32],
            disco_secret: [0; 32],
            identity_secret: [0; 32],
        };
        k.wg_secret.copy_from_slice(&b[..32]);
        k.disco_secret.copy_from_slice(&b[32..64]);
        k.identity_secret.copy_from_slice(&b[64..]);
        Ok(k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stand-in for a TPM: "seals" by XOR with a device-specific byte.
    struct FakeSealer(u8);
    impl Sealer for FakeSealer {
        fn seal(&mut self, s: &[u8]) -> Result<Vec<u8>, zt_keystore::Error> {
            let mut v = vec![b'F', self.0];
            v.extend(s.iter().map(|b| b ^ self.0));
            Ok(v)
        }
        fn unseal(&mut self, b: &[u8]) -> Result<Vec<u8>, zt_keystore::Error> {
            match b {
                [b'F', d, rest @ ..] if *d == self.0 => {
                    Ok(rest.iter().map(|x| x ^ self.0).collect())
                }
                _ => Err(zt_keystore::Error::Refused("other device".into())),
            }
        }
        fn name(&self) -> &'static str {
            "fake"
        }
    }

    #[test]
    fn sealed_key_file_round_trips_and_is_bound_to_the_device() {
        let dir = std::env::temp_dir().join(format!("zt-keys-sealed-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("node.key");
        let _ = fs::remove_file(&p);
        let a = DeviceKeys::load_or_create_with(&p, Some(&mut FakeSealer(7))).unwrap();
        let raw = fs::read(&p).unwrap();
        assert!(
            !raw.windows(32).any(|w| w == a.wg_secret),
            "secret not stored in the clear"
        );
        let b = DeviceKeys::load_or_create_with(&p, Some(&mut FakeSealer(7))).unwrap();
        assert_eq!(a.wg_secret, b.wg_secret);
        assert!(DeviceKeys::load_or_create_with(&p, Some(&mut FakeSealer(9))).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn creates_then_reloads_same_keys_with_private_mode() {
        let dir = std::env::temp_dir().join(format!("zt-keys-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("node.key");
        let _ = fs::remove_file(&p);
        let a = DeviceKeys::load_or_create(&p).unwrap();
        let b = DeviceKeys::load_or_create(&p).unwrap();
        assert_eq!(a.wg_secret, b.wg_secret);
        assert_ne!(a.wg_secret, a.disco_secret);
        assert_eq!(a.identity_secret, b.identity_secret);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                DeviceKeys::load_or_create(&p).is_err(),
                "world-readable key refused"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}

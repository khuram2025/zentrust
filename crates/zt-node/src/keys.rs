//! Device key storage.
//!
//! Phase 0 keeps the node's WireGuard and discovery secrets in one file
//! readable only by its owner. ADR 0003 describes the hardware-bound
//! replacement (TPM 2.0, Keychain, Keystore); the [`DeviceKeys`] shape is what
//! that backend will hand to the node.

use anyhow::{Context, Result, bail};
use rand::RngCore;
use std::fs;
use std::io::Write;
use std::path::Path;

/// The secrets a node needs.
pub struct DeviceKeys {
    /// WireGuard static secret.
    pub wg_secret: [u8; 32],
    /// Discovery secret.
    pub disco_secret: [u8; 32],
}

impl DeviceKeys {
    /// Fresh random keys.
    pub fn generate() -> Self {
        let mut k = Self {
            wg_secret: [0; 32],
            disco_secret: [0; 32],
        };
        rand::rngs::OsRng.fill_bytes(&mut k.wg_secret);
        rand::rngs::OsRng.fill_bytes(&mut k.disco_secret);
        k
    }

    /// Loads keys from `path`, creating the file with fresh keys and mode
    /// 0600 if it does not exist. Refuses a file that others can read.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if !path.exists() {
            let keys = Self::generate();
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
            f.write_all(&keys.wg_secret)?;
            f.write_all(&keys.disco_secret)?;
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
        let b = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if b.len() != 64 {
            bail!("key file {} is corrupt", path.display());
        }
        let mut k = Self {
            wg_secret: [0; 32],
            disco_secret: [0; 32],
        };
        k.wg_secret.copy_from_slice(&b[..32]);
        k.disco_secret.copy_from_slice(&b[32..]);
        Ok(k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

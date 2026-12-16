//! The controller's own keys, kept in its state directory.
//!
//! * `map.key`: Ed25519 seed that signs network maps and relay tokens.
//! * `device-tls.{crt,key}`: certificate devices pin.
//! * `admin-tls.{crt,key}`: certificate for the admin console. Replace these
//!   two files with a certificate from your own CA if you have one.
//!
//! Secret files are created with mode 0600 and refused if others can read
//! them. Phase 3 seals them to the appliance TPM.

use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use std::fs;
use std::io::Write;
use std::path::Path;
use zt_tls::rustls::pki_types::pem::PemObject;
use zt_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Loaded keys.
pub struct Keys {
    /// Signs maps and relay tokens.
    pub map_key: SigningKey,
    /// Device listener certificate chain.
    pub device_chain: Vec<CertificateDer<'static>>,
    /// Device listener key.
    pub device_key: PrivateKeyDer<'static>,
    /// Admin listener certificate chain.
    pub admin_chain: Vec<CertificateDer<'static>>,
    /// Admin listener key.
    pub admin_key: PrivateKeyDer<'static>,
    /// Pin of the device certificate, for enrolment.
    pub pin: String,
}

fn write_secret(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn read_secret(path: &Path) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = fs::metadata(path)?.mode();
        if mode & 0o077 != 0 {
            bail!(
                "{} is readable by other users (mode {:o}); run chmod 600",
                path.display(),
                mode & 0o777
            );
        }
    }
    fs::read(path).with_context(|| format!("reading {}", path.display()))
}

fn tls_pair(
    dir: &Path,
    stem: &str,
    names: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let crt = dir.join(format!("{stem}.crt"));
    let key = dir.join(format!("{stem}.key"));
    if !crt.exists() && !key.exists() {
        let (c, k) = zt_tls::controller_identity(names.to_vec())?;
        write_secret(&key, k.as_bytes())?;
        fs::write(&crt, c)?;
    }
    let chain = CertificateDer::pem_slice_iter(&fs::read(&crt)?)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", crt.display()))?;
    if chain.is_empty() {
        bail!("{} holds no certificate", crt.display());
    }
    let k = PrivateKeyDer::from_pem_slice(&read_secret(&key)?)
        .with_context(|| format!("parsing {}", key.display()))?;
    Ok((chain, k))
}

/// Loads the keys from `dir`, creating any that are missing.
pub fn load_or_create(dir: &Path, names: &[String]) -> Result<Keys> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let map_path = dir.join("map.key");
    if !map_path.exists() {
        write_secret(&map_path, &crate::util::random::<32>())?;
    }
    let seed: [u8; 32] = read_secret(&map_path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} must hold 32 bytes", map_path.display()))?;
    let map_key = SigningKey::from_bytes(&seed);
    let (device_chain, device_key) = tls_pair(dir, "device-tls", names)?;
    let (admin_chain, admin_key) = tls_pair(dir, "admin-tls", names)?;
    let pin = zt_tls::pin_of(&device_chain[0]).context("device certificate does not parse")?;
    Ok(Keys {
        map_key,
        device_chain,
        device_key,
        admin_chain,
        admin_key,
        pin,
    })
}

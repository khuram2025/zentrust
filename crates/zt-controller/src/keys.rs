//! The controller's own keys, kept in its state directory.
//!
//! * `map.key`: Ed25519 seed that signs network maps and relay tokens.
//! * `device-tls.{crt,key}`: certificate devices pin.
//! * `admin-tls.{crt,key}`: certificate for the admin console. Replace these
//!   two files with a certificate from your own CA if you have one.
//!
//! Secret files are created with mode 0600 and refused if others can read
//! them. With a [`Sealer`] (the appliance TPM, `serve --tpm`) each secret
//! file holds a blob that only this machine's TPM can open: copying the
//! state directory, a disk image or a backup off the appliance does not copy
//! the controller's identity. Plain files found while a sealer is in use (a
//! first start with `--tpm`, or an admin certificate key the customer put in
//! place) are sealed in place.

use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use std::fs;
use std::io::Write;
use std::path::Path;
use zt_keystore::Sealer;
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

/// Header of a sealed secret file.
///
/// TPM sealed objects hold at most 128 bytes, less than a PEM private key,
/// so files are sealed as an envelope: a fresh 32-byte file key is sealed
/// to the TPM, and the contents are encrypted under it with
/// ChaCha20-Poly1305, bound to the file's name.
///
/// `"ZTSEALED2\n" | len(sealed key) u16 BE | sealed key | nonce (12) | ciphertext and tag`
const SEALED: &[u8] = b"ZTSEALED2\n";

/// Where secrets go: plain files, or files sealed to hardware.
pub struct Store<'a> {
    sealer: Option<Box<dyn Sealer + 'a>>,
}

/// A borrowed sealer, so [`Store`] can hold either kind.
struct Borrowed<'a>(&'a mut dyn Sealer);

impl Sealer for Borrowed<'_> {
    fn seal(&mut self, secret: &[u8]) -> Result<Vec<u8>, zt_keystore::Error> {
        self.0.seal(secret)
    }
    fn unseal(&mut self, blob: &[u8]) -> Result<Vec<u8>, zt_keystore::Error> {
        self.0.unseal(blob)
    }
    fn name(&self) -> &'static str {
        self.0.name()
    }
}

/// A store for the TPM named by `tpm` (TCTI), or plain files without one.
pub fn open_store(tpm: Option<&str>) -> Result<Store<'static>> {
    match tpm.filter(|t| !t.trim().is_empty()) {
        None => Ok(Store::plain()),
        #[cfg(feature = "tpm")]
        Some(tcti) => Ok(Store {
            sealer: Some(Box::new(zt_keystore::tpm::TpmSealer::open(tcti)?)),
        }),
        #[cfg(not(feature = "tpm"))]
        Some(_) => bail!("this build has no TPM support; rebuild with --features tpm"),
    }
}

fn aad(name: &str) -> Vec<u8> {
    format!("zentrust sealed file v2\0{name}").into_bytes()
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn envelope_seal(s: &mut dyn Sealer, name: &str, data: &[u8]) -> Result<Vec<u8>> {
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    let file_key = crate::util::random::<32>();
    let nonce = crate::util::random::<12>();
    let sealed_key = s.seal(&file_key)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &file_key).map_err(|_| anyhow::anyhow!("aead key"))?,
    );
    let mut body = data.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad(name)),
        &mut body,
    )
    .map_err(|_| anyhow::anyhow!("encrypting"))?;
    let len = u16::try_from(sealed_key.len()).context("sealed key too large")?;
    let mut out = SEALED.to_vec();
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&sealed_key);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

fn envelope_open(s: &mut dyn Sealer, name: &str, blob: &[u8]) -> Result<Vec<u8>> {
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    let bad = || anyhow::anyhow!("sealed file is malformed");
    let (len, rest) = blob.split_at_checked(2).ok_or_else(bad)?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    let (sealed_key, rest) = rest.split_at_checked(len).ok_or_else(bad)?;
    let (nonce, ct) = rest.split_at_checked(12).ok_or_else(bad)?;
    let file_key = s.unseal(sealed_key)?;
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &file_key).map_err(|_| bad())?);
    let mut body = ct.to_vec();
    let plain = key
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| bad())?,
            Aad::from(aad(name)),
            &mut body,
        )
        .map_err(|_| anyhow::anyhow!("sealed file was altered or belongs to another file"))?;
    Ok(plain.to_vec())
}

impl<'a> Store<'a> {
    /// Plain files, mode 0600.
    pub fn plain() -> Self {
        Self { sealer: None }
    }

    /// Files sealed with `sealer`.
    pub fn sealed(sealer: &'a mut dyn Sealer) -> Self {
        Self {
            sealer: Some(Box::new(Borrowed(sealer))),
        }
    }

    /// Writes `data` to `path`; sealed, it is bound to the name `name`.
    fn write_as(&mut self, path: &Path, name: &str, data: &[u8]) -> Result<()> {
        let body = match self.sealer.as_deref_mut() {
            Some(s) => {
                let what = s.name();
                envelope_seal(s, name, data)
                    .with_context(|| format!("sealing {} with {what}", path.display()))?
            }
            None => data.to_vec(),
        };
        write_new(path, &body)
    }

    fn write(&mut self, path: &Path, data: &[u8]) -> Result<()> {
        self.write_as(path, &file_name(path), data)
    }

    /// Reads a secret file, unsealing it if needed (for backups).
    pub fn read_secret(&mut self, path: &Path) -> Result<Vec<u8>> {
        self.read(path)
    }

    /// Writes a new secret file, sealed if this store seals (for restores).
    pub fn write_secret(&mut self, path: &Path, data: &[u8]) -> Result<()> {
        self.write(path, data)
    }

    fn read(&mut self, path: &Path) -> Result<Vec<u8>> {
        let raw = read_private(path)?;
        let name = file_name(path);
        match (raw.strip_prefix(SEALED), self.sealer.as_deref_mut()) {
            (Some(blob), Some(s)) => {
                let what = s.name();
                envelope_open(s, &name, blob).with_context(|| {
                    format!(
                        "unsealing {} with {what} (was it sealed on another machine?)",
                        path.display()
                    )
                })
            }
            (Some(_), None) => bail!(
                "{} is sealed to a TPM; start with --tpm (and a build with the tpm feature)",
                path.display()
            ),
            (None, Some(_)) => {
                // seal a plain file in place: write the sealed copy next to
                // it, then rename over the original
                let tmp = path.with_extension("sealing");
                let _ = fs::remove_file(&tmp);
                self.write_as(&tmp, &name, &raw)?;
                fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
                tracing::info!(file = %path.display(), "sealed a plain secret file to the TPM");
                Ok(raw)
            }
            (None, None) => Ok(raw),
        }
    }
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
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

fn read_private(path: &Path) -> Result<Vec<u8>> {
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
    store: &mut Store<'_>,
    dir: &Path,
    stem: &str,
    names: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let crt = dir.join(format!("{stem}.crt"));
    let key = dir.join(format!("{stem}.key"));
    if !crt.exists() && !key.exists() {
        let (c, k) = zt_tls::controller_identity(names.to_vec())?;
        store.write(&key, k.as_bytes())?;
        fs::write(&crt, c)?;
    }
    let chain = CertificateDer::pem_slice_iter(&fs::read(&crt)?)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", crt.display()))?;
    if chain.is_empty() {
        bail!("{} holds no certificate", crt.display());
    }
    let k = PrivateKeyDer::from_pem_slice(&store.read(&key)?)
        .with_context(|| format!("parsing {}", key.display()))?;
    Ok((chain, k))
}

/// Loads the keys from `dir`, creating any that are missing.
pub fn load_or_create(dir: &Path, names: &[String]) -> Result<Keys> {
    load_or_create_in(&mut Store::plain(), dir, names)
}

/// Loads the keys, sealed to the TPM named by `tpm` when one is given.
pub fn load(dir: &Path, names: &[String], tpm: Option<&str>) -> Result<Keys> {
    load_or_create_in(&mut open_store(tpm)?, dir, names)
}

/// Like [`load_or_create`], with secrets kept in `store`.
pub fn load_or_create_in(store: &mut Store<'_>, dir: &Path, names: &[String]) -> Result<Keys> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let map_path = dir.join("map.key");
    if !map_path.exists() {
        store.write(&map_path, &crate::util::random::<32>())?;
    }
    let seed: [u8; 32] = store
        .read(&map_path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} must hold 32 bytes", map_path.display()))?;
    let map_key = SigningKey::from_bytes(&seed);
    let (device_chain, device_key) = tls_pair(store, dir, "device-tls", names)?;
    let (admin_chain, admin_key) = tls_pair(store, dir, "admin-tls", names)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Stand-in for a TPM: "seals" by XOR with a machine-specific byte.
    struct FakeTpm(u8);
    impl Sealer for FakeTpm {
        fn seal(&mut self, s: &[u8]) -> Result<Vec<u8>, zt_keystore::Error> {
            let mut v = vec![self.0];
            v.extend(s.iter().map(|b| b ^ self.0));
            Ok(v)
        }
        fn unseal(&mut self, b: &[u8]) -> Result<Vec<u8>, zt_keystore::Error> {
            match b {
                [d, rest @ ..] if *d == self.0 => Ok(rest.iter().map(|x| x ^ self.0).collect()),
                _ => Err(zt_keystore::Error::Refused("other machine".into())),
            }
        }
        fn name(&self) -> &'static str {
            "fake tpm"
        }
    }

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("zt-keys-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn names() -> Vec<String> {
        vec!["ctl.test".into()]
    }

    #[test]
    fn sealed_keys_open_only_on_their_machine() {
        let dir = TempDir::new();
        let mut tpm = FakeTpm(7);
        let a = load_or_create_in(&mut Store::sealed(&mut tpm), dir.path(), &names()).unwrap();
        let raw = fs::read(dir.path().join("map.key")).unwrap();
        assert!(raw.starts_with(SEALED));
        assert!(!raw.windows(32).any(|w| w == a.map_key.as_bytes()));
        // same machine: same keys
        let b = load_or_create_in(&mut Store::sealed(&mut tpm), dir.path(), &names()).unwrap();
        assert_eq!(a.map_key.as_bytes(), b.map_key.as_bytes());
        assert_eq!(a.pin, b.pin);
        // copied elsewhere: refused, with or without a TPM
        let mut other = FakeTpm(9);
        assert!(load_or_create_in(&mut Store::sealed(&mut other), dir.path(), &names()).is_err());
        let e = load_or_create(dir.path(), &names()).err().unwrap();
        assert!(e.to_string().contains("--tpm"), "{e}");
        // a sealed file moved to another name does not open
        fs::copy(dir.path().join("map.key"), dir.path().join("x.key")).unwrap();
        assert!(
            Store::sealed(&mut tpm)
                .read(&dir.path().join("x.key"))
                .is_err()
        );
    }

    #[test]
    fn plain_keys_are_sealed_in_place() {
        let dir = TempDir::new();
        let a = load_or_create(dir.path(), &names()).unwrap();
        let mut tpm = FakeTpm(3);
        let b = load_or_create_in(&mut Store::sealed(&mut tpm), dir.path(), &names()).unwrap();
        assert_eq!(a.map_key.as_bytes(), b.map_key.as_bytes());
        assert_eq!(a.pin, b.pin);
        for f in ["map.key", "device-tls.key", "admin-tls.key"] {
            let raw = fs::read(dir.path().join(f)).unwrap();
            assert!(raw.starts_with(SEALED), "{f} not sealed");
        }
        assert!(!dir.path().join("map.sealing").exists());
    }
}

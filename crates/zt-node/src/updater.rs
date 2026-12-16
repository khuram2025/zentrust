//! Client updates, in two halves with different privileges.
//!
//! [`fetch`] runs inside the node service: when a map offers a release, it
//! checks the manifest against the release keys built into this binary
//! (never the controller's keys), the platform and that the version is
//! newer, downloads the file over the pinned control connection, checks its
//! hash and size, and stages it with a `pending` marker.
//!
//! [`apply`] installs a staged release. On Linux it runs from a separate
//! root unit (`zentrust-update.path` watches the marker), because the node
//! service itself is sandboxed and cannot install packages; it checks
//! everything again rather than trusting what the service staged. On
//! Windows and macOS the service, which already runs as the system, calls it
//! directly.
//!
//! The staging directory is writable by the node service, so on Linux the
//! root unit never installs the staged file itself: it reads it once,
//! checks that copy, and hands the package manager a private copy that the
//! node service cannot reach. Otherwise the service could swap the file
//! between the check and the install and have root install anything.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use zt_wire::Key32;
use zt_wire::update::{Kind, Manifest, SignedManifest, this_platform};

/// The product name of this client.
pub const PRODUCT: &str = "zt-node";

/// Where and how updates are handled.
#[derive(Clone, Debug)]
pub struct UpdaterConfig {
    /// Staging directory, writable by the node only.
    pub dir: PathBuf,
    /// Release keys to trust.
    pub keys: Vec<Key32>,
    /// Version to compare offers against (this binary's, normally).
    pub current: String,
    /// Install right after staging (Windows, macOS) instead of leaving it
    /// to the root update unit (Linux).
    pub install_now: bool,
}

impl UpdaterConfig {
    /// The configuration for this build and platform.
    pub fn for_this_build(dir: PathBuf) -> Self {
        Self {
            dir,
            keys: zt_wire::update::release_keys(),
            current: env!("CARGO_PKG_VERSION").to_string(),
            install_now: !cfg!(target_os = "linux"),
        }
    }
}

fn pending(dir: &Path) -> PathBuf {
    dir.join("pending")
}

fn manifest_path(dir: &Path) -> PathBuf {
    dir.join("pending.manifest.json")
}

fn file_path(dir: &Path, m: &Manifest) -> PathBuf {
    // never trust a name from the network as a path
    let ext = match m.kind {
        Kind::Deb => "deb",
        Kind::Msi => "msi",
        Kind::Pkg => "pkg",
        Kind::Rpm => "rpm",
    };
    dir.join(format!("zentrust-{}.{ext}", m.sha256))
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("part");
    std::fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Checks an offered release and, if it is good and not staged yet, stages
/// it. `download` fetches the file by its SHA-256 (at most `max` bytes).
/// Returns the staged manifest, or `None` if nothing was to be done.
pub async fn fetch<F, Fut>(
    cfg: &UpdaterConfig,
    offer: &SignedManifest,
    download: F,
) -> Result<Option<Manifest>>
where
    F: FnOnce(String, u64) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>>>,
{
    if cfg.keys.is_empty() {
        return Ok(None);
    }
    let m = offer.verify_for(&cfg.keys, PRODUCT, &this_platform(), &cfg.current)?;
    if let Ok(staged) = std::fs::read(manifest_path(&cfg.dir))
        && let Ok(s) = serde_json::from_slice::<SignedManifest>(&staged)
        && s == *offer
        && pending(&cfg.dir).exists()
    {
        return Ok(None);
    }
    info!(version = %m.version, "downloading update");
    let data = download(m.sha256.clone(), m.size).await?;
    m.check_file(&data)?;
    std::fs::create_dir_all(&cfg.dir)?;
    write_atomic(&file_path(&cfg.dir, &m), &data)?;
    write_atomic(&manifest_path(&cfg.dir), &serde_json::to_vec(offer)?)?;
    write_atomic(&pending(&cfg.dir), m.version.as_bytes())?;
    info!(version = %m.version, "update staged");
    if cfg.install_now {
        apply(&cfg.dir, &cfg.keys, &cfg.current)?;
    }
    Ok(Some(m))
}

/// Installs the staged release, after checking it all again. Removes the
/// marker whether or not the install works, so a bad package is not retried
/// in a loop; the next offer stages it again.
pub fn apply(dir: &Path, keys: &[Key32], current: &str) -> Result<Manifest> {
    apply_with(dir, keys, current, install)
}

/// [`apply`] with the installer passed in, for tests.
fn apply_with(
    dir: &Path,
    keys: &[Key32],
    current: &str,
    install: impl FnOnce(&Manifest, &Path) -> Result<()>,
) -> Result<Manifest> {
    if !pending(dir).exists() {
        bail!("no update is staged");
    }
    let result = (|| {
        let signed: SignedManifest = serde_json::from_slice(&std::fs::read(manifest_path(dir))?)?;
        let m = signed.verify_for(keys, PRODUCT, &this_platform(), current)?;
        let data = std::fs::read(file_path(dir, &m))?;
        m.check_file(&data)?;
        let mut copy = PrivateCopy::new(dir, &m, &data)?;
        install(&m, &copy.file)?;
        copy.keep = installs_in_background(&m);
        Ok(m)
    })();
    let _ = std::fs::remove_file(pending(dir));
    match &result {
        Ok(m) => info!(version = %m.version, "update installed"),
        Err(e) => warn!(error = %e, "update not installed"),
    }
    result
}

/// The checked release, written where only this process's user can reach
/// it. On Linux that is a new 0700 directory in the temporary directory
/// (private to the update unit, which has `PrivateTmp=yes`); elsewhere the
/// service that staged the file is the one installing it, and the state
/// folder is already restricted to the system, so a fresh file next to the
/// staged one is enough. Removed when dropped.
struct PrivateCopy {
    dir: Option<PathBuf>,
    file: PathBuf,
    /// Leave the file when dropped: an installer still reads it (Windows,
    /// where msiexec runs on after this returns). [`tidy`] removes it later.
    keep: bool,
}

impl PrivateCopy {
    fn new(staging: &Path, m: &Manifest, data: &[u8]) -> Result<Self> {
        use std::io::Write as _;
        let tag = uuid::Uuid::new_v4().simple().to_string();
        let staged = file_path(Path::new(""), m);
        let ext = staged.extension().unwrap_or_default().to_string_lossy();
        let name = format!("zentrust-{}-{tag}.{ext}", m.sha256);
        #[cfg(target_os = "linux")]
        let (dir, file) = {
            use std::os::unix::fs::DirBuilderExt as _;
            let dir = std::env::temp_dir().join(format!("zentrust-update-{tag}"));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .with_context(|| format!("creating {}", dir.display()))?;
            let file = dir.join(&name);
            let _ = staging;
            (Some(dir), file)
        };
        #[cfg(not(target_os = "linux"))]
        let (dir, file) = (None, staging.join(&name));
        let copy = Self {
            dir,
            file,
            keep: false,
        };
        let mut f = std::fs::OpenOptions::new();
        f.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            f.mode(0o600);
        }
        let mut out = f
            .open(&copy.file)
            .with_context(|| format!("creating {}", copy.file.display()))?;
        out.write_all(data)?;
        out.sync_all()?;
        Ok(copy)
    }
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let _ = std::fs::remove_file(&self.file);
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_dir(d);
        }
    }
}

/// Whether [`install`] only starts the installer and returns (an MSI on
/// Windows).
fn installs_in_background(m: &Manifest) -> bool {
    cfg!(windows) && m.kind == Kind::Msi
}

/// Removes private copies an earlier background install left behind
/// (older than ten minutes, so never one an installer is still reading).
/// Run when the node starts, which after an upgrade is the new version.
pub fn tidy(dir: &Path) {
    tidy_older_than(dir, std::time::Duration::from_secs(600));
}

fn tidy_older_than(dir: &Path, age: std::time::Duration) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let old = std::time::SystemTime::now() - age;
    for e in rd.filter_map(|e| e.ok()) {
        let name = e.file_name().to_string_lossy().into_owned();
        // zentrust-<sha256>-<tag>.<ext>: a copy; the staged file has no tag
        // (msiexec's log beside it stays, for diagnosing a failed update)
        let copy = name
            .strip_prefix("zentrust-")
            .and_then(|r| r.rsplit_once('.'))
            .filter(|(_, ext)| matches!(*ext, "msi" | "pkg" | "deb"))
            .and_then(|(stem, _)| stem.split_once('-'))
            .is_some_and(|(sha, tag)| sha.len() == 64 && tag.len() == 32);
        let stale = e
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| t <= old);
        if copy && stale && std::fs::remove_file(e.path()).is_ok() {
            info!(file = %name, "removed an installed update's copy");
        }
    }
}

/// Windows: the MSI stops this very service (its ServiceControl) and waits
/// for it to stop, while the service could only stop once msiexec returned:
/// waiting here would deadlock until the MSI gives up and rolls back. So
/// msiexec starts on its own (detached, in its own process group), outlives
/// the service, replaces the files and starts the service again, or rolls
/// back and starts the old one. Its log goes next to the package.
#[cfg(windows)]
fn start_msi(file: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt as _;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    let log = file.with_extension("log");
    std::process::Command::new("msiexec")
        .arg("/i")
        .arg(file)
        .args(["/qn", "/norestart", "/l*v"])
        .arg(&log)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .context("starting msiexec")?;
    info!(log = %log.display(), "msiexec started; the service restarts when it is done");
    Ok(())
}

fn install(m: &Manifest, file: &Path) -> Result<()> {
    #[cfg(windows)]
    if installs_in_background(m) {
        return start_msi(file);
    }
    let path = file.to_string_lossy().into_owned();
    let (program, args): (&str, Vec<String>) = match m.kind {
        Kind::Deb => (
            "apt-get",
            vec![
                "install".into(),
                "-y".into(),
                "--no-install-recommends".into(),
                path,
            ],
        ),
        // dnf checks the package's dependencies; the file itself was
        // verified above
        Kind::Rpm => (
            "dnf",
            vec![
                "install".into(),
                "-y".into(),
                "--setopt=install_weak_deps=False".into(),
                path,
            ],
        ),
        Kind::Msi => (
            "msiexec",
            vec!["/i".into(), path, "/qn".into(), "/norestart".into()],
        ),
        Kind::Pkg => (
            "installer",
            vec!["-pkg".into(), path, "-target".into(), "/".into()],
        ),
    };
    let status = std::process::Command::new(program)
        .args(&args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .status()
        .with_context(|| format!("running {program}"))?;
    if !status.success() {
        bail!("{program} failed with {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use sha2::Digest;

    fn release(version: &str, data: &[u8], key: &SigningKey) -> SignedManifest {
        SignedManifest::sign(
            &Manifest {
                product: PRODUCT.into(),
                platform: this_platform(),
                version: version.into(),
                kind: zt_wire::update::kind_for(&this_platform()).expect("a supported platform"),
                file_name: "../../etc/evil".into(),
                sha256: zt_wire::update::hex(&sha2::Sha256::digest(data)),
                size: data.len() as u64,
                released_at: 0,
            },
            key,
        )
    }

    fn cfg(dir: &Path, key: &SigningKey) -> UpdaterConfig {
        UpdaterConfig {
            dir: dir.to_path_buf(),
            keys: vec![zt_wire::control::public_key(key)],
            current: "0.1.0".into(),
            install_now: false,
        }
    }

    #[tokio::test]
    async fn stages_only_good_releases() {
        let dir = std::env::temp_dir().join(format!("zt-upd-{}", uuid::Uuid::new_v4()));
        let key = SigningKey::from_bytes(&[5; 32]);
        let c = cfg(&dir, &key);
        let data = b"new client".to_vec();
        let d = data.clone();
        // good: staged under a name of our own, not the manifest's
        let m = fetch(
            &c,
            &release("0.2.0", &data, &key),
            |_, _| async move { Ok(d) },
        )
        .await
        .unwrap()
        .unwrap();
        assert!(file_path(&dir, &m).exists());
        assert!(!dir.join("../../etc/evil").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("pending")).unwrap(),
            "0.2.0"
        );
        // the same offer again: nothing to do
        let again = fetch(&c, &release("0.2.0", &data, &key), |_, _| async {
            panic!("downloaded twice")
        })
        .await
        .unwrap();
        assert!(again.is_none());
        // a file that does not match
        let e = fetch(&c, &release("0.3.0", &data, &key), |_, _| async {
            Ok(b"tampered".to_vec())
        })
        .await
        .unwrap_err();
        assert!(e.to_string().contains("does not match"), "{e}");
        // untrusted signer or older version: refused before downloading
        let rogue = SigningKey::from_bytes(&[6; 32]);
        for offer in [
            release("0.4.0", &data, &rogue),
            release("0.0.9", &data, &key),
        ] {
            assert!(
                fetch(&c, &offer, |_, _| async { panic!("downloaded") })
                    .await
                    .is_err()
            );
        }
        // no release keys built in: updates are off
        let off = UpdaterConfig {
            keys: vec![],
            ..c.clone()
        };
        assert!(
            fetch(&off, &release("0.5.0", &data, &key), |_, _| async {
                panic!()
            })
            .await
            .unwrap()
            .is_none()
        );
        // apply checks again: a file swapped after staging is refused
        let staged = file_path(&dir, &m);
        std::fs::write(&staged, b"swapped").unwrap();
        assert!(apply(&dir, &c.keys, "0.1.0").is_err());
        assert!(!dir.join("pending").exists(), "marker cleared");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The installer gets a private copy of the checked file, so whoever
    /// can write the staging directory (the node service) cannot swap the
    /// package between the check and the install.
    #[tokio::test]
    async fn installs_a_private_copy_not_the_staged_file() {
        let dir = std::env::temp_dir().join(format!("zt-upd-{}", uuid::Uuid::new_v4()));
        let key = SigningKey::from_bytes(&[7; 32]);
        let c = cfg(&dir, &key);
        let data = b"the signed package".to_vec();
        let d = data.clone();
        let m = fetch(
            &c,
            &release("0.2.0", &data, &key),
            |_, _| async move { Ok(d) },
        )
        .await
        .unwrap()
        .unwrap();
        let staged = file_path(&dir, &m);
        let mut given = None;
        let got = apply_with(&dir, &c.keys, "0.1.0", |_, file| {
            // the node service swaps the staged file mid-install
            std::fs::write(&staged, b"evil package").unwrap();
            assert_eq!(std::fs::read(file).unwrap(), data, "installer saw the swap");
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert!(!file.starts_with(&dir), "copy is outside the staging dir");
                let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode(file), 0o600);
                assert_eq!(mode(file.parent().unwrap()), 0o700);
            }
            given = Some(file.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert_eq!(got.version, "0.2.0");
        let given = given.unwrap();
        if installs_in_background(&m) {
            // Windows: msiexec still reads the copy after apply returns; the
            // next start removes it, and only it
            assert!(given.exists(), "copy removed under the running installer");
            tidy(&dir);
            assert!(given.exists(), "a fresh copy was tidied away");
            tidy_older_than(&dir, std::time::Duration::ZERO);
            assert!(!given.exists(), "stale copy left behind");
            assert!(staged.exists(), "tidy removed the staged file");
        } else {
            assert!(!given.exists(), "private copy removed afterwards");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

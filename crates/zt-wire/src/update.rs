//! Signed software updates.
//!
//! A release is described by a manifest signed with an offline Ed25519
//! release key. Devices trust only release keys compiled into them, never a
//! key the controller hands out, so a compromised controller can withhold
//! updates but cannot push software of its own. The controller only stores
//! and serves the files; every device checks the manifest signature, its
//! platform, that the version is newer than its own (no downgrades) and the
//! file's SHA-256 before installing.

use crate::Key32;
use crate::control::{sign_ctx, verify_ctx};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

const MANIFEST_CONTEXT: &[u8] = b"zentrust update manifest v1\0";

/// Release keys this build trusts: base64 Ed25519 public keys, separated by
/// commas, from `ZT_RELEASE_KEYS` at build time. Empty in development
/// builds, which therefore never install updates.
pub fn release_keys() -> Vec<Key32> {
    option_env!("ZT_RELEASE_KEYS")
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .filter_map(|s| Key32::from_base64(s.trim()))
        .collect()
}

/// The platform this binary was built for, such as `linux-x86_64`.
///
/// A Linux client built for RPM-based distributions
/// (`ZT_PACKAGE_FORMAT=rpm` at build time) reports `linux-x86_64-rpm`, so the
/// controller offers it RPM releases and never Debian ones; earlier clients
/// and Debian builds keep `linux-x86_64`.
pub fn this_platform() -> String {
    platform_for(
        std::env::consts::OS,
        std::env::consts::ARCH,
        option_env!("ZT_PACKAGE_FORMAT"),
    )
}

/// The platform name for an OS, architecture and Linux package format.
pub fn platform_for(os: &str, arch: &str, package_format: Option<&str>) -> String {
    match package_format {
        Some("rpm") if os == "linux" => format!("{os}-{arch}-rpm"),
        _ => format!("{os}-{arch}"),
    }
}

/// The installer kind a platform uses: Debian packages on Linux (RPM
/// packages on `linux-<arch>-rpm`), Windows Installer on Windows, installer
/// packages on macOS.
pub fn kind_for(platform: &str) -> Option<Kind> {
    match platform.split_once('-')?.0 {
        "linux" if platform.ends_with("-rpm") => Some(Kind::Rpm),
        "linux" => Some(Kind::Deb),
        "windows" => Some(Kind::Msi),
        "macos" => Some(Kind::Pkg),
        _ => None,
    }
}

/// What kind of installer the file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Debian package.
    Deb,
    /// Windows Installer package.
    Msi,
    /// macOS installer package.
    Pkg,
    /// RPM package (RHEL, Fedora and their rebuilds).
    Rpm,
}

/// One release file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// `zt-node` or `zt-controller`.
    pub product: String,
    /// `linux-x86_64`, `windows-x86_64`, `macos-aarch64`, ...
    pub platform: String,
    /// Semantic version, such as `0.3.1`.
    pub version: String,
    /// Installer kind.
    pub kind: Kind,
    /// File name, for the person reading logs.
    pub file_name: String,
    /// Hex SHA-256 of the file.
    pub sha256: String,
    /// File size in bytes.
    pub size: u64,
    /// When it was signed (Unix seconds).
    pub released_at: u64,
}

/// A manifest and its signature, as files and messages carry it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    /// Base64 of the manifest JSON.
    pub body: String,
    /// Base64 Ed25519 signature over the context and the JSON.
    pub sig: String,
    /// Base64 public key that signed it (a hint; trust comes from the list).
    pub key: String,
}

/// Why a manifest was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    /// Not well-formed.
    #[error("manifest is malformed")]
    Malformed,
    /// No trusted release key signed it.
    #[error("manifest is not signed by a trusted release key")]
    Untrusted,
    /// For another product or platform.
    #[error("manifest is for {0}, not this device")]
    WrongTarget(String),
    /// Not newer than what runs.
    #[error("version {0} is not newer than {1}")]
    NotNewer(String, String),
    /// The file does not match.
    #[error("file does not match the manifest")]
    FileMismatch,
}

impl SignedManifest {
    /// Signs `m` with `key`.
    pub fn sign(m: &Manifest, key: &SigningKey) -> Self {
        let json = serde_json::to_vec(m).expect("manifest serialises");
        Self {
            body: STANDARD.encode(&json),
            sig: STANDARD.encode(sign_ctx(key, MANIFEST_CONTEXT, &json)),
            key: crate::control::public_key(key).to_base64(),
        }
    }

    /// Checks the signature against `trusted` keys, then parses.
    pub fn verify(&self, trusted: &[Key32]) -> Result<Manifest, UpdateError> {
        let json = STANDARD
            .decode(&self.body)
            .map_err(|_| UpdateError::Malformed)?;
        let sig: [u8; 64] = STANDARD
            .decode(&self.sig)
            .ok()
            .and_then(|s| s.try_into().ok())
            .ok_or(UpdateError::Malformed)?;
        if !trusted
            .iter()
            .any(|k| verify_ctx(k, MANIFEST_CONTEXT, &json, &sig))
        {
            return Err(UpdateError::Untrusted);
        }
        let m: Manifest = serde_json::from_slice(&json).map_err(|_| UpdateError::Malformed)?;
        if parse_version(&m.version).is_none()
            || m.sha256.len() != 64
            || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(UpdateError::Malformed);
        }
        Ok(m)
    }

    /// Like [`SignedManifest::verify`], and also checks that the release is
    /// `product` for `platform`, in that platform's installer kind, and
    /// newer than `current`.
    pub fn verify_for(
        &self,
        trusted: &[Key32],
        product: &str,
        platform: &str,
        current: &str,
    ) -> Result<Manifest, UpdateError> {
        let m = self.verify(trusted)?;
        if m.product != product || m.platform != platform || kind_for(platform) != Some(m.kind) {
            return Err(UpdateError::WrongTarget(format!(
                "{} on {}",
                m.product, m.platform
            )));
        }
        if compare_versions(&m.version, current) != Some(Ordering::Greater) {
            return Err(UpdateError::NotNewer(m.version, current.to_string()));
        }
        Ok(m)
    }
}

impl Manifest {
    /// Checks that `data` is the file this manifest describes.
    pub fn check_file(&self, data: &[u8]) -> Result<(), UpdateError> {
        use sha2::Digest;
        let got = hex(&sha2::Sha256::digest(data));
        if data.len() as u64 != self.size || !got.eq_ignore_ascii_case(&self.sha256) {
            return Err(UpdateError::FileMismatch);
        }
        Ok(())
    }
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `1.2.3` (pre-release and build suffixes after `-` or `+` are ignored for
/// ordering, and a pre-release sorts before its release).
fn parse_version(v: &str) -> Option<([u64; 3], bool)> {
    let (core, pre) = match v.split_once(['-', '+']) {
        Some((c, rest)) => (c, v[c.len()..].starts_with('-') && !rest.is_empty()),
        None => (v, false),
    };
    let mut out = [0u64; 3];
    let mut parts = core.split('.');
    for slot in &mut out {
        *slot = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((out, pre))
}

/// Orders two versions; `None` if either does not parse.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let (va, pa) = parse_version(a)?;
    let (vb, pb) = parse_version(b)?;
    Some(va.cmp(&vb).then(pb.cmp(&pa)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::public_key;

    #[test]
    fn platforms() {
        assert_eq!(platform_for("linux", "x86_64", None), "linux-x86_64");
        assert_eq!(platform_for("linux", "x86_64", Some("deb")), "linux-x86_64");
        assert_eq!(
            platform_for("linux", "x86_64", Some("rpm")),
            "linux-x86_64-rpm"
        );
        // the package format only means something on Linux
        assert_eq!(
            platform_for("windows", "x86_64", Some("rpm")),
            "windows-x86_64"
        );
        assert_eq!(serde_json::to_string(&Kind::Rpm).unwrap(), "\"rpm\"");
        // each Linux build takes only its own package format
        assert_eq!(kind_for("linux-x86_64"), Some(Kind::Deb));
        assert_eq!(kind_for("linux-x86_64-rpm"), Some(Kind::Rpm));
        assert_eq!(kind_for("windows-x86_64"), Some(Kind::Msi));
    }

    fn manifest(version: &str, data: &[u8]) -> Manifest {
        use sha2::Digest;
        Manifest {
            product: "zt-node".into(),
            platform: "linux-x86_64".into(),
            version: version.into(),
            kind: Kind::Deb,
            file_name: "zentrust-node.deb".into(),
            sha256: hex(&sha2::Sha256::digest(data)),
            size: data.len() as u64,
            released_at: 1,
        }
    }

    #[test]
    fn only_trusted_newer_matching_releases_pass() {
        let release = SigningKey::from_bytes(&[1; 32]);
        let rogue = SigningKey::from_bytes(&[2; 32]);
        let trusted = [public_key(&release)];
        let data = b"package bytes";
        let m = manifest("0.2.0", data);
        let s = SignedManifest::sign(&m, &release);
        let got = s
            .verify_for(&trusted, "zt-node", "linux-x86_64", "0.1.9")
            .unwrap();
        got.check_file(data).unwrap();
        assert_eq!(got.check_file(b"other"), Err(UpdateError::FileMismatch));
        // signed by someone else, even if the signer names itself
        let forged = SignedManifest::sign(&m, &rogue);
        assert_eq!(forged.verify(&trusted), Err(UpdateError::Untrusted));
        assert_eq!(s.verify(&[]), Err(UpdateError::Untrusted));
        // body swapped under a valid signature
        let mut swapped = s.clone();
        swapped.body = SignedManifest::sign(&manifest("9.9.9", data), &rogue).body;
        assert_eq!(swapped.verify(&trusted), Err(UpdateError::Untrusted));
        // downgrades and re-installs refused
        assert!(matches!(
            s.verify_for(&trusted, "zt-node", "linux-x86_64", "0.2.0"),
            Err(UpdateError::NotNewer(..))
        ));
        assert!(matches!(
            s.verify_for(&trusted, "zt-node", "windows-x86_64", "0.1.0"),
            Err(UpdateError::WrongTarget(_))
        ));
        assert!(matches!(
            s.verify_for(&trusted, "zt-controller", "linux-x86_64", "0.1.0"),
            Err(UpdateError::WrongTarget(_))
        ));
        // a release in another platform's installer kind is refused, even
        // when signed for this platform
        for kind in [Kind::Msi, Kind::Pkg] {
            let odd = SignedManifest::sign(&Manifest { kind, ..m.clone() }, &release);
            assert!(matches!(
                odd.verify_for(&trusted, "zt-node", "linux-x86_64", "0.1.9"),
                Err(UpdateError::WrongTarget(_))
            ));
        }
    }

    #[test]
    fn installer_kind_per_platform() {
        assert_eq!(kind_for("linux-x86_64"), Some(Kind::Deb));
        assert_eq!(kind_for("linux-aarch64"), Some(Kind::Deb));
        assert_eq!(kind_for("windows-x86_64"), Some(Kind::Msi));
        assert_eq!(kind_for("macos-aarch64"), Some(Kind::Pkg));
        assert_eq!(kind_for("freebsd-x86_64"), None);
        assert_eq!(kind_for("linux"), None);
    }

    #[test]
    fn version_order() {
        use Ordering::*;
        assert_eq!(compare_versions("0.10.0", "0.9.9"), Some(Greater));
        assert_eq!(compare_versions("1.0.0-rc.1", "1.0.0"), Some(Less));
        assert_eq!(compare_versions("1.0.0+build5", "1.0.0"), Some(Equal));
        assert_eq!(compare_versions("1.0", "1.0.0"), None);
        assert_eq!(compare_versions("1.0.0.1", "1.0.0"), None);
    }
}

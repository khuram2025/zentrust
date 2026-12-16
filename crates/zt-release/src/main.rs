//! `zt-release`: makes release keys and signs update manifests.
//!
//! Run it on the offline signing machine. The private key never needs to be
//! anywhere else: devices carry the public key, compiled in through
//! `ZT_RELEASE_KEYS` at build time.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sha2::Digest;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use zt_wire::update::{Kind, Manifest, SignedManifest, hex};

#[derive(Parser)]
#[command(version, about = "ZenTrust release signing")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a release key. Prints the public key for ZT_RELEASE_KEYS.
    Keygen {
        /// Where to write the private key (mode 0600; must not exist).
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a release file; writes `<file>.manifest.json`.
    Sign {
        #[arg(long)]
        key: PathBuf,
        /// `zt-node` or `zt-controller`.
        #[arg(long)]
        product: String,
        /// Such as `linux-x86_64` (Debian), `linux-x86_64-rpm` or
        /// `windows-x86_64`.
        #[arg(long)]
        platform: String,
        #[arg(long)]
        version: String,
        file: PathBuf,
    },
    /// Check a manifest against public keys and its file.
    Verify {
        /// Base64 public key (repeat for several).
        #[arg(long = "trust", required = true)]
        trust: Vec<String>,
        manifest: PathBuf,
        file: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    match Args::parse().cmd {
        Cmd::Keygen { out } => {
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&out)
                .with_context(|| format!("creating {}", out.display()))?;
            f.write_all(&seed)?;
            f.sync_all()?;
            let pk = zt_wire::control::public_key(&SigningKey::from_bytes(&seed));
            println!("{}", pk.to_base64());
            Ok(())
        }
        Cmd::Sign {
            key,
            product,
            platform,
            version,
            file,
        } => {
            let seed: [u8; 32] = fs::read(&key)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("{} must hold 32 bytes", key.display()))?;
            let data = fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let file_name = file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let kind = match file.extension().and_then(|e| e.to_str()) {
                Some("deb") => Kind::Deb,
                Some("msi") => Kind::Msi,
                Some("pkg") => Kind::Pkg,
                Some("rpm") => Kind::Rpm,
                _ => bail!("release files are .deb, .rpm, .msi or .pkg"),
            };
            if zt_wire::update::compare_versions(&version, &version).is_none() {
                bail!("versions look like 1.2.3");
            }
            let m = Manifest {
                product,
                platform,
                version,
                kind,
                file_name,
                sha256: hex(&sha2::Sha256::digest(&data)),
                size: data.len() as u64,
                released_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs(),
            };
            let signed = SignedManifest::sign(&m, &SigningKey::from_bytes(&seed));
            let out = PathBuf::from(format!("{}.manifest.json", file.display()));
            fs::write(&out, serde_json::to_vec_pretty(&signed)?)?;
            println!("{}", out.display());
            Ok(())
        }
        Cmd::Verify {
            trust,
            manifest,
            file,
        } => {
            let keys = trust
                .iter()
                .map(|k| zt_wire::Key32::from_base64(k).context("--trust is not a base64 key"))
                .collect::<Result<Vec<_>>>()?;
            let s: SignedManifest = serde_json::from_slice(&fs::read(&manifest)?)?;
            let m = s.verify(&keys)?;
            if let Some(f) = file {
                m.check_file(&fs::read(&f)?)?;
            }
            println!(
                "{} {} for {}: good signature",
                m.product, m.version, m.platform
            );
            Ok(())
        }
    }
}

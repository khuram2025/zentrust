//! `zt-lock`: the administrator's side of the network lock.
//!
//! Lock keys live with administrators (a laptop, a hardware-backed machine),
//! never on the controller. The workflow:
//!
//! 1. `zt-lock keygen --out lock.key` on each administrator's machine.
//! 2. `zt-lock init --key lock.key --trust <other admins' keys>` prints the
//!    genesis; upload it in the console (Network lock) or to
//!    `POST /api/lock/updates`.
//! 3. Download the lock file from the console (`GET /api/lock`) and run
//!    `zt-lock sign --key lock.key --lock lock.json --all-unsigned`; upload
//!    the signatures (`POST /api/lock/signatures`). Check the device names
//!    and keys it prints against the devices you expect.
//! 4. `zt-lock update` adds or removes lock keys, or lifts the lock.
//!
//! Every command that reads a lock file verifies its chain first and refuses
//! to sign unless this key is trusted by it.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zt_wire::Key32;
use zt_wire::lock::{LockState, LockUpdate, apply, sign_device};

#[derive(Parser)]
#[command(version, about = "ZenTrust network lock")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a lock key. Prints its public key.
    Keygen {
        /// Where to write the private key (mode 0600; must not exist).
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public key of a lock key.
    Public {
        #[arg(long)]
        key: PathBuf,
    },
    /// Start the lock: prints the genesis update (JSON).
    Init {
        #[arg(long)]
        key: PathBuf,
        /// Further trusted lock keys (base64), for example other
        /// administrators' or a key kept in a safe for recovery.
        #[arg(long = "trust")]
        trust: Vec<String>,
    },
    /// Show and verify a lock file downloaded from the controller.
    Show {
        #[arg(long)]
        lock: PathBuf,
    },
    /// Change the trusted keys, or lift the lock: prints the update (JSON).
    Update {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        lock: PathBuf,
        #[arg(long = "add")]
        add: Vec<String>,
        #[arg(long = "remove")]
        remove: Vec<String>,
        /// Lift the lock (no trusted keys; devices stop checking).
        #[arg(long, conflicts_with_all = ["add", "remove"])]
        disable: bool,
    },
    /// Sign devices: prints the signatures (JSON) to upload.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        lock: PathBuf,
        /// Device id or exact name (repeat for several).
        #[arg(long = "device")]
        devices: Vec<String>,
        /// Every approved device that has no valid signature yet.
        #[arg(long)]
        all_unsigned: bool,
    },
}

fn load_key(path: &Path) -> Result<SigningKey> {
    let b = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let seed: [u8; 32] = b
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} is not a lock key", path.display()))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_key(s: &str) -> Result<Key32> {
    Key32::from_base64(s.trim()).with_context(|| format!("{s} is not a base64 public key"))
}

/// Reads a lock file (the JSON `GET /api/lock` returns) and verifies its
/// chain. Returns the state and the file.
fn load_lock(path: &Path) -> Result<(LockState, Value)> {
    let v: Value = serde_json::from_slice(&fs::read(path)?)
        .with_context(|| format!("{} is not a lock file", path.display()))?;
    let chain: Vec<LockUpdate> =
        serde_json::from_value(v["chain"].clone()).context("the lock file has no valid chain")?;
    let state = apply(None, &chain)?.context("the network lock has not been set up")?;
    Ok((state, v))
}

fn emit(v: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn main() -> Result<()> {
    match Args::parse().cmd {
        Cmd::Keygen { out } => {
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o
                .open(&out)
                .with_context(|| format!("creating {}", out.display()))?;
            f.write_all(&seed)?;
            f.sync_all()?;
            println!(
                "{}",
                zt_wire::control::public_key(&SigningKey::from_bytes(&seed)).to_base64()
            );
            Ok(())
        }
        Cmd::Public { key } => {
            println!(
                "{}",
                zt_wire::control::public_key(&load_key(&key)?).to_base64()
            );
            Ok(())
        }
        Cmd::Init { key, trust } => {
            let k = load_key(&key)?;
            let mut keys = vec![zt_wire::control::public_key(&k)];
            for t in &trust {
                let t = parse_key(t)?;
                if !keys.contains(&t) {
                    keys.push(t);
                }
            }
            emit(&LockUpdate::sign(LockState { version: 1, keys }, &k))
        }
        Cmd::Show { lock } => {
            let (s, v) = load_lock(&lock)?;
            println!(
                "version {} ({})",
                s.version,
                if s.enabled() { "on" } else { "off" }
            );
            for k in &s.keys {
                println!("  trusted key {}", k.to_base64());
            }
            for d in v["devices"].as_array().into_iter().flatten() {
                println!(
                    "  {} {:<24} {}",
                    if d["signed"].as_bool() == Some(true) {
                        "signed  "
                    } else {
                        "UNSIGNED"
                    },
                    d["name"].as_str().unwrap_or("?"),
                    d["wg_key"].as_str().unwrap_or("?")
                );
            }
            Ok(())
        }
        Cmd::Update {
            key,
            lock,
            add,
            remove,
            disable,
        } => {
            let k = load_key(&key)?;
            let (s, _) = load_lock(&lock)?;
            let me = zt_wire::control::public_key(&k);
            if !s.keys.contains(&me) {
                bail!("this key is not trusted by lock version {}", s.version);
            }
            let mut keys = if disable { vec![] } else { s.keys.clone() };
            for a in &add {
                let a = parse_key(a)?;
                if !keys.contains(&a) {
                    keys.push(a);
                }
            }
            for r in &remove {
                let r = parse_key(r)?;
                keys.retain(|k| *k != r);
            }
            if !disable && keys.is_empty() {
                bail!("that would remove every key; use --disable to lift the lock");
            }
            emit(&LockUpdate::sign(
                LockState {
                    version: s.version + 1,
                    keys,
                },
                &k,
            ))
        }
        Cmd::Sign {
            key,
            lock,
            devices,
            all_unsigned,
        } => {
            let k = load_key(&key)?;
            let (s, v) = load_lock(&lock)?;
            if !s.enabled() {
                bail!("the network lock is off");
            }
            if !s.keys.contains(&zt_wire::control::public_key(&k)) {
                bail!("this key is not trusted by lock version {}", s.version);
            }
            if devices.is_empty() && !all_unsigned {
                bail!("name devices with --device, or give --all-unsigned");
            }
            let mut out = Vec::new();
            for d in v["devices"].as_array().into_iter().flatten() {
                let id = d["id"].as_str().unwrap_or_default();
                let name = d["name"].as_str().unwrap_or_default();
                let picked = devices.iter().any(|x| x == id || x == name)
                    || (all_unsigned && d["signed"].as_bool() != Some(true));
                if !picked {
                    continue;
                }
                let wg = parse_key(d["wg_key"].as_str().unwrap_or_default())?;
                let disco = parse_key(d["disco_key"].as_str().unwrap_or_default())?;
                let device_id: uuid::Uuid = id.parse().context("device id")?;
                eprintln!("signing {name} ({device_id}) wg {}", wg.to_base64());
                out.push(serde_json::json!({
                    "device_id": device_id,
                    "signature": sign_device(&k, &wg, &disco),
                }));
            }
            for want in &devices {
                if !v["devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|d| d["id"].as_str() == Some(want) || d["name"].as_str() == Some(want))
                {
                    bail!("no approved device {want} in the lock file");
                }
            }
            emit(&out)
        }
    }
}

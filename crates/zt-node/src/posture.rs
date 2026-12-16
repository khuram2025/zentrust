//! Device posture checks.
//!
//! The controller lists the checks in the network map; the node runs them
//! every few minutes and reports the results on the control channel. Rules
//! can require checks, and failing a required check quarantines the device.
//!
//! Results are reported by the device itself, so a device that an attacker
//! fully controls can lie. Posture raises the bar for ordinary drift
//! (firewall turned off, encryption missing, EDR agent stopped); it does not
//! replace endpoint protection.

use sha2::{Digest, Sha256};
use std::process::Command;
use std::time::Duration;
use zt_wire::control::{CheckKind, PostureCheck, PostureResult};

/// Runs every check. Blocking: call from a blocking thread.
pub fn run_all(checks: &[PostureCheck]) -> Vec<PostureResult> {
    checks
        .iter()
        .map(|c| {
            let (ok, detail) = run(&c.kind);
            PostureResult {
                name: c.name.clone(),
                ok,
                detail,
            }
        })
        .collect()
}

fn run(kind: &CheckKind) -> (bool, String) {
    match kind {
        CheckKind::ClientVersion { min } => {
            let have = env!("CARGO_PKG_VERSION");
            (
                version_at_least(have, min),
                format!("client {have}, need {min}"),
            )
        }
        CheckKind::OsVersion {
            min_windows_build,
            min_linux_kernel,
            min_macos,
        } => os_version(
            *min_windows_build,
            min_linux_kernel.as_deref(),
            min_macos.as_deref(),
        ),
        CheckKind::Firewall => firewall(),
        CheckKind::DiskEncryption => disk_encryption(),
        CheckKind::Process { names } => process(names),
        CheckKind::File { path, sha256 } => file(path, sha256.as_deref()),
    }
}

/// Compares dotted numeric versions; trailing text such as `-45-generic`
/// is ignored.
pub fn version_at_least(have: &str, min: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit() && c != '.')
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (mut a, mut b) = (parse(have), parse(min));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a >= b
}

/// Runs a program with a time limit and returns its standard output.
fn output(program: &str, args: &[&str]) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn os_version(
    min_build: Option<u32>,
    min_kernel: Option<&str>,
    min_macos: Option<&str>,
) -> (bool, String) {
    if cfg!(windows) {
        let Some(min) = min_build else {
            return (true, "no Windows requirement".into());
        };
        // "Microsoft Windows [Version 10.0.19045.4529]"
        let build = output("cmd", &["/C", "ver"]).and_then(|v| {
            let inner = v.split("Version ").nth(1)?;
            inner
                .split('.')
                .nth(2)?
                .trim_end_matches(']')
                .parse::<u32>()
                .ok()
        });
        match build {
            Some(b) => (b >= min, format!("build {b}, need {min}")),
            None => (false, "could not read the Windows build".into()),
        }
    } else if cfg!(target_os = "linux") {
        let Some(min) = min_kernel else {
            return (true, "no Linux requirement".into());
        };
        match std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            Ok(k) => {
                let k = k.trim();
                (version_at_least(k, min), format!("kernel {k}, need {min}"))
            }
            Err(_) => (false, "could not read the kernel version".into()),
        }
    } else if cfg!(target_os = "macos") {
        let Some(min) = min_macos else {
            return (true, "no macOS requirement".into());
        };
        match output("sw_vers", &["-productVersion"]) {
            Some(v) if !v.trim().is_empty() => {
                let v = v.trim();
                (version_at_least(v, min), format!("macOS {v}, need {min}"))
            }
            _ => (false, "could not read the macOS version".into()),
        }
    } else {
        (false, "not supported on this platform".into())
    }
}

fn firewall() -> (bool, String) {
    if cfg!(windows) {
        let Some(out) = output("netsh", &["advfirewall", "show", "allprofiles", "state"]) else {
            return (false, "netsh failed".into());
        };
        let states: Vec<bool> = out
            .lines()
            .filter(|l| l.trim_start().starts_with("State"))
            .map(|l| l.trim_end().ends_with("ON"))
            .collect();
        let on = !states.is_empty() && states.iter().all(|s| *s);
        (
            on,
            format!(
                "{} of {} profiles on",
                states.iter().filter(|s| **s).count(),
                states.len()
            ),
        )
    } else if cfg!(target_os = "linux") {
        if let Some(r) = output("nft", &["list", "ruleset"]) {
            let input_drop = r.lines().any(|l| {
                let l = l.trim();
                l.contains("hook input")
                    && (l.contains("policy drop") || l.contains("policy reject"))
            });
            if input_drop {
                return (true, "nftables input policy drops".into());
            }
        }
        if let Some(s) = output("ufw", &["status"])
            && s.contains("Status: active")
        {
            return (true, "ufw active".into());
        }
        if let Some(s) = output("firewall-cmd", &["--state"])
            && s.trim() == "running"
        {
            return (true, "firewalld running".into());
        }
        if let Some(s) = output("iptables", &["-S", "INPUT"])
            && s.lines().any(|l| l.trim() == "-P INPUT DROP")
        {
            return (true, "iptables INPUT policy DROP".into());
        }
        (false, "no host firewall drops inbound traffic".into())
    } else if cfg!(target_os = "macos") {
        // "Firewall is enabled. (State = 1)"; 2 means block all incoming
        match output(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--getglobalstate"],
        ) {
            Some(s) if s.contains("enabled") => (true, "application firewall on".into()),
            Some(_) => (false, "application firewall off".into()),
            None => (false, "could not read the firewall state".into()),
        }
    } else {
        (false, "not supported on this platform".into())
    }
}

/// Whether a device-mapper device is, or sits on, a dm-crypt mapping.
#[cfg(target_os = "linux")]
fn dm_encrypted(dm: &str, depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    let base = format!("/sys/block/{dm}");
    if std::fs::read_to_string(format!("{base}/dm/uuid")).is_ok_and(|u| u.starts_with("CRYPT-")) {
        return true;
    }
    std::fs::read_dir(format!("{base}/slaves"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .any(|e| dm_encrypted(&e.file_name().to_string_lossy(), depth + 1))
        })
        .unwrap_or(false)
}

fn disk_encryption() -> (bool, String) {
    if cfg!(windows) {
        let ps = output(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus",
            ],
        );
        return match ps.as_deref().map(str::trim) {
            Some("On") => (true, "BitLocker protection on".into()),
            Some(s) if !s.is_empty() => (false, format!("BitLocker protection {s}")),
            _ => (false, "could not read BitLocker status".into()),
        };
    }
    if cfg!(target_os = "macos") {
        return match output("fdesetup", &["status"]) {
            Some(s) if s.contains("FileVault is On") => (true, "FileVault on".into()),
            Some(s) if !s.trim().is_empty() => (false, s.trim().to_string()),
            _ => (false, "could not read FileVault status".into()),
        };
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
            return (false, "cannot read mounts".into());
        };
        let Some(dev) = mounts.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            let (d, m) = (f.next()?, f.next()?);
            (m == "/").then(|| d.to_string())
        }) else {
            return (false, "root file system not found".into());
        };
        let real = std::fs::canonicalize(&dev)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or(dev.clone());
        let name = real.trim_start_matches("/dev/");
        if name.starts_with("dm-") && dm_encrypted(name, 0) {
            return (true, format!("{dev} is on dm-crypt"));
        }
        (false, format!("{dev} is not encrypted"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        (false, "not supported on this platform".into())
    }
}

fn running_processes() -> Vec<String> {
    if cfg!(windows) {
        output("tasklist", &["/FO", "CSV", "/NH"])
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split(',').next())
            .map(|n| n.trim_matches('"').to_ascii_lowercase())
            .collect()
    } else if cfg!(target_os = "macos") {
        // executable names without their path
        output("ps", &["-axco", "comm="])
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect()
    } else {
        std::fs::read_dir("/proc")
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .bytes()
                            .all(|b| b.is_ascii_digit())
                    })
                    .filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok())
                    .map(|c| c.trim().to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Whether `want` names `have`. Linux truncates process names to 15
/// characters; Windows names end in `.exe`.
fn same_process(have: &str, want: &str) -> bool {
    let want = want.to_ascii_lowercase();
    let want = want.strip_suffix(".exe").unwrap_or(&want);
    let have = have.strip_suffix(".exe").unwrap_or(have);
    have == want || (have.len() == 15 && want.starts_with(have))
}

fn process(names: &[String]) -> (bool, String) {
    let procs = running_processes();
    match names
        .iter()
        .find(|n| procs.iter().any(|p| same_process(p, n)))
    {
        Some(n) => (true, format!("{n} is running")),
        None => (false, format!("none of {} is running", names.join(", "))),
    }
}

fn file(path: &str, sha256: Option<&str>) -> (bool, String) {
    let Ok(meta) = std::fs::metadata(path) else {
        return (false, format!("{path} is missing"));
    };
    if !meta.is_file() {
        return (false, format!("{path} is not a file"));
    }
    let Some(want) = sha256 else {
        return (true, format!("{path} exists"));
    };
    if meta.len() > 256 * 1024 * 1024 {
        return (false, format!("{path} is too large to hash"));
    }
    match std::fs::read(path) {
        Ok(bytes) => {
            let got: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if got.eq_ignore_ascii_case(want) {
                (true, format!("{path} matches"))
            } else {
                (false, format!("{path} has SHA-256 {got}"))
            }
        }
        Err(e) => (false, format!("cannot read {path}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(version_at_least("6.8.0-45-generic", "6.8"));
        assert!(!version_at_least("6.5.13", "6.8"));
        assert!(version_at_least("0.0.1", "0.0.1"));
        assert!(!version_at_least("0.0.1", "0.1"));
        assert!(version_at_least("10.0.19045", "10.0.19044"));
    }

    #[test]
    fn process_names() {
        assert!(same_process("falcon-sensor", "falcon-sensor"));
        assert!(!same_process("csfalconservic", "CSFalconService.exe"));
        assert!(same_process("csfalconservice", "CSFalconService.exe"));
        // truncated comm
        assert!(same_process("very-long-agent", "very-long-agent-daemon"));
    }

    #[test]
    fn files_and_processes_on_this_machine() {
        let dir = std::env::temp_dir().join(format!("zt-posture-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("marker");
        std::fs::write(&f, b"abc").unwrap();
        let p = f.to_string_lossy().into_owned();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let results = run_all(&[
            PostureCheck {
                name: "f".into(),
                kind: CheckKind::File {
                    path: p.clone(),
                    sha256: Some(abc.into()),
                },
            },
            PostureCheck {
                name: "g".into(),
                kind: CheckKind::File {
                    path: p.clone(),
                    sha256: Some("00".repeat(32)),
                },
            },
            PostureCheck {
                name: "h".into(),
                kind: CheckKind::File {
                    path: format!("{p}.missing"),
                    sha256: None,
                },
            },
            PostureCheck {
                name: "v".into(),
                kind: CheckKind::ClientVersion {
                    min: "0.0.1".into(),
                },
            },
            PostureCheck {
                name: "p".into(),
                kind: CheckKind::Process {
                    names: vec!["no-such-process-zt".into()],
                },
            },
        ]);
        let ok: Vec<bool> = results.iter().map(|r| r.ok).collect();
        assert_eq!(ok, vec![true, false, false, true, false], "{results:?}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

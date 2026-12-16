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
        CheckKind::ScreenLock { max_idle_minutes } => screen_lock(*max_idle_minutes),
        CheckKind::SecureBoot => secure_boot(),
        CheckKind::Tpm => tpm(),
        CheckKind::Domain { domain } => joined_domain(domain.as_deref()),
        CheckKind::Registry { key, value, equals } => registry(key, value, equals.as_deref()),
        CheckKind::Unsupported => (
            false,
            format!(
                "client {} does not know this check; update the client",
                env!("CARGO_PKG_VERSION")
            ),
        ),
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

/// Runs a PowerShell command and returns its trimmed output.
fn powershell(command: &str) -> Option<String> {
    output(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", command],
    )
    .map(|s| s.trim().to_string())
}

/// One value from `reg query <key> /v <value>`: its type and data.
fn reg_value(key: &str, value: &str) -> Option<(String, String)> {
    let out = output("reg", &["query", key, "/v", value])?;
    parse_reg_query(&out, value)
}

/// Finds `    <value>    REG_<TYPE>    <data>` in `reg query` output.
fn parse_reg_query(out: &str, value: &str) -> Option<(String, String)> {
    out.lines().find_map(|l| {
        let l = l.trim_start();
        if !l.get(..value.len())?.eq_ignore_ascii_case(value) {
            return None;
        }
        let rest = l.get(value.len()..)?;
        // the name must end here
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let rest = rest.trim_start();
        let ty_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let ty = &rest[..ty_end];
        if !ty.starts_with("REG_") {
            return None;
        }
        Some((ty.to_string(), rest[ty_end..].trim().to_string()))
    })
}

/// Reads `0x1A` or `26`.
fn reg_number(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Whether registry data matches what the administrator asked for.
fn reg_matches(ty: &str, data: &str, want: &str) -> bool {
    if matches!(ty, "REG_DWORD" | "REG_QWORD") {
        return reg_number(data).is_some() && reg_number(data) == reg_number(want);
    }
    data.trim().eq_ignore_ascii_case(want.trim())
}

fn registry(key: &str, value: &str, equals: Option<&str>) -> (bool, String) {
    if !cfg!(windows) {
        return (false, "registry checks run on Windows only".into());
    }
    match reg_value(key, value) {
        None => (false, format!("{value} is not set under {key}")),
        Some((ty, data)) => match equals {
            None => (true, format!("{value} is set ({ty})")),
            Some(want) if reg_matches(&ty, &data, want) => (true, format!("{value} is {data}")),
            Some(want) => (false, format!("{value} is {data}, need {want}")),
        },
    }
}

/// Seconds as a short text.
fn idle_text(secs: u64) -> String {
    if secs.is_multiple_of(60) {
        format!("{} min", secs / 60)
    } else {
        format!("{secs} s")
    }
}

/// Judges one idle limit against the administrator's maximum.
fn lock_within(secs: u64, max_minutes: Option<u32>, what: &str) -> (bool, String) {
    if secs == 0 {
        return (false, format!("{what}: never locks"));
    }
    match max_minutes {
        Some(m) if secs > u64::from(m) * 60 => (
            false,
            format!("{what}: locks after {}, need {m} min", idle_text(secs)),
        ),
        _ => (true, format!("{what}: locks after {}", idle_text(secs))),
    }
}

/// GNOME settings of one user, read as that user (the service runs as
/// root). Reading needs no session bus.
#[cfg(target_os = "linux")]
fn gnome_lock(user: &str) -> Option<(bool, u64)> {
    let get = |schema: &str, key: &str| {
        output(
            "runuser",
            &["-u", user, "--", "gsettings", "get", schema, key],
        )
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    };
    let enabled = get("org.gnome.desktop.screensaver", "lock-enabled")? == "true";
    // "uint32 300"
    let idle: u64 = get("org.gnome.desktop.session", "idle-delay")?
        .rsplit(' ')
        .next()?
        .parse()
        .ok()?;
    // lock-delay is the grace after the screen blanks
    let delay: u64 = get("org.gnome.desktop.screensaver", "lock-delay")
        .and_then(|s| s.rsplit(' ').next()?.parse().ok())
        .unwrap_or(0);
    Some((enabled, if idle == 0 { 0 } else { idle + delay }))
}

/// Users with a graphical session, from `loginctl`.
#[cfg(target_os = "linux")]
fn graphical_users() -> Option<Vec<String>> {
    let list = output("loginctl", &["list-sessions", "--no-legend"])?;
    let mut users = Vec::new();
    for id in list.lines().filter_map(|l| l.split_whitespace().next()) {
        let Some(info) = output(
            "loginctl",
            &[
                "show-session",
                id,
                "-p",
                "Type",
                "-p",
                "Name",
                "-p",
                "Class",
            ],
        ) else {
            continue;
        };
        let field = |k: &str| {
            info.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .unwrap_or("")
                .to_string()
        };
        let graphical = matches!(field("Type").as_str(), "x11" | "wayland" | "mir");
        let name = field("Name");
        if graphical && field("Class") == "user" && !name.is_empty() && !users.contains(&name) {
            users.push(name);
        }
    }
    Some(users)
}

fn screen_lock(max_minutes: Option<u32>) -> (bool, String) {
    if cfg!(windows) {
        // "Interactive logon: Machine inactivity limit", the machine-wide
        // lock that applies to every user
        let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        return match reg_value(key, "InactivityTimeoutSecs").and_then(|(_, d)| reg_number(&d)) {
            Some(secs) => lock_within(secs, max_minutes, "machine inactivity limit"),
            None => (false, "no machine inactivity limit is set".into()),
        };
    }
    if cfg!(target_os = "macos") {
        // a configuration profile that asks for the password on wake
        let managed = "/Library/Managed Preferences/com.apple.screensaver";
        let read = |k: &str| {
            output("defaults", &["read", managed, k]).and_then(|s| s.trim().parse::<u64>().ok())
        };
        return match (read("askForPassword"), read("idleTime")) {
            (Some(1), Some(idle)) => lock_within(idle, max_minutes, "managed screen saver"),
            (Some(1), None) => (
                max_minutes.is_none(),
                "managed password on wake, no idle time".into(),
            ),
            _ => (false, "no managed screen lock profile".into()),
        };
    }
    #[cfg(target_os = "linux")]
    {
        let Some(users) = graphical_users() else {
            return (false, "could not list sessions".into());
        };
        if users.is_empty() {
            return (true, "no graphical session".into());
        }
        let mut details = Vec::new();
        let mut all = true;
        for u in &users {
            let (ok, d) = match gnome_lock(u) {
                Some((false, _)) => (false, format!("{u}: lock off")),
                Some((true, secs)) => lock_within(secs, max_minutes, u),
                None => (false, format!("{u}: could not read the lock settings")),
            };
            all &= ok;
            details.push(d);
        }
        (all, details.join("; "))
    }
    #[cfg(not(target_os = "linux"))]
    {
        (false, "not supported on this platform".into())
    }
}

/// Whether the SecureBoot EFI variable says on. The file is 4 bytes of
/// attributes, then the value.
fn efi_secure_boot(var: &[u8]) -> Option<bool> {
    var.get(4).map(|b| *b == 1)
}

fn secure_boot() -> (bool, String) {
    if cfg!(windows) {
        let key = r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State";
        return match reg_value(key, "UEFISecureBootEnabled").and_then(|(_, d)| reg_number(&d)) {
            Some(1) => (true, "Secure Boot on".into()),
            Some(_) => (false, "Secure Boot off".into()),
            None => (false, "legacy BIOS boot or Secure Boot unknown".into()),
        };
    }
    if cfg!(target_os = "linux") {
        if std::fs::metadata("/sys/firmware/efi").is_err() {
            return (false, "legacy BIOS boot".into());
        }
        let var = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-e39a7d1d2f8c";
        return match std::fs::read(var).ok().as_deref().and_then(efi_secure_boot) {
            Some(true) => (true, "Secure Boot on".into()),
            Some(false) => (false, "Secure Boot off".into()),
            None => (false, "UEFI boot without a SecureBoot variable".into()),
        };
    }
    (false, "not supported on this platform".into())
}

fn tpm() -> (bool, String) {
    if cfg!(windows) {
        // "2.0, 0, 1.38" when a TPM 2.0 is there and enabled
        let spec = powershell(
            "$t = Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm; \
             if ($t -and $t.IsEnabled_InitialValue) { $t.SpecVersion }",
        );
        return match spec.as_deref() {
            Some(s) if s.starts_with("2.0") => (true, "TPM 2.0 present".into()),
            Some(s) if !s.is_empty() => (false, format!("TPM spec {s}, need 2.0")),
            _ => (false, "no enabled TPM".into()),
        };
    }
    if cfg!(target_os = "linux") {
        let major = std::fs::read_to_string("/sys/class/tpm/tpm0/tpm_version_major");
        return match major.as_deref().map(str::trim) {
            Ok("2") => (true, "TPM 2.0 present".into()),
            Ok(v) => (false, format!("TPM {v}, need 2.0")),
            Err(_) => (false, "no TPM".into()),
        };
    }
    (false, "not supported on this platform".into())
}

/// Whether a joined domain is the one asked for.
fn domain_matches(joined: &str, want: Option<&str>) -> bool {
    want.is_none_or(|w| joined.trim().eq_ignore_ascii_case(w.trim()))
}

/// Realms in `realm list --name-only` or the `domains` line of sssd.conf.
#[cfg(target_os = "linux")]
fn linux_domains() -> Vec<String> {
    if let Some(out) = output("realm", &["list", "--name-only"]) {
        let realms: Vec<String> = out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if !realms.is_empty() {
            return realms;
        }
    }
    std::fs::read_to_string("/etc/sssd/sssd.conf")
        .ok()
        .and_then(|conf| {
            conf.lines().find_map(|l| {
                let (k, v) = l.split_once('=')?;
                (k.trim() == "domains").then(|| {
                    v.split(',')
                        .map(|d| d.trim().to_string())
                        .filter(|d| !d.is_empty())
                        .collect()
                })
            })
        })
        .unwrap_or_default()
}

fn joined_domain(want: Option<&str>) -> (bool, String) {
    let joined: Vec<String> = if cfg!(windows) {
        let mut v = Vec::new();
        // "True|corp.example"
        if let Some(s) = powershell(
            "$c = Get-CimInstance Win32_ComputerSystem; \"$($c.PartOfDomain)|$($c.Domain)\"",
        ) && let Some(("True", d)) = s.split_once('|')
        {
            v.push(d.to_string());
        }
        // Entra ID join: "AzureAdJoined : YES", "TenantName : Contoso"
        if let Some(s) = output("dsregcmd", &["/status"]) {
            let field = |k: &str| {
                s.lines().find_map(|l| {
                    let (a, b) = l.split_once(':')?;
                    (a.trim() == k).then(|| b.trim().to_string())
                })
            };
            if field("AzureAdJoined").as_deref() == Some("YES") {
                v.push(field("TenantName").unwrap_or_else(|| "Entra ID".into()));
            }
        }
        v
    } else if cfg!(target_os = "macos") {
        output("dsconfigad", &["-show"])
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let (a, b) = l.split_once('=')?;
                (a.trim() == "Active Directory Domain").then(|| b.trim().to_string())
            })
            .collect()
    } else {
        #[cfg(target_os = "linux")]
        {
            linux_domains()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    };
    if joined.is_empty() {
        return (false, "not joined to a domain".into());
    }
    let list = joined.join(", ");
    match want {
        _ if joined.iter().any(|d| domain_matches(d, want)) => (true, format!("joined to {list}")),
        Some(w) => (false, format!("joined to {list}, need {w}")),
        None => unreachable!("any domain matches None"),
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

    #[test]
    fn registry_output() {
        let out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    InactivityTimeoutSecs    REG_DWORD    0x384\r\n\r\n";
        let (ty, data) = parse_reg_query(out, "InactivityTimeoutSecs").unwrap();
        assert_eq!((ty.as_str(), data.as_str()), ("REG_DWORD", "0x384"));
        assert_eq!(reg_number(&data), Some(900));
        assert!(reg_matches(&ty, &data, "900"));
        assert!(reg_matches(&ty, &data, "0x384"));
        assert!(!reg_matches(&ty, &data, "901"));
        let s = "    Product Name    REG_SZ    Contoso Agent\r\n";
        let (ty, data) = parse_reg_query(s, "product name").unwrap();
        assert_eq!(ty, "REG_SZ");
        assert!(reg_matches(&ty, &data, "contoso agent"));
        assert!(parse_reg_query(s, "Product").is_none());
        assert!(parse_reg_query("ERROR: not found", "X").is_none());
    }

    #[test]
    fn lock_limits() {
        assert!(lock_within(300, Some(10), "u").0);
        assert!(lock_within(600, Some(10), "u").0);
        assert!(!lock_within(900, Some(10), "u").0);
        assert!(!lock_within(0, None, "u").0);
        assert!(lock_within(3600, None, "u").0);
        assert_eq!(
            lock_within(900, Some(10), "u").1,
            "u: locks after 15 min, need 10 min"
        );
    }

    #[test]
    fn secure_boot_variable() {
        assert_eq!(efi_secure_boot(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(efi_secure_boot(&[6, 0, 0, 0, 0]), Some(false));
        assert_eq!(efi_secure_boot(&[6, 0, 0]), None);
    }

    #[test]
    fn domains() {
        assert!(domain_matches("CORP.example", Some("corp.EXAMPLE ")));
        assert!(domain_matches("corp.example", None));
        assert!(!domain_matches("corp.example", Some("lab.example")));
    }

    #[test]
    fn unknown_kinds_fail_with_a_reason() {
        let (ok, detail) = run(&CheckKind::Unsupported);
        assert!(!ok);
        assert!(detail.contains("update the client"));
        if !cfg!(windows) {
            let (ok, detail) = run(&CheckKind::Registry {
                key: r"HKLM\SOFTWARE".into(),
                value: "X".into(),
                equals: None,
            });
            assert!(!ok);
            assert!(detail.contains("Windows only"));
        }
    }
}

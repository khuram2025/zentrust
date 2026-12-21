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

/// Installed products reported by the machine-wide Windows installers.
/// Run a fixed script without any user-controlled parameters. Do not query
/// Win32_Product (which can cause Windows Installer repair operations).
#[cfg(windows)]
pub fn inventory() -> Option<serde_json::Value> {
    use std::os::windows::process::CommandExt;
    let script = r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$paths='HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$items=Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and !$_.SystemComponent } | Sort-Object DisplayName,DisplayVersion -Unique | Select-Object -First 4096
function Clean($v) {
    $s=([string]$v -replace '\p{Cc}',' ').Trim()
    if ([Text.Encoding]::UTF8.GetByteCount($s) -le 512) { return $s }
    return ''
}
$apps=@(foreach($a in $items){
    $date=[datetime]::MinValue
    $installed=''
    if ([datetime]::TryParseExact([string]$a.InstallDate,'yyyyMMdd',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date)) {
        $installed=$date.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture)
    }
    $name=Clean $a.DisplayName
    if ($name) { @{name=$name;version=Clean $a.DisplayVersion;publisher=Clean $a.Publisher;installed_on=$installed} }
})
$os=Get-CimInstance -ClassName Win32_OperatingSystem
$system=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$cpu=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($os.SystemDrive)'" -ErrorAction SilentlyContinue
$profile=@{
    hostname=Clean $os.CSName;caption=Clean $os.Caption;architecture=Clean $os.OSArchitecture
    build=[int]$os.BuildNumber;revision=(Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' UBR -ErrorAction SilentlyContinue)
    model=Clean $system.Model;manufacturer=Clean $system.Manufacturer;processor=Clean $cpu.Name
    processors=$system.NumberOfLogicalProcessors
    memory_total=([long]$os.TotalVisibleMemorySize * 1024);memory_free=([long]$os.FreePhysicalMemory * 1024)
    disk_total=$disk.Size;disk_free=$disk.FreeSpace
    last_boot=([DateTimeOffset]$os.LastBootUpTime).ToUnixTimeSeconds()
}
@{os=($os.Caption+' '+$os.Version);software=$apps;profile=$profile} | ConvertTo-Json -Compress -Depth 4
"#;
    let exe = std::path::PathBuf::from(std::env::var_os("SystemRoot")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut child = Command::new(exe)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .creation_flags(0x08000000)
        .env_remove("PSModulePath")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let pipe = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut out = Vec::new();
        pipe.take(2 * 1024 * 1024).read_to_end(&mut out).ok()?;
        serde_json::from_slice(&out).ok()
    });
    let until = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().ok()? {
            return if status.success() {
                reader.join().ok()?
            } else {
                None
            };
        }
        if std::time::Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}
#[cfg(not(windows))]
fn inventory() -> Option<serde_json::Value> {
    None
}

fn software_check(
    inventory: Option<&serde_json::Value>,
    name: &str,
    min: Option<&str>,
) -> (bool, String) {
    let Some(apps) = inventory.and_then(|v| v["software"].as_array()) else {
        return (false, "Windows inventory unavailable".into());
    };
    for app in apps {
        if app["name"]
            .as_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(name.trim()))
        {
            let version = app["version"].as_str().unwrap_or("");
            if min.is_none_or(|m| {
                version.starts_with(|c: char| c.is_ascii_digit()) && version_at_least(version, m)
            }) {
                return (
                    true,
                    format!("Installed {}", version.chars().take(64).collect::<String>()),
                );
            }
        }
    }
    (false, "No matching installed version".into())
}

/// Runs every check. Blocking: call from a blocking thread.
pub fn run_all(checks: &[PostureCheck]) -> Vec<PostureResult> {
    // Collect once for the batch, even when several products are required.
    let installed = checks
        .iter()
        .any(|c| matches!(c.kind, CheckKind::Software { .. }))
        .then(inventory)
        .flatten();
    checks
        .iter()
        .map(|c| {
            let (ok, detail) = match &c.kind {
                CheckKind::Software { name, min } => {
                    software_check(installed.as_ref(), name, min.as_deref())
                }
                kind => run(kind),
            };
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
        CheckKind::Software { name, min } => {
            software_check(inventory().as_ref(), name, min.as_deref())
        }
        CheckKind::Firewall => firewall(),
        CheckKind::Defender => defender(),
        CheckKind::DiskEncryption => disk_encryption(),
        CheckKind::Process { names } => process(names),
        CheckKind::File { path, sha256 } => file(path, sha256.as_deref()),
        CheckKind::ScreenLock { max_idle_minutes } => screen_lock(*max_idle_minutes),
        CheckKind::SecureBoot => secure_boot(),
        CheckKind::Tpm => tpm(),
        CheckKind::Domain { domain } => joined_domain(domain.as_deref()),
        CheckKind::Registry { key, value, equals } => registry(key, value, equals.as_deref()),
        CheckKind::DeviceCertificate {
            ca_pem,
            path,
            key_path,
        } => device_certificate(ca_pem, path.as_deref(), key_path.as_deref()),
        CheckKind::Mdm { provider } => mdm(provider.as_deref()),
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
        // from a PowerShell 7 session, Windows PowerShell would inherit a
        // module path it cannot load its own modules from
        .env_remove("PSModulePath")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    // Read while the program runs: one that writes more than the pipe holds
    // would otherwise wait for a reader until the time limit.
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout, &mut out);
        out
    });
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
    let out = reader.join().ok()?;
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn output_larger_than_a_pipe_is_read_in_full() {
    let started = std::time::Instant::now();
    let out = if cfg!(windows) {
        output(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", "'x' * 300000"],
        )
    } else {
        output("sh", &["-c", "head -c 300000 /dev/zero | tr '\\0' x"])
    };
    assert_eq!(out.expect("output").trim().len(), 300_000);
    assert!(started.elapsed() < Duration::from_secs(15));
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

fn defender() -> (bool, String) {
    if !cfg!(windows) {
        return (false, "Requires Windows".into());
    }
    let status = powershell(
        "$ErrorActionPreference='Stop'; $m=Get-MpComputerStatus; if ($m.AMServiceEnabled -and $m.AntivirusEnabled -and $m.RealTimeProtectionEnabled) {'active'} else {'inactive'}",
    );
    match status.as_deref() {
        Some("active") => (
            true,
            "Defender antivirus and real-time protection active".into(),
        ),
        Some("inactive") => (
            false,
            "Defender service, antivirus or real-time protection off".into(),
        ),
        _ => (false, "Defender status unavailable".into()),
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

/// A certificate found on the device, and whether its private key is
/// there (`Err` says why not).
struct Installed {
    der: Vec<u8>,
    key: Result<(), String>,
}

/// Signature algorithms a device certificate chain may use.
static SIG_ALGS: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm] = &[
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P256_SHA384,
    webpki::ring::ECDSA_P384_SHA256,
    webpki::ring::ECDSA_P384_SHA384,
    webpki::ring::ED25519,
    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
    webpki::ring::RSA_PKCS1_2048_8192_SHA384,
    webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
];

/// Certificates in PEM text (DER when it holds no PEM).
fn pem_certs(data: &[u8]) -> Vec<Vec<u8>> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let certs: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(data)
        .filter_map(Result::ok)
        .map(|c| c.to_vec())
        .collect();
    if certs.is_empty() && data.first() == Some(&0x30) {
        return vec![data.to_vec()];
    }
    certs
}

/// Whether `key_pem` is the private key of the certificate `cert`: it
/// signs a message that the certificate's public key verifies.
fn key_matches(cert: &[u8], key_pem: &[u8]) -> Result<(), String> {
    use ring::signature as sig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| "holds no private key")?;
    let msg = b"zentrust device certificate check";
    let rng = ring::rand::SystemRandom::new();
    let (signature, alg): (
        Vec<u8>,
        &dyn rustls_pki_types::SignatureVerificationAlgorithm,
    ) = match &key {
        PrivateKeyDer::Pkcs8(k) => {
            let der = k.secret_pkcs8_der();
            if let Ok(p) =
                sig::EcdsaKeyPair::from_pkcs8(&sig::ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng)
            {
                let s = p.sign(&rng, msg).map_err(|_| "cannot sign")?;
                (s.as_ref().to_vec(), webpki::ring::ECDSA_P256_SHA256)
            } else if let Ok(p) =
                sig::EcdsaKeyPair::from_pkcs8(&sig::ECDSA_P384_SHA384_ASN1_SIGNING, der, &rng)
            {
                let s = p.sign(&rng, msg).map_err(|_| "cannot sign")?;
                (s.as_ref().to_vec(), webpki::ring::ECDSA_P384_SHA384)
            } else if let Ok(p) = sig::Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
                (p.sign(msg).as_ref().to_vec(), webpki::ring::ED25519)
            } else if let Ok(p) = sig::RsaKeyPair::from_pkcs8(der) {
                rsa_sign(&p, msg, &rng)?
            } else {
                return Err("holds a key type this client cannot use".into());
            }
        }
        PrivateKeyDer::Pkcs1(k) => {
            let p = sig::RsaKeyPair::from_der(k.secret_pkcs1_der())
                .map_err(|_| "holds an RSA key this client cannot read")?;
            rsa_sign(&p, msg, &rng)?
        }
        PrivateKeyDer::Sec1(_) => {
            return Err("holds an EC key in SEC1 form; convert it with \
                     `openssl pkcs8 -topk8 -nocrypt`"
                .into());
        }
        _ => return Err("holds a key type this client cannot use".into()),
    };
    let der = CertificateDer::from(cert);
    let ee = webpki::EndEntityCert::try_from(&der).map_err(|e| format!("bad certificate: {e}"))?;
    ee.verify_signature(alg, msg, &signature)
        .map_err(|_| "does not belong to the certificate".into())
}

fn rsa_sign(
    p: &ring::signature::RsaKeyPair,
    msg: &[u8],
    rng: &ring::rand::SystemRandom,
) -> Result<
    (
        Vec<u8>,
        &'static dyn rustls_pki_types::SignatureVerificationAlgorithm,
    ),
    String,
> {
    let mut s = vec![0; p.public().modulus_len()];
    p.sign(&ring::signature::RSA_PKCS1_SHA256, rng, msg, &mut s)
        .map_err(|_| "cannot sign")?;
    Ok((s, webpki::ring::RSA_PKCS1_2048_8192_SHA256))
}

/// Judges the certificates found on the device against the CAs, at `now`.
fn judge_certificates(
    ca_pem: &str,
    found: &[Installed],
    intermediates: &[Vec<u8>],
    now: rustls_pki_types::UnixTime,
) -> (bool, String) {
    use rustls_pki_types::CertificateDer;
    let cas: Vec<CertificateDer> = pem_certs(ca_pem.as_bytes())
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let anchors: Vec<_> = cas
        .iter()
        .filter_map(|c| webpki::anchor_from_trusted_cert(c).ok())
        .collect();
    if anchors.is_empty() {
        return (false, "the check holds no readable CA certificate".into());
    }
    let inter: Vec<CertificateDer> = intermediates
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // the most telling reason a certificate from the CA does not do
    let mut best: Option<(u8, String)> = None;
    let mut note = |rank: u8, why: String| {
        if best.as_ref().is_none_or(|(r, _)| rank > *r) {
            best = Some((rank, why));
        }
    };
    for c in found {
        let der = CertificateDer::from(c.der.as_slice());
        let Ok(ee) = webpki::EndEntityCert::try_from(&der) else {
            continue;
        };
        match ee.verify_for_usage(
            SIG_ALGS,
            &anchors,
            &inter,
            now,
            webpki::KeyUsage::client_auth(),
            None,
            None,
        ) {
            Ok(_) => match &c.key {
                Ok(()) => return (true, "a valid certificate from the CA is installed".into()),
                Err(e) => note(3, format!("the certificate from the CA {e}")),
            },
            Err(webpki::Error::CertExpired { .. }) => {
                note(2, "the certificate from the CA has expired".into())
            }
            Err(webpki::Error::CertNotValidYet { .. }) => {
                note(2, "the certificate from the CA is not valid yet".into())
            }
            Err(webpki::Error::UnknownIssuer) => {}
            Err(e) => note(1, format!("a certificate is not usable: {e}")),
        }
    }
    match best {
        Some((_, why)) => (false, why),
        None => (
            false,
            format!(
                "no certificate from the CA is installed ({} checked)",
                found.len()
            ),
        ),
    }
}

/// The certificates in a Windows store location (`LocalMachine` for the
/// service), with whether each has its private key, and the intermediate
/// CA certificates there.
fn windows_store(location: &str) -> Option<(Vec<Installed>, Vec<Vec<u8>>)> {
    use base64::Engine as _;
    let out = powershell(&format!(
        "Get-ChildItem Cert:\\{location}\\My | ForEach-Object {{ \"$($_.HasPrivateKey)|$([Convert]::ToBase64String($_.RawData))\" }}; \
         Get-ChildItem Cert:\\{location}\\CA | ForEach-Object {{ \"CA|$([Convert]::ToBase64String($_.RawData))\" }}"
    ))?;
    let mut found = Vec::new();
    let mut inter = Vec::new();
    for l in out.lines() {
        let Some((tag, b64)) = l.trim().split_once('|') else {
            continue;
        };
        let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            continue;
        };
        match tag {
            "CA" => inter.push(der),
            "True" => found.push(Installed { der, key: Ok(()) }),
            _ => found.push(Installed {
                der,
                key: Err("has no private key on this device".into()),
            }),
        }
    }
    Some((found, inter))
}

fn device_certificate(ca_pem: &str, path: Option<&str>, key_path: Option<&str>) -> (bool, String) {
    let now = rustls_pki_types::UnixTime::now();
    if cfg!(windows) {
        return match windows_store("LocalMachine") {
            Some((found, inter)) => judge_certificates(ca_pem, &found, &inter, now),
            None => (false, "cannot read the machine certificate store".into()),
        };
    }
    let Some(path) = path else {
        return (
            false,
            "the check gives no certificate path for this platform".into(),
        );
    };
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => return (false, format!("cannot read {path}: {e}")),
    };
    let mut certs = pem_certs(&data).into_iter();
    let Some(der) = certs.next() else {
        return (false, format!("{path} holds no certificate"));
    };
    let inter: Vec<Vec<u8>> = certs.collect();
    let key = match key_path {
        None => Ok(()),
        Some(k) => match std::fs::read(k) {
            Ok(pem) => key_matches(&der, &pem).map_err(|e| format!("key {k} {e}")),
            Err(e) => Err(format!("key cannot be read ({k}: {e})")),
        },
    };
    judge_certificates(ca_pem, &[Installed { der, key }], &inter, now)
}

/// One MDM enrolment on Windows: its provider and whether it is complete.
#[derive(Debug, PartialEq)]
struct Enrolment {
    provider: String,
    state: Option<u64>,
}

/// The enrolments under `base` (normally
/// `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments`): each subkey
/// named by a GUID with a `ProviderID`.
fn windows_enrolments(base: &str) -> Option<Vec<Enrolment>> {
    let out = powershell(&format!(
        "Get-ChildItem -LiteralPath 'Registry::{base}' -ErrorAction SilentlyContinue | \
         Where-Object {{ $_.PSChildName -match '^[0-9A-Fa-f]{{8}}-([0-9A-Fa-f]{{4}}-){{3}}[0-9A-Fa-f]{{12}}$' }} | \
         ForEach-Object {{ $p = Get-ItemProperty -LiteralPath $_.PSPath; \
         if ($p.ProviderID) {{ \"$($p.EnrollmentState)|$($p.ProviderID)\" }} }}"
    ))?;
    Some(parse_enrolments(&out))
}

/// Reads `state|provider` lines.
fn parse_enrolments(out: &str) -> Vec<Enrolment> {
    out.lines()
        .filter_map(|l| {
            let (state, provider) = l.trim().split_once('|')?;
            let provider = provider.trim();
            (!provider.is_empty()).then(|| Enrolment {
                provider: provider.to_string(),
                state: state.trim().parse().ok(),
            })
        })
        .collect()
}

/// Judges Windows enrolments: state 1 is enrolled.
fn judge_enrolments(found: &[Enrolment], provider: Option<&str>) -> (bool, String) {
    let enrolled: Vec<&Enrolment> = found.iter().filter(|e| e.state == Some(1)).collect();
    let wanted = |e: &&Enrolment| {
        provider.is_none_or(|p| e.provider.to_lowercase().contains(&p.trim().to_lowercase()))
    };
    if let Some(e) = enrolled.iter().copied().find(wanted) {
        return (true, format!("enrolled with {}", e.provider));
    }
    let names = |v: Vec<&Enrolment>| {
        v.iter()
            .map(|e| e.provider.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match (provider, enrolled.is_empty()) {
        (Some(p), false) => (
            false,
            format!("enrolled with {}, need {p}", names(enrolled)),
        ),
        _ if !found.is_empty() => (
            false,
            format!(
                "enrolment with {} not complete",
                names(found.iter().collect())
            ),
        ),
        _ => (false, "not enrolled in device management".into()),
    }
}

fn mdm(provider: Option<&str>) -> (bool, String) {
    if cfg!(windows) {
        return match windows_enrolments(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments") {
            Some(found) => judge_enrolments(&found, provider),
            None => (false, "cannot read the enrolments".into()),
        };
    }
    if cfg!(target_os = "macos") {
        if provider.is_some() {
            return (false, "macOS does not report the provider".into());
        }
        // "MDM enrollment: Yes (User Approved)"
        let out = output("profiles", &["status", "-type", "enrollment"]).unwrap_or_default();
        let enrolled = out.lines().any(|l| {
            l.split_once(':')
                .is_some_and(|(k, v)| k.trim() == "MDM enrollment" && v.trim().starts_with("Yes"))
        });
        return if enrolled {
            (true, "enrolled in device management".into())
        } else {
            (false, "not enrolled in device management".into())
        };
    }
    (false, "not supported on this platform".into())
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

    /// A CA, an intermediate it signed and a device certificate from the
    /// intermediate, as PEM: (root, intermediate, device, device key).
    fn chain(not_after: (i32, u8, u8)) -> (String, String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose,
            IsCa, KeyPair, KeyUsagePurpose,
        };
        let ca_params = |cn: &str| {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            p
        };
        let root =
            CertifiedIssuer::self_signed(ca_params("Root"), KeyPair::generate().unwrap()).unwrap();
        let inter =
            CertifiedIssuer::signed_by(ca_params("Devices"), KeyPair::generate().unwrap(), &root)
                .unwrap();
        let mut p = CertificateParams::new(vec!["laptop-1".to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, "laptop-1");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.not_before = rcgen::date_time_ymd(2000, 1, 1);
        p.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        let key = KeyPair::generate().unwrap();
        let device = p.signed_by(&key, &inter).unwrap();
        (root.pem(), inter.pem(), device.pem(), key.serialize_pem())
    }

    #[cfg(not(windows))]
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("zt-posture-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn device_certificates_are_judged_against_the_ca() {
        let (root, inter, device, _) = chain((2090, 1, 1));
        let now = rustls_pki_types::UnixTime::now();
        let der = pem_certs(device.as_bytes()).remove(0);
        let inter_der = pem_certs(inter.as_bytes());
        let with_key = |k: Result<(), String>| {
            [Installed {
                der: der.clone(),
                key: k,
            }]
        };
        // the root, with the intermediate beside the device certificate
        let (ok, d) = judge_certificates(&root, &with_key(Ok(())), &inter_der, now);
        assert!(ok, "{d}");
        // the intermediate alone is enough
        assert!(judge_certificates(&inter, &with_key(Ok(())), &[], now).0);
        // the root without the intermediate is not
        let (ok, d) = judge_certificates(&root, &with_key(Ok(())), &[], now);
        assert!(!ok);
        assert!(d.contains("no certificate from the CA"), "{d}");
        // another CA
        let (other, ..) = chain((2090, 1, 1));
        assert!(!judge_certificates(&other, &with_key(Ok(())), &inter_der, now).0);
        // the right certificate without its key
        let (ok, d) = judge_certificates(
            &inter,
            &with_key(Err("has no private key on this device".into())),
            &[],
            now,
        );
        assert!(!ok);
        assert_eq!(
            d,
            "the certificate from the CA has no private key on this device"
        );
        // no CA in the check
        assert!(!judge_certificates("", &with_key(Ok(())), &[], now).0);
        // an expired one
        let (root, inter, device, _) = chain((2001, 1, 1));
        let found = [Installed {
            der: pem_certs(device.as_bytes()).remove(0),
            key: Ok(()),
        }];
        let (ok, d) = judge_certificates(&root, &found, &pem_certs(inter.as_bytes()), now);
        assert!(!ok);
        assert_eq!(d, "the certificate from the CA has expired");
    }

    #[test]
    fn a_self_signed_device_certificate_can_be_its_own_ca() {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};
        let mut p = CertificateParams::new(vec!["laptop-2".to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, "laptop-2");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = p.self_signed(&KeyPair::generate().unwrap()).unwrap();
        let found = [Installed {
            der: cert.der().to_vec(),
            key: Ok(()),
        }];
        let (ok, d) =
            judge_certificates(&cert.pem(), &found, &[], rustls_pki_types::UnixTime::now());
        assert!(ok, "{d}");
    }

    #[test]
    fn device_certificate_keys_must_match() {
        let (_, _, device, key) = chain((2090, 1, 1));
        let (_, _, _, other_key) = chain((2090, 1, 1));
        let der = pem_certs(device.as_bytes()).remove(0);
        assert_eq!(key_matches(&der, key.as_bytes()), Ok(()));
        assert_eq!(
            key_matches(&der, other_key.as_bytes()).unwrap_err(),
            "does not belong to the certificate"
        );
        assert_eq!(
            key_matches(&der, b"nothing").unwrap_err(),
            "holds no private key"
        );
        let sec1 = "-----BEGIN EC PRIVATE KEY-----\nMAA=\n-----END EC PRIVATE KEY-----\n";
        assert!(
            key_matches(&der, sec1.as_bytes())
                .unwrap_err()
                .contains("openssl pkcs8")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn device_certificate_files() {
        let (root, inter, device, key) = chain((2090, 1, 1));
        let dir = temp_dir("cert");
        let cert = dir.join("device.pem");
        let key_file = dir.join("device.key");
        std::fs::write(&cert, format!("{device}{inter}")).unwrap();
        std::fs::write(&key_file, &key).unwrap();
        let (cert, key_file) = (cert.to_str().unwrap(), key_file.to_str().unwrap());
        let (ok, d) = device_certificate(&root, Some(cert), Some(key_file));
        assert!(ok, "{d}");
        // without a key path only the certificate is checked
        assert!(device_certificate(&root, Some(cert), None).0);
        let (_, _, _, other_key) = chain((2090, 1, 1));
        std::fs::write(key_file, other_key).unwrap();
        let (ok, d) = device_certificate(&root, Some(cert), Some(key_file));
        assert!(!ok);
        assert!(d.contains("does not belong"), "{d}");
        let (ok, d) = device_certificate(&root, None, None);
        assert!(!ok && d.contains("no certificate path"), "{d}");
        let (ok, d) = device_certificate(&root, Some("/nonexistent/device.pem"), None);
        assert!(!ok && d.contains("cannot read"), "{d}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mdm_enrolments() {
        let found = parse_enrolments("1|MS DM Server\r\n|\n3|Other MDM\n\n");
        assert_eq!(
            found,
            [
                Enrolment {
                    provider: "MS DM Server".into(),
                    state: Some(1)
                },
                Enrolment {
                    provider: "Other MDM".into(),
                    state: Some(3)
                },
            ]
        );
        assert_eq!(
            judge_enrolments(&found, None),
            (true, "enrolled with MS DM Server".into())
        );
        assert!(judge_enrolments(&found, Some("ms dm")).0);
        assert_eq!(
            judge_enrolments(&found, Some("Workspace ONE")),
            (
                false,
                "enrolled with MS DM Server, need Workspace ONE".into()
            )
        );
        assert_eq!(
            judge_enrolments(&found[1..], None),
            (false, "enrolment with Other MDM not complete".into())
        );
        assert_eq!(
            judge_enrolments(&[], None),
            (false, "not enrolled in device management".into())
        );
    }

    /// The real Windows sources, pointed at the current user's registry
    /// and certificate store so the test changes nothing machine-wide.
    #[cfg(windows)]
    #[test]
    fn windows_enrolments_and_certificate_store() {
        let base = format!(
            r"HKEY_CURRENT_USER\Software\ZenTrustTest{}\Enrollments",
            std::process::id()
        );
        let guid = "0A1B2C3D-0000-4000-8000-00000000AB01";
        let ps = |c: &str| powershell(c).expect("powershell runs");
        ps(&format!(
            "$k = New-Item -Force -Path 'Registry::{base}\\{guid}'; \
             New-ItemProperty -Path $k.PSPath -Name ProviderID -Value 'ZenTrust Test MDM' | Out-Null; \
             New-ItemProperty -Path $k.PSPath -Name EnrollmentState -PropertyType DWord -Value 1 | Out-Null; \
             New-Item -Force -Path 'Registry::{base}\\Context' | Out-Null"
        ));
        let found = windows_enrolments(&base).expect("enrolments read");
        let parent = base.trim_end_matches(r"\Enrollments");
        ps(&format!(
            "Remove-Item -Recurse -Force -LiteralPath 'Registry::{parent}'"
        ));
        assert_eq!(
            found,
            [Enrolment {
                provider: "ZenTrust Test MDM".into(),
                state: Some(1)
            }]
        );
        // a self-signed client certificate with its key is its own CA
        let out = ps(
            "$c = New-SelfSignedCertificate -Subject 'CN=ZenTrust posture test' \
             -CertStoreLocation Cert:\\CurrentUser\\My -KeyAlgorithm ECDSA_nistP256 \
             -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.2'); \
             \"$($c.Thumbprint)|$([Convert]::ToBase64String($c.RawData))\"",
        );
        let (thumb, b64) = out
            .trim()
            .split_once('|')
            .expect("thumbprint and certificate");
        use base64::Engine as _;
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let ca = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let store = windows_store("CurrentUser");
        // Windows also files a self-signed certificate under the
        // intermediate authorities; leave neither copy behind
        ps(&format!(
            "Remove-Item -Force -LiteralPath Cert:\\CurrentUser\\My\\{thumb}; \
             Remove-Item -Force -LiteralPath Cert:\\CurrentUser\\CA\\{thumb} -ErrorAction SilentlyContinue"
        ));
        let (found, inter) = store.expect("store read");
        let (ok, d) = judge_certificates(&ca, &found, &inter, rustls_pki_types::UnixTime::now());
        assert!(ok, "{d}");
    }
}

#[test]
fn inventory_policy_requires_an_exact_product_and_known_version() {
    let inventory = serde_json::json!({"software":[{"name":"Acme VPN","version":"4.10.0"},{"name":"Tool","version":""}]});
    let check = |name, min| software_check(Some(&inventory), name, min).0;
    assert!(check("acme vpn", Some("4.9")));
    assert!(!check("Acme", None));
    assert!(!check("Acme VPN", Some("4.11")));
    assert!(!check("Tool", Some("1.0")));
    assert!(!software_check(None, "Acme VPN", None).0);
}

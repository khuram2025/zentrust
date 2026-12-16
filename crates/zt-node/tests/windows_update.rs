//! The installed Windows client updates itself: the controller offers a
//! signed MSI, the `ZenTrust` service downloads and checks it, starts
//! msiexec, is stopped and replaced by the MSI, and comes back as the new
//! version with its enrolment and service arguments.
//!
//! Destructive for the machine it runs on and needs an administrator, so it
//! is ignored by default. CI builds two MSIs (BASE, the running version,
//! and NEXT) whose binaries trust the release key below, installs BASE with
//! `ZT_SERVICE_ARGS="--tpm software up --windows-service"`, then runs:
//!
//! ```text
//! ZT_NEXT_MSI=next.msi ZT_NEXT_VERSION=0.0.250 \
//!   cargo test -p zt-node --test windows_update -- --ignored --nocapture
//! ```
//!
//! Needs `ZT_TEST_DATABASE_URL` (see `zt_controller::testing`).
#![cfg(windows)]

use sha2::Digest;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::time::sleep;
use zt_controller::testing;
use zt_node::control::Enrolment;
use zt_wire::update::{Kind, Manifest, SignedManifest, hex, this_platform};

const STATE: &str = r"C:\ProgramData\ZenTrust";
const EXE: &str = r"C:\Program Files\ZenTrust\zt-node.exe";

/// The throwaway release key CI builds the test MSIs to trust (all bytes
/// 42; never trusted by a real build). Its public half is in ci.yml.
fn release_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[42; 32])
}

fn run(program: &str, args: &[&str]) -> (bool, String) {
    match Command::new(program).args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, format!("could not run {program}: {e}")),
    }
}

fn powershell(script: &str) -> (bool, String) {
    run(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )
}

fn service_log() -> String {
    let log = std::fs::read_to_string(PathBuf::from(STATE).join("node.log")).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    lines[lines.len().saturating_sub(60)..].join("\n")
}

async fn eventually(what: &str, secs: u64, mut f: impl AsyncFnMut() -> (bool, String)) -> String {
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut last = String::new();
    while Instant::now() < deadline {
        let (ok, out) = f().await;
        if ok {
            return out;
        }
        last = out;
        sleep(Duration::from_secs(1)).await;
    }
    panic!(
        "never saw: {what}\nlast output:\n{last}\nservice log (tail):\n{}",
        service_log()
    );
}

/// The installed ZenTrust version, from Programs and Features.
fn installed_version() -> String {
    let (_, out) = powershell(
        "(Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall' | Get-ItemProperty | Where-Object DisplayName -eq 'ZenTrust').DisplayVersion",
    );
    out.trim().to_string()
}

fn service_state() -> String {
    let (_, out) = powershell("(Get-Service ZenTrust).Status");
    out.trim().to_string()
}

fn msiexec_logs() -> Vec<PathBuf> {
    std::fs::read_dir(PathBuf::from(STATE).join("updates"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "log"))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "changes the machine: needs the installed MSI and an administrator (CI only)"]
async fn installed_service_updates_itself() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let next = PathBuf::from(std::env::var_os("ZT_NEXT_MSI").expect("ZT_NEXT_MSI"));
    let next_version = std::env::var("ZT_NEXT_VERSION").expect("ZT_NEXT_VERSION");
    let package = std::fs::read(&next).expect("reading the NEXT MSI");
    let base_version = installed_version();
    assert!(!base_version.is_empty(), "the BASE MSI is not installed");
    assert_ne!(base_version, next_version);
    assert!(
        !PathBuf::from(STATE).join("enrolment.json").exists(),
        "the installed service is already enrolled; this test needs a fresh install"
    );
    let db = testing::fresh_database()
        .await
        .expect("ZT_TEST_DATABASE_URL must be set");
    let ctl = testing::controller(db).await;
    let key = testing::setup_key(&ctl.app, &["win"], true).await;

    // enrol the installed service; it joins and reports its platform and
    // version
    let url = format!("https://localhost:{}", ctl.device_addr.port());
    let (ok, out) = run(
        EXE,
        &[
            "--tpm",
            "software",
            "enrol",
            "--controller",
            &url,
            "--pin",
            &ctl.app.keys.pin,
            "--setup-key",
            &key,
            "--name",
            "win-update",
        ],
    );
    assert!(ok, "enrol failed: {out}");
    let id = Enrolment::load(&PathBuf::from(STATE))
        .expect("enrolment saved")
        .device_id;
    let reported = async || {
        sqlx::query_as::<_, (String, String)>(
            "SELECT platform, client_version FROM devices WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&ctl.app.db)
        .await
        .unwrap()
    };
    eventually(
        "the service reporting its platform and version",
        90,
        async || {
            let (platform, version) = reported().await;
            (
                platform == this_platform() && !version.is_empty(),
                format!("{platform} {version}"),
            )
        },
    )
    .await;
    let (_, running) = reported().await;
    println!("BASE: MSI {base_version}, client {running}");
    assert_ne!(running, next_version);

    // the controller offers NEXT, signed with the key the build trusts
    let release = release_key();
    let trusted = vec![zt_wire::control::public_key(&release)];
    let signed = SignedManifest::sign(
        &Manifest {
            product: "zt-node".into(),
            platform: this_platform(),
            version: next_version.clone(),
            kind: Kind::Msi,
            file_name: "zentrust-node.msi".into(),
            sha256: hex(&sha2::Sha256::digest(&package)),
            size: package.len() as u64,
            released_at: 0,
        },
        &release,
    );
    let m = zt_controller::updates::add(
        &ctl.app.db,
        &ctl.app.cfg.state_dir,
        &trusted,
        &signed,
        &package,
    )
    .await
    .expect("the controller accepts the release");
    sqlx::query("UPDATE updates SET offered = TRUE WHERE sha256 = $1")
        .bind(&m.sha256)
        .execute(&ctl.app.db)
        .await
        .unwrap();
    ctl.app.hub.mark_dirty();

    // the service installs it and comes back as NEXT, without anyone's help
    let started = Instant::now();
    eventually("the service back as NEXT", 300, async || {
        let (_, version) = reported().await;
        let msi = installed_version();
        let state = service_state();
        (
            msi == next_version && version == next_version && state == "Running",
            format!("MSI {msi}, client {version}, service {state}"),
        )
    })
    .await;
    println!(
        "updated to {next_version} in {} s",
        started.elapsed().as_secs()
    );
    let (_, out) = run(EXE, &["--version"]);
    assert!(out.contains(&next_version), "zt-node --version: {out}");
    // the no-TPM arguments and the enrolment survived
    let (_, args) = powershell(
        "(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\ZenTrust').ImagePath",
    );
    assert!(
        args.contains("--tpm software up --windows-service"),
        "service arguments after the update: {args}"
    );
    assert_eq!(
        Enrolment::load(&PathBuf::from(STATE)).unwrap().device_id,
        id
    );
    // msiexec left its log beside the package
    let logs = msiexec_logs();
    assert_eq!(logs.len(), 1, "msiexec logs: {logs:?}");
    let log = std::fs::read(&logs[0]).unwrap();
    // msiexec writes UTF-16 or ANSI logs
    let text = if log.get(1) == Some(&0) || log.starts_with(&[0xff, 0xfe]) {
        String::from_utf16_lossy(
            &log.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        )
    } else {
        String::from_utf8_lossy(&log).into_owned()
    };
    assert!(
        text.contains("Installation success or error status: 0"),
        "msiexec log does not show success"
    );

    // and the offer, now satisfied, is not installed again
    sleep(Duration::from_secs(20)).await;
    assert_eq!(msiexec_logs().len(), 1, "the update was installed again");
    assert_eq!(installed_version(), next_version);
    assert_eq!(service_state(), "Running");
    ctl.abort();
}

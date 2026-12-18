//! Receive a fixed-size key on an exclusive private VMware pipe. Never
//! configure serial logging, a getty, or a network listener on this port.
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn main() -> io::Result<()> {
    eprintln!("ZenTrust boot broker starting");
    let id = std::env::args().nth(1).unwrap_or_default();
    if id.len() != 36 || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(io::Error::other("Invalid volume ID"));
    }
    let mut uart = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ttyS1")?;
    if !Command::new("/usr/bin/stty")
        .args([
            "-F",
            "/dev/ttyS1",
            "raw",
            "-echo",
            "115200",
            "clocal",
            "-crtscts",
            "min",
            "0",
            "time",
            "10",
        ])
        .status()?
        .success()
    {
        return Err(io::Error::other("Cannot set UART mode"));
    }
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(120) {
        eprintln!("ZenTrust waiting for host");
        writeln!(uart, "ZT-LUKS2 {id}")?;
        let mut input = [0u8; 64];
        let mut n = 0;
        while n < input.len() {
            let got = uart.read(&mut input[n..])?;
            if got == 0 {
                break;
            }
            n += got;
        }
        if n != 64 || !input.iter().all(u8::is_ascii_hexdigit) {
            input.fill(0);
            continue;
        }
        eprintln!("ZenTrust validating boot key");
        let mut child = Command::new("/usr/sbin/cryptsetup")
            .args([
                "open",
                "--batch-mode",
                "--disable-keyring",
                "--key-file=-",
                "--keyfile-size=64",
                &format!("/dev/disk/by-uuid/{id}"),
                "ztroot",
            ])
            .stdin(Stdio::piped())
            .spawn()?;
        let write = child.stdin.take().unwrap().write_all(&input);
        input.fill(0);
        write?;
        if child.wait()?.success() {
            eprintln!("ZenTrust encrypted root ready");
            let _ = writeln!(uart, "ZT-OPEN");
            return Ok(());
        }
    }
    Err(io::Error::other("Host unavailable. Use recovery slot"))
}

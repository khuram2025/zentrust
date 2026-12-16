//! Local control socket: how tools on the same machine (`zt-node status`,
//! a future tray app) talk to the running client.
//!
//! Lesson from NetBird GHSA-qcpp-8vwj-hhwr: a local socket must not let any
//! local user drive the daemon. Here:
//! - Linux and macOS: a Unix socket in a root-owned runtime directory, mode
//!   0660 and group `zentrust-users` when that group exists (0600
//!   otherwise), so the kernel refuses everyone else at connect time. The
//!   server also checks the peer's credentials and refuses anyone who is
//!   neither root, nor the node's own user, nor in that group. The group is
//!   deliberately not `zentrust`, the controller's service account.
//! - Windows: a named pipe that refuses remote clients. SYSTEM and
//!   Administrators have full access; users signed in at the computer
//!   (Interactive) may read and send requests, so an unprivileged tray app
//!   can show the status, but may not create pipe instances of their own.
//!   The client checks that the pipe is served by the service (SYSTEM) or
//!   its own account before trusting an answer (`zt_winsys::pipe`).
//! - Requests that change anything must check the caller's identity first;
//!   on Windows any signed-in user can send a request.
//! - Requests are one JSON line (at most 4 KiB, 5 s to arrive); answers are
//!   one JSON line. Only read-only requests exist so far.

use crate::node::Status;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use tracing::debug;
#[cfg(unix)]
use tracing::warn;

/// Local users in this group may query the node.
#[cfg(unix)]
pub const GROUP: &str = "zentrust-users";

/// Where the socket or pipe is.
pub fn default_path() -> &'static str {
    if cfg!(windows) {
        r"\\.\pipe\zentrust-node"
    } else if cfg!(target_os = "macos") {
        "/var/run/zentrust/node.sock"
    } else {
        "/run/zentrust/node.sock"
    }
}

/// A request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// The node's status.
    Status,
}

/// An answer.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// Status.
    Status(Box<Status>),
    /// The request was refused or malformed.
    Error(String),
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin>(stream: S, status: &watch::Receiver<Status>) {
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        let mut limited = (&mut r).take(4096);
        limited.read_line(&mut line).await
    })
    .await;
    let reply = match read {
        Ok(Ok(n)) if n > 0 && line.ends_with('\n') => {
            match serde_json::from_str::<Request>(&line) {
                Ok(Request::Status) => Reply::Status(Box::new(status.borrow().clone())),
                Err(e) => Reply::Error(format!("bad request: {e}")),
            }
        }
        _ => return,
    };
    let mut out = serde_json::to_vec(&reply).unwrap_or_default();
    out.push(b'\n');
    let _ = r.get_mut().write_all(&out).await;
    let _ = r.get_mut().shutdown().await;
}

/// Serves the control socket until the task is dropped.
#[cfg(unix)]
pub async fn serve(path: &std::path::Path, status: watch::Receiver<Status>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("binding {}", path.display()))?;
    let group = group_id(GROUP);
    match group {
        Some(gid) => {
            // The unit runs with Group=zentrust-users, so the socket usually has
            // the group already; changing it to a group we are in needs no
            // capability.
            std::os::unix::fs::chown(path, None, Some(gid)).ok();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        }
        None => std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?,
    }
    let me = std::fs::metadata(path)
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap_or(0);
    loop {
        let (stream, _) = listener.accept().await?;
        let cred = stream.peer_cred();
        let allowed = match &cred {
            Ok(c) => c.uid() == 0 || c.uid() == me || group.is_some_and(|g| in_group(c, g)),
            Err(_) => false,
        };
        if !allowed {
            warn!(peer = ?cred.ok().map(|c| c.uid()), "refused a local control connection");
            continue;
        }
        let status = status.clone();
        tokio::spawn(async move { handle(stream, &status).await });
    }
}

#[cfg(unix)]
fn group_id(name: &str) -> Option<u32> {
    std::fs::read_to_string("/etc/group")
        .ok()?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
        })
}

/// Whether the peer process has `gid` as its primary or a supplementary
/// group (Linux reads the supplementary list from /proc).
#[cfg(unix)]
fn in_group(c: &tokio::net::unix::UCred, gid: u32) -> bool {
    if c.gid() == gid {
        return true;
    }
    let Some(pid) = c.pid() else { return false };
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Groups:"))
                .map(|l| l[7..].split_whitespace().any(|g| g.parse() == Ok(gid)))
        })
        .unwrap_or(false)
}

/// Serves the control pipe until the task is dropped.
#[cfg(windows)]
pub async fn serve(path: &std::path::Path, status: watch::Receiver<Status>) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let name = path.as_os_str();
    // Someone else may hold the name (a program that created it while the
    // service was stopped): keep trying, so the pipe comes back once it goes.
    let mut warned = false;
    let mut server = loop {
        match zt_winsys::pipe::create(
            ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true),
            name,
        ) {
            Ok(s) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if !warned {
                    tracing::warn!(pipe = %path.display(), "another program holds the control pipe; retrying until it is free");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("creating pipe {}", path.display()));
            }
        }
    };
    if warned {
        tracing::info!(pipe = %path.display(), "control pipe available again");
    }
    loop {
        server.connect().await?;
        let client = server;
        server = zt_winsys::pipe::create(ServerOptions::new().reject_remote_clients(true), name)?;
        let status = status.clone();
        tokio::spawn(async move { handle(client, &status).await });
    }
}

/// Sends one request to the running node.
pub async fn request(path: &std::path::Path, req: &Request) -> Result<Reply> {
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    #[cfg(unix)]
    let mut s = tokio::net::UnixStream::connect(path)
        .await
        .with_context(|| format!("connecting to {} (is the node running, and are you root or in group zentrust-users?)", path.display()))?;
    #[cfg(windows)]
    let mut s = zt_winsys::pipe::open(path.as_os_str()).with_context(|| {
        format!(
            "opening {} (is the ZenTrust service running, and are you signed in at this computer?)",
            path.display()
        )
    })?;
    s.write_all(&line).await?;
    let mut out = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        BufReader::new(s).read_line(&mut out),
    )
    .await
    .context("no answer")??;
    if out.is_empty() {
        bail!("the node closed the connection (not allowed?)");
    }
    debug!(len = out.len(), "control reply");
    Ok(serde_json::from_str(&out)?)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn status_over_the_socket() {
        // short: macOS limits socket paths to 104 bytes and its temp dir is long
        let dir = std::path::PathBuf::from(format!("/tmp/zt-ipc-{}", std::process::id()));
        let path = dir.join("node.sock");
        let (_tx, rx) = watch::channel(Status::default());
        let p = path.clone();
        let server = tokio::spawn(async move { serve(&p, rx).await });
        for _ in 0..50 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert!(mode == 0o600 || mode == 0o660, "{mode:o}");
        match request(&path, &Request::Status).await.unwrap() {
            Reply::Status(_) => {}
            other => panic!("{other:?}"),
        }
        // garbage gets an error, not a crash
        let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
        s.write_all(b"{\"cmd\":\"shutdown\"}\n").await.unwrap();
        let mut out = String::new();
        BufReader::new(s).read_line(&mut out).await.unwrap();
        assert!(out.contains("error"), "{out}");
        server.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

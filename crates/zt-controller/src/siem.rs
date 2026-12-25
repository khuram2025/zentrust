//! Audit log forwarding to a SIEM over syslog.
//!
//! Every audit entry is sent once, in order, as an RFC 5424 message with
//! RFC 6587 octet counting, over TCP or TLS. The entry's chain hash travels
//! in the structured data so the SIEM side can check the chain too. The
//! position of the last entry sent is kept in the database, so a restart or
//! an outage resumes where it stopped instead of losing or repeating entries.
//!
//! With `flows`, rows of the flow log follow the same way (message id `flow`
//! instead of `audit`). Only rows still in the flow log can be sent: an
//! outage longer than its retention, or a cap reached meanwhile, loses some.

use crate::App;
use crate::db;
use anyhow::{Context, Result, anyhow};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{info, warn};

/// Where to send the audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiemConfig {
    /// Syslog collector host name or address.
    pub host: String,
    /// TCP port (6514 is syslog over TLS, 601 plain).
    pub port: u16,
    /// Use TLS. The collector's certificate must chain to `ca_pem`.
    #[serde(default)]
    pub tls: bool,
    /// PEM certificates of the CA that issued the collector's certificate.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// Also send the flow log, from when this is turned on.
    #[serde(default)]
    pub flows: bool,
}

impl SiemConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.host.is_empty() || self.host.len() > 253 || self.port == 0 {
            return Err("SIEM host and port are required".into());
        }
        if self.tls {
            let pem = self
                .ca_pem
                .as_deref()
                .ok_or("TLS needs the collector's CA certificate")?;
            if CertificateDer::pem_slice_iter(pem.as_bytes())
                .filter_map(|c| c.ok())
                .count()
                == 0
            {
                return Err("no certificate found in the CA PEM".into());
            }
        }
        Ok(())
    }
}

const CURSOR_KEY: &str = "siem_cursor";
const FLOW_CURSOR_KEY: &str = "siem_flow_cursor";
/// Flow rows younger than this wait: ids are given out before rows commit,
/// so a later id can become visible first.
const FLOW_DELAY: i64 = 5;

/// One audit entry as syslog sends it.
#[derive(Clone, sqlx::FromRow)]
pub struct Entry {
    pub seq: i64,
    pub at: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: serde_json::Value,
    pub hash: Vec<u8>,
}

fn sd_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '"' | '\\' | ']') {
            o.push('\\');
        }
        if !c.is_control() {
            o.push(c);
        }
    }
    o
}

/// RFC 5424 message, framed with its length (RFC 6587 octet counting).
pub fn frame(e: &Entry, hostname: &str) -> Vec<u8> {
    let ts = jiff::Timestamp::from_second(e.at)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "-".into());
    let hash: String = e.hash.iter().map(|b| format!("{b:02x}")).collect();
    // facility 13 (log audit), severity 6 (informational)
    let msg = format!(
        "<110>1 {ts} {host} zt-controller - audit [zentrust@32473 seq=\"{}\" actor=\"{}\" action=\"{}\" target=\"{}\" hash=\"{hash}\"] {}",
        e.seq,
        sd_escape(&e.actor),
        sd_escape(&e.action),
        sd_escape(&e.target),
        e.detail,
        host = if hostname.is_empty() { "-" } else { hostname },
    );
    format!("{} {msg}", msg.len()).into_bytes()
}

/// One row of the flow log as syslog sends it.
#[derive(Clone, sqlx::FromRow)]
pub struct Flow {
    pub id: i64,
    pub at: i64,
    pub first_at: i64,
    pub src_device: Option<uuid::Uuid>,
    pub src_name: Option<String>,
    pub dst_device: Option<uuid::Uuid>,
    pub dst_name: Option<String>,
    pub src_ip: String,
    pub dst_ip: String,
    pub network_id: Option<String>,
    pub proto: String,
    pub port: Option<i32>,
    pub action: String,
    pub rule_id: Option<uuid::Uuid>,
    pub rule: Option<String>,
    pub decided_by: String,
    pub count: i32,
}

/// The same framing as [`frame`], for a connection.
pub fn flow_frame(f: &Flow, hostname: &str) -> Vec<u8> {
    let ts = jiff::Timestamp::from_second(f.at)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "-".into());
    let body = serde_json::json!({
        "first_at": f.first_at, "src_device": f.src_device, "src_name": f.src_name,
        "dst_device": f.dst_device, "dst_name": f.dst_name, "network": f.network_id,
        "rule_id": f.rule_id, "rule": f.rule, "decided_by": f.decided_by, "count": f.count,
    });
    let msg = format!(
        "<110>1 {ts} {host} zt-controller - flow [zentrust@32473 id=\"{}\" action=\"{}\" src=\"{}\" dst=\"{}\" proto=\"{}\" port=\"{}\"] {body}",
        f.id,
        sd_escape(&f.action),
        sd_escape(&f.src_ip),
        sd_escape(&f.dst_ip),
        sd_escape(&f.proto),
        f.port.map(|p| p.to_string()).unwrap_or_default(),
        host = if hostname.is_empty() { "-" } else { hostname },
    );
    format!("{} {msg}", msg.len()).into_bytes()
}

async fn cursor(app: &App, key: &str) -> Result<Option<i64>> {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(key)
            .fetch_optional(&app.db)
            .await?;
    Ok(v.and_then(|v| v.as_i64()))
}

async fn set_cursor(app: &App, key: &str, seq: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(key)
    .bind(serde_json::json!(seq))
    .execute(&app.db)
    .await?;
    Ok(())
}

type Sink = Box<dyn AsyncWrite + Unpin + Send>;

async fn open(cfg: &SiemConfig) -> Result<Sink> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((cfg.host.as_str(), cfg.port)),
    )
    .await
    .context("connecting to the SIEM timed out")??;
    tcp.set_nodelay(true)?;
    if !cfg.tls {
        return Ok(Box::new(tcp));
    }
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(cfg.ca_pem.as_deref().unwrap_or("").as_bytes()) {
        roots.add(c?)?;
    }
    let tls = rustls::ClientConfig::builder_with_provider(zt_tls::provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(cfg.host.clone()).map_err(|_| anyhow!("bad SIEM host"))?;
    let s = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(name, tcp)
        .await
        .context("TLS handshake with the SIEM")?;
    Ok(Box::new(s))
}

/// Most entries and most flow rows sent at once.
const BATCH: usize = 500;

/// Flow rows that wait to be sent, or none while that is off. Turning it on
/// starts with the present: the flow log is not a record to complete.
async fn flows(app: &App, on: bool) -> Result<Vec<Flow>> {
    if !on {
        sqlx::query("DELETE FROM settings WHERE key = $1")
            .bind(FLOW_CURSOR_KEY)
            .execute(&app.db)
            .await?;
        return Ok(Vec::new());
    }
    let Some(from) = cursor(app, FLOW_CURSOR_KEY).await? else {
        let newest: Option<i64> = sqlx::query_scalar("SELECT max(id) FROM flow_log")
            .fetch_one(&app.db)
            .await?;
        set_cursor(app, FLOW_CURSOR_KEY, newest.unwrap_or(0)).await?;
        return Ok(Vec::new());
    };
    let mut rows: Vec<Flow> = sqlx::query_as(
        "SELECT f.id, f.at, f.first_at, f.src_device, s.name AS src_name, f.dst_device,
                d.name AS dst_name, f.src_ip, f.dst_ip, f.network_id, f.proto, f.port,
                f.action, f.rule_id, r.name AS rule, f.decided_by, f.count
         FROM flow_log f LEFT JOIN devices s ON s.id = f.src_device
           LEFT JOIN devices d ON d.id = f.dst_device LEFT JOIN rules r ON r.id = f.rule_id
         WHERE f.id > $1 ORDER BY f.id LIMIT $2",
    )
    .bind(from)
    .bind(BATCH as i64)
    .fetch_all(&app.db)
    .await?;
    let settled = crate::util::now() - FLOW_DELAY;
    let ready = rows
        .iter()
        .position(|f| f.at > settled)
        .unwrap_or(rows.len());
    rows.truncate(ready);
    Ok(rows)
}

/// Sends what is pending. Returns the larger of how many entries and how
/// many flow rows went out.
async fn pump(app: &App, cfg: &SiemConfig, sink: &mut Option<(SiemConfig, Sink)>) -> Result<usize> {
    // first time: forward everything already logged, so the SIEM holds the
    // complete chain
    let from = cursor(app, CURSOR_KEY).await?.unwrap_or(0);
    let rows: Vec<Entry> = sqlx::query_as(
        "SELECT seq, at, actor, action, target, detail, hash FROM audit_log WHERE seq > $1 ORDER BY seq LIMIT $2",
    )
    .bind(from)
    .bind(BATCH as i64)
    .fetch_all(&app.db)
    .await?;
    let flows = flows(app, cfg.flows).await?;
    if rows.is_empty() && flows.is_empty() {
        return Ok(0);
    }
    if sink.as_ref().is_none_or(|(c, _)| c != cfg) {
        *sink = Some((cfg.clone(), open(cfg).await?));
        info!(host = %cfg.host, port = cfg.port, tls = cfg.tls, "connected to SIEM");
    }
    let host = app.cfg.names.first().cloned().unwrap_or_default();
    let mut buf = Vec::new();
    for e in &rows {
        buf.extend(frame(e, &host));
    }
    for f in &flows {
        buf.extend(flow_frame(f, &host));
    }
    let (_, w) = sink.as_mut().expect("opened above");
    w.write_all(&buf).await?;
    w.flush().await?;
    if let Some(e) = rows.last() {
        set_cursor(app, CURSOR_KEY, e.seq).await?;
    }
    if let Some(f) = flows.last() {
        set_cursor(app, FLOW_CURSOR_KEY, f.id).await?;
    }
    Ok(rows.len().max(flows.len()))
}

/// Forwards the audit log while the process runs.
pub async fn run(app: Arc<App>) {
    let mut sink: Option<(SiemConfig, Sink)> = None;
    let mut backoff = Duration::from_secs(1);
    loop {
        let cfg = match db::settings(&app.db).await {
            Ok(s) => s.siem,
            Err(e) => {
                warn!(error = %e, "SIEM forwarder cannot read settings");
                None
            }
        };
        let Some(cfg) = cfg else {
            sink = None;
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        };
        match pump(&app, &cfg, &mut sink).await {
            Ok(n) => {
                backoff = Duration::from_secs(1);
                if n < BATCH {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
            Err(e) => {
                warn!(error = %e, "SIEM forwarding failed; retrying in {}s", backoff.as_secs());
                sink = None;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_frame() {
        let f = frame(
            &Entry {
                seq: 7,
                at: 1_781_532_000,
                actor: "user:ad\"min".into(),
                action: "rule.create".into(),
                target: "x]y".into(),
                detail: serde_json::json!({"name": "web"}),
                hash: vec![0xab, 0x01],
            },
            "ctl",
        );
        let s = String::from_utf8(f).unwrap();
        let (len, msg) = s.split_once(' ').unwrap();
        assert_eq!(len.parse::<usize>().unwrap(), msg.len());
        assert!(msg.starts_with("<110>1 2026-06-15T"), "{msg}");
        assert!(msg.contains(r#"actor="user:ad\"min""#), "{msg}");
        assert!(msg.contains(r#"target="x\]y""#), "{msg}");
        assert!(msg.contains(r#"hash="ab01"] {"name":"web"}"#), "{msg}");
    }

    #[test]
    fn a_connection_as_syslog() {
        let f = flow_frame(
            &Flow {
                id: 9,
                at: 1_781_532_000,
                first_at: 1_781_531_990,
                src_device: Some(uuid::Uuid::from_u128(1)),
                src_name: Some("laptop".into()),
                dst_device: None,
                dst_name: None,
                src_ip: "100.64.0.1".into(),
                dst_ip: "100.64.0.9".into(),
                network_id: None,
                proto: "tcp".into(),
                port: Some(445),
                action: "deny".into(),
                rule_id: None,
                rule: None,
                decided_by: "default_deny".into(),
                count: 3,
            },
            "",
        );
        let s = String::from_utf8(f).unwrap();
        let (len, msg) = s.split_once(' ').unwrap();
        assert_eq!(len.parse::<usize>().unwrap(), msg.len());
        assert!(
            msg.contains(" - zt-controller - flow [zentrust@32473 id=\"9\" action=\"deny\""),
            "{msg}"
        );
        assert!(
            msg.contains(r#"dst="100.64.0.9" proto="tcp" port="445"]"#),
            "{msg}"
        );
        assert!(msg.contains(r#""src_name":"laptop""#), "{msg}");
    }
}

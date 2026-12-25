//! Firewall rules: network defaults, hit counters and the flow log.
//!
//! # Rule sets
//!
//! Every rule belongs to the global section or to one network's rule set
//! (`rules.network_id`). Evaluation does not depend on order or section:
//! the allow rules of all sections together grant access, then every deny
//! and isolate rule takes away what it matches, so a deny always beats an
//! allow (see `zt_policy::Rule`). A network rule matches approved members of
//! its network only, on both sides, and of routed networks only routes
//! scoped to its network. A network's "members can reach each other"
//! default is the allow rule [`network_default`] builds; the API lists it
//! with the network's rule set under a fixed id, so nothing grants access
//! that the API does not show.
//!
//! # Counters and flow log
//!
//! Enforcement happens on the clients, which only know the compiled allow
//! lists, not the rules behind them. Clients that understand it (the map
//! carries [`FlowReporting`]) report the connections their filter opened
//! and the packets it refused, aggregated per interval. The controller
//! attributes each record to the rule that decides it with the same
//! explanation the explain endpoint gives, using the policy it compiled
//! last (`hub::recompute` stores it here), and then:
//!
//! - adds the record's count to that rule's hit counter (`rule_hits`; the
//!   default deny counts under the nil id, also when an allow rule named
//!   the connection but a condition such as health failed), and
//! - writes a `flow_log` row when that rule has logging on, or, with
//!   `log_default_denies`, when nothing allowed the connection.
//!
//! Counters only count what reporting clients saw: older clients do not
//! report, and the API says how many devices reported recently. A
//! connection both ends report is counted once (the destination's report
//! is skipped when the source reports too).
//!
//! Bounds: a client keeps at most 4096 distinct records per interval and
//! sends at most `max_records`; the rest is counted as lost. The controller
//! writes at most `device_rows_per_minute` flow log rows per reporting
//! device and counts the rest as rate limited (counters still count them).
//! Rows older than `flow_log_days` and the oldest rows beyond
//! `flow_log_max_rows` are deleted every minute, so at the cap the log
//! keeps the newest rows.

use crate::App;
use crate::db::Snapshot;
use crate::error::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zt_policy::explain::{self, Decision, Explanation, Query};
use zt_policy::{Device, Port, Proto, Rule, Selector, View};
use zt_wire::control::{FlowRecord, FlowReporting};

/// Name of a network's default rule.
pub const DEFAULT_NAME: &str = "Members can reach each other";

/// Most records the controller takes from one report.
pub const MAX_RECORDS: usize = 4096;

/// The id of network `id`'s default rule. Fixed, so counters and the flow
/// log keep pointing at it.
pub fn default_id(network: &str) -> Uuid {
    let h = Sha256::digest(format!("zentrust network default\0{network}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    uuid::Builder::from_random_bytes(b).into_uuid()
}

/// The allow rule a network's "members can reach each other" default
/// stands for: members to members, every port, in the network's section
/// (so members whose health blocks the network are left out).
pub fn network_default(network: &str) -> Rule {
    let sel = Selector::Network(network.to_string());
    let mut r = Rule::allow(DEFAULT_NAME, vec![sel.clone()], vec![sel], vec![Port::Any]);
    r.id = default_id(network);
    r.network = Some(network.to_string());
    r
}

// ---- settings ----------------------------------------------------------------

fn seven() -> u32 {
    7
}
fn max_rows() -> i64 {
    250_000
}
fn per_minute() -> u32 {
    600
}
fn interval() -> u64 {
    60
}
fn yes() -> bool {
    true
}

/// Flow reporting and flow log settings (`settings` key `firewall`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Ask clients to report connections. Off: no counters, no flow log.
    #[serde(default = "yes")]
    pub reporting: bool,
    /// Seconds between client reports.
    #[serde(default = "interval")]
    pub report_interval_secs: u64,
    /// Days flow log rows are kept.
    #[serde(default = "seven")]
    pub flow_log_days: u32,
    /// Most rows the flow log holds; the oldest go first.
    #[serde(default = "max_rows")]
    pub flow_log_max_rows: i64,
    /// Most flow log rows one device's reports add per minute.
    #[serde(default = "per_minute")]
    pub device_rows_per_minute: u32,
    /// Also log connections no rule allowed (the default deny).
    #[serde(default)]
    pub log_default_denies: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            reporting: yes(),
            report_interval_secs: interval(),
            flow_log_days: seven(),
            flow_log_max_rows: max_rows(),
            device_rows_per_minute: per_minute(),
            log_default_denies: false,
        }
    }
}

impl Settings {
    /// Checks the ranges.
    pub fn validate(&self) -> ApiResult<()> {
        if !(10..=3600).contains(&self.report_interval_secs) {
            return Err(ApiError::bad("reports come every 10 seconds to 1 hour"));
        }
        if !(1..=90).contains(&self.flow_log_days) {
            return Err(ApiError::bad("the flow log keeps 1 to 90 days"));
        }
        if !(1_000..=5_000_000).contains(&self.flow_log_max_rows) {
            return Err(ApiError::bad("the flow log holds 1000 to 5000000 rows"));
        }
        if !(10..=10_000).contains(&self.device_rows_per_minute) {
            return Err(ApiError::bad("a device may add 10 to 10000 rows a minute"));
        }
        Ok(())
    }

    /// What the map asks of clients.
    pub fn reporting(&self) -> Option<FlowReporting> {
        self.reporting.then_some(FlowReporting {
            interval_secs: self.report_interval_secs,
            max_records: 512,
        })
    }
}

/// The stored settings, or the defaults.
pub async fn settings(db: &sqlx::PgPool) -> sqlx::Result<Settings> {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'firewall'")
            .fetch_optional(db)
            .await?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default())
}

/// Stores the settings.
pub async fn save_settings(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    s: &Settings,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('firewall', $1)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(serde_json::to_value(s).unwrap_or_default())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

// ---- the policy clients enforce ---------------------------------------------

/// What the last recompute compiled, for attributing reports.
pub struct Compiled {
    pub rules: Vec<Rule>,
    pub devices: Vec<Device>,
    pub views: BTreeMap<Uuid, View>,
    /// Device addresses (overlay and network addresses) to devices.
    pub by_ip: HashMap<Ipv4Addr, Uuid>,
}

impl Compiled {
    pub fn new(
        snap: &Snapshot,
        rules: &[Rule],
        devices: &[Device],
        views: &BTreeMap<Uuid, View>,
    ) -> Self {
        let mut by_ip: HashMap<Ipv4Addr, Uuid> = devices.iter().map(|d| (d.ip, d.id)).collect();
        for (id, nets) in &snap.adapters {
            for (addr, _) in nets.values() {
                by_ip.insert(*addr, *id);
            }
        }
        Self {
            rules: rules.to_vec(),
            devices: devices.to_vec(),
            views: views.clone(),
            by_ip,
        }
    }

    fn device(&self, id: Uuid) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == id)
    }

    /// The gateway that carries `ip` for `src`: the peer the compiled view
    /// sends it to, or else the gateway with the longest route covering it.
    pub fn gateway(&self, src: Uuid, ip: Ipv4Addr) -> Option<&Device> {
        if let Some(view) = self.views.get(&src) {
            let routed = view
                .peers
                .iter()
                .flat_map(|(id, acc)| acc.outbound.iter().map(move |g| (id, g)))
                .filter(|(_, g)| g.net.covers(ip) && g.net.prefix_len() < 32)
                .max_by_key(|(_, g)| g.net.prefix_len());
            if let Some((id, _)) = routed {
                return self.device(*id);
            }
        }
        self.devices
            .iter()
            .filter(|d| d.active && d.id != src)
            .flat_map(|d| d.routes.iter().map(move |r| (d, r)))
            .filter(|(_, r)| r.covers(ip))
            .max_by_key(|(_, r)| r.prefix_len())
            .map(|(d, _)| d)
    }

    /// Explains a connection from `src` to `dst_ip`. `allowed` is the
    /// verdict, if known (a client's report); otherwise the compiled view
    /// decides.
    pub fn explain(
        &self,
        src: Uuid,
        dst_ip: Ipv4Addr,
        proto: Proto,
        port: Option<u16>,
        allowed: Option<bool>,
        gateway: Option<Uuid>,
    ) -> Explanation {
        let dst_device = self.by_ip.get(&dst_ip).copied();
        let gateway = match (dst_device, gateway) {
            (Some(_), _) => None,
            (None, Some(g)) => self.device(g),
            (None, None) => self.gateway(src, dst_ip),
        };
        let allowed = allowed.unwrap_or_else(|| {
            self.views
                .get(&src)
                .and_then(|v| v.permits(dst_ip, proto, port))
                .is_some()
        });
        let q = Query {
            src,
            dst_ip,
            dst_device,
            proto,
            port,
        };
        explain::explain(&self.rules, &self.devices, &q, allowed, gateway)
    }
}

/// What decided, as the flow log stores it.
pub fn decided_by(d: &Decision, rules: &[Rule]) -> &'static str {
    match d {
        Decision::Allow { rule } | Decision::Deny { rule } => {
            if rules.iter().any(|r| {
                r.id == *rule && r.network.as_deref().is_some_and(|n| default_id(n) == *rule)
            }) {
                "network_default"
            } else {
                "rule"
            }
        }
        Decision::Isolate { .. } => "isolate",
        Decision::Quarantine => "quarantine",
        Decision::Condition { .. } => "condition",
        Decision::NoGateway { .. } => "no_gateway",
        Decision::DefaultDeny => "default_deny",
        Decision::Unattributed => "unattributed",
    }
}

// ---- reports -------------------------------------------------------------------

/// Reporting state kept in memory.
#[derive(Default)]
pub struct State {
    compiled: Mutex<Option<Arc<Compiled>>>,
    /// When each device last reported (Unix seconds).
    reporters: Mutex<HashMap<Uuid, i64>>,
    /// Flow log rows each device added in the current minute.
    budget: Mutex<HashMap<Uuid, (i64, u32)>>,
    /// Records clients could not send (their report was full).
    pub lost: AtomicU64,
    /// Rows not written because a device was over its rate.
    pub rate_limited: AtomicU64,
}

/// A device that reported within this long counts as reporting.
pub const REPORTING_SECS: i64 = 600;

impl State {
    /// Keeps what a recompute compiled.
    pub fn remember(&self, c: Compiled) {
        *self.compiled.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(c));
    }

    fn compiled(&self) -> Option<Arc<Compiled>> {
        self.compiled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Devices that reported in the last [`REPORTING_SECS`].
    pub fn reporting_devices(&self, now: i64) -> usize {
        self.reporters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|t| now - **t < REPORTING_SECS)
            .count()
    }

    fn reports(&self, id: Uuid, now: i64) -> bool {
        self.reporters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .is_some_and(|t| now - *t < REPORTING_SECS)
    }

    /// Takes up to `want` rows of `device`'s budget for the minute of `now`.
    fn take_budget(&self, device: Uuid, want: u32, limit: u32, now: i64) -> u32 {
        let mut b = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        let minute = now.div_euclid(60);
        b.retain(|_, (m, _)| *m >= minute);
        let (m, used) = b.entry(device).or_insert((minute, 0));
        if *m != minute {
            *m = minute;
            *used = 0;
        }
        let n = want.min(limit.saturating_sub(*used));
        *used += n;
        n
    }
}

/// One flow log row before it is written.
#[derive(Debug)]
struct Row {
    first_at: i64,
    src_device: Option<Uuid>,
    dst_device: Option<Uuid>,
    src_ip: String,
    dst_ip: String,
    network_id: Option<String>,
    proto: String,
    port: Option<i32>,
    action: &'static str,
    rule_id: Option<Uuid>,
    decided_by: &'static str,
    count: i32,
}

fn proto_name(p: u8) -> String {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        n => n.to_string(),
    }
}

/// Takes a report from `reporter`, received at `now` (Unix seconds).
pub async fn ingest(
    app: &App,
    reporter: Uuid,
    records: Vec<FlowRecord>,
    lost: u64,
    now: i64,
) -> ApiResult<()> {
    let st = &app.firewall;
    st.lost.fetch_add(lost, Ordering::Relaxed);
    st.reporters
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(reporter, now);
    let Some(c) = st.compiled() else {
        return Ok(());
    };
    let cfg = settings(&app.db).await?;
    let mut hits: BTreeMap<Uuid, i64> = BTreeMap::new();
    let mut rows = Vec::new();
    let (mut allowed, mut denied) = (0i64, 0i64);
    for r in records.into_iter().take(MAX_RECORDS) {
        if r.count == 0 {
            continue;
        }
        let proto = Proto::from_number(r.proto);
        // who opened it
        let (src, gateway) = if r.outbound {
            (Some(reporter), r.peer)
        } else {
            let src = r.peer.or_else(|| c.by_ip.get(&r.src).copied());
            // a connection both ends report counts once, at the source
            if r.allowed && src.is_some_and(|s| s != reporter && st.reports(s, now)) {
                continue;
            }
            (src, Some(reporter))
        };
        let Some(src) = src else { continue };
        let ex = c.explain(src, r.dst, proto, r.port, Some(r.allowed), gateway);
        // only an allow, deny or isolate rule decides; a rule whose
        // condition failed (or that no gateway serves) did not, so nothing
        // allowed the connection: it counts as the default deny
        let rule = match ex.decision {
            Decision::Allow { rule } | Decision::Deny { rule } | Decision::Isolate { rule } => {
                Some(rule)
            }
            _ => None,
        };
        *hits.entry(rule.unwrap_or(Uuid::nil())).or_default() += i64::from(r.count);
        *(if r.allowed { &mut allowed } else { &mut denied }) += i64::from(r.count);
        let deciding = rule.and_then(|id| c.rules.iter().find(|x| x.id == id));
        let log = match deciding {
            Some(x) => x.log,
            None => !r.allowed && cfg.log_default_denies,
        };
        if !log {
            continue;
        }
        let span = r.last.saturating_sub(r.first).min(3600) as i64;
        rows.push(Row {
            first_at: now - span,
            src_device: Some(src),
            dst_device: c.by_ip.get(&r.dst).copied(),
            src_ip: r.src.to_string(),
            dst_ip: r.dst.to_string(),
            network_id: deciding.and_then(|x| x.network.clone()),
            proto: proto_name(r.proto),
            port: r.port.map(i32::from),
            action: if r.allowed { "allow" } else { "deny" },
            rule_id: rule,
            decided_by: decided_by(&ex.decision, &c.rules),
            count: r.count.min(i32::MAX as u32) as i32,
        });
    }
    let keep =
        st.take_budget(reporter, rows.len() as u32, cfg.device_rows_per_minute, now) as usize;
    if keep < rows.len() {
        st.rate_limited
            .fetch_add((rows.len() - keep) as u64, Ordering::Relaxed);
        rows.truncate(keep);
    }
    let mut tx = app.db.begin().await?;
    for (rule, n) in &hits {
        sqlx::query(
            "INSERT INTO rule_hits (rule_id, hits, last_at) VALUES ($1, $2, $3)
             ON CONFLICT (rule_id) DO UPDATE SET hits = rule_hits.hits + EXCLUDED.hits,
               last_at = GREATEST(rule_hits.last_at, EXCLUDED.last_at)",
        )
        .bind(rule)
        .bind(n)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    crate::overview_history::add_connections(&mut tx, now, allowed, denied).await?;
    for r in rows {
        sqlx::query(
            "INSERT INTO flow_log (at, first_at, reporter, src_device, dst_device, src_ip, dst_ip,
               network_id, proto, port, action, rule_id, decided_by, count)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(now)
        .bind(r.first_at)
        .bind(reporter)
        .bind(r.src_device)
        .bind(r.dst_device)
        .bind(&r.src_ip)
        .bind(&r.dst_ip)
        .bind(&r.network_id)
        .bind(&r.proto)
        .bind(r.port)
        .bind(r.action)
        .bind(r.rule_id)
        .bind(r.decided_by)
        .bind(r.count)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// What [`prune`] deleted.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Pruned {
    pub expired: u64,
    pub over_cap: u64,
    pub stale_counters: u64,
}

/// Deletes flow log rows older than the retention and the oldest rows
/// beyond the cap, and counters of rules that no longer exist.
pub async fn prune(db: &sqlx::PgPool, cfg: &Settings, now: i64) -> sqlx::Result<Pruned> {
    let expired = sqlx::query("DELETE FROM flow_log WHERE at < $1")
        .bind(now - i64::from(cfg.flow_log_days) * 86_400)
        .execute(db)
        .await?
        .rows_affected();
    // ids only grow, so this keeps at most the newest `cap` rows (fewer
    // where ids have gaps)
    let over_cap =
        sqlx::query("DELETE FROM flow_log WHERE id <= (SELECT max(id) FROM flow_log) - $1")
            .bind(cfg.flow_log_max_rows)
            .execute(db)
            .await?
            .rows_affected();
    let networks: Vec<String> = sqlx::query_scalar("SELECT id FROM mesh_networks")
        .fetch_all(db)
        .await?;
    let defaults: Vec<Uuid> = networks.iter().map(|n| default_id(n)).collect();
    let stale_counters = sqlx::query(
        "DELETE FROM rule_hits WHERE rule_id <> $1
           AND rule_id NOT IN (SELECT id FROM rules) AND NOT (rule_id = ANY($2))",
    )
    .bind(Uuid::nil())
    .bind(&defaults)
    .execute(db)
    .await?
    .rows_affected();
    Ok(Pruned {
        expired,
        over_cap,
        stale_counters,
    })
}

/// Prunes once a minute until the process exits.
pub async fn run(app: Arc<App>) {
    loop {
        match settings(&app.db).await {
            Ok(cfg) => {
                if let Err(e) = prune(&app.db, &cfg, crate::util::now()).await {
                    tracing::warn!(error = %e, "could not prune the flow log");
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not read firewall settings"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zt_policy::Action;

    #[test]
    fn defaults_have_fixed_ids_and_stay_in_their_network() {
        let r = network_default("0123456789abcdef");
        assert_eq!(r.id, default_id("0123456789abcdef"));
        assert_ne!(r.id, default_id("fedcba9876543210"));
        assert_eq!(r.network.as_deref(), Some("0123456789abcdef"));
        assert_eq!(r.action, Action::Allow);
        assert!(r.enabled && !r.log && r.min_health.is_none());
    }

    #[test]
    fn settings_default_and_bounds() {
        let s = Settings::default();
        assert_eq!(s.flow_log_days, 7);
        assert!(s.reporting && !s.log_default_denies);
        s.validate().unwrap();
        assert!(
            Settings {
                flow_log_days: 0,
                ..s.clone()
            }
            .validate()
            .is_err()
        );
        assert!(serde_json::from_str::<Settings>(r#"{"bogus":1}"#).is_err());
    }

    #[test]
    fn device_budget_is_per_minute() {
        let st = State::default();
        let d = Uuid::from_u128(1);
        assert_eq!(st.take_budget(d, 8, 10, 120), 8);
        assert_eq!(st.take_budget(d, 8, 10, 150), 2);
        assert_eq!(st.take_budget(d, 8, 10, 179), 0);
        assert_eq!(st.take_budget(Uuid::from_u128(2), 8, 10, 179), 8);
        assert_eq!(st.take_budget(d, 8, 10, 180), 8, "a new minute");
    }
}

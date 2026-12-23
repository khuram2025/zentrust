//! Prometheus metrics at `GET /metrics` on the admin listener.
//!
//! Scraped with an API token (`Authorization: Bearer ztk_...`); any role
//! may read them, so give the scraper an `auditor` token. The text format
//! is written by hand (it is a few lines of code and keeps the dependency
//! list short). Values come from three places: counters the controller
//! keeps while it runs (reset on restart, as Prometheus expects), gauges
//! from the last policy recompute, and a few counts read from the database
//! on each scrape (at most a few thousand rows on an appliance).
//!
//! No metric carries a user name, device name or address: labels are
//! fixed sets (states, platforms, reasons) or client versions.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::error::ApiResult;
use crate::policy::platform_of;
use crate::util::now;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Counters and gauges the controller updates as it runs.
#[derive(Default)]
pub struct Metrics {
    pub recomputes: AtomicU64,
    pub recompute_errors: AtomicU64,
    /// Total time spent in recomputes, in microseconds.
    pub recompute_micros: AtomicU64,
    pub last_recompute: AtomicI64,
    pub maps_sent: AtomicU64,
    /// Maps that could not be queued because the device was too slow.
    pub maps_undelivered: AtomicU64,
    pub quarantined_by_admin: AtomicU64,
    pub quarantined_by_posture: AtomicU64,
    /// Wrong passwords or codes for existing users, on every sign-in path.
    pub sign_in_failures: AtomicU64,
    pub lockouts: AtomicU64,
}

impl Metrics {
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .with_state(app)
}

async fn metrics(State(app): State<Arc<App>>, s: Session) -> ApiResult<Response> {
    s.require(Perm::View)?;
    let body = render(&app).await;
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// Prometheus text exposition format.
#[derive(Default)]
struct Out(String);

impl Out {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }
    fn sample(&mut self, name: &str, labels: &[(&str, &str)], v: impl std::fmt::Display) {
        self.0.push_str(name);
        if !labels.is_empty() {
            self.0.push('{');
            for (i, (k, val)) in labels.iter().enumerate() {
                if i > 0 {
                    self.0.push(',');
                }
                let _ = write!(self.0, "{k}=\"{}\"", escape(val));
            }
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {v}");
    }
    fn one(&mut self, name: &str, kind: &str, help: &str, v: impl std::fmt::Display) {
        self.family(name, kind, help);
        self.sample(name, &[], v);
    }
}

fn escape(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            c => s.push(c),
        }
    }
    s
}

/// What the database says, read on each scrape.
#[derive(Default)]
struct DbCounts {
    devices: Vec<(String, String, String)>,
    users: i64,
    users_disabled: i64,
    users_locked: i64,
    rules: i64,
    groups: i64,
    tokens: i64,
    tokens_expiring: i64,
    requests_pending: i64,
    size: i64,
}

async fn db_counts(app: &App) -> sqlx::Result<DbCounts> {
    let t = now();
    let devices: Vec<(String, String, String)> =
        sqlx::query_as("SELECT state, os, client_version FROM devices")
            .fetch_all(&app.db)
            .await?;
    let (users, users_disabled, users_locked): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE disabled), count(*) FILTER (WHERE locked_until > $1) FROM users",
    )
    .bind(t)
    .fetch_one(&app.db)
    .await?;
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM rules")
        .fetch_one(&app.db)
        .await?;
    let groups: i64 = sqlx::query_scalar("SELECT count(*) FROM groups")
        .fetch_one(&app.db)
        .await?;
    let (tokens, tokens_expiring): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE expires_at <= $2)
         FROM api_tokens WHERE revoked_at IS NULL AND expires_at > $1",
    )
    .bind(t)
    .bind(t + 14 * 86_400)
    .fetch_one(&app.db)
    .await?;
    let requests_pending: i64 =
        sqlx::query_scalar("SELECT count(*) FROM access_requests WHERE state = 'pending'")
            .fetch_one(&app.db)
            .await?;
    let size: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
        .fetch_one(&app.db)
        .await?;
    Ok(DbCounts {
        devices,
        users,
        users_disabled,
        users_locked,
        rules,
        groups,
        tokens,
        tokens_expiring,
        requests_pending,
        size,
    })
}

/// What the appliance's own services reported. A value that is not known is
/// left out, so an alert can tell it from zero.
fn appliance(o: &mut Out, f: &crate::upkeep::Facts) {
    for (name, help, value) in [
        (
            "zentrust_appliance_report_timestamp_seconds",
            "When the appliance last reported its state (Unix time)",
            f.reported,
        ),
        (
            "zentrust_backup_newest_timestamp_seconds",
            "When the newest local backup was made (Unix time, 0 if there is none)",
            f.backup_newest,
        ),
        (
            "zentrust_backup_last_run_ok",
            "1 if the latest run of the daily backup succeeded",
            f.backup_ok.map(i64::from),
        ),
        (
            "zentrust_license_end_timestamp_seconds",
            "When the license ends, as the cloud last said (Unix time)",
            f.license_ends,
        ),
        (
            "zentrust_update_expires_timestamp_seconds",
            "When the signed update that waits expires (Unix time)",
            f.update_expires,
        ),
    ] {
        if let Some(v) = value {
            o.one(name, "gauge", help, v);
        }
    }
    if f.volumes.is_empty() {
        return;
    }
    for (name, help, free) in [
        (
            "zentrust_storage_free_bytes",
            "Free space on the appliance's volumes",
            true,
        ),
        (
            "zentrust_storage_size_bytes",
            "Size of the appliance's volumes",
            false,
        ),
    ] {
        o.family(name, "gauge", help);
        for (volume, left, total) in &f.volumes {
            o.sample(name, &[("volume", volume)], if free { left } else { total });
        }
    }
}

async fn render(app: &App) -> String {
    let m = &app.metrics;
    let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
    let mut o = Out::default();

    o.family("zentrust_build_info", "gauge", "Controller version");
    o.sample(
        "zentrust_build_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1,
    );

    // live state
    o.one(
        "zentrust_devices_connected",
        "gauge",
        "Devices with an open control connection",
        app.hub.connected().await.len(),
    );
    o.family(
        "zentrust_devices_quarantined",
        "gauge",
        "Approved devices cut off at the last policy recompute, by reason",
    );
    o.sample(
        "zentrust_devices_quarantined",
        &[("reason", "admin")],
        get(&m.quarantined_by_admin),
    );
    o.sample(
        "zentrust_devices_quarantined",
        &[("reason", "posture")],
        get(&m.quarantined_by_posture),
    );

    // counters since start
    o.one(
        "zentrust_policy_recomputes_total",
        "counter",
        "Policy recomputes",
        get(&m.recomputes),
    );
    o.one(
        "zentrust_policy_recompute_errors_total",
        "counter",
        "Policy recomputes that failed (for example the database was unreachable)",
        get(&m.recompute_errors),
    );
    o.one(
        "zentrust_policy_recompute_seconds_total",
        "counter",
        "Time spent recomputing policy",
        format_args!("{:.6}", get(&m.recompute_micros) as f64 / 1e6),
    );
    o.one(
        "zentrust_policy_last_recompute_timestamp_seconds",
        "gauge",
        "When policy was last recomputed successfully (Unix time)",
        m.last_recompute.load(Ordering::Relaxed),
    );
    o.one(
        "zentrust_maps_sent_total",
        "counter",
        "Signed network maps sent to devices",
        get(&m.maps_sent),
    );
    o.one(
        "zentrust_maps_undelivered_total",
        "counter",
        "Maps not delivered because the device was too slow (it reconnects)",
        get(&m.maps_undelivered),
    );
    o.one(
        "zentrust_sign_in_failures_total",
        "counter",
        "Wrong passwords or codes for existing users, console and devices",
        get(&m.sign_in_failures),
    );
    o.one(
        "zentrust_account_lockouts_total",
        "counter",
        "Accounts locked after repeated failures",
        get(&m.lockouts),
    );

    o.one(
        "zentrust_ldap_last_sync_timestamp_seconds",
        "gauge",
        "When LDAP sync last applied successfully (Unix time, 0 if never since start)",
        app.ldap.last_ok_at(),
    );

    appliance(&mut o, &crate::upkeep::sources(app).await.facts(now()));

    // inventory from the database
    let db = db_counts(app).await;
    o.one(
        "zentrust_database_up",
        "gauge",
        "1 if the controller could read its database for this scrape",
        u8::from(db.is_ok()),
    );
    let Ok(db) = db else {
        return o.0;
    };
    let mut states: BTreeMap<&str, u64> = [("pending", 0), ("approved", 0), ("revoked", 0)].into();
    let mut platforms: BTreeMap<&str, u64> = BTreeMap::new();
    let mut versions: BTreeMap<&str, u64> = BTreeMap::new();
    for (state, os, version) in &db.devices {
        *states.entry(state.as_str()).or_default() += 1;
        if state == "approved" {
            *platforms.entry(platform_of(os)).or_default() += 1;
            let v = if version.is_empty() {
                "unknown"
            } else {
                version.as_str()
            };
            *versions.entry(v).or_default() += 1;
        }
    }
    o.family("zentrust_devices", "gauge", "Enrolled devices by state");
    for (state, n) in &states {
        o.sample("zentrust_devices", &[("state", state)], n);
    }
    o.family(
        "zentrust_devices_by_platform",
        "gauge",
        "Approved devices by platform",
    );
    for (p, n) in &platforms {
        o.sample("zentrust_devices_by_platform", &[("platform", p)], n);
    }
    o.family(
        "zentrust_devices_by_client_version",
        "gauge",
        "Approved devices by the client version they last reported",
    );
    for (v, n) in &versions {
        o.sample("zentrust_devices_by_client_version", &[("version", v)], n);
    }
    o.family("zentrust_users", "gauge", "Users by state");
    o.sample(
        "zentrust_users",
        &[("state", "enabled")],
        db.users - db.users_disabled,
    );
    o.sample(
        "zentrust_users",
        &[("state", "disabled")],
        db.users_disabled,
    );
    o.one(
        "zentrust_users_locked",
        "gauge",
        "Users locked out after repeated failures right now",
        db.users_locked,
    );
    o.one("zentrust_rules", "gauge", "Access rules", db.rules);
    o.one("zentrust_groups", "gauge", "Groups", db.groups);
    o.one(
        "zentrust_api_tokens_active",
        "gauge",
        "API tokens that are neither revoked nor expired",
        db.tokens,
    );
    o.one(
        "zentrust_api_tokens_expiring_soon",
        "gauge",
        "Active API tokens that expire within 14 days",
        db.tokens_expiring,
    );
    o.one(
        "zentrust_access_requests_pending",
        "gauge",
        "Just-in-time access requests waiting for approval",
        db.requests_pending,
    );
    o.one(
        "zentrust_database_size_bytes",
        "gauge",
        "Size of the controller's database",
        db.size,
    );
    o.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_format() {
        let mut o = Out::default();
        o.family("zentrust_x", "gauge", "An example");
        o.sample("zentrust_x", &[("a", "b\"c\\d\ne")], 3);
        o.sample("zentrust_x", &[], 1.5);
        assert_eq!(
            o.0,
            "# HELP zentrust_x An example\n# TYPE zentrust_x gauge\nzentrust_x{a=\"b\\\"c\\\\d\\ne\"} 3\nzentrust_x 1.5\n"
        );
    }
}

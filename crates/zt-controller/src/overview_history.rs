//! How the installation did over the last two weeks, per hour, for the
//! overview: devices online and needing attention, what devices sent, and
//! connections allowed and refused.
//!
//! Devices are counted every five minutes and averaged. Traffic is what
//! clients report to have sent to peers, so each byte counts once, at its
//! sender; what a link carried before this process first heard of it is left
//! out. Connections come from the same reports as the rules' hit counters
//! ([`crate::firewall::ingest`]).

use crate::{
    App,
    admin_api::{Perm, Session},
    db,
    error::ApiResult,
    path_history::{KEEP_HOURS, Range},
    util::now,
};
use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Time between two readings of the traffic counters.
const EVERY: Duration = Duration::from_secs(60);
/// Devices are counted at every so many readings.
const COUNT_EVERY: u32 = 5;
/// Seconds a link's counter is remembered after its last report.
const REMEMBER: i64 = 86_400;

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/overview/history", get(history))
}

/// The last counter seen per link, from the sending device to its peer.
#[derive(Default)]
pub struct Traffic(HashMap<(Uuid, Uuid), (u64, i64)>);

impl Traffic {
    /// Takes the counters as reported now and returns what was sent since
    /// the last call. A link seen for the first time counts from now on; a
    /// counter that went back started again from zero.
    pub fn read(&mut self, now: i64, links: impl Iterator<Item = (Uuid, Uuid, u64)>) -> u64 {
        let mut sent = 0u64;
        for (from, to, tx) in links {
            if let Some((last, _)) = self.0.insert((from, to), (tx, now)) {
                sent = sent.saturating_add(tx.checked_sub(last).unwrap_or(tx));
            }
        }
        self.0.retain(|_, (_, at)| now - *at < REMEMBER);
        sent
    }
}

/// Adds to the hour of `at`.
pub(crate) async fn add_connections(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    at: i64,
    allowed: i64,
    denied: i64,
) -> sqlx::Result<()> {
    if allowed + denied == 0 {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO overview_history AS t (hour, allowed, denied) VALUES ($1, $2, $3)
         ON CONFLICT (hour) DO UPDATE SET allowed = t.allowed + EXCLUDED.allowed,
             denied = t.denied + EXCLUDED.denied",
    )
    .bind(at - at.rem_euclid(3600))
    .bind(allowed)
    .bind(denied)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// One reading. `count`: also count the devices.
pub async fn sample(app: &App, traffic: &mut Traffic, count: bool, at: i64) -> anyhow::Result<()> {
    let reports = app.hub.link_reports().await;
    let links = reports
        .iter()
        .flat_map(|(id, r)| r.samples.iter().map(move |(peer, s)| (*id, *peer, s.tx)));
    let bytes = i64::try_from(traffic.read(at, links)).unwrap_or(i64::MAX);
    let (mut samples, mut online, mut attention) = (0i32, 0i64, 0i64);
    if count {
        let devices = crate::admin_api::device_views(app, db::devices(&app.db).await?)
            .await
            .map_err(|e| anyhow::anyhow!(e.message))?;
        samples = 1;
        for d in devices.iter().filter(|d| d.state != "revoked") {
            online += i64::from(d.online);
            attention += i64::from(d.attention());
        }
    }
    let hour = at - at.rem_euclid(3600);
    if count || bytes > 0 {
        sqlx::query(
            "INSERT INTO overview_history AS t (hour, samples, online, attention, bytes)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (hour) DO UPDATE SET samples = t.samples + EXCLUDED.samples,
                 online = t.online + EXCLUDED.online, attention = t.attention + EXCLUDED.attention,
                 bytes = t.bytes + EXCLUDED.bytes",
        )
        .bind(hour)
        .bind(samples)
        .bind(online)
        .bind(attention)
        .bind(bytes)
        .execute(&app.db)
        .await?;
    }
    if count {
        sqlx::query("DELETE FROM overview_history WHERE hour < $1")
            .bind(hour - KEEP_HOURS * 3600)
            .execute(&app.db)
            .await?;
    }
    Ok(())
}

/// Reads for as long as the controller runs.
pub async fn run(app: Arc<App>) {
    let mut traffic = Traffic::default();
    let mut n = 0u32;
    loop {
        // devices need a moment to connect again after a restart
        tokio::time::sleep(EVERY).await;
        n = n.wrapping_add(1);
        if let Err(e) = sample(&app, &mut traffic, n % COUNT_EVERY == 1, now()).await {
            tracing::warn!(error = %e, "could not record the overview's history");
        }
    }
}

async fn history(
    State(app): State<Arc<App>>,
    s: Session,
    Query(range): Query<Range>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let since = range.since(now())?;
    let rows: Vec<(i64, i32, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT hour, samples, online, attention, bytes, allowed, denied FROM overview_history
         WHERE hour >= $1 ORDER BY hour",
    )
    .bind(since)
    .fetch_all(&app.db)
    .await?;
    let reporting = crate::firewall::settings(&app.db).await?.reporting;
    let hours: Vec<Value> = rows
        .into_iter()
        .map(|(at, n, online, attention, bytes, allowed, denied)| {
            let mean = |sum: i64| (n > 0).then(|| sum as f64 / f64::from(n));
            json!({
                "at": at, "online": mean(online), "attention": mean(attention),
                "bytes": bytes, "allowed": allowed, "denied": denied,
            })
        })
        .collect();
    Ok(Json(json!({
        "since": since,
        "hours": hours,
        // without reports from clients, no connections are counted
        "reporting": reporting,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_counts_differences_only() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut t = Traffic::default();
        assert_eq!(
            t.read(0, [(a, b, 500)].into_iter()),
            0,
            "the past is not news"
        );
        assert_eq!(t.read(60, [(a, b, 700), (b, a, 9000)].into_iter()), 200);
        // a's client restarted, b was away
        assert_eq!(t.read(120, [(a, b, 50)].into_iter()), 50);
        assert_eq!(t.read(180, [(a, b, 50), (b, a, 9100)].into_iter()), 100);
        assert_eq!(t.read(180 + REMEMBER, [].into_iter()), 0);
        assert!(t.0.is_empty());
    }
}

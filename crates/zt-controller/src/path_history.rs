//! History of the paths between devices: how often a pair ran direct or
//! through the relay and how long a round trip took, per hour for two weeks,
//! for one pair and for all of them together.
use crate::{
    App,
    admin_api::{Perm, Session},
    error::{ApiError, ApiResult},
    paths::{Live, Pair, PairState},
    util::now,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

/// Time between two samples.
const EVERY: Duration = Duration::from_secs(300);
/// How long the history is kept.
pub(crate) const KEEP_HOURS: i64 = 14 * 24;
/// With more connected pairs than this only the totals are kept.
const MAX_PAIRS: usize = 10_000;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/paths/history", get(total))
        .route("/paths/history/{a}/{b}", get(pair))
}

/// The round trip a pair sees on the path it uses.
fn rtt(p: &Pair) -> Option<i64> {
    let sides = [&p.a_side, &p.b_side];
    let us = match p.state {
        PairState::Direct => sides.iter().filter_map(|s| s.as_ref()?.rtt_us).min(),
        _ => p.relay_rtt_us,
    };
    us.and_then(|v| i64::try_from(v).ok())
        .filter(|v| *v < 60_000_000)
}

/// Adds the present state of every connected pair to its hour and drops
/// what is too old.
pub(crate) async fn sample(app: &App, at: i64) -> anyhow::Result<()> {
    let hour = at - at.rem_euclid(3600);
    let reports = app.hub.link_reports().await;
    if !reports.is_empty() {
        let c = app.hub.security.get(app).await?;
        let live = Live {
            reports: &reports,
            now: at,
        };
        let known: Vec<Pair> = crate::paths::pairs(&c, &live)
            .into_iter()
            .filter(|p| !matches!(p.state, PairState::Offline | PairState::Unknown))
            .collect();
        add(app, hour, &known).await?;
    }
    for table in ["path_history", "path_history_total"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE hour < $1"
        )))
        .bind(hour - KEEP_HOURS * 3600)
        .execute(&app.db)
        .await?;
    }
    Ok(())
}

async fn add(app: &App, hour: i64, known: &[Pair]) -> anyhow::Result<()> {
    if known.is_empty() {
        return Ok(());
    }
    let direct: Vec<i32> = known
        .iter()
        .map(|p| i32::from(p.state == PairState::Direct))
        .collect();
    let times: Vec<Option<i64>> = known.iter().map(rtt).collect();
    let directs = direct.iter().map(|d| i64::from(*d)).sum::<i64>();
    sqlx::query(
        "INSERT INTO path_history_total AS t (hour, direct, relay, rtt_sum, rtt_count)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (hour) DO UPDATE SET direct = t.direct + EXCLUDED.direct,
             relay = t.relay + EXCLUDED.relay, rtt_sum = t.rtt_sum + EXCLUDED.rtt_sum,
             rtt_count = t.rtt_count + EXCLUDED.rtt_count",
    )
    .bind(hour)
    .bind(directs)
    .bind(known.len() as i64 - directs)
    .bind(times.iter().flatten().sum::<i64>())
    .bind(times.iter().flatten().count() as i64)
    .execute(&app.db)
    .await?;
    if known.len() > MAX_PAIRS {
        return Ok(());
    }
    // a device deleted since the snapshot is left out by the joins
    sqlx::query(
        "INSERT INTO path_history AS t (a, b, hour, direct, relay, rtt_sum, rtt_count)
         SELECT s.a, s.b, $1, s.d, 1 - s.d, coalesce(s.r, 0), (s.r IS NOT NULL)::int
         FROM unnest($2::uuid[], $3::uuid[], $4::int[], $5::bigint[]) AS s(a, b, d, r)
         JOIN devices x ON x.id = s.a JOIN devices y ON y.id = s.b
         ON CONFLICT (a, b, hour) DO UPDATE SET direct = t.direct + EXCLUDED.direct,
             relay = t.relay + EXCLUDED.relay, rtt_sum = t.rtt_sum + EXCLUDED.rtt_sum,
             rtt_count = t.rtt_count + EXCLUDED.rtt_count",
    )
    .bind(hour)
    .bind(known.iter().map(|p| p.a).collect::<Vec<_>>())
    .bind(known.iter().map(|p| p.b).collect::<Vec<_>>())
    .bind(&direct)
    .bind(&times)
    .execute(&app.db)
    .await?;
    Ok(())
}

/// Samples for as long as the controller runs.
pub async fn run(app: Arc<App>) {
    // devices need a moment to connect again after a restart
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        if let Err(e) = sample(&app, now()).await {
            tracing::warn!(error = %e, "could not record the path history");
        }
        tokio::time::sleep(EVERY).await;
    }
}

#[derive(Deserialize)]
pub(crate) struct Range {
    /// How far back, 24 hours unless given.
    hours: Option<i64>,
}

impl Range {
    pub(crate) fn since(&self, now: i64) -> ApiResult<i64> {
        let h = self.hours.unwrap_or(24);
        if !(1..=KEEP_HOURS).contains(&h) {
            return Err(ApiError::bad(format!("Use 1 to {KEEP_HOURS} hours.")));
        }
        Ok(now - now.rem_euclid(3600) - (h - 1) * 3600)
    }
}

type Row = (i64, i64, i64, i64, i64);

fn view(since: i64, rows: Vec<Row>) -> Json<Value> {
    let hours: Vec<Value> = rows
        .iter()
        .map(|(at, direct, relay, sum, n)| {
            json!({
                "at": at,
                "direct": direct,
                "relay": relay,
                "rtt_us": (*n > 0).then(|| sum / n),
            })
        })
        .collect();
    let direct: i64 = rows.iter().map(|r| r.1).sum();
    let all: i64 = direct + rows.iter().map(|r| r.2).sum::<i64>();
    Json(json!({
        "since": since,
        "hours": hours,
        "direct_ratio": (all > 0).then(|| direct as f64 / all as f64),
    }))
}

async fn total(
    State(app): State<Arc<App>>,
    s: Session,
    Query(range): Query<Range>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let since = range.since(now())?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT hour, direct, relay, rtt_sum, rtt_count FROM path_history_total
         WHERE hour >= $1 ORDER BY hour",
    )
    .bind(since)
    .fetch_all(&app.db)
    .await?;
    Ok(view(since, rows))
}

async fn pair(
    State(app): State<Arc<App>>,
    s: Session,
    Path((a, b)): Path<(Uuid, Uuid)>,
    Query(range): Query<Range>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let since = range.since(now())?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT hour, direct::bigint, relay::bigint, rtt_sum, rtt_count::bigint FROM path_history
         WHERE a = $1 AND b = $2 AND hour >= $3 ORDER BY hour",
    )
    .bind(a.min(b))
    .bind(a.max(b))
    .bind(since)
    .fetch_all(&app.db)
    .await?;
    Ok(view(since, rows))
}

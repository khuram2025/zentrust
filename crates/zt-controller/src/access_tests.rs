//! Saved access tests: "these devices can (or cannot) reach those, on this
//! service", checked against the policy as it compiles now or as a draft
//! would compile.
//!
//! A test names its ends with selectors, so it covers every device that has
//! the tag, group or network at that moment. "Blocked" holds when no pair
//! can connect. "Allowed" holds when every pair can, except pairs held back
//! by a device's own state (quarantine, a health or other condition, no
//! gateway online): the rules do their part there, and one unhealthy laptop
//! should not stop a rule set from being published. If every pair is held
//! back the test fails. A test that matches no device decides nothing.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::admin_zt;
use crate::audit;
use crate::db::{self, Snapshot};
use crate::error::{ApiError, ApiResult};
use crate::firewall::Compiled;
use crate::objects;
use crate::operations::{Moment, World};
use crate::util::{now, valid_display_name};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use uuid::Uuid;
use zt_policy::explain::Decision;
use zt_policy::{Device, Proto, Selector};

const MAX_TESTS: i64 = 200;
/// Most device pairs one test may name; more fails it.
const MAX_PAIRS: usize = 200_000;
/// Refused pairs looked into for the reason; the rest count as failures.
const MAX_EXPLAINED: usize = 500;
const EXAMPLES: usize = 5;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/access-tests", get(list).post(create))
        .route("/access-tests/{id}", put(update).delete(remove))
}

#[derive(Clone, Debug, sqlx::FromRow, Serialize)]
pub struct TestRow {
    pub id: Uuid,
    pub name: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub port: Option<i32>,
    /// `allowed` or `blocked`.
    pub expect: String,
}

pub async fn load(pool: &sqlx::PgPool) -> sqlx::Result<Vec<TestRow>> {
    sqlx::query_as(
        "SELECT id, name, src, dst, proto, port, expect FROM access_tests ORDER BY lower(name), id",
    )
    .fetch_all(pool)
    .await
}

/// One test's outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub id: Uuid,
    pub name: String,
    pub expect: String,
    /// `pass`, `fail` or `empty` (no device matches).
    pub status: &'static str,
    /// Device pairs the test names, how many are not as expected, and how
    /// many only a device's own state holds back.
    pub pairs: usize,
    pub failed: usize,
    pub held: usize,
    pub examples: Vec<Value>,
    /// More pairs than a test may check.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub too_many: bool,
}

enum End<'a> {
    Device(&'a Device),
    Address(Ipv4Addr),
}

fn run_one(
    t: &TestRow,
    snap: &Snapshot,
    c: &Compiled,
    addresses: &BTreeMap<Uuid, Vec<Ipv4Addr>>,
) -> Outcome {
    let side = |s: &String| -> Vec<Selector> {
        snap.objects
            .expand(std::slice::from_ref(s), None)
            .iter()
            .filter_map(|m| m.parse().ok())
            .collect()
    };
    let matching = |sel: &[Selector]| -> Vec<&Device> {
        c.devices
            .iter()
            .filter(|d| d.active && sel.iter().any(|s| s.matches(d)))
            .collect()
    };
    let name = |id: &Uuid| {
        snap.devices
            .get(id)
            .map_or_else(|| id.to_string(), |d| d.name.clone())
    };
    let (src, dst) = (side(&t.src), side(&t.dst));
    let sources = matching(&src);
    let mut ends: Vec<End<'_>> = matching(&dst).into_iter().map(End::Device).collect();
    ends.extend(dst.iter().filter_map(|s| match s {
        Selector::Net(n) => Some(End::Address(n.addr())),
        _ => None,
    }));
    let proto = match t.proto.as_str() {
        "udp" => Proto::Udp,
        "icmp" => Proto::Icmp,
        _ => Proto::Tcp,
    };
    let port = t.port.and_then(|p| u16::try_from(p).ok());
    let mut out = Outcome {
        id: t.id,
        name: t.name.clone(),
        expect: t.expect.clone(),
        status: "fail",
        pairs: 0,
        failed: 0,
        held: 0,
        examples: Vec::new(),
        too_many: sources.len().saturating_mul(ends.len()) > MAX_PAIRS,
    };
    if out.too_many {
        return out;
    }
    let mut explained = 0;
    for s in &sources {
        let Some(view) = c.views.get(&s.id) else {
            continue;
        };
        for end in &ends {
            let (ip, to) = match end {
                End::Device(d) if d.id == s.id => continue,
                End::Device(d) => (d.ip, name(&d.id)),
                End::Address(ip) => (*ip, ip.to_string()),
            };
            out.pairs += 1;
            // a device is reached if any of its addresses is
            let reached = match end {
                End::Device(d) => view.peers.get(&d.id).and_then(|a| {
                    addresses
                        .get(&d.id)
                        .into_iter()
                        .flatten()
                        .find(|ip| {
                            a.outbound.iter().any(|g| {
                                g.net.covers(**ip) && g.ports.iter().any(|p| p.matches(proto, port))
                            })
                        })
                        .copied()
                }),
                End::Address(ip) => view.permits(*ip, proto, port).map(|_| *ip),
            };
            let open = reached.is_some();
            let ip = reached.unwrap_or(ip);
            if open == (t.expect == "allowed") {
                continue;
            }
            let mut why = Value::Null;
            if explained < MAX_EXPLAINED {
                explained += 1;
                let ex = c.explain(s.id, ip, proto, port, Some(open), None);
                if !open
                    && matches!(
                        ex.decision,
                        Decision::Quarantine
                            | Decision::Condition { .. }
                            | Decision::NoGateway { .. }
                    )
                {
                    out.held += 1;
                    continue;
                }
                why = json!(ex.decision.rule().and_then(|id| {
                    ex.steps
                        .iter()
                        .find(|s| s.rule == id)
                        .map(|s| s.name.clone())
                }));
            }
            out.failed += 1;
            if out.examples.len() < EXAMPLES {
                out.examples
                    .push(json!({ "from": name(&s.id), "to": to, "rule": why }));
            }
        }
    }
    out.status = if out.pairs == 0 {
        "empty"
    } else if out.failed > 0 || out.held == out.pairs {
        "fail"
    } else {
        "pass"
    };
    out
}

/// Runs every test against a compiled policy.
pub(crate) fn run(tests: &[TestRow], snap: &Snapshot, w: &World) -> Vec<Outcome> {
    let mut addresses: BTreeMap<Uuid, Vec<Ipv4Addr>> = BTreeMap::new();
    for (ip, id) in &w.compiled.by_ip {
        addresses.entry(*id).or_default().push(*ip);
    }
    tests
        .iter()
        .map(|t| run_one(t, snap, &w.compiled, &addresses))
        .collect()
}

// ---- API -----------------------------------------------------------------------

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Body {
    name: String,
    src: String,
    dst: String,
    proto: String,
    #[serde(default)]
    port: Option<i32>,
    expect: String,
}

async fn check(app: &App, b: &mut Body) -> ApiResult<()> {
    b.name = b.name.trim().to_string();
    if !valid_display_name(&b.name) {
        return Err(ApiError::bad("test names are 1 to 64 printable characters"));
    }
    if !matches!(b.expect.as_str(), "allowed" | "blocked") {
        return Err(ApiError::bad("a test expects allowed or blocked"));
    }
    match (b.proto.as_str(), b.port) {
        ("tcp" | "udp", Some(1..=65535)) | ("icmp", None) => {}
        _ => {
            return Err(ApiError::bad(
                "give tcp or udp with a port from 1 to 65535, or icmp without one",
            ));
        }
    }
    let known = objects::Objects::load(&app.db).await?;
    known.check(std::slice::from_ref(&b.src), &["devices"], "source")?;
    known.check(std::slice::from_ref(&b.dst), &["devices"], "destination")?;
    for (end, dst) in [(&mut b.src, false), (&mut b.dst, true)] {
        if let Some(id) = objects::reference(end) {
            *end = format!("object:{id}");
            continue;
        }
        let s: Selector = match end.parse::<Ipv4Addr>() {
            Ok(ip) => Selector::Net(zt_policy::Ipv4Net::host(ip)),
            Err(_) => end.parse().map_err(ApiError::bad)?,
        };
        match &s {
            Selector::Net(n) if !dst || n.prefix_len() != 32 => {
                return Err(ApiError::bad(
                    "a test goes from devices to devices or to one address",
                ));
            }
            Selector::Network(n) if !admin_zt::network_exists(&app.db, n).await? => {
                return Err(ApiError::bad("unknown network ID"));
            }
            _ => {}
        }
        *end = s.to_string();
    }
    Ok(())
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<Value>>> {
    s.require(Perm::View)?;
    let tests = load(&app.db).await?;
    if tests.is_empty() {
        return Ok(Json(Vec::new()));
    }
    let mut snap = db::snapshot(&app.db).await?;
    crate::routing::overlay(&app, &mut snap);
    let w = Moment::now(&app).await?.world(&snap);
    let results = run(&tests, &snap, &w);
    Ok(Json(
        tests
            .iter()
            .zip(results)
            .map(|(t, r)| {
                let mut v = json!(t);
                v["result"] = json!(r);
                v
            })
            .collect(),
    ))
}

async fn write(app: &App, s: &Session, id: Uuid, b: &Body, new: bool) -> ApiResult<()> {
    let mut tx = app.db.begin().await?;
    let q = if new {
        "INSERT INTO access_tests (id, name, src, dst, proto, port, expect, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
    } else {
        "UPDATE access_tests SET name = $2, src = $3, dst = $4, proto = $5, port = $6, expect = $7
         WHERE id = $1 AND $8::bigint IS NOT NULL"
    };
    let n = sqlx::query(q)
        .bind(id)
        .bind(&b.name)
        .bind(&b.src)
        .bind(&b.dst)
        .bind(&b.proto)
        .bind(b.port)
        .bind(&b.expect)
        .bind(now())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    audit::append(
        &mut tx,
        &s.actor(),
        "access_test.save",
        &id.to_string(),
        json!(b),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn create(
    State(app): State<Arc<App>>,
    s: Session,
    Json(mut b): Json<Body>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Rules)?;
    check(&app, &mut b).await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM access_tests")
        .fetch_one(&app.db)
        .await?;
    if n >= MAX_TESTS {
        return Err(ApiError::bad("at most 200 access tests"));
    }
    let id = Uuid::new_v4();
    write(&app, &s, id, &b, true).await?;
    Ok(Json(json!({ "id": id })))
}

async fn update(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(mut b): Json<Body>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    check(&app, &mut b).await?;
    write(&app, &s, id, &b, false).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    let mut tx = app.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM access_tests WHERE id = $1 RETURNING name")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let name = name.ok_or_else(ApiError::not_found)?;
    audit::append(
        &mut tx,
        &s.actor(),
        "access_test.delete",
        &id.to_string(),
        json!({ "name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

//! Rule sets as a whole: drafts, review, publishing, versions and hints.
//!
//! A rule set is the global section or one network's rules together with its
//! "members can reach each other" default. Rules can still be changed one at
//! a time, which applies at once. A draft collects changes instead: nothing
//! in it applies until it is published, and publishing replaces the rule set
//! in one transaction.
//!
//! - A review says what publishing would change, rule by rule and device by
//!   device, and runs the saved access tests (`access_tests.rs`) against the
//!   result. Failing tests stop a publish unless it is asked for `anyway`,
//!   which is recorded.
//! - A review names the rule set it compared with (`over`, a fingerprint).
//!   Publishing gives it back and is refused if the rules changed since, so
//!   nobody replaces a change they have not seen.
//! - Every change, by either way, leaves a version. Restoring one goes
//!   through the same review and publish. Two-person approval applies.

use crate::App;
use crate::access_tests::{self, Outcome};
use crate::admin_api::{Perm, Session};
use crate::admin_zt::{self, RuleBody};
use crate::audit::{self, Actor};
use crate::changes::{self, Change};
use crate::db::{self, Snapshot};
use crate::error::{ApiError, ApiResult};
use crate::firewall;
use crate::objects::Objects;
use crate::operations::{self, Moment};
use crate::util::now;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;
use zt_policy::{Action, Rule, Selector};

/// Most rules in a set that is drafted or restored.
const MAX_RULES: usize = 500;
/// Versions kept of each rule set.
const KEEP: i64 = 50;
/// A rule no reported connection used for this long is called unused.
const UNUSED_DAYS: i64 = 30;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/rule-sets/{scope}", get(read))
        .route("/rule-sets/{scope}/draft", put(save_draft).delete(discard))
        .route("/rule-sets/{scope}/draft/review", get(review_draft))
        .route("/rule-sets/{scope}/draft/publish", post(publish))
        .route("/rule-sets/{scope}/versions/{number}", get(version))
        .route(
            "/rule-sets/{scope}/versions/{number}/review",
            get(review_version),
        )
        .route(
            "/rule-sets/{scope}/versions/{number}/restore",
            post(restore),
        )
}

/// A rule with its id.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SetRule {
    pub id: Uuid,
    pub rule: RuleBody,
}

/// A rule set's content.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Content {
    /// The network's default; absent for the global section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members_can_reach: Option<bool>,
    pub rules: Vec<SetRule>,
}

impl Content {
    /// The content in one form, whatever order it was read in.
    fn canonical(&self) -> Value {
        let rules: BTreeMap<String, Value> = self
            .rules
            .iter()
            .map(|r| (r.id.to_string(), json!(r.rule)))
            .collect();
        json!({ "members_can_reach": self.members_can_reach, "rules": rules })
    }

    /// Fingerprint of the content.
    fn print(&self) -> String {
        Sha256::digest(self.canonical().to_string().as_bytes())[..12]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// The rule set as it applies now; `None` for an unknown network.
async fn live(db: &mut PgConnection, network: Option<&str>) -> ApiResult<Option<Content>> {
    let members_can_reach = match network {
        None => None,
        Some(n) => {
            let on: Option<bool> =
                sqlx::query_scalar("SELECT members_reach FROM mesh_networks WHERE id = $1")
                    .bind(n)
                    .fetch_optional(&mut *db)
                    .await?;
            if on.is_none() {
                return Ok(None);
            }
            on
        }
    };
    let t = now();
    let rules = db::rules(&mut *db)
        .await?
        .into_iter()
        .filter(|r| r.network_id.as_deref() == network)
        .map(|r| SetRule {
            id: r.id,
            rule: admin_zt::rule_view(r, t).body,
        })
        .collect();
    Ok(Some(Content {
        members_can_reach,
        rules,
    }))
}

async fn live_now(app: &App, network: Option<&str>) -> ApiResult<Content> {
    let mut c = app.db.acquire().await?;
    live(&mut c, network).await?.ok_or_else(ApiError::not_found)
}

/// Serialises whole-set changes to one rule set.
async fn lock(db: &mut PgConnection, network: Option<&str>) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('zentrust rule set ' || $1, 0))")
        .bind(network.unwrap_or(""))
        .execute(db)
        .await?;
    Ok(())
}

// ---- versions ------------------------------------------------------------------

/// Who made a change, for the list of versions.
fn who(actor: &Actor) -> String {
    match actor {
        Actor::User(u) => u.clone(),
        a => a.to_string(),
    }
}

/// Stores the rule set as a version if it differs from the newest one.
async fn record(
    pool: &sqlx::PgPool,
    network: Option<&str>,
    source: &str,
    by: &str,
) -> ApiResult<()> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, network).await?;
    if let Some(content) = live(&mut tx, network).await? {
        write_version(&mut tx, network, &content, source, by, "").await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn write_version(
    db: &mut PgConnection,
    network: Option<&str>,
    content: &Content,
    source: &str,
    by: &str,
    note: &str,
) -> ApiResult<()> {
    let last: Option<(i64, Value)> = sqlx::query_as(
        "SELECT number, content FROM rule_set_versions
         WHERE network_id IS NOT DISTINCT FROM $1 ORDER BY number DESC LIMIT 1",
    )
    .bind(network)
    .fetch_optional(&mut *db)
    .await?;
    let number = match last {
        Some((_, c))
            if serde_json::from_value::<Content>(c.clone())
                .is_ok_and(|c| c.canonical() == content.canonical()) =>
        {
            return Ok(());
        }
        Some((n, _)) => n + 1,
        None => 1,
    };
    sqlx::query(
        "INSERT INTO rule_set_versions (network_id, number, content, at, changed_by, source, note)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(network)
    .bind(number)
    .bind(json!(content))
    .bind(now())
    .bind(by)
    .bind(source)
    .bind(note)
    .execute(&mut *db)
    .await?;
    sqlx::query(
        "DELETE FROM rule_set_versions WHERE network_id IS NOT DISTINCT FROM $1 AND number <= $2",
    )
    .bind(network)
    .bind(number - KEEP)
    .execute(&mut *db)
    .await?;
    Ok(())
}

/// The rule sets a change to one rule or one default touches.
async fn touched(pool: &sqlx::PgPool, c: &Change) -> ApiResult<Vec<Option<String>>> {
    let mut out: Vec<Option<String>> = match c {
        Change::RuleCreate { rule, .. } | Change::RuleUpdate { rule, .. } => {
            vec![rule.network.clone()]
        }
        Change::NetworkDefaultPut { network_id, .. } => vec![Some(network_id.clone())],
        _ => Vec::new(),
    };
    if let Change::RuleUpdate { id, .. } | Change::RuleDelete { id } = c {
        let stored: Option<Option<String>> =
            sqlx::query_scalar("SELECT network_id FROM rules WHERE id = $1")
                .bind(id)
                .fetch_optional(pool)
                .await?;
        out.extend(stored);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Keeps the state before a change to a rule set, so it can be restored.
/// Returns the sets to hand to [`after`].
pub(crate) async fn before(pool: &sqlx::PgPool, c: &Change) -> ApiResult<Vec<Option<String>>> {
    let sets = touched(pool, c).await?;
    for n in &sets {
        record(pool, n.as_deref(), "start", "").await?;
    }
    Ok(sets)
}

/// Keeps the state after it. The change has applied by now, so a failure
/// here is only logged; the next change records what it finds.
pub(crate) async fn after(pool: &sqlx::PgPool, actor: &Actor, sets: Vec<Option<String>>) {
    for n in sets {
        if let Err(e) = record(pool, n.as_deref(), "edit", &who(actor)).await {
            tracing::warn!(error = %e.message, "rule set version not stored");
        }
    }
}

// ---- hints ---------------------------------------------------------------------

/// Rules that do nothing, as far as the rules themselves tell. `others` are
/// the rules of the global section when `rows` are a network's.
fn hints(
    rows: &[db::RuleRow],
    others: &[db::RuleRow],
    default: Option<Rule>,
    snap: &Snapshot,
) -> BTreeMap<Uuid, Vec<Value>> {
    let plain = |r: &db::RuleRow| -> Rule {
        let mut r = r.clone();
        snap.objects.apply(&mut r);
        r.to_policy()
    };
    // applies all the time, so it can make another rule pointless
    let steady = |r: &db::RuleRow| {
        r.enabled
            && r.schedule.is_none()
            && r.valid_from.is_none()
            && r.valid_until.is_none()
            && !r.requestable
            && r.mfa_max_age_minutes.is_none()
    };
    // with the rule's place in this set, if it is one of it
    let mut wide: Vec<(Option<usize>, Rule)> = default.into_iter().map(|r| (None, r)).collect();
    wide.extend(
        rows.iter()
            .enumerate()
            .filter(|(_, r)| steady(r))
            .map(|(i, r)| (Some(i), plain(r))),
    );
    wide.extend(
        others
            .iter()
            .filter(|r| steady(r))
            .map(|r| (None, plain(r))),
    );
    let devices = named_devices(snap);
    let mut out = BTreeMap::new();
    for (i, row) in rows.iter().enumerate().filter(|(_, r)| r.enabled) {
        let rule = plain(row);
        let allows = rule.action == Action::Allow;
        let mut found = Vec::new();
        let pointless = wide.iter().find_map(|(place, w)| {
            if *place == Some(i) || !w.covers(&rule) {
                return None;
            }
            match (w.action == Action::Allow, allows) {
                (false, true) => return Some(("blocked", w)),
                // an allow says nothing about a deny
                (true, false) => return None,
                _ => {}
            }
            // of two rules that do the same, only the later is redundant
            let twin_after = place.is_some_and(|p| p > i) && steady(row) && rule.covers(w);
            (!twin_after).then_some(("covered", w))
        });
        if let Some((kind, w)) = pointless {
            found.push(json!({ "kind": kind, "rule": w.id, "name": w.name }));
        }
        for (side, list) in [("source", &rule.src), ("destination", &rule.dst)] {
            let subnet = list.iter().any(|s| matches!(s, Selector::Net(_)));
            let named =
                |d: &zt_policy::Device| rule.covers_member(d) && list.iter().any(|s| s.matches(d));
            if !subnet && !devices.iter().any(named) {
                found.push(json!({ "kind": "no_device", "side": side }));
            }
        }
        if !found.is_empty() {
            out.insert(row.id, found);
        }
    }
    out
}

/// The enabled global rules that also decide what members of `network` may
/// reach: among each other, or behind a gateway. The network's own rules and
/// its default do not switch them off.
pub(crate) fn inherited(network: &str, global: &[db::RuleRow], snap: &Snapshot) -> Vec<Uuid> {
    let tag = format!("network:{network}");
    let mut members = named_devices(snap);
    members.retain(|d| d.tags.contains(&tag));
    let applies = |row: &db::RuleRow| {
        let mut row = row.clone();
        snap.objects.apply(&mut row);
        let rule = row.to_policy();
        let names = |list: &[Selector], d: &zt_policy::Device| list.iter().any(|s| s.matches(d));
        if rule.action == Action::Isolate {
            return members
                .iter()
                .any(|d| names(&rule.src, d) || names(&rule.dst, d));
        }
        let subnet = rule.dst.iter().any(|s| matches!(s, Selector::Net(_)));
        members.iter().filter(|d| names(&rule.src, d)).any(|from| {
            subnet
                || members
                    .iter()
                    .any(|to| to.id != from.id && names(&rule.dst, to))
        })
    };
    global
        .iter()
        .filter(|r| r.enabled && applies(r))
        .map(|r| r.id)
        .collect()
}

/// Approved devices with what selectors look at.
fn named_devices(snap: &Snapshot) -> Vec<zt_policy::Device> {
    snap.devices
        .values()
        .filter(|d| d.state == "approved")
        .map(|d| zt_policy::Device {
            id: d.id,
            user: d.user_id,
            groups: d
                .user_id
                .and_then(|u| snap.groups_of.get(&u).cloned())
                .unwrap_or_default(),
            tags: d.tags.iter().cloned().collect(),
            ..Default::default()
        })
        .collect()
}

/// Rules that no reported connection used in [`UNUSED_DAYS`], when the
/// counters have run that long and devices report.
async fn unused(app: &App) -> ApiResult<BTreeSet<Uuid>> {
    let t = now();
    if app.firewall.reporting_devices(t) == 0 {
        return Ok(BTreeSet::new());
    }
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT r.id FROM rules r LEFT JOIN rule_hits h ON h.rule_id = r.id
         WHERE r.enabled AND r.updated_at < $1 AND coalesce(h.last_at, 0) < $1
           AND EXISTS (SELECT 1 FROM _sqlx_migrations
                       WHERE version = 19 AND installed_on < to_timestamp($1::float8))",
    )
    .bind(t - UNUSED_DAYS * 86_400)
    .fetch_all(&app.db)
    .await?;
    Ok(ids.into_iter().collect())
}

// ---- review --------------------------------------------------------------------

/// Puts `content` in the snapshot in place of the rule set.
pub(crate) fn put_set(
    snap: &mut Snapshot,
    network: Option<&str>,
    content: &Content,
) -> ApiResult<()> {
    snap.rules.retain(|r| r.network_id.as_deref() != network);
    for r in &content.rules {
        let mut row = admin_zt::rule_row(r.id, &r.rule)?;
        snap.objects.apply(&mut row);
        snap.rules.push(row);
    }
    snap.rules.sort_by_key(|r| r.position);
    if let (Some(n), Some(on)) = (network, content.members_can_reach) {
        if on {
            snap.members_reach.insert(n.to_string());
        } else {
            snap.members_reach.remove(n);
        }
    }
    Ok(())
}

/// Checks every rule of a set. Returns what is wrong, by rule.
async fn problems(app: &App, network: Option<&str>, c: &mut Content) -> ApiResult<Vec<Value>> {
    let objects = Objects::load(&app.db).await?;
    let elsewhere: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM rules WHERE network_id IS DISTINCT FROM $1")
            .bind(network)
            .fetch_all(&app.db)
            .await?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for r in &mut c.rules {
        r.rule.network = network.map(Into::into);
        let wrong = if !seen.insert(r.id) || elsewhere.contains(&r.id) {
            Some("this rule is already in another rule set".to_string())
        } else {
            match admin_zt::check_rule_with(&app.db, &mut r.rule, &objects).await {
                Ok(()) => None,
                // a rule that is wrong is reported; a failure here is not one
                Err(e) if e.status.is_client_error() => Some(e.message),
                Err(e) => return Err(e),
            }
        };
        if let Some(message) = wrong {
            out.push(json!({ "id": r.id, "name": r.rule.name, "message": message }));
        }
    }
    Ok(out)
}

/// The first problem as an error.
fn refuse(problems: &[Value]) -> ApiResult<()> {
    match problems.first() {
        None => Ok(()),
        Some(p) => Err(ApiError::bad(format!(
            "rule {}: {}",
            p["name"].as_str().unwrap_or_default(),
            p["message"].as_str().unwrap_or_default()
        ))),
    }
}

/// Checks a set and refuses it if any rule is wrong.
pub(crate) async fn check(app: &App, network: Option<&str>, c: &mut Content) -> ApiResult<()> {
    if let Some(n) = network
        && !admin_zt::network_exists(&app.db, n).await?
    {
        return Err(ApiError::not_found());
    }
    refuse(&problems(app, network, c).await?)
}

/// What differs between two contents, rule by rule.
fn diff(old: &Content, new: &Content) -> Vec<Value> {
    let index = |c: &Content| -> BTreeMap<Uuid, Value> {
        c.rules.iter().map(|r| (r.id, json!(r.rule))).collect()
    };
    let (a, b) = (index(old), index(new));
    let mut out = Vec::new();
    for r in &new.rules {
        let (before, after) = (a.get(&r.id), &b[&r.id]);
        if before != Some(after) {
            out.push(json!({
                "id": r.id, "name": r.rule.name,
                "kind": if before.is_some() { "changed" } else { "added" },
                "before": before, "after": after,
            }));
        }
    }
    for r in old.rules.iter().filter(|r| !b.contains_key(&r.id)) {
        out.push(json!({
            "id": r.id, "name": r.rule.name, "kind": "removed", "before": a[&r.id], "after": null,
        }));
    }
    out
}

struct Review {
    over: String,
    problems: Vec<Value>,
    changes: Vec<Value>,
    default: Option<(bool, bool)>,
    impact: Option<Value>,
    /// Each test, and whether it fails with the rules that apply now too.
    tests: Vec<(Outcome, bool)>,
}

impl Review {
    fn failing(&self) -> Vec<String> {
        self.tests
            .iter()
            .filter(|(t, _)| t.status == "fail")
            .map(|(t, _)| t.name.clone())
            .collect()
    }

    fn view(&self) -> Value {
        let tests: Vec<Value> = self
            .tests
            .iter()
            .map(|(t, was)| {
                let mut v = json!(t);
                v["fails_now"] = json!(was);
                v
            })
            .collect();
        json!({
            "over": self.over, "problems": self.problems, "changes": self.changes,
            "members_can_reach": self.default.map(|(a, b)| json!({ "before": a, "after": b })),
            "impact": self.impact, "tests": tests,
        })
    }
}

async fn review(app: &App, network: Option<&str>, content: &mut Content) -> ApiResult<Review> {
    let old = live_now(app, network).await?;
    content.members_can_reach = network
        .and(content.members_can_reach)
        .or(old.members_can_reach);
    let mut r = Review {
        over: old.print(),
        problems: problems(app, network, content).await?,
        changes: diff(&old, content),
        default: match (old.members_can_reach, content.members_can_reach) {
            (Some(a), Some(b)) if a != b => Some((a, b)),
            _ => None,
        },
        impact: None,
        tests: Vec::new(),
    };
    if !r.problems.is_empty() {
        return Ok(r);
    }
    let mut snap = db::snapshot(&app.db).await?;
    crate::routing::overlay(app, &mut snap);
    let moment = Moment::now(app).await?;
    let was = moment.world(&snap);
    let tests = access_tests::load(&app.db).await?;
    let before = access_tests::run(&tests, &snap, &was);
    put_set(&mut snap, network, content)?;
    let is = moment.world(&snap);
    r.tests = access_tests::run(&tests, &snap, &is)
        .into_iter()
        .zip(before)
        .map(|(t, b)| (t, b.status == "fail"))
        .collect();
    r.impact = Some(operations::impact(&snap, &was, &is));
    Ok(r)
}

// ---- as a change -----------------------------------------------------------------

/// The rule set a publish replaces.
pub(crate) async fn current(app: &App, network: Option<&str>) -> ApiResult<Option<Value>> {
    let mut c = app.db.acquire().await?;
    Ok(live(&mut c, network).await?.map(|c| c.canonical()))
}

/// Checks a publish again just before it applies.
pub(crate) async fn recheck(app: &App, c: &mut Change) -> ApiResult<()> {
    match c {
        Change::RuleSetPut {
            network, content, ..
        } => refuse(&problems(app, network.as_deref(), content).await?),
        _ => Ok(()),
    }
}

/// Replaces the rule set in one transaction and records it.
pub(crate) async fn persist(pool: &sqlx::PgPool, actor: &Actor, c: &Change) -> ApiResult<()> {
    let Change::RuleSetPut {
        network,
        content,
        over,
        note,
        restored,
        failing_tests,
    } = c
    else {
        return Err(ApiError::bad("not a rule set change"));
    };
    let network = network.as_deref();
    let mut tx = pool.begin().await?;
    lock(&mut tx, network).await?;
    let old = live(&mut tx, network)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if &old.print() != over {
        return Err(changed_since());
    }
    write_version(&mut tx, network, &old, "start", "", "").await?;
    let stored: BTreeMap<Uuid, Value> = old.rules.iter().map(|r| (r.id, json!(r.rule))).collect();
    let kept: Vec<Uuid> = content.rules.iter().map(|r| r.id).collect();
    sqlx::query(
        "DELETE FROM rules WHERE network_id IS NOT DISTINCT FROM $1 AND NOT (id = ANY($2))",
    )
    .bind(network)
    .bind(&kept)
    .execute(&mut *tx)
    .await?;
    for r in &content.rules {
        let before = stored.get(&r.id);
        if before != Some(&json!(r.rule)) {
            admin_zt::write_rule(&mut *tx, r.id, &r.rule, before.is_none()).await?;
        }
    }
    if let (Some(n), Some(on)) = (network, content.members_can_reach) {
        sqlx::query("UPDATE mesh_networks SET members_reach = $2 WHERE id = $1")
            .bind(n)
            .bind(on)
            .execute(&mut *tx)
            .await?;
    }
    let (source, action) = match restored {
        Some(_) => ("restore", "rule_set.restore"),
        None => ("publish", "rule_set.publish"),
    };
    let note = match restored {
        Some(n) if note.is_empty() => format!("Back to version {n}"),
        _ => note.clone(),
    };
    write_version(&mut tx, network, content, source, &who(actor), &note).await?;
    // the draft is done once it is what applies; another one is left alone
    let draft: Option<Value> = sqlx::query_scalar(
        "SELECT content FROM rule_set_drafts WHERE network_id IS NOT DISTINCT FROM $1",
    )
    .bind(network)
    .fetch_optional(&mut *tx)
    .await?;
    if draft
        .and_then(|d| serde_json::from_value::<Content>(d).ok())
        .is_some_and(|d| d.canonical() == content.canonical())
    {
        sqlx::query("DELETE FROM rule_set_drafts WHERE network_id IS NOT DISTINCT FROM $1")
            .bind(network)
            .execute(&mut *tx)
            .await?;
    }
    let changes: Vec<Value> = diff(&old, content)
        .into_iter()
        .map(
            |c| json!({ "id": c["id"], "name": c["name"], "kind": c["kind"], "after": c["after"] }),
        )
        .collect();
    audit::append(
        &mut tx,
        actor,
        action,
        network.unwrap_or("global"),
        json!({ "changes": changes, "members_can_reach": content.members_can_reach,
                "version": restored, "note": note, "failing_tests": failing_tests }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn changed_since() -> ApiError {
    ApiError::conflict("the rules changed since this review; look at it again before publishing")
}

// ---- API -----------------------------------------------------------------------

/// `global`, or a network's id.
fn parse_scope(s: &str) -> Option<String> {
    (s != "global").then(|| s.to_string())
}

#[derive(sqlx::FromRow)]
struct DraftRow {
    content: Value,
    base: String,
    revision: i64,
    updated_by: String,
    updated_at: i64,
}

async fn draft_row(app: &App, network: Option<&str>) -> ApiResult<Option<(DraftRow, Content)>> {
    let row: Option<DraftRow> = sqlx::query_as(
        "SELECT content, base, revision, updated_by, updated_at FROM rule_set_drafts
         WHERE network_id IS NOT DISTINCT FROM $1",
    )
    .bind(network)
    .fetch_optional(&app.db)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let content = serde_json::from_value(row.content.clone())
        .map_err(|e| ApiError::bad(format!("stored draft unreadable: {e}")))?;
    Ok(Some((row, content)))
}

#[derive(sqlx::FromRow)]
struct VersionRow {
    number: i64,
    at: i64,
    changed_by: String,
    source: String,
    note: String,
    content: Value,
}

async fn read(
    State(app): State<Arc<App>>,
    s: Session,
    Path(scope): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let network = parse_scope(&scope);
    let network = network.as_deref();
    let content = live_now(&app, network).await?;
    let snap = db::snapshot(&app.db).await?;
    let (ours, rest): (Vec<_>, Vec<_>) = db::rules(&app.db)
        .await?
        .into_iter()
        .partition(|r| r.network_id.as_deref() == network);
    let global: Vec<db::RuleRow> = rest
        .into_iter()
        .filter(|r| r.network_id.is_none())
        .collect();
    let default = |on: Option<bool>| {
        network
            .filter(|_| on == Some(true))
            .map(firewall::network_default)
    };
    let mut found = hints(&ours, &global, default(content.members_can_reach), &snap);
    for id in unused(&app).await? {
        if ours.iter().any(|r| r.id == id) {
            found
                .entry(id)
                .or_default()
                .push(json!({ "kind": "unused", "days": UNUSED_DAYS }));
        }
    }
    let print = content.print();
    let t = now();
    let draft = match draft_row(&app, network).await? {
        None => None,
        Some((row, mut d)) => {
            let wrong = problems(&app, network, &mut d).await?;
            let rows: Vec<db::RuleRow> = d
                .rules
                .iter()
                .map(|r| admin_zt::rule_row(r.id, &r.rule))
                .collect::<ApiResult<_>>()?;
            let on = d.members_can_reach.or(content.members_can_reach);
            let changes: Vec<Value> = diff(&content, &d)
                .into_iter()
                .map(|c| json!({ "id": c["id"], "name": c["name"], "kind": c["kind"] }))
                .collect();
            Some(json!({
                "revision": row.revision, "updated_by": row.updated_by, "updated_at": row.updated_at,
                // the live rules changed after the draft was last saved
                "stale": row.base != print,
                "members_can_reach": on,
                "changes": changes,
                "hints": hints(&rows, &global, default(on), &snap),
                "problems": wrong,
                "rules": rows.into_iter().map(|r| admin_zt::rule_view(r, t)).collect::<Vec<_>>(),
            }))
        }
    };
    let versions: Vec<VersionRow> = sqlx::query_as(
        "SELECT number, at, changed_by, source, note, content FROM rule_set_versions
         WHERE network_id IS NOT DISTINCT FROM $1 ORDER BY number DESC",
    )
    .bind(network)
    .fetch_all(&app.db)
    .await?;
    let versions: Vec<Value> = versions
        .into_iter()
        .map(|v| {
            let c: Option<Content> = serde_json::from_value(v.content).ok();
            json!({ "number": v.number, "at": v.at, "by": v.changed_by, "source": v.source,
                    "note": v.note, "rules": c.as_ref().map(|c| c.rules.len()),
                    "live": c.is_some_and(|c| c.print() == print) })
        })
        .collect();
    Ok(Json(json!({
        "network": network, "members_can_reach": content.members_can_reach,
        "hints": found, "draft": draft, "versions": versions,
        "inherited": network.map(|n| inherited(n, &global, &snap)),
    })))
}

/// A drafted rule; without an id, a new one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DraftRule {
    #[serde(default)]
    id: Option<Uuid>,
    rule: RuleBody,
}

/// Drafted rules with ids for the new ones.
pub(crate) fn with_ids(network: Option<&str>, rules: Vec<DraftRule>) -> ApiResult<Vec<SetRule>> {
    if rules.len() > MAX_RULES {
        return Err(ApiError::bad("a drafted rule set has at most 500 rules"));
    }
    let fixed = network.map(firewall::default_id);
    Ok(rules
        .into_iter()
        .map(|DraftRule { id, mut rule }| {
            rule.network = network.map(Into::into);
            SetRule {
                id: id
                    .filter(|id| !id.is_nil() && Some(*id) != fixed)
                    .unwrap_or_else(Uuid::new_v4),
                rule,
            }
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftBody {
    /// The revision this one replaces; 0 for a new draft.
    revision: i64,
    #[serde(default)]
    members_can_reach: Option<bool>,
    rules: Vec<DraftRule>,
}

async fn save_draft(
    State(app): State<Arc<App>>,
    s: Session,
    Path(scope): Path<String>,
    Json(b): Json<DraftBody>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Rules)?;
    let network = parse_scope(&scope);
    let network = network.as_deref();
    let mut content = Content {
        members_can_reach: network.and(b.members_can_reach),
        rules: with_ids(network, b.rules)?,
    };
    // a draft may hold rules that are not right yet; the others are put in
    // the form they are stored in
    problems(&app, network, &mut content).await?;
    let mut tx = app.db.begin().await?;
    lock(&mut tx, network).await?;
    let old = live(&mut tx, network)
        .await?
        .ok_or_else(ApiError::not_found)?;
    content.members_can_reach = content.members_can_reach.or(old.members_can_reach);
    let held: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM rule_set_drafts WHERE network_id IS NOT DISTINCT FROM $1",
    )
    .bind(network)
    .fetch_optional(&mut *tx)
    .await?;
    if held.unwrap_or(0) != b.revision {
        return Err(ApiError::conflict(
            "someone else changed this draft; reload it first",
        ));
    }
    // the base stays the one the draft was started from
    let q = if held.is_some() {
        "UPDATE rule_set_drafts SET content = $2, revision = $4, updated_by = $5, updated_at = $6
         WHERE network_id IS NOT DISTINCT FROM $1 AND $3::text IS NOT NULL"
    } else {
        "INSERT INTO rule_set_drafts (network_id, content, base, revision, updated_by, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)"
    };
    sqlx::query(q)
        .bind(network)
        .bind(json!(content))
        .bind(old.print())
        .bind(b.revision + 1)
        .bind(&s.user.username)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "revision": b.revision + 1 })))
}

async fn discard(
    State(app): State<Arc<App>>,
    s: Session,
    Path(scope): Path<String>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    let n = sqlx::query("DELETE FROM rule_set_drafts WHERE network_id IS NOT DISTINCT FROM $1")
        .bind(parse_scope(&scope))
        .execute(&app.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn drafted(app: &App, network: Option<&str>) -> ApiResult<Content> {
    Ok(draft_row(app, network)
        .await?
        .ok_or_else(ApiError::not_found)?
        .1)
}

async fn versioned(app: &App, network: Option<&str>, number: i64) -> ApiResult<Content> {
    let c: Option<Value> = sqlx::query_scalar(
        "SELECT content FROM rule_set_versions
         WHERE network_id IS NOT DISTINCT FROM $1 AND number = $2",
    )
    .bind(network)
    .bind(number)
    .fetch_optional(&app.db)
    .await?;
    serde_json::from_value(c.ok_or_else(ApiError::not_found)?)
        .map_err(|e| ApiError::bad(format!("stored version unreadable: {e}")))
}

async fn review_draft(
    State(app): State<Arc<App>>,
    s: Session,
    Path(scope): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Rules)?;
    let network = parse_scope(&scope);
    let mut c = drafted(&app, network.as_deref()).await?;
    Ok(Json(review(&app, network.as_deref(), &mut c).await?.view()))
}

async fn review_version(
    State(app): State<Arc<App>>,
    s: Session,
    Path((scope, number)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Rules)?;
    let network = parse_scope(&scope);
    let mut c = versioned(&app, network.as_deref(), number).await?;
    Ok(Json(review(&app, network.as_deref(), &mut c).await?.view()))
}

async fn version(
    State(app): State<Arc<App>>,
    s: Session,
    Path((scope, number)): Path<(String, i64)>,
) -> ApiResult<Json<Content>> {
    s.require(Perm::View)?;
    Ok(Json(
        versioned(&app, parse_scope(&scope).as_deref(), number).await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishBody {
    /// `over` of the review.
    over: String,
    #[serde(default)]
    note: String,
    /// Publish although access tests fail.
    #[serde(default)]
    anyway: bool,
}

async fn submit(
    app: &App,
    s: &Session,
    network: Option<String>,
    mut content: Content,
    restored: Option<i64>,
    b: PublishBody,
) -> ApiResult<Response> {
    let note = b.note.trim().to_string();
    if note.chars().count() > 500 || note.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ApiError::bad("notes are at most 500 characters"));
    }
    let r = review(app, network.as_deref(), &mut content).await?;
    refuse(&r.problems)?;
    if r.over != b.over {
        return Err(changed_since());
    }
    if r.changes.is_empty() && r.default.is_none() {
        return Err(ApiError::bad(
            "nothing differs from the rules that apply now",
        ));
    }
    let failing_tests = r.failing();
    if !failing_tests.is_empty() && !b.anyway {
        return Err(ApiError::conflict(format!(
            "access tests fail: {}",
            failing_tests.join(", ")
        )));
    }
    let change = Change::RuleSetPut {
        network,
        content,
        over: b.over,
        note,
        restored,
        failing_tests,
    };
    changes::submit(app, s, change, || StatusCode::NO_CONTENT.into_response()).await
}

async fn publish(
    State(app): State<Arc<App>>,
    s: Session,
    Path(scope): Path<String>,
    Json(b): Json<PublishBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    let network = parse_scope(&scope);
    let c = drafted(&app, network.as_deref()).await?;
    submit(&app, &s, network, c, None, b).await
}

async fn restore(
    State(app): State<Arc<App>>,
    s: Session,
    Path((scope, number)): Path<(String, i64)>,
    Json(b): Json<PublishBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    let network = parse_scope(&scope);
    let c = versioned(&app, network.as_deref(), number).await?;
    submit(&app, &s, network, c, Some(number), b).await
}

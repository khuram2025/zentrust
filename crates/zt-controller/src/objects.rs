//! Reusable policy objects: named lists of devices, addresses or services
//! that rules use as `object:ID`.
//!
//! A rule keeps the reference; the policy snapshot (`db::snapshot`) puts the
//! members in its place, so everything that compiles, explains or previews
//! policy sees plain selectors and ports. Changing an object changes every
//! rule that uses it at once, so it is a policy change like a rule's (two
//! person approval applies), and it is refused when a rule using it would no
//! longer be valid. An object in use cannot be deleted. Should a reference
//! dangle all the same, an allow rule loses that part and a deny or isolate
//! rule covers everything there: both fail closed.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::admin_zt;
use crate::audit::{self, Actor};
use crate::changes::{self, Change};
use crate::db::{self, RuleRow};
use crate::error::{ApiError, ApiResult};
use crate::util::{now, valid_display_name};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;
use zt_policy::{Ipv4Net, Port, Selector};

const MAX_MEMBERS: usize = 128;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/policy-objects", get(list).post(create))
        .route("/policy-objects/{id}", put(update).delete(remove))
}

/// An object as stored.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow, Serialize)]
pub struct ObjectRow {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub members: Vec<String>,
    pub description: String,
    pub updated_at: i64,
}

/// An object as written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectBody {
    pub name: String,
    /// `devices`, `addresses` or `services`.
    pub kind: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub description: String,
}

/// The object a selector or port names, for `object:ID`.
pub fn reference(s: &str) -> Option<Uuid> {
    s.strip_prefix("object:")?.parse().ok()
}

/// Every object, by id.
#[derive(Clone, Debug, Default)]
pub struct Objects(BTreeMap<Uuid, ObjectRow>);

impl Objects {
    pub async fn load<'e, E: sqlx::PgExecutor<'e>>(db: E) -> sqlx::Result<Self> {
        let rows: Vec<ObjectRow> = sqlx::query_as(
            "SELECT id, name, kind, members, description, updated_at FROM policy_objects",
        )
        .fetch_all(db)
        .await?;
        Ok(Self(rows.into_iter().map(|o| (o.id, o)).collect()))
    }

    /// The same with one object as it would be saved.
    fn with(mut self, id: Uuid, body: &ObjectBody) -> Self {
        self.0.insert(
            id,
            ObjectRow {
                id,
                name: body.name.clone(),
                kind: body.kind.clone(),
                members: body.members.clone(),
                description: body.description.clone(),
                updated_at: 0,
            },
        );
        self
    }

    /// `list` with each reference replaced by the object's members, or by
    /// `missing` when there is no such object.
    pub fn expand(&self, list: &[String], missing: Option<&str>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |s: &str| {
            if !out.iter().any(|o| o == s) {
                out.push(s.to_string());
            }
        };
        for s in list {
            match reference(s).map(|id| self.0.get(&id)) {
                None => push(s),
                Some(Some(o)) => o.members.iter().for_each(|m| push(m)),
                Some(None) => missing.iter().for_each(|m| push(m)),
            }
        }
        out
    }

    /// Puts the members in place of the references of a stored rule.
    pub fn apply(&self, r: &mut RuleRow) {
        let restricts = r.action != "allow";
        r.src = self.expand(&r.src, restricts.then_some("*"));
        r.dst = self.expand(&r.dst, restricts.then_some("*"));
        r.ports = self.expand(&r.ports, restricts.then_some("any"));
    }

    /// Whether the references in `list` exist and are of one of `kinds`.
    pub fn check(&self, list: &[String], kinds: &[&str], side: &str) -> ApiResult<()> {
        for id in list.iter().filter_map(|s| reference(s)) {
            let o = self
                .0
                .get(&id)
                .ok_or_else(|| ApiError::bad(format!("a {side} object no longer exists")))?;
            if !kinds.contains(&o.kind.as_str()) {
                return Err(ApiError::bad(format!(
                    "{} is a list of {} and cannot be a {side}",
                    o.name, o.kind
                )));
            }
        }
        Ok(())
    }
}

/// Whether a rule uses an object.
fn uses(r: &RuleRow, id: Uuid) -> bool {
    let key = format!("object:{id}");
    r.src
        .iter()
        .chain(&r.dst)
        .chain(&r.ports)
        .any(|s| s == &key)
}

/// Checks an object and returns all objects as they would be with it.
pub(crate) async fn with_draft(app: &App, id: Uuid, o: &mut ObjectBody) -> ApiResult<Objects> {
    if !valid_display_name(&o.name) {
        return Err(ApiError::bad(
            "object names are 1 to 64 printable characters",
        ));
    }
    if o.description.chars().count() > 200 || o.description.chars().any(char::is_control) {
        return Err(ApiError::bad("descriptions are at most 200 characters"));
    }
    // a rule has at most 64 services
    let most = if o.kind == "services" {
        64
    } else {
        MAX_MEMBERS
    };
    if o.members.is_empty() || o.members.len() > most {
        return Err(ApiError::bad(format!("give 1 to {most} members")));
    }
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM policy_objects WHERE lower(name) = lower($1) AND id <> $2)",
    )
    .bind(&o.name)
    .bind(id)
    .fetch_one(&app.db)
    .await?;
    if taken {
        return Err(ApiError::conflict("another object has this name"));
    }
    for m in &mut o.members {
        *m = match o.kind.as_str() {
            "devices" => {
                let s: Selector = m.parse().map_err(ApiError::bad)?;
                match &s {
                    Selector::Net(_) => {
                        return Err(ApiError::bad("put subnets in a list of addresses"));
                    }
                    Selector::Network(n) if !admin_zt::network_exists(&app.db, n).await? => {
                        return Err(ApiError::bad("unknown network ID"));
                    }
                    _ => {}
                }
                s.to_string()
            }
            "addresses" => {
                let n: Ipv4Net = m
                    .strip_prefix("net:")
                    .unwrap_or(m)
                    .parse()
                    .map_err(ApiError::bad)?;
                if n.prefix_len() == 0 {
                    return Err(ApiError::bad(
                        "internet exit is chosen in the rule, not in a list of addresses",
                    ));
                }
                format!("net:{n}")
            }
            "services" => {
                let p: Port = m.parse().map_err(ApiError::bad)?;
                if p == Port::Any {
                    return Err(ApiError::bad("all services is chosen in the rule"));
                }
                p.to_string()
            }
            _ => return Err(ApiError::bad("kind is devices, addresses or services")),
        };
    }
    let mut seen = std::collections::BTreeSet::new();
    o.members.retain(|m| seen.insert(m.clone()));
    // every rule that uses it must stay valid
    let objects = Objects::load(&app.db).await?;
    if let Some(old) = objects.0.get(&id)
        && old.kind != o.kind
    {
        return Err(ApiError::bad("an object keeps its kind"));
    }
    let objects = objects.with(id, o);
    let t = now();
    for r in db::rules(&app.db).await? {
        if uses(&r, id) {
            let name = r.name.clone();
            let mut body = admin_zt::rule_view(r, t).body;
            admin_zt::check_rule_with(&app.db, &mut body, &objects)
                .await
                .map_err(|e| ApiError::bad(format!("rule {name}: {}", e.message)))?;
        }
    }
    Ok(objects)
}

async fn check_unused(app: &App, id: Uuid) -> ApiResult<()> {
    let rules: Vec<String> = db::rules(&app.db)
        .await?
        .into_iter()
        .filter(|r| uses(r, id))
        .map(|r| r.name)
        .collect();
    if !rules.is_empty() {
        return Err(ApiError::conflict(format!(
            "rules still use this object: {}",
            rules.join(", ")
        )));
    }
    let drafted: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM rule_set_drafts WHERE strpos(content::text, $1) > 0)",
    )
    .bind(format!("object:{id}"))
    .fetch_one(&app.db)
    .await?;
    if drafted {
        return Err(ApiError::conflict(
            "a draft rule set still uses this object",
        ));
    }
    let tested: Option<String> =
        sqlx::query_scalar("SELECT name FROM access_tests WHERE $1 IN (src, dst) LIMIT 1")
            .bind(format!("object:{id}"))
            .fetch_optional(&app.db)
            .await?;
    match tested {
        Some(t) => Err(ApiError::conflict(format!(
            "the access test {t} still uses this object"
        ))),
        None => Ok(()),
    }
}

// ---- as changes --------------------------------------------------------------

/// The current state of what an object change replaces.
pub(crate) async fn current(app: &App, id: Uuid) -> ApiResult<Option<Value>> {
    Ok(Objects::load(&app.db).await?.0.get(&id).map(|o| {
        json!(ObjectBody {
            name: o.name.clone(),
            kind: o.kind.clone(),
            members: o.members.clone(),
            description: o.description.clone(),
        })
    }))
}

/// Checks an object change again just before it applies.
pub(crate) async fn recheck(app: &App, c: &mut Change) -> ApiResult<()> {
    match c {
        Change::ObjectPut { id, object } => with_draft(app, *id, object).await.map(|_| ()),
        Change::ObjectDelete { id } => check_unused(app, *id).await,
        _ => Ok(()),
    }
}

/// Applies an object change and records it.
pub(crate) async fn persist(pool: &sqlx::PgPool, actor: &Actor, c: &Change) -> ApiResult<()> {
    let mut tx = pool.begin().await?;
    match c {
        Change::ObjectPut { id, object: o } => {
            sqlx::query(
                "INSERT INTO policy_objects (id, name, kind, members, description, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, members = EXCLUDED.members,
                   description = EXCLUDED.description, updated_at = EXCLUDED.updated_at",
            )
            .bind(id)
            .bind(&o.name)
            .bind(&o.kind)
            .bind(&o.members)
            .bind(&o.description)
            .bind(now())
            .execute(&mut *tx)
            .await?;
            audit::append(&mut tx, actor, "object.save", &id.to_string(), json!(o)).await?;
        }
        Change::ObjectDelete { id } => {
            // a rule may have started to use it since the check
            let name: Option<String> = sqlx::query_scalar(
                "DELETE FROM policy_objects WHERE id = $1 AND NOT EXISTS
                   (SELECT 1 FROM rules WHERE $2 = ANY(src) OR $2 = ANY(dst) OR $2 = ANY(ports))
                 RETURNING name",
            )
            .bind(id)
            .bind(format!("object:{id}"))
            .fetch_optional(&mut *tx)
            .await?;
            let name =
                name.ok_or_else(|| ApiError::conflict("the object is in use or already gone"))?;
            audit::append(
                &mut tx,
                actor,
                "object.delete",
                &id.to_string(),
                json!({ "name": name }),
            )
            .await?;
        }
        _ => return Err(ApiError::bad("not an object change")),
    }
    tx.commit().await?;
    Ok(())
}

// ---- API -----------------------------------------------------------------------

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<Value>>> {
    s.require(Perm::View)?;
    let rules = db::rules(&app.db).await?;
    let mut all: Vec<ObjectRow> = Objects::load(&app.db).await?.0.into_values().collect();
    all.sort_by_key(|o| o.name.to_lowercase());
    Ok(Json(
        all.into_iter()
            .map(|o| {
                let used: Vec<Value> = rules
                    .iter()
                    .filter(|r| uses(r, o.id))
                    .map(|r| json!({ "id": r.id, "name": r.name, "network": r.network_id }))
                    .collect();
                let mut v = json!(o);
                v["used_by"] = json!(used);
                v
            })
            .collect(),
    ))
}

async fn save(app: &App, s: &Session, id: Uuid, mut o: ObjectBody) -> ApiResult<Response> {
    o.name = o.name.trim().to_string();
    with_draft(app, id, &mut o).await?;
    changes::submit(app, s, Change::ObjectPut { id, object: o }, || {
        Json(json!({ "id": id })).into_response()
    })
    .await
}

async fn create(
    State(app): State<Arc<App>>,
    s: Session,
    Json(o): Json<ObjectBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    save(&app, &s, Uuid::new_v4(), o).await
}

async fn update(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(o): Json<ObjectBody>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if current(&app, id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    save(&app, &s, id, o).await
}

async fn remove(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    s.require(Perm::Rules)?;
    if current(&app, id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    check_unused(&app, id).await?;
    changes::submit(&app, &s, Change::ObjectDelete { id }, || {
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

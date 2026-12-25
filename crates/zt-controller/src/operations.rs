//! Read-only policy previews, local question routing and targeted posture refresh.
use crate::{
    App, access_tests,
    admin_api::{Perm, Session},
    admin_zt::{RuleBody, check_rule, rule_row},
    audit, db,
    error::{ApiError, ApiResult},
    firewall::Compiled,
    objects::{self, ObjectBody},
    policy,
    rule_sets::{self, DraftRule},
    util::now,
};
use axum::{
    Json,
    extract::{Path, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use uuid::Uuid;
use zt_policy::{Action, Device, Unmet};

pub(crate) async fn recheck(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Devices)?;
    let snap = app.live_snapshot().await?;
    let d = snap.devices.get(&id).ok_or_else(ApiError::not_found)?;
    if d.state != "approved"
        || !zt_wire::update::compare_versions(&d.client_version, "0.0.29")
            .is_some_and(|o| !o.is_lt())
    {
        return Err(ApiError::bad(
            "Requires an approved agent running 0.0.29 or later",
        ));
    }
    if policy::checks_for(&snap, d).is_empty() {
        return Err(ApiError::bad(
            "No applicable agent checks. Controller checks are evaluated automatically.",
        ));
    }
    let request = app.hub.request_check(id).await.ok_or_else(|| {
        ApiError::conflict("Agent offline, busy or recently checked. Try again shortly.")
    })?;
    let body = json!({"request":request,"device":d.name});
    audit::record(
        &app.db,
        &s.actor(),
        "device.recheck",
        &id.to_string(),
        body.clone(),
    )
    .await?;
    Ok(Json(body))
}

/// A rule as it would be saved; without an id, a new one.
#[derive(Deserialize)]
pub(crate) struct RuleDraft {
    id: Option<Uuid>,
    rule: Box<RuleBody>,
}

/// Most drafts one preview takes.
pub(crate) const MAX_DRAFTS: usize = 64;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Scenario {
    Rule(RuleDraft),
    /// Several rules saved together.
    Rules {
        rules: Vec<RuleDraft>,
    },
    Toggle {
        id: Uuid,
    },
    Quarantine {
        device: Uuid,
    },
    Require {
        name: String,
    },
    /// A whole rule set, with the rule being edited in `focus`.
    Set {
        network: Option<String>,
        #[serde(default)]
        members_can_reach: Option<bool>,
        rules: Vec<DraftRule>,
        #[serde(default)]
        focus: Option<usize>,
    },
    /// A reusable object as it would be saved.
    Object {
        id: Uuid,
        object: ObjectBody,
    },
}

/// One moment to compile policy for, so that what is compared differs in
/// nothing else.
pub(crate) struct Moment {
    pub at: i64,
    interval: u64,
    online: BTreeSet<Uuid>,
}

/// A policy as it compiles at a moment.
pub(crate) struct World {
    pub inputs: policy::Inputs,
    pub compiled: Compiled,
}

impl Moment {
    pub async fn now(app: &App) -> ApiResult<Self> {
        Ok(Self {
            at: now(),
            interval: db::settings(&app.db).await?.posture_interval_secs,
            online: app.hub.connected().await.into_iter().collect(),
        })
    }

    pub fn world(&self, snap: &db::Snapshot) -> World {
        let inputs = policy::build(snap, self.interval, &self.online, self.at);
        let views = crate::fabric::views(snap, &inputs);
        let compiled = Compiled::new(snap, &inputs.rules, &inputs.devices, &views);
        World { inputs, compiled }
    }
}

type Directions = BTreeMap<(Uuid, Uuid), Vec<zt_policy::Grant>>;
fn directions(w: &World) -> Directions {
    let mut out = BTreeMap::new();
    for (from, v) in &w.compiled.views {
        for (to, a) in &v.peers {
            if !a.outbound.is_empty() {
                out.insert((*from, *to), a.outbound.clone());
            }
        }
    }
    out
}

/// What differs for devices between two policies.
pub(crate) fn impact(snap: &db::Snapshot, before: &World, after: &World) -> Value {
    let (a, b) = (directions(before), directions(after));
    let mut affected = BTreeSet::new();
    let mut changes = Vec::new();
    // devices that can open connections to more, or to fewer, others
    let mut gain = BTreeSet::new();
    let mut lose = BTreeSet::new();
    let name = |id: &Uuid| {
        snap.devices
            .get(id)
            .map(|d| d.name.as_str())
            .unwrap_or("Unknown")
    };
    for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        if a.get(key) != b.get(key) {
            affected.extend([key.0, key.1]);
            if !a.contains_key(key) {
                gain.insert(key.0);
            }
            if !b.contains_key(key) {
                lose.insert(key.0);
            }
            changes.push(json!({"from":name(&key.0),"to":name(&key.1),"before":a.get(key),"after":b.get(key)}));
        }
    }
    let mut quarantine = Vec::new();
    let (was, is) = (&before.inputs.quarantine, &after.inputs.quarantine);
    for id in snap.devices.keys() {
        if was.get(id) != is.get(id) {
            affected.insert(*id);
            quarantine.push(json!({"name":name(id),"before":was.get(id),"after":is.get(id)}));
        }
    }
    let names = |ids: &BTreeSet<Uuid>| ids.iter().map(name).collect::<Vec<_>>();
    json!({"changes":changes,"quarantine":quarantine,
        "affected":names(&affected),"gain":names(&gain),"lose":names(&lose),
        "before":a.len(),"after":b.len()})
}

/// Puts a draft in the snapshot in place of what it changes. Returns its
/// row as written, with the objects it names.
pub(crate) async fn put_draft(
    app: &App,
    snap: &mut db::Snapshot,
    RuleDraft { id, mut rule }: RuleDraft,
) -> ApiResult<db::RuleRow> {
    check_rule(&app.db, &mut rule).await?;
    let row = rule_row(id.unwrap_or_else(Uuid::new_v4), &rule)?;
    let mut full = row.clone();
    snap.objects.apply(&mut full);
    match id {
        Some(id) => {
            *snap
                .rules
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(ApiError::not_found)? = full;
        }
        None => snap.rules.push(full),
    }
    Ok(row)
}

/// The devices one side of an allow rule names, and which of them do not
/// meet its conditions now. Its schedule, requests and MFA are left out:
/// they say when, not who.
fn side(devices: &[Device], name: impl Fn(&Uuid) -> String, check: Check<'_>) -> Value {
    let mut named = 0;
    let mut short = Vec::new();
    for d in devices.iter().filter(|d| d.active) {
        match check(d) {
            None => {}
            Some(Ok(())) => named += 1,
            Some(Err(Unmet::NotMember { .. })) => {}
            Some(Err(unmet)) => {
                named += 1;
                short.push(json!({ "device": d.id, "name": name(&d.id), "unmet": unmet }));
            }
        }
    }
    json!({ "named": named, "meet": named - short.len(), "short": short })
}

type Check<'a> = &'a dyn Fn(&Device) -> Option<Result<(), Unmet>>;

/// The allow rule in the snapshot whose sides a preview shows.
fn drafted(snap: &db::Snapshot, id: Uuid) -> Option<zt_policy::Rule> {
    let r = snap.rules.iter().find(|r| r.id == id)?.to_policy();
    (r.action == Action::Allow).then_some(r)
}

pub(crate) async fn simulate(
    State(app): State<Arc<App>>,
    s: Session,
    Json(scenario): Json<Scenario>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let mut snap = app.live_snapshot().await?;
    crate::routing::overlay(&app, &mut snap);
    let moment = Moment::now(&app).await?;
    let before = moment.world(&snap);
    let tests = access_tests::load(&app.db).await?;
    let held = access_tests::run(&tests, &snap, &before);
    let mut draft = None;
    let label = match scenario {
        Scenario::Rule(d) => {
            s.require(Perm::Rules)?;
            let row = put_draft(&app, &mut snap, d).await?;
            draft = drafted(&snap, row.id);
            format!("Draft · {}", row.name)
        }
        Scenario::Rules { rules } => {
            s.require(Perm::Rules)?;
            if rules.is_empty() || rules.len() > MAX_DRAFTS {
                return Err(ApiError::bad("preview 1 to 64 rules at a time"));
            }
            let n = rules.len();
            for d in rules {
                put_draft(&app, &mut snap, d).await?;
            }
            format!("{n} changed {}", if n == 1 { "rule" } else { "rules" })
        }
        Scenario::Toggle { id } => {
            let row = snap
                .rules
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(ApiError::not_found)?;
            row.enabled = !row.enabled;
            format!(
                "{} {}",
                if row.enabled { "Enable" } else { "Disable" },
                row.name
            )
        }
        Scenario::Quarantine { device } => {
            let d = snap
                .devices
                .get_mut(&device)
                .ok_or_else(ApiError::not_found)?;
            d.quarantined = true;
            d.quarantine_reason = "Simulated quarantine".into();
            format!("Quarantine {}", d.name)
        }
        Scenario::Require { name } => {
            let c = snap
                .posture
                .iter_mut()
                .find(|c| c.name == name)
                .ok_or_else(ApiError::not_found)?;
            c.required = true;
            format!("Require {name}")
        }
        Scenario::Set {
            network,
            members_can_reach,
            rules,
            focus,
        } => {
            s.require(Perm::Rules)?;
            let network = network.as_deref();
            let mut content = rule_sets::Content {
                members_can_reach,
                rules: rule_sets::with_ids(network, rules)?,
            };
            rule_sets::check(&app, network, &mut content).await?;
            rule_sets::put_set(&mut snap, network, &content)?;
            let edited = focus.and_then(|i| content.rules.get(i));
            draft = edited.and_then(|r| drafted(&snap, r.id));
            match edited {
                Some(r) => format!("Draft · {}", r.rule.name),
                None => "Draft rule set".into(),
            }
        }
        Scenario::Object { id, mut object } => {
            s.require(Perm::Rules)?;
            snap.objects = objects::with_draft(&app, id, &mut object).await?;
            snap.rules = db::rules(&app.db).await?;
            for r in &mut snap.rules {
                snap.objects.apply(r);
            }
            format!("Draft · {}", object.name)
        }
    };
    let after = moment.world(&snap);
    // saved tests that this would break
    let broken: Vec<_> = access_tests::run(&tests, &snap, &after)
        .into_iter()
        .zip(held)
        .filter(|(is, was)| is.status == "fail" && was.status != "fail")
        .map(|(is, _)| is)
        .collect();
    let sides = draft.map(|r| {
        let owned = |id: &Uuid| {
            snap.devices
                .get(id)
                .map_or_else(|| "Unknown".to_string(), |d| d.name.clone())
        };
        let devices = &after.inputs.devices;
        json!({
            "source": side(devices, owned, &|d| r.source_check(d)),
            "destination": side(devices, owned, &|d| r.destination_check(d)),
        })
    });
    let mut out = impact(&snap, &before, &after);
    out["at"] = json!(moment.at);
    out["label"] = json!(label);
    out["sides"] = json!(sides);
    out["broken_tests"] = json!(broken);
    Ok(Json(out))
}

#[derive(Deserialize)]
pub(crate) struct Question {
    question: String,
}

// The model sees the question only. It cannot select a device, create policy
// or invent facts. The UI derives recommendations from authorized live data.
#[cfg(unix)]
async fn classify(question: &str) -> Option<char> {
    use http_body_util::{BodyExt, Full, Limited};
    use hyper::{Request, body::Bytes};
    use hyper_util::rt::TokioIo;
    static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _permit = SLOT.try_acquire().ok()?;
    let stream = tokio::net::UnixStream::connect("/run/zentrust-ai/model.sock")
        .await
        .ok()?;
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .ok()?;
    tokio::spawn(connection);
    let prompt = format!(
        "Classify help desk questions by topic.\nQuestion: Why am I denied?\nTopic: access\nQuestion: Who has old apps?\nTopic: software\nQuestion: How fast is this route?\nTopic: connectivity\nQuestion: Has the endpoint passed its checks?\nTopic: health\nQuestion: Show recent events\nTopic: history\nQuestion: Preview a rule change\nTopic: simulation\nQuestion: What is the time?\nTopic: other\nQuestion: {question}\nTopic:"
    );
    let body = json!({"prompt":prompt,"n_predict":6,"temperature":0,
        "grammar":r#"root ::= " " ("access" | "software" | "connectivity" | "health" | "history" | "simulation" | "other")"#,
        "cache_prompt":false});
    let req = Request::post("/completion")
        .header("host", "localhost")
        .header("connection", "close")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .ok()?;
    let resp = client.send_request(req).await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let raw = Limited::new(resp.into_body(), 32768)
        .collect()
        .await
        .ok()?
        .to_bytes();
    let result: Value = serde_json::from_slice(&raw).ok()?;
    match result["content"].as_str()?.trim() {
        "access" => Some('A'),
        "software" => Some('B'),
        "connectivity" => Some('C'),
        "health" => Some('D'),
        "history" => Some('E'),
        "simulation" => Some('F'),
        "other" => Some('G'),
        _ => None,
    }
}
#[cfg(not(unix))]
async fn classify(_: &str) -> Option<char> {
    None
}

// Keep common administrator phrases reliable with or without the optional model.
// The local model resolves other phrasing. Neither path produces executable text.
fn topic(question: &str, inferred: Option<char>) -> char {
    let question = question.to_lowercase();
    let has = |terms: &[&str]| terms.iter().any(|term| question.contains(term));
    if has(&[
        "simulat",
        "what if",
        "what would",
        "what happens",
        "preview",
        "impact",
    ]) {
        'F'
    } else if has(&[
        "unusual",
        "recent",
        "history",
        "changed",
        "activity",
        "audit",
        "events",
        "who did",
        "administrator do",
    ]) {
        'E'
    } else if has(&[
        "blocked",
        "denied",
        "access",
        "quarantin",
        "restore",
        "cannot reach",
        "can't reach",
        "isolated",
        "firewall",
        "policy",
        "rule",
    ]) {
        'A'
    } else if has(&[
        "inventory",
        "software",
        "application",
        "apps",
        "version",
        "outdated",
        "installed",
        "update",
        "patch",
    ]) {
        'B'
    } else if has(&[
        "latency",
        "connect",
        "relay",
        "route",
        "routing",
        "gateway",
        "subnet",
        "path",
        "round trip",
        "speed",
        "packet",
        "delay",
        "ping ",
        "slow",
    ]) {
        'C'
    } else if has(&[
        "compliance",
        "failing",
        "health",
        "compliant",
        "defender",
        "posture",
        "checks",
    ]) {
        'D'
    } else {
        inferred.unwrap_or('G')
    }
}

pub(crate) async fn ask(
    State(_app): State<Arc<App>>,
    s: Session,
    Json(q): Json<Question>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let question = q.question.trim();
    if question.is_empty() || question.len() > 700 || question.contains("<|") {
        return Err(ApiError::bad("Enter a short network question"));
    }
    let intent = tokio::time::timeout(std::time::Duration::from_secs(8), classify(question))
        .await
        .ok()
        .flatten();
    Ok(Json(
        json!({"intent":topic(question,intent),"local":intent.is_some()}),
    ))
}

#[cfg(test)]
mod tests {
    use super::topic;

    #[test]
    fn guided_and_model_topics() {
        for (text, expected) in [
            ("Why is access blocked?", 'A'),
            ("Which software needs attention?", 'B'),
            ("View inventory", 'B'),
            ("Inspect policy", 'A'),
            ("Show the gateways", 'C'),
            ("Show rule history", 'E'),
            ("How is this peer connected?", 'C'),
            ("Which devices are failing checks?", 'D'),
            ("What changed recently?", 'E'),
            ("What happens if I isolate this device?", 'F'),
            ("How long does a packet take to get there?", 'C'),
            ("What if I require this update?", 'F'),
        ] {
            assert_eq!(topic(text, None), expected);
            assert_eq!(topic(text, Some('G')), expected);
        }
        assert_eq!(topic("Can they talk?", Some('C')), 'C');
        assert_eq!(topic("Unknown question", None), 'G');
    }
}

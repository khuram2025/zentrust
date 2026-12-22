//! Connection tests between two devices, started from the console. Both
//! devices probe each other for a few seconds, directly and through the
//! relay, and report what was answered. Tests live in memory only.
use crate::{
    App,
    admin_api::{Perm, Session},
    audit,
    error::{ApiError, ApiResult},
    paths::{pair_policy, refine},
    util::now,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use uuid::Uuid;
use zt_wire::control::{NatType, PathPolicy, PathTest, ProbeTally};

/// A device that has not answered by then will not.
const ANSWER_SECS: i64 = 20;
/// How long a finished test can be read.
const KEEP_SECS: i64 = 600;
/// Most tests at once.
const MAX_RUNNING: usize = 16;
/// More addresses than any device tries for one peer.
const MAX_ADDRESSES: usize = 32;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/paths/tests", post(start))
        .route("/paths/tests/{id}", get(read))
}

/// How far one device is with the test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Progress {
    Running,
    Done,
    /// Not connected to the controller.
    Offline,
    /// The client is too old to run tests.
    Unsupported,
    /// The device did not run it, or did not answer.
    NoAnswer,
}

#[derive(Clone, Debug)]
struct Side {
    device: Uuid,
    progress: Progress,
    result: Option<PathTest>,
}

impl Side {
    fn progress(&self, age: i64) -> Progress {
        match self.progress {
            Progress::Running if age > ANSWER_SECS => Progress::NoAnswer,
            p => p,
        }
    }
}

#[derive(Clone, Debug)]
struct Run {
    at: i64,
    policy: PathPolicy,
    sides: [Side; 2],
}

impl Run {
    fn running(&self, now: i64) -> bool {
        self.sides
            .iter()
            .any(|s| s.progress(now - self.at) == Progress::Running)
    }
}

/// What a test says about the pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    /// Traffic goes directly between the two.
    Direct,
    /// It goes through the relay, and the relay works.
    Relay,
    /// Neither a direct nor a relayed probe was answered.
    NoPath,
    /// Too little came back to say.
    Unclear,
}

fn verdict(sides: &[(Progress, Option<&PathTest>); 2]) -> Verdict {
    let done: Vec<&PathTest> = sides.iter().filter_map(|(_, r)| *r).collect();
    if done.is_empty() {
        Verdict::Unclear
    } else if done.iter().all(|r| r.direct) {
        Verdict::Direct
    } else if done.iter().any(|r| r.direct || r.relay.answered > 0) {
        Verdict::Relay
    } else if sides.iter().all(|(p, _)| *p == Progress::Done) {
        Verdict::NoPath
    } else {
        // a peer that did not run the test may not answer relay probes
        Verdict::Unclear
    }
}

/// Tests that run or finished a short while ago.
#[derive(Default)]
pub struct Tests(Mutex<HashMap<Uuid, Run>>);

impl Tests {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Run>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    a: Uuid,
    b: Uuid,
}

async fn start(
    State(app): State<Arc<App>>,
    s: Session,
    Json(input): Json<Input>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Devices)?;
    let (a, b) = (input.a, input.b);
    if a == b {
        return Err(ApiError::bad("Choose two different devices."));
    }
    let c = app.hub.security.get(&app).await?;
    let name = |id: Uuid| {
        c.meta
            .get(&id)
            .filter(|m| m.state == "approved")
            .map(|m| m.name.clone())
            .ok_or_else(ApiError::not_found)
    };
    let (name_a, name_b) = (name(a)?, name(b)?);
    let sees = |x: Uuid, y: Uuid| c.views.get(&x).is_some_and(|v| v.peers.contains_key(&y));
    if !sees(a, b) && !sees(b, a) {
        return Err(ApiError::bad(
            "No rule lets these two devices talk, so there is no connection to test.",
        ));
    }
    let id = Uuid::new_v4();
    let at = now();
    {
        let mut tests = app.path_tests.lock();
        tests.retain(|_, r| at - r.at <= KEEP_SECS);
        let running: Vec<&Run> = tests.values().filter(|r| r.running(at)).collect();
        let same = |r: &&Run| r.sides.iter().all(|s| s.device == a || s.device == b);
        if running.iter().any(same) {
            return Err(ApiError::conflict("This connection is being tested now."));
        }
        if running.len() >= MAX_RUNNING {
            return Err(ApiError::conflict(
                "Several connections are being tested. Try again shortly.",
            ));
        }
        // before the devices are asked, so that no answer comes too early
        tests.insert(
            id,
            Run {
                at,
                policy: pair_policy(&c.path_policies, &c.memberships, a, b),
                sides: [a, b].map(|device| Side {
                    device,
                    progress: Progress::Running,
                    result: None,
                }),
            },
        );
    }
    let mut asked = 0;
    for (i, (device, peer)) in [(a, b), (b, a)].into_iter().enumerate() {
        match app.hub.request_path_test(device, peer, id).await {
            Progress::Running => asked += 1,
            p => {
                if let Some(r) = app.path_tests.lock().get_mut(&id) {
                    r.sides[i].progress = p;
                }
            }
        }
    }
    if asked == 0 {
        app.path_tests.lock().remove(&id);
        return Err(ApiError::conflict(
            "Neither device can run the test now: it needs a connected device with a current client.",
        ));
    }
    audit::record(
        &app.db,
        &s.actor(),
        "device.path_test",
        &a.to_string(),
        json!({ "device": name_a, "peer": name_b }),
    )
    .await?;
    view(&app, id).await.map(Json)
}

async fn read(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    view(&app, id).await.map(Json)
}

async fn view(app: &App, id: Uuid) -> ApiResult<Value> {
    let at = now();
    let run = app
        .path_tests
        .lock()
        .get(&id)
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    let sides = [0, 1].map(|i| {
        let s = &run.sides[i];
        (s.progress(at - run.at), s.result.as_ref())
    });
    let show = |i: usize| {
        json!({
            "device": run.sides[i].device,
            "progress": sides[i].0,
            "result": sides[i].1,
        })
    };
    let running = run.running(at);
    Ok(json!({
        "id": id,
        "at": run.at,
        "running": running,
        "policy": run.policy,
        "verdict": (!running).then(|| verdict(&sides)),
        "a": show(0),
        "b": show(1),
    }))
}

/// Keeps what a device can plausibly have measured.
fn clean(mut r: PathTest) -> PathTest {
    let tidy = |t: &mut ProbeTally| {
        t.sent = t.sent.min(1000);
        t.answered = t.answered.min(t.sent);
        t.rtt_us = t.rtt_us.filter(|v| t.answered > 0 && *v < 60_000_000);
    };
    tidy(&mut r.relay);
    r.ping.iter_mut().for_each(tidy);
    r.addresses.truncate(MAX_ADDRESSES);
    r.addresses.iter_mut().for_each(|a| tidy(&mut a.probes));
    if r.direct {
        r.relay_reason = None;
    }
    r
}

/// A device's answer. Only the two devices of a running test are heard,
/// each once.
pub(crate) async fn received(app: &App, from: Uuid, request: Uuid, result: Option<PathTest>) {
    let mut result = result.map(clean);
    if let Some(r) = &mut result {
        let other = app
            .path_tests
            .lock()
            .get(&request)
            .and_then(|t| t.sides.iter().map(|s| s.device).find(|d| *d != from));
        let reports = app.hub.link_reports().await;
        let nat = |id: Uuid| -> NatType {
            reports
                .get(&id)
                .and_then(|r| r.net)
                .map(|n| n.nat)
                .unwrap_or_default()
        };
        if let Some(peer) = other {
            let online = app.hub.connected().await.contains(&peer);
            r.relay_reason = refine(r.relay_reason, online, nat(from), nat(peer));
        }
    }
    let at = now();
    let mut tests = app.path_tests.lock();
    let Some(run) = tests.get_mut(&request) else {
        return;
    };
    let age = at - run.at;
    if let Some(side) = run
        .sides
        .iter_mut()
        .find(|s| s.device == from && s.progress(age) == Progress::Running)
    {
        side.progress = if result.is_some() {
            Progress::Done
        } else {
            Progress::NoAnswer
        };
        side.result = result;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zt_wire::control::{AddressKind, AddressTest};

    fn result(direct: bool, relay: u32) -> PathTest {
        PathTest {
            direct,
            relay_reason: None,
            relay: ProbeTally {
                sent: 5,
                answered: relay,
                rtt_us: None,
            },
            addresses: Vec::new(),
            ping: None,
        }
    }

    #[test]
    fn verdict_needs_enough_evidence() {
        use Progress::*;
        let (d, r, n) = (result(true, 0), result(false, 5), result(false, 0));
        let v = |a: (Progress, Option<&PathTest>), b| verdict(&[a, b]);
        assert_eq!(v((Done, Some(&d)), (Done, Some(&d))), Verdict::Direct);
        assert_eq!(v((Done, Some(&d)), (Unsupported, None)), Verdict::Direct);
        assert_eq!(v((Done, Some(&d)), (Done, Some(&n))), Verdict::Relay);
        assert_eq!(v((Done, Some(&r)), (Done, Some(&n))), Verdict::Relay);
        assert_eq!(v((Done, Some(&n)), (Done, Some(&n))), Verdict::NoPath);
        // an older client does not answer relay probes
        assert_eq!(v((Done, Some(&n)), (Unsupported, None)), Verdict::Unclear);
        assert_eq!(v((Offline, None), (NoAnswer, None)), Verdict::Unclear);
    }

    #[test]
    fn impossible_measurements_are_corrected() {
        let mut r = result(true, 9);
        r.relay.rtt_us = Some(u64::MAX);
        r.relay_reason = Some(zt_wire::control::RelayReason::NoResponse);
        r.addresses = vec![
            AddressTest {
                kind: AddressKind::Public,
                probes: ProbeTally {
                    sent: 3,
                    answered: 0,
                    rtt_us: Some(5),
                },
            };
            100
        ];
        let c = clean(r);
        assert_eq!((c.relay.answered, c.relay.rtt_us), (5, None));
        assert_eq!(c.relay_reason, None);
        assert_eq!(c.addresses.len(), MAX_ADDRESSES);
        assert_eq!(c.addresses[0].probes.rtt_us, None);
    }
}

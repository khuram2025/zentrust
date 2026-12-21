//! Live updates for the console: `GET /api/events`, a server-sent event
//! stream of small typed events.
//!
//! Events name what changed (a device, a pair of devices, a count) and never
//! carry policy, health details, addresses or secrets: the console refetches
//! the read model an event points to, with the viewer's own permissions.
//!
//! Every stream is fed by one bounded broadcast ring of [`BUFFER`] events.
//! A client that falls behind by more than that loses the oldest events and
//! gets a `resync` event instead, so a slow or stalled client costs at most
//! the ring, never an unbounded queue. A comment line goes out every
//! [`HEARTBEAT`] so proxies keep the connection open and clients notice a dead
//! one. Each stream ends after [`LIFETIME`]; browsers reconnect on their own,
//! and the reconnection checks the session again. At most [`MAX_STREAMS`]
//! streams run at once.

use crate::{
    App,
    admin_api::{Perm, Session},
    error::{ApiError, ApiResult},
};
use axum::{
    Router,
    extract::State,
    http::StatusCode,
    response::sse::{Event as SseEvent, KeepAlive, Sse},
    routing::get,
};
use futures_util::{Stream, StreamExt, stream};
use serde::Serialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::broadcast;
use uuid::Uuid;

/// Events a stream may fall behind by before it gets `resync`.
pub const BUFFER: usize = 256;
/// Streams open at once, across all viewers.
pub const MAX_STREAMS: usize = 64;
/// Interval of the keep-alive comment.
pub const HEARTBEAT: Duration = Duration::from_secs(15);
/// How long one stream lives before the client must reconnect.
pub const LIFETIME: Duration = Duration::from_secs(300);
/// How often counts and the snapshot generation are compared while anyone
/// is listening.
const TICK: Duration = Duration::from_secs(1);

/// One live update. The SSE event name is the `type` field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    DeviceOnline {
        device: Uuid,
    },
    DeviceOffline {
        device: Uuid,
    },
    /// A device reports that its path to a peer moved between direct and
    /// relayed.
    PathChanged {
        device: Uuid,
        peer: Uuid,
        direct: bool,
    },
    /// The peers a device may reach, or how, changed.
    PolicyChanged {
        device: Uuid,
    },
    /// A device was quarantined or released, by health checks or an
    /// administrator.
    HealthChanged {
        device: Uuid,
        quarantined: bool,
    },
    /// The number of things waiting for an administrator changed.
    ApprovalPending {
        devices: i64,
        members: i64,
        requests: i64,
    },
    /// The compiled security snapshot is out of date; read models built on
    /// it will be recomputed on the next read.
    SnapshotInvalidated {
        generation: u64,
    },
}

impl Event {
    pub fn name(&self) -> &'static str {
        match self {
            Event::DeviceOnline { .. } => "device_online",
            Event::DeviceOffline { .. } => "device_offline",
            Event::PathChanged { .. } => "path_changed",
            Event::PolicyChanged { .. } => "policy_changed",
            Event::HealthChanged { .. } => "health_changed",
            Event::ApprovalPending { .. } => "approval_pending",
            Event::SnapshotInvalidated { .. } => "snapshot_invalidated",
        }
    }
}

/// Fans events out to the open streams.
pub struct Bus {
    tx: broadcast::Sender<Event>,
    streams: AtomicUsize,
    /// The pending counts last published or told in a hello; what the
    /// ticker compares against.
    pending: std::sync::Mutex<Option<Pending>>,
}

type Pending = (i64, i64, i64);

impl Default for Bus {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(BUFFER).0,
            streams: AtomicUsize::new(0),
            pending: std::sync::Mutex::new(None),
        }
    }
}

impl Bus {
    /// Sends an event to every open stream. Never blocks; without listeners
    /// the event is dropped.
    pub fn publish(&self, e: Event) {
        let _ = self.tx.send(e);
    }

    /// A receiver of every event published from now on, bounded like a
    /// stream's.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    /// Open streams.
    pub fn streams(&self) -> usize {
        self.streams.load(Ordering::SeqCst)
    }

    fn listening(&self) -> bool {
        self.tx.receiver_count() > 0
    }
}

/// Holds one of the [`MAX_STREAMS`] places until the stream is dropped.
struct Slot(Arc<App>);

impl Slot {
    fn take(app: &Arc<App>) -> Option<Self> {
        let s = &app.hub.events.streams;
        s.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < MAX_STREAMS).then_some(n + 1)
        })
        .ok()?;
        Some(Slot(app.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.hub.events.streams.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/events", get(events))
}

async fn pending(app: &App) -> sqlx::Result<Pending> {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM devices WHERE state = 'pending'),
                (SELECT count(*) FROM mesh_members WHERE NOT approved),
                (SELECT count(*) FROM access_requests WHERE state = 'pending')",
    )
    .fetch_one(&app.db)
    .await
}

fn encode(e: &Event) -> SseEvent {
    SseEvent::default()
        .event(e.name())
        .data(serde_json::to_string(e).unwrap_or_default())
}

async fn events(
    State(app): State<Arc<App>>,
    s: Session,
) -> ApiResult<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>> {
    s.require(Perm::View)?;
    let slot = Slot::take(&app).ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many live update streams; try again shortly",
        )
    })?;
    // subscribe before reading the state the hello reports, so nothing
    // that changes it in between is missed
    let rx = app.hub.events.tx.subscribe();
    let counts = pending(&app).await?;
    app.hub
        .events
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert(counts);
    let (devices, members, requests) = counts;
    let hello = SseEvent::default()
        .event("hello")
        .retry(Duration::from_secs(3))
        .data(
            json!({
                "generation": app.hub.generation(),
                "pending": { "devices": devices, "members": members, "requests": requests },
                "heartbeat_secs": HEARTBEAT.as_secs(),
                "lifetime_secs": LIFETIME.as_secs(),
            })
            .to_string(),
        );
    let deadline = tokio::time::Instant::now() + LIFETIME;
    let live = stream::unfold((rx, slot), move |(mut rx, slot)| async move {
        let item = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return None,
            r = rx.recv() => match r {
                Ok(e) => encode(&e),
                Err(broadcast::error::RecvError::Lagged(n)) => SseEvent::default()
                    .event("resync")
                    .data(json!({ "missed": n }).to_string()),
                Err(broadcast::error::RecvError::Closed) => return None,
            },
        };
        Some((Ok(item), (rx, slot)))
    });
    let all = stream::once(async move { Ok(hello) }).chain(live);
    Ok(Sse::new(all).keep_alive(KeepAlive::new().interval(HEARTBEAT).text("")))
}

/// Publishes what is found by comparison rather than at the place of change:
/// a new snapshot generation (at most once per tick, however many changes
/// it covers) and changed counts of pending approvals. Idle while no stream
/// is open.
pub async fn run(app: Arc<App>) {
    let bus = &app.hub.events;
    // the generation is followed even while nobody listens, so a change
    // between a stream's hello and the next tick is still announced
    let mut generation = app.hub.generation();
    loop {
        tokio::time::sleep(TICK).await;
        let now = app.hub.generation();
        if now != generation && bus.listening() {
            bus.publish(Event::SnapshotInvalidated { generation: now });
        }
        generation = now;
        if !bus.listening() {
            *bus.pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
            continue;
        }
        let Ok(counts) = pending(&app).await else {
            continue;
        };
        let before = bus
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(counts);
        if before.is_some_and(|b| b != counts) {
            bus.publish(Event::ApprovalPending {
                devices: counts.0,
                members: counts.1,
                requests: counts.2,
            });
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_small_and_named_by_type() {
        let d = Uuid::from_u128(1);
        let p = Uuid::from_u128(2);
        let all = [
            Event::DeviceOnline { device: d },
            Event::DeviceOffline { device: d },
            Event::PathChanged {
                device: d,
                peer: p,
                direct: true,
            },
            Event::PolicyChanged { device: d },
            Event::HealthChanged {
                device: d,
                quarantined: true,
            },
            Event::ApprovalPending {
                devices: 1,
                members: 0,
                requests: 2,
            },
            Event::SnapshotInvalidated { generation: 7 },
        ];
        for e in all {
            let v = serde_json::to_value(&e).unwrap();
            assert_eq!(v["type"], e.name());
            assert!(v.to_string().len() < 160, "{v}");
        }
    }

    #[tokio::test]
    async fn a_slow_reader_costs_at_most_the_ring() {
        let bus = Bus::default();
        let mut rx = bus.tx.subscribe();
        for i in 0..(BUFFER as u64 * 4) {
            bus.publish(Event::SnapshotInvalidated { generation: i });
        }
        assert!(matches!(
            rx.recv().await,
            Err(broadcast::error::RecvError::Lagged(n)) if n == BUFFER as u64 * 3
        ));
        assert_eq!(
            rx.recv().await.unwrap(),
            Event::SnapshotInvalidated {
                generation: BUFFER as u64 * 3
            }
        );
    }
}

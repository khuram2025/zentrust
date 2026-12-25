//! Tamper-evident audit trail.
//!
//! Every entry stores the hash of the entry before it, and its own hash
//! covers that link plus all of its fields. Changing or deleting any entry
//! breaks every hash after it, which [`verify`] detects. Entries are also
//! written to the log (and so to syslog and any SIEM that collects it).

use crate::util::now;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

/// Who did something.
#[derive(Clone, Debug)]
pub enum Actor {
    /// A signed-in user.
    User(String),
    /// A device.
    Device(uuid::Uuid),
    /// The controller itself or its command line.
    System,
}

impl std::fmt::Display for Actor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Actor::User(u) => write!(f, "user:{u}"),
            Actor::Device(d) => write!(f, "device:{d}"),
            Actor::System => f.write_str("system"),
        }
    }
}

fn entry_hash(
    prev: &[u8],
    at: i64,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"zentrust audit v1\0");
    h.update(prev);
    h.update(at.to_be_bytes());
    for s in [actor, action, target, detail] {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    }
    h.finalize().to_vec()
}

/// Appends an entry.
pub async fn record(
    db: &PgPool,
    actor: &Actor,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    append(&mut tx, actor, action, target, detail).await?;
    tx.commit().await
}

pub(crate) async fn append(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) -> sqlx::Result<()> {
    let actor = actor.to_string();
    let detail_s = detail.to_string();
    let at = now();
    tracing::info!(target: "audit", %actor, action, target, detail = %detail_s);
    // one writer at a time, so the chain never forks
    sqlx::query("SELECT pg_advisory_xact_lock(7461001)")
        .execute(&mut **tx)
        .await?;
    let prev: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut **tx)
            .await?;
    let prev = prev.unwrap_or_else(|| vec![0u8; 32]);
    let hash = entry_hash(&prev, at, &actor, action, target, &detail_s);
    sqlx::query(
        "INSERT INTO audit_log (at, actor, action, target, detail, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)",
    )
    .bind(at)
    .bind(&actor)
    .bind(action)
    .bind(target)
    .bind(&detail_s)
    .bind(&prev)
    .bind(&hash)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Result of checking the chain.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct ChainCheck {
    /// Entries checked.
    pub entries: u64,
    /// First entry whose hash or link is wrong, if any.
    pub broken_at: Option<i64>,
}

/// Recomputes every hash in order.
pub async fn verify(db: &PgPool) -> sqlx::Result<ChainCheck> {
    #[derive(sqlx::FromRow)]
    struct Row {
        seq: i64,
        at: i64,
        actor: String,
        action: String,
        target: String,
        detail: String,
        prev_hash: Vec<u8>,
        hash: Vec<u8>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT seq, at, actor, action, target, detail::text AS detail, prev_hash, hash
         FROM audit_log ORDER BY seq",
    )
    .fetch_all(db)
    .await?;
    let mut prev = vec![0u8; 32];
    let mut n = 0;
    for Row {
        seq,
        at,
        actor,
        action,
        target,
        detail,
        prev_hash,
        hash,
    } in rows
    {
        // jsonb normalises the text; hash what we stored, re-serialised the
        // same way serde_json does
        let detail = serde_json::from_str::<serde_json::Value>(&detail)
            .map(|v| v.to_string())
            .unwrap_or(detail);
        if prev_hash != prev || entry_hash(&prev, at, &actor, &action, &target, &detail) != hash {
            return Ok(ChainCheck {
                entries: n,
                broken_at: Some(seq),
            });
        }
        prev = hash;
        n += 1;
    }
    Ok(ChainCheck {
        entries: n,
        broken_at: None,
    })
}

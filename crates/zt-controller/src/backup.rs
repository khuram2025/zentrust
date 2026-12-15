//! Encrypted backups of the whole controller: every table of the database
//! and the controller's keys, in one file encrypted with a passphrase.
//!
//! The keys go in unsealed (read through the TPM if they are sealed), so a
//! backup can rebuild the controller on new hardware; that is also why the
//! file is encrypted. Restoring onto an appliance with a TPM seals them to
//! that TPM again.
//!
//! File: `"ZTBACKUP1\n" | salt (16) | nonce (12) | ChaCha20-Poly1305(JSON)`,
//! key from the passphrase with Argon2id (64 MiB, 3 passes).

use crate::keys::Store;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAGIC: &[u8] = b"ZTBACKUP1\n";
const AAD: &[u8] = b"zentrust backup v1";
/// The controller's secret and certificate files.
const STATE_FILES: [&str; 5] = [
    "map.key",
    "device-tls.key",
    "device-tls.crt",
    "admin-tls.key",
    "admin-tls.crt",
];
const SECRET_FILES: [&str; 3] = ["map.key", "device-tls.key", "admin-tls.key"];

#[derive(Serialize, Deserialize)]
struct Contents {
    format: u32,
    created_at: i64,
    controller_version: String,
    /// Highest applied migration.
    schema: i64,
    /// Tables in an order that satisfies foreign keys.
    tables: Vec<Table>,
    /// File name to base64 contents (secrets unsealed).
    state: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct Table {
    name: String,
    rows: serde_json::Value,
}

/// What a backup holds, for the operator.
#[derive(Debug)]
pub struct Summary {
    /// When it was made.
    pub created_at: i64,
    /// Rows per table.
    pub rows: BTreeMap<String, usize>,
}

fn kdf(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    if passphrase.chars().count() < 12 {
        bail!("use a backup passphrase of at least 12 characters");
    }
    let params =
        argon2::Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    a.hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(out)
}

/// User tables in dependency order (referenced tables first).
async fn tables(db: &PgPool) -> Result<Vec<String>> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::TEXT FROM pg_tables WHERE schemaname = 'public' AND tablename <> '_sqlx_migrations' ORDER BY 1",
    )
    .fetch_all(db)
    .await?;
    let edges: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.conrelid::regclass::TEXT, c.confrelid::regclass::TEXT
         FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace
         WHERE c.contype = 'f' AND n.nspname = 'public'",
    )
    .fetch_all(db)
    .await?;
    let mut out = Vec::new();
    let mut done = BTreeSet::new();
    while out.len() < names.len() {
        let before = out.len();
        for t in &names {
            if done.contains(t) {
                continue;
            }
            let ready = edges
                .iter()
                .filter(|(from, to)| from == t && to != t)
                .all(|(_, to)| done.contains(to));
            if ready {
                done.insert(t.clone());
                out.push(t.clone());
            }
        }
        if out.len() == before {
            bail!("foreign keys between tables form a cycle");
        }
    }
    Ok(out)
}

async fn schema_version(db: &PgPool) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM _sqlx_migrations WHERE success")
            .fetch_one(db)
            .await?,
    )
}

/// Makes a backup. Reads the database in one snapshot transaction.
pub async fn create(
    db: &PgPool,
    state_dir: &Path,
    store: &mut Store<'_>,
    passphrase: &str,
) -> Result<Vec<u8>> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let mut out = Vec::new();
    for name in tables(db).await? {
        // the name comes from pg_tables, and is quoted
        let sql = format!(
            "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json) FROM {} t",
            quote_ident(&name)
        );
        let rows: serde_json::Value = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&mut *tx)
            .await?;
        out.push(Table { name, rows });
    }
    tx.commit().await?;
    let mut state = BTreeMap::new();
    for f in STATE_FILES {
        let p = state_dir.join(f);
        if !p.exists() {
            continue;
        }
        let data = if SECRET_FILES.contains(&f) {
            store.read_secret(&p)?
        } else {
            std::fs::read(&p)?
        };
        state.insert(f.to_string(), STANDARD.encode(data));
    }
    let contents = Contents {
        format: 1,
        created_at: crate::util::now(),
        controller_version: env!("CARGO_PKG_VERSION").into(),
        schema: schema_version(db).await?,
        tables: out,
        state,
    };
    let salt = crate::util::random::<16>();
    let nonce = crate::util::random::<12>();
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &kdf(passphrase, &salt)?)
            .map_err(|_| anyhow::anyhow!("aead key"))?,
    );
    let mut body = serde_json::to_vec(&contents)?;
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(AAD),
        &mut body,
    )
    .map_err(|_| anyhow::anyhow!("encrypting"))?;
    let mut file = MAGIC.to_vec();
    file.extend_from_slice(&salt);
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&body);
    Ok(file)
}

fn open(file: &[u8], passphrase: &str) -> Result<Contents> {
    let rest = file.strip_prefix(MAGIC).context("not a ZenTrust backup")?;
    if rest.len() < 28 + 16 {
        bail!("backup is truncated");
    }
    let (salt, rest) = rest.split_at(16);
    let (nonce, ct) = rest.split_at(12);
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &kdf(passphrase, salt)?)
            .map_err(|_| anyhow::anyhow!("aead key"))?,
    );
    let mut body = ct.to_vec();
    let plain = key
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow::anyhow!("bad nonce"))?,
            Aad::from(AAD),
            &mut body,
        )
        .map_err(|_| anyhow::anyhow!("wrong passphrase, or the backup was altered"))?;
    Ok(serde_json::from_slice(plain)?)
}

/// Checks a backup's passphrase and integrity and says what it holds.
pub fn inspect(file: &[u8], passphrase: &str) -> Result<Summary> {
    let c = open(file, passphrase)?;
    Ok(Summary {
        created_at: c.created_at,
        rows: c
            .tables
            .iter()
            .map(|t| (t.name.clone(), t.rows.as_array().map_or(0, Vec::len)))
            .collect(),
    })
}

/// Restores a backup into an empty database (migrated by
/// [`crate::db::connect`]) and an empty state directory.
pub async fn restore(
    db: &PgPool,
    state_dir: &Path,
    store: &mut Store<'_>,
    file: &[u8],
    passphrase: &str,
) -> Result<Summary> {
    let c = open(file, passphrase)?;
    let schema = schema_version(db).await?;
    if c.schema > schema {
        bail!(
            "the backup is from a newer controller (schema {}, this one has {schema}); install that version first",
            c.schema
        );
    }
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(db)
        .await?;
    if users > 0 {
        bail!("the database is not empty; restore into a fresh one");
    }
    for f in STATE_FILES {
        if state_dir.join(f).exists() {
            bail!(
                "{} already exists; restore into an empty state directory",
                state_dir.join(f).display()
            );
        }
    }
    let known: BTreeSet<String> = tables(db).await?.into_iter().collect();
    let mut tx = db.begin().await?;
    let mut rows = BTreeMap::new();
    for t in &c.tables {
        if !known.contains(&t.name) {
            bail!(
                "the backup has a table {:?} this controller does not know",
                t.name
            );
        }
        let ident = quote_ident(&t.name);
        // settings and similar rows that migrations seed are replaced
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {ident}")))
            .execute(&mut *tx)
            .await?;
        let sql = format!(
            "INSERT INTO {ident} SELECT * FROM jsonb_populate_recordset(NULL::{ident}, $1)"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&t.rows)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("restoring table {}", t.name))?;
        rows.insert(t.name.clone(), t.rows.as_array().map_or(0, Vec::len));
    }
    // serial columns continue after the restored rows
    let serials: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::TEXT, column_name::TEXT FROM information_schema.columns
         WHERE table_schema = 'public' AND column_default LIKE 'nextval(%'",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (table, column) in serials {
        let sql = format!(
            "SELECT setval(pg_get_serial_sequence($1, $2), coalesce((SELECT max({}) FROM {}), 0) + 1, false)",
            quote_ident(&column),
            quote_ident(&table)
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&table)
            .bind(&column)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    write_state(state_dir, store, &c)?;
    crate::audit::record(
        db,
        &crate::audit::Actor::System,
        "controller.restore",
        "backup",
        serde_json::json!({ "created_at": c.created_at, "from_version": c.controller_version }),
    )
    .await?;
    Ok(Summary {
        created_at: c.created_at,
        rows,
    })
}

/// Writes only the controller's keys and certificates from a backup into an
/// empty state directory: for a standby appliance whose database is a
/// streaming replica of the primary's.
pub fn restore_keys(
    state_dir: &Path,
    store: &mut Store<'_>,
    file: &[u8],
    passphrase: &str,
) -> Result<()> {
    let c = open(file, passphrase)?;
    write_state(state_dir, store, &c)
}

fn write_state(state_dir: &Path, store: &mut Store<'_>, c: &Contents) -> Result<()> {
    for f in STATE_FILES {
        if state_dir.join(f).exists() {
            bail!(
                "{} already exists; restore into an empty state directory",
                state_dir.join(f).display()
            );
        }
    }
    std::fs::create_dir_all(state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    for (name, b64) in &c.state {
        if !STATE_FILES.contains(&name.as_str()) {
            bail!("unexpected file {name:?} in the backup");
        }
        let data = STANDARD.decode(b64)?;
        let p = state_dir.join(name);
        if SECRET_FILES.contains(&name.as_str()) {
            store.write_secret(&p, &data)?;
        } else {
            std::fs::write(&p, data)?;
        }
    }
    Ok(())
}

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

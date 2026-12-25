//! SQLite schema `v1 -> v2 -> v3` migrations and transactional default seeding (`C2-054`, `C2-056`, `C2-059`).

use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use vortex_application::AppResult;
use vortex_domain::{CategoryId, QueueId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db::map_sql_err;

/// Latest SQLite schema `user_version` supported by this build of Vortex (`schema v3`).
pub const CURRENT_DB_SCHEMA_VERSION: u32 = 3;

const SCHEMA_V3_FRESH_SQL: &str = r"
CREATE TABLE IF NOT EXISTS queues (
    id              TEXT PRIMARY KEY NOT NULL,
    name            TEXT NOT NULL,
    max_parallel    INTEGER NOT NULL DEFAULT 3,
    speed_limit_bps INTEGER,
    enabled         INTEGER NOT NULL DEFAULT 1,
    schedule_json   TEXT,
    post_action     TEXT
);

CREATE TABLE IF NOT EXISTS categories (
    id              TEXT PRIMARY KEY NOT NULL,
    name            TEXT NOT NULL,
    extensions_json TEXT NOT NULL,
    folder          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS downloads (
    id                    TEXT PRIMARY KEY NOT NULL,
    url                   TEXT NOT NULL,
    final_url             TEXT,
    referrer              TEXT,
    top_level_site        TEXT,
    user_agent            TEXT,
    mime_type             TEXT,
    headers_json          TEXT NOT NULL DEFAULT '{}',
    has_secrets           INTEGER NOT NULL DEFAULT 0,
    file_name             TEXT NOT NULL,
    save_dir              TEXT NOT NULL,
    total_size            INTEGER,
    downloaded            INTEGER NOT NULL DEFAULT 0,
    supports_range        INTEGER NOT NULL DEFAULT 0,
    state_slug            TEXT NOT NULL,
    state_json            TEXT NOT NULL,
    validators_json       TEXT NOT NULL,
    priority              INTEGER NOT NULL DEFAULT 2,
    queue_id              TEXT NOT NULL REFERENCES queues(id),
    category_id           TEXT NOT NULL REFERENCES categories(id),
    expected_hash         TEXT,
    created_at_ms         INTEGER NOT NULL,
    started_at_ms         INTEGER,
    updated_at_ms         INTEGER NOT NULL,
    completed_at_ms       INTEGER,
    quarantined           INTEGER NOT NULL DEFAULT 0,
    max_chunk_lease_bytes INTEGER
);

CREATE INDEX IF NOT EXISTS idx_downloads_created ON downloads(created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_downloads_state ON downloads(state_slug);
CREATE INDEX IF NOT EXISTS idx_downloads_queue_priority
    ON downloads(queue_id, priority DESC, created_at_ms ASC);
CREATE INDEX IF NOT EXISTS idx_downloads_active_url ON downloads(state_slug, url);
CREATE INDEX IF NOT EXISTS idx_downloads_file_name_lower ON downloads(lower(file_name));

CREATE TABLE IF NOT EXISTS segments (
    download_id     TEXT NOT NULL REFERENCES downloads(id) ON DELETE CASCADE,
    start_byte      INTEGER NOT NULL,
    end_byte        INTEGER NOT NULL,
    PRIMARY KEY (download_id, start_byte)
);

CREATE TABLE IF NOT EXISTS download_events (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    download_id     TEXT NOT NULL REFERENCES downloads(id) ON DELETE CASCADE,
    trace_id        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    at_ms           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_download ON download_events(download_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_events_at ON download_events(at_ms);
CREATE INDEX IF NOT EXISTS idx_events_download_recent
    ON download_events(download_id, at_ms DESC, seq DESC);

CREATE TABLE IF NOT EXISTS encrypted_secrets (
    download_id     TEXT PRIMARY KEY NOT NULL REFERENCES downloads(id) ON DELETE CASCADE,
    ciphertext      BLOB NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
";

const MIGRATION_V2_SQL: &str = r"
ALTER TABLE queues ADD COLUMN speed_limit_bps INTEGER;
ALTER TABLE queues ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
CREATE INDEX IF NOT EXISTS idx_downloads_queue_priority
    ON downloads(queue_id, priority DESC, created_at_ms ASC);
";

const REBUILD_EVENTS_V3_SQL: &str = r"
CREATE TABLE download_events_v3 (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    download_id     TEXT NOT NULL REFERENCES downloads(id) ON DELETE CASCADE,
    trace_id        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    at_ms           INTEGER NOT NULL
);
INSERT INTO download_events_v3 (seq, event_id, download_id, trace_id, kind, payload_json, at_ms)
SELECT e.seq, e.event_id, e.download_id, e.trace_id, e.kind, e.payload_json, e.at_ms
FROM download_events e
INNER JOIN downloads d ON d.id = e.download_id;
DROP TABLE download_events;
ALTER TABLE download_events_v3 RENAME TO download_events;
CREATE INDEX IF NOT EXISTS idx_events_download ON download_events(download_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_events_at ON download_events(at_ms);
CREATE INDEX IF NOT EXISTS idx_events_download_recent
    ON download_events(download_id, at_ms DESC, seq DESC);
";

/// Runs numbered migrations from `from_version` up to [`CURRENT_DB_SCHEMA_VERSION`].
pub(crate) fn run_migrations_sync(
    conn: &mut Connection,
    from_version: u32,
    trace_id: TraceId,
) -> AppResult<()> {
    if from_version == 0 {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sql_err(&e, trace_id))?;
        tx.execute_batch(SCHEMA_V3_FRESH_SQL)
            .map_err(|e| map_sql_err(&e, trace_id))?;
        tx.pragma_update(None, "user_version", CURRENT_DB_SCHEMA_VERSION)
            .map_err(|e| map_sql_err(&e, trace_id))?;
        tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
        return Ok(());
    }

    if from_version < 2 {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sql_err(&e, trace_id))?;
        tx.execute_batch(MIGRATION_V2_SQL)
            .map_err(|e| map_sql_err(&e, trace_id))?;
        tx.pragma_update(None, "user_version", 2_u32)
            .map_err(|e| map_sql_err(&e, trace_id))?;
        tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
    }

    if from_version < 3 {
        migrate_v2_to_v3(conn, trace_id)?;
    }
    Ok(())
}

fn migrate_v2_to_v3(conn: &mut Connection, trace_id: TraceId) -> AppResult<()> {
    // SQLite requires toggling `foreign_keys` outside a transaction when rebuilding child tables.
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(|e| map_sql_err(&e, trace_id))?;
    let migration_res = run_v2_to_v3_tx(conn, trace_id);
    let fk_restore = conn
        .execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| map_sql_err(&e, trace_id));
    migration_res?;
    fk_restore
}

fn run_v2_to_v3_tx(conn: &mut Connection, trace_id: TraceId) -> AppResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_sql_err(&e, trace_id))?;

    if !table_has_column(&tx, "downloads", "max_chunk_lease_bytes", trace_id)? {
        tx.execute_batch("ALTER TABLE downloads ADD COLUMN max_chunk_lease_bytes INTEGER;")
            .map_err(|e| map_sql_err(&e, trace_id))?;
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_downloads_active_url ON downloads(state_slug, url);
         CREATE INDEX IF NOT EXISTS idx_downloads_file_name_lower ON downloads(lower(file_name));",
    )
    .map_err(|e| map_sql_err(&e, trace_id))?;

    tx.execute_batch(REBUILD_EVENTS_V3_SQL)
        .map_err(|e| map_sql_err(&e, trace_id))?;

    migrate_encrypted_secrets_to_blob(&tx, trace_id)?;
    verify_foreign_keys_clean(&tx, trace_id)?;

    tx.pragma_update(None, "user_version", CURRENT_DB_SCHEMA_VERSION)
        .map_err(|e| map_sql_err(&e, trace_id))?;
    tx.commit().map_err(|e| map_sql_err(&e, trace_id))
}

fn migrate_encrypted_secrets_to_blob(tx: &Transaction<'_>, trace_id: TraceId) -> AppResult<()> {
    tx.execute_batch(
        "CREATE TABLE encrypted_secrets_v3 (
            download_id   TEXT PRIMARY KEY NOT NULL REFERENCES downloads(id) ON DELETE CASCADE,
            ciphertext    BLOB NOT NULL,
            updated_at_ms INTEGER NOT NULL
         );",
    )
    .map_err(|e| map_sql_err(&e, trace_id))?;

    let legacy_rows: Vec<(String, String, i64)> = {
        let mut stmt = tx
            .prepare(
                "SELECT s.download_id, s.ciphertext_b64, s.updated_at_ms
                 FROM encrypted_secrets s
                 INNER JOIN downloads d ON d.id = s.download_id",
            )
            .map_err(|e| map_sql_err(&e, trace_id))?;
        let mapped = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| map_sql_err(&e, trace_id))?;
        mapped.filter_map(Result::ok).collect()
    };

    {
        let mut insert_stmt = tx
            .prepare(
                "INSERT INTO encrypted_secrets_v3 (download_id, ciphertext, updated_at_ms)
                 VALUES (?1, ?2, ?3)",
            )
            .map_err(|e| map_sql_err(&e, trace_id))?;
        for (download_id, ciphertext_b64, updated_at_ms) in legacy_rows {
            match BASE64.decode(ciphertext_b64.as_bytes()) {
                Ok(raw_blob) if !raw_blob.is_empty() => {
                    insert_stmt
                        .execute(params![download_id, raw_blob, updated_at_ms])
                        .map_err(|e| map_sql_err(&e, trace_id))?;
                }
                _ => {
                    tracing::warn!(
                        %trace_id,
                        %download_id,
                        "Skipping corrupt legacy base64 secret during v2 -> v3 migration"
                    );
                }
            }
        }
    }

    tx.execute_batch(
        "DROP TABLE encrypted_secrets;
         ALTER TABLE encrypted_secrets_v3 RENAME TO encrypted_secrets;",
    )
    .map_err(|e| map_sql_err(&e, trace_id))
}

fn table_has_column(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    trace_id: TraceId,
) -> AppResult<bool> {
    let sql = format!("PRAGMA table_info({table});");
    let mut stmt = tx.prepare(&sql).map_err(|e| map_sql_err(&e, trace_id))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| map_sql_err(&e, trace_id))?;
    Ok(cols.flatten().any(|name| name == column))
}

fn verify_foreign_keys_clean(tx: &Transaction<'_>, trace_id: TraceId) -> AppResult<()> {
    let mut stmt = tx
        .prepare("PRAGMA foreign_key_check;")
        .map_err(|e| map_sql_err(&e, trace_id))?;
    let mut rows = stmt.query([]).map_err(|e| map_sql_err(&e, trace_id))?;
    if rows
        .next()
        .map_err(|e| map_sql_err(&e, trace_id))?
        .is_some()
    {
        return Err(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            "SQLite foreign_key_check failed after v2 -> v3 migration",
        ));
    }
    Ok(())
}

/// Seeds built-in `"main"` queue and 7 default categories in a single `BEGIN IMMEDIATE` transaction (`C2-056`).
pub(crate) fn seed_defaults_sync(
    conn: &mut Connection,
    default_download_root: &Path,
    trace_id: TraceId,
) -> AppResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_sql_err(&e, trace_id))?;

    tx.execute(
        "INSERT OR IGNORE INTO queues (id, name, max_parallel, speed_limit_bps, enabled, schedule_json, post_action)
         VALUES (?1, ?2, ?3, NULL, 1, NULL, 'none')",
        params![QueueId::MAIN_ID, "Main Queue", 3_i32],
    )
    .map_err(|e| map_sql_err(&e, trace_id))?;

    let builtin_cats = [
        (
            CategoryId::VIDEO,
            "Video",
            &["mp4", "mkv", "webm", "avi", "mov"][..],
            "Video",
        ),
        (
            CategoryId::AUDIO,
            "Music",
            &["mp3", "m4a", "flac", "wav", "opus"][..],
            "Music",
        ),
        (
            CategoryId::COMPRESSED,
            "Compressed",
            &["zip", "rar", "7z", "iso", "tar", "gz"][..],
            "Compressed",
        ),
        (
            CategoryId::PROGRAMS,
            "Programs",
            &["exe", "msi", "apk", "dmg"][..],
            "Programs",
        ),
        (
            CategoryId::DOCUMENTS,
            "Documents",
            &["pdf", "docx", "xlsx", "pptx", "txt", "epub"][..],
            "Documents",
        ),
        (
            CategoryId::IMAGES,
            "Images",
            &["png", "jpg", "jpeg", "webp", "svg"][..],
            "Images",
        ),
        (CategoryId::OTHER, "General", &[][..], "General"),
    ];

    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO categories (id, name, extensions_json, folder)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(|e| map_sql_err(&e, trace_id))?;
        for (id, name, exts, subfolder) in builtin_cats {
            let exts_json = serde_json::to_string(exts).unwrap_or_else(|_| "[]".to_owned());
            let folder = default_download_root.join(subfolder).display().to_string();
            stmt.execute(params![id, name, exts_json, folder])
                .map_err(|e| map_sql_err(&e, trace_id))?;
        }
    }

    tx.commit().map_err(|e| map_sql_err(&e, trace_id))
}

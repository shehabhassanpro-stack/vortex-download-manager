//! SQLite repository for `Download` aggregates (`C2-055`, `C2-056`, `C2-057`, `C2-059`).

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use vortex_application::{AppResult, DownloadListFilter, DownloadRepository};
use vortex_domain::{
    Checksum, Clock, Download, DownloadId, DownloadState, Priority, QueueId, RangeSet,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db::{SqliteDatabase, map_sql_err};
use crate::download_queries::{
    exists_non_terminal_with_url_in_db, find_by_normalized_url_in_db, find_download_in_db,
    list_all_in_db, list_by_queue_in_db, list_filtered_page_in_db, update_queue_and_priority_in_db,
    update_verified_checksum_in_db,
};
use crate::sidecar_recovery::{SidecarRecoveryReport, recover_orphan_sidecars};

/// SQLite repository for `Download` aggregates with ACID `BEGIN IMMEDIATE` checkpoints,
/// WAL reader pool concurrency (`C2-056`), and DB-seeded Poison-Pill quarantine (`C2-057`).
#[derive(Debug, Clone)]
pub struct SqliteDownloadRepository {
    db: SqliteDatabase,
    quarantined_counter: Arc<AtomicU64>,
}

impl SqliteDownloadRepository {
    /// Creates a new [`SqliteDownloadRepository`], seeding `quarantined_counter` from SQLite
    /// so diagnostics report accurate historical quarantine counts across restarts (`C2-057`).
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        let initial_quarantined = db
            .with_conn_sync(TraceId::from_unix_ms(0), |conn| {
                let count: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM downloads WHERE quarantined = 1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                Ok(u64::try_from(count).unwrap_or(0))
            })
            .unwrap_or(0);

        Self {
            db,
            quarantined_counter: Arc::new(AtomicU64::new(initial_quarantined)),
        }
    }

    /// Lists all non-quarantined downloads belonging to `queue_id` using `O(1)` 2-query
    /// batched segment hydration on the WAL read pool (`C2-056`).
    ///
    /// # Errors
    /// Returns mapped SQLite errors on read failure.
    pub async fn list_by_queue(
        &self,
        queue_id: &QueueId,
        trace_id: TraceId,
    ) -> AppResult<Vec<Download>> {
        list_by_queue_in_db(
            &self.db,
            &self.quarantined_counter,
            queue_id.clone(),
            trace_id,
        )
        .await
    }

    /// Runs unified depth-2 `.vortex.meta` sidecar recovery (`ON CONFLICT DO NOTHING`) and
    /// verified `0`-byte-only orphan `.vortex` cleanup off the Tokio runtime (`C2-055`).
    ///
    /// # Errors
    /// Returns mapped SQLite errors if reading known rows or inserting recovered rows fails.
    pub async fn recover_orphan_sidecars(
        &self,
        scan_dirs: Vec<PathBuf>,
        allowed_roots: Vec<PathBuf>,
        clock: Arc<dyn Clock>,
        trace_id: TraceId,
    ) -> AppResult<SidecarRecoveryReport> {
        let existing = self.list_all(trace_id).await?;
        let known_temps: HashSet<PathBuf> = existing.into_iter().map(|d| d.temp_path()).collect();
        recover_orphan_sidecars(
            self.db.clone(),
            scan_dirs,
            allowed_roots,
            known_temps,
            clock,
            trace_id,
        )
        .await
    }
}

struct SerializedDownloadFields {
    id: String,
    headers_json: String,
    state_json: String,
    validators_json: String,
    expected_hash: Option<String>,
    total_size_i64: Option<i64>,
    downloaded_i64: i64,
    max_chunk_lease_i64: Option<i64>,
}

fn serialize_download_fields(
    download: &Download,
    trace_id: TraceId,
) -> AppResult<SerializedDownloadFields> {
    let headers_json =
        serde_json::to_string(&download.resource().headers).unwrap_or_else(|_| "{}".to_owned());
    let state_json = serde_json::to_string(download.state()).map_err(|e| {
        VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed serializing DownloadState: {e}"),
        )
    })?;
    let validators_json =
        serde_json::to_string(&download.resource().validators).unwrap_or_else(|_| "{}".to_owned());
    let expected_hash = download.expected_hash().map(ToString::to_string);
    let total_size_i64 = download.total_size().and_then(|v| i64::try_from(v).ok());
    let downloaded_i64 = i64::try_from(download.downloaded_bytes()).unwrap_or(i64::MAX);
    let max_chunk_lease_i64 = download
        .resource()
        .max_chunk_lease_bytes
        .and_then(|v| (v > 0).then(|| i64::try_from(v).ok()).flatten());

    Ok(SerializedDownloadFields {
        id: download.id().to_string(),
        headers_json,
        state_json,
        validators_json,
        expected_hash,
        total_size_i64,
        downloaded_i64,
        max_chunk_lease_i64,
    })
}

const UPSERT_DOWNLOAD_SQL: &str = "
INSERT INTO downloads (
    id, url, final_url, referrer, top_level_site, user_agent, mime_type,
    headers_json, has_secrets, file_name, save_dir, total_size, downloaded,
    supports_range, state_slug, state_json, validators_json, priority,
    queue_id, category_id, expected_hash, created_at_ms, started_at_ms,
    updated_at_ms, completed_at_ms, quarantined, max_chunk_lease_bytes
) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
    ?8, ?9, ?10, ?11, ?12, ?13,
    ?14, ?15, ?16, ?17, ?18,
    ?19, ?20, ?21, ?22, ?23,
    ?24, ?25, 0, ?26
)
ON CONFLICT(id) DO UPDATE SET
    url = excluded.url,
    final_url = excluded.final_url,
    referrer = excluded.referrer,
    top_level_site = excluded.top_level_site,
    user_agent = excluded.user_agent,
    mime_type = excluded.mime_type,
    headers_json = excluded.headers_json,
    has_secrets = excluded.has_secrets,
    file_name = excluded.file_name,
    save_dir = excluded.save_dir,
    total_size = excluded.total_size,
    downloaded = excluded.downloaded,
    supports_range = excluded.supports_range,
    state_slug = excluded.state_slug,
    state_json = excluded.state_json,
    validators_json = excluded.validators_json,
    priority = excluded.priority,
    queue_id = excluded.queue_id,
    category_id = excluded.category_id,
    expected_hash = excluded.expected_hash,
    started_at_ms = excluded.started_at_ms,
    updated_at_ms = excluded.updated_at_ms,
    completed_at_ms = excluded.completed_at_ms,
    quarantined = 0,
    max_chunk_lease_bytes = excluded.max_chunk_lease_bytes
";

const INSERT_RECOVERED_DOWNLOAD_SQL: &str = "
INSERT INTO downloads (
    id, url, final_url, referrer, top_level_site, user_agent, mime_type,
    headers_json, has_secrets, file_name, save_dir, total_size, downloaded,
    supports_range, state_slug, state_json, validators_json, priority,
    queue_id, category_id, expected_hash, created_at_ms, started_at_ms,
    updated_at_ms, completed_at_ms, quarantined, max_chunk_lease_bytes
) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
    ?8, ?9, ?10, ?11, ?12, ?13,
    ?14, ?15, ?16, ?17, ?18,
    ?19, ?20, ?21, ?22, ?23,
    ?24, ?25, 0, ?26
)
ON CONFLICT(id) DO NOTHING
";

fn execute_download_write(
    tx: &rusqlite::Transaction<'_>,
    sql: &str,
    download: &Download,
    f: &SerializedDownloadFields,
    trace_id: TraceId,
) -> AppResult<usize> {
    tx.execute(
        sql,
        params![
            f.id,
            download.resource().url,
            download.resource().final_url,
            download.resource().referrer,
            download.resource().top_level_site,
            download.resource().user_agent,
            download.resource().mime_type,
            f.headers_json,
            i32::from(download.resource().has_secret_credentials),
            download.file_name(),
            download.save_dir().display().to_string(),
            f.total_size_i64,
            f.downloaded_i64,
            i32::from(download.supports_range()),
            download.state().as_slug(),
            f.state_json,
            f.validators_json,
            download.priority().as_i32(),
            download.queue_id().as_str(),
            download.category_id().as_str(),
            f.expected_hash,
            download.times().created_at_ms(),
            download.times().started_at_ms(),
            download.times().updated_at_ms(),
            download.times().completed_at_ms(),
            f.max_chunk_lease_i64,
        ],
    )
    .map_err(|e| map_sql_err(&e, trace_id))
}

/// Inserts or updates a [`Download`] in a `BEGIN IMMEDIATE` transaction, persisting
/// `max_chunk_lease_bytes` (`schema v3`) and resetting `quarantined = 0` (`C2-057`).
///
/// Returns `Ok(true)` if a previously quarantined row was healed back to `quarantined = 0`.
pub(crate) fn upsert_download_in_conn(
    db: &SqliteDatabase,
    download: &Download,
    trace_id: TraceId,
) -> AppResult<bool> {
    let f = serialize_download_fields(download, trace_id)?;
    db.with_conn_sync(trace_id, |conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sql_err(&e, trace_id))?;

        let was_quarantined: bool = tx
            .query_row(
                "SELECT quarantined FROM downloads WHERE id = ?1",
                params![f.id],
                |r| r.get::<_, i32>(0),
            )
            .optional()
            .map_err(|e| map_sql_err(&e, trace_id))?
            .is_some_and(|q| q != 0);

        execute_download_write(&tx, UPSERT_DOWNLOAD_SQL, download, &f, trace_id)?;
        replace_segments_in_tx(
            &tx,
            download.id(),
            download.segments().completed(),
            trace_id,
        )?;
        tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
        Ok(was_quarantined)
    })
}

/// Inserts a recovered sidecar download ONLY if `id` is absent (`ON CONFLICT(id) DO NOTHING`),
/// preventing stale `.vortex.meta` files from clobbering newer SQLite rows (`C2-055`).
pub(crate) fn insert_recovered_download_if_absent(
    db: &SqliteDatabase,
    download: &Download,
    trace_id: TraceId,
) -> AppResult<bool> {
    let f = serialize_download_fields(download, trace_id)?;
    db.with_conn_sync(trace_id, |conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sql_err(&e, trace_id))?;

        let inserted =
            execute_download_write(&tx, INSERT_RECOVERED_DOWNLOAD_SQL, download, &f, trace_id)?;
        if inserted > 0 {
            replace_segments_in_tx(
                &tx,
                download.id(),
                download.segments().completed(),
                trace_id,
            )?;
        }
        tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
        Ok(inserted > 0)
    })
}

fn replace_segments_in_tx(
    tx: &rusqlite::Transaction<'_>,
    id: DownloadId,
    completed: &RangeSet,
    trace_id: TraceId,
) -> AppResult<()> {
    let id_str = id.to_string();
    tx.execute(
        "DELETE FROM segments WHERE download_id = ?1",
        params![id_str],
    )
    .map_err(|e| map_sql_err(&e, trace_id))?;
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO segments (download_id, start_byte, end_byte) VALUES (?1, ?2, ?3)",
        )
        .map_err(|e| map_sql_err(&e, trace_id))?;
    for range in completed.iter() {
        let s = i64::try_from(range.start()).unwrap_or(i64::MAX);
        let e = i64::try_from(range.end()).unwrap_or(i64::MAX);
        stmt.execute(params![id_str, s, e])
            .map_err(|err| map_sql_err(&err, trace_id))?;
    }
    Ok(())
}

#[async_trait]
impl DownloadRepository for SqliteDownloadRepository {
    async fn save(&self, download: &Download, trace_id: TraceId) -> AppResult<()> {
        let db = self.db.clone();
        let dl = download.clone();
        let healed_quarantine =
            tokio::task::spawn_blocking(move || upsert_download_in_conn(&db, &dl, trace_id))
                .await
                .map_err(|e| {
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("save task panicked: {e}"),
                    )
                })??;
        if healed_quarantine {
            let _ =
                self.quarantined_counter
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        Some(cur.saturating_sub(1))
                    });
        }
        Ok(())
    }

    async fn checkpoint(
        &self,
        id: DownloadId,
        completed: &RangeSet,
        state: &DownloadState,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let completed_clone = completed.clone();
        let state_slug = state.as_slug().to_owned();
        let state_json = serde_json::to_string(state).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed serializing state: {e}"),
            )
        })?;
        let downloaded_i64 = i64::try_from(completed.total_bytes()).unwrap_or(i64::MAX);

        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                tx.execute(
                    "UPDATE downloads
                     SET downloaded = ?1, state_slug = ?2, state_json = ?3, updated_at_ms = ?4
                     WHERE id = ?5",
                    params![
                        downloaded_i64,
                        state_slug,
                        state_json,
                        updated_at_ms,
                        id.to_string()
                    ],
                )
                .map_err(|e| map_sql_err(&e, trace_id))?;
                replace_segments_in_tx(&tx, id, &completed_clone, trace_id)?;
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(())
            })
            .await
    }

    async fn update_verified_checksum(
        &self,
        id: DownloadId,
        verified: Option<&Checksum>,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        update_verified_checksum_in_db(&self.db, id, verified.cloned(), updated_at_ms, trace_id)
            .await
    }

    async fn update_queue_and_priority(
        &self,
        id: DownloadId,
        queue_id: Option<&QueueId>,
        priority: Option<Priority>,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        update_queue_and_priority_in_db(
            &self.db,
            id,
            queue_id.cloned(),
            priority,
            updated_at_ms,
            trace_id,
        )
        .await
    }

    async fn find(&self, id: DownloadId, trace_id: TraceId) -> AppResult<Option<Download>> {
        find_download_in_db(&self.db, &self.quarantined_counter, id, trace_id).await
    }

    async fn exists_non_terminal_with_url(
        &self,
        normalized_url: &str,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        exists_non_terminal_with_url_in_db(&self.db, normalized_url.to_owned(), trace_id).await
    }

    async fn find_active_or_completed_by_normalized_url(
        &self,
        normalized_url: &str,
        file_name: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<Option<Download>> {
        find_by_normalized_url_in_db(
            &self.db,
            Arc::clone(&self.quarantined_counter),
            normalized_url.to_owned(),
            file_name.map(str::to_owned),
            trace_id,
        )
        .await
    }

    async fn list_filtered_page(
        &self,
        filter: &DownloadListFilter,
        trace_id: TraceId,
    ) -> AppResult<Vec<Download>> {
        list_filtered_page_in_db(
            &self.db,
            Arc::clone(&self.quarantined_counter),
            filter.clone(),
            trace_id,
        )
        .await
    }

    async fn list_all(&self, trace_id: TraceId) -> AppResult<Vec<Download>> {
        list_all_in_db(&self.db, &self.quarantined_counter, trace_id).await
    }

    async fn delete(&self, id: DownloadId, trace_id: TraceId) -> AppResult<bool> {
        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let affected = tx
                    .execute(
                        "DELETE FROM downloads WHERE id = ?1",
                        params![id.to_string()],
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(affected > 0)
            })
            .await
    }

    fn quarantined_count(&self) -> u64 {
        self.quarantined_counter.load(Ordering::Relaxed)
    }
}

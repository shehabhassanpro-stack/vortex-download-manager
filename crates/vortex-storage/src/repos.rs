//! SQLite repositories (`SqliteDownloadRepository`, `SqliteCategoryRepository`,
//! `SqliteQueueRepository`, `SqliteEventLogRepository`) with Poison-Pill row isolation (`P1-T08`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use rusqlite::{OptionalExtension, params};
use vortex_application::{
    AppResult, CategoryRecord, CategoryRepository, DownloadListFilter, DownloadRepository,
    EventLogRepository, QueueRecord, QueueRepository,
};
use vortex_domain::{
    CategoryId, Checksum, DomainEvent, DomainEventEnvelope, Download, DownloadId, DownloadState,
    EventId, QueueId, RangeSet,
};
use vortex_error::{SafeJsUint, TraceId};

use crate::db::{SqliteDatabase, map_sql_err};
use crate::download_queries::{
    RawDownloadRow, SELECT_DOWNLOAD_COLS, decode_row_with_segments,
    exists_non_terminal_with_url_in_db, find_by_normalized_url_in_db, list_filtered_page_in_db,
    read_raw_row, update_queue_and_priority_in_db, update_verified_checksum_in_db,
};

/// Default retention window for `download_events` audit rows (`90 days` — `P1-T08`).
pub const EVENT_RETENTION_MS: i64 = 90_i64 * 24 * 60 * 60 * 1_000;

/// SQLite repository for `Download` aggregates with ACID checkpointing and Poison-Pill quarantine.
#[derive(Debug, Clone)]
pub struct SqliteDownloadRepository {
    db: SqliteDatabase,
    quarantined_counter: Arc<AtomicU64>,
}

impl SqliteDownloadRepository {
    /// Creates a new [`SqliteDownloadRepository`].
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        Self {
            db,
            quarantined_counter: Arc::new(AtomicU64::new(0)),
        }
    }
}

pub(crate) fn upsert_download_in_conn(
    db: &SqliteDatabase,
    download: &Download,
    trace_id: TraceId,
) -> AppResult<()> {
    let headers_json =
        serde_json::to_string(&download.resource().headers).unwrap_or_else(|_| "{}".to_owned());
    let state_json = serde_json::to_string(download.state()).map_err(|e| {
        vortex_error::VortexError::coded(
            vortex_error::ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed serializing DownloadState: {e}"),
        )
    })?;
    let validators_json =
        serde_json::to_string(&download.resource().validators).unwrap_or_else(|_| "{}".to_owned());
    let expected_hash_str = download.expected_hash().map(ToString::to_string);
    let total_size_i64 = download.total_size().and_then(|v| i64::try_from(v).ok());
    let downloaded_i64 = i64::try_from(download.downloaded_bytes()).unwrap_or(i64::MAX);

    db.with_conn_sync(trace_id, |conn| {
        let tx = conn.transaction().map_err(|e| map_sql_err(&e, trace_id))?;

        tx.execute(
            "INSERT INTO downloads (
                id, url, final_url, referrer, top_level_site, user_agent, mime_type,
                headers_json, has_secrets, file_name, save_dir, total_size, downloaded,
                supports_range, state_slug, state_json, validators_json, priority,
                queue_id, category_id, expected_hash, created_at_ms, started_at_ms,
                updated_at_ms, completed_at_ms, quarantined
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23,
                ?24, ?25, 0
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
                completed_at_ms = excluded.completed_at_ms",
            params![
                download.id().to_string(),
                download.resource().url,
                download.resource().final_url,
                download.resource().referrer,
                download.resource().top_level_site,
                download.resource().user_agent,
                download.resource().mime_type,
                headers_json,
                i32::from(download.resource().has_secret_credentials),
                download.file_name(),
                download.save_dir().display().to_string(),
                total_size_i64,
                downloaded_i64,
                i32::from(download.supports_range()),
                download.state().as_slug(),
                state_json,
                validators_json,
                download.priority().as_i32(),
                download.queue_id().as_str(),
                download.category_id().as_str(),
                expected_hash_str,
                download.times().created_at_ms(),
                download.times().started_at_ms(),
                download.times().updated_at_ms(),
                download.times().completed_at_ms(),
            ],
        )
        .map_err(|e| map_sql_err(&e, trace_id))?;

        let segs = download.segments().completed();
        replace_segments_in_tx(&tx, download.id(), segs, trace_id)?;
        tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
        Ok(())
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
        tokio::task::spawn_blocking(move || upsert_download_in_conn(&db, &dl, trace_id))
            .await
            .map_err(|e| {
                vortex_error::VortexError::coded(
                    vortex_error::ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("save task panicked: {e}"),
                )
            })?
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
            vortex_error::VortexError::coded(
                vortex_error::ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed serializing state: {e}"),
            )
        })?;
        let downloaded_i64 = i64::try_from(completed.total_bytes()).unwrap_or(i64::MAX);

        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn.transaction().map_err(|e| map_sql_err(&e, trace_id))?;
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
        priority: Option<vortex_domain::Priority>,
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
        let q_counter = Arc::clone(&self.quarantined_counter);
        self.db
            .with_conn(trace_id, move |conn| {
                let sql = format!("{SELECT_DOWNLOAD_COLS} WHERE id = ?1 AND quarantined = 0");
                let raw_opt = conn
                    .query_row(&sql, params![id.to_string()], read_raw_row)
                    .optional()
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let Some(raw) = raw_opt else {
                    return Ok(None);
                };
                let row_id = raw.id.clone();
                match decode_row_with_segments(conn, raw) {
                    Ok(dl) => Ok(Some(dl)),
                    Err(reason) => {
                        tracing::error!(
                            error_code = %vortex_error::ErrorCode::DbCorruptOrIncompatible,
                            %trace_id,
                            download_id = %row_id,
                            reason = %reason,
                            "Poison-Pill download record quarantined on find()"
                        );
                        let _ = conn.execute(
                            "UPDATE downloads SET quarantined = 1 WHERE id = ?1",
                            params![row_id],
                        );
                        q_counter.fetch_add(1, Ordering::Relaxed);
                        Ok(None)
                    }
                }
            })
            .await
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
        let q_counter = Arc::clone(&self.quarantined_counter);
        self.db
            .with_conn(trace_id, move |conn| {
                let sql =
                    format!("{SELECT_DOWNLOAD_COLS} WHERE quarantined = 0 ORDER BY created_at_ms DESC");
                let raw_rows: Vec<RawDownloadRow> = {
                    let mut stmt = conn.prepare(&sql).map_err(|e| map_sql_err(&e, trace_id))?;
                    let mapped = stmt
                        .query_map([], read_raw_row)
                        .map_err(|e| map_sql_err(&e, trace_id))?;
                    mapped.filter_map(Result::ok).collect()
                };

                let mut downloads = Vec::with_capacity(raw_rows.len());
                let mut poisoned_ids = Vec::new();
                for raw in raw_rows {
                    let row_id = raw.id.clone();
                    match decode_row_with_segments(conn, raw) {
                        Ok(dl) => downloads.push(dl),
                        Err(reason) => {
                            tracing::error!(
                                error_code = %vortex_error::ErrorCode::DbCorruptOrIncompatible,
                                %trace_id,
                                download_id = %row_id,
                                reason = %reason,
                                "Poison-Pill download record isolated and quarantined during list_all()"
                            );
                            poisoned_ids.push(row_id);
                        }
                    }
                }

                for bad_id in poisoned_ids {
                    let _ = conn.execute(
                        "UPDATE downloads SET quarantined = 1 WHERE id = ?1",
                        params![bad_id],
                    );
                    q_counter.fetch_add(1, Ordering::Relaxed);
                }

                Ok(downloads)
            })
            .await
    }

    async fn delete(&self, id: DownloadId, trace_id: TraceId) -> AppResult<bool> {
        self.db
            .with_conn(trace_id, move |conn| {
                let affected = conn
                    .execute(
                        "DELETE FROM downloads WHERE id = ?1",
                        params![id.to_string()],
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(affected > 0)
            })
            .await
    }

    fn quarantined_count(&self) -> u64 {
        self.quarantined_counter.load(Ordering::Relaxed)
    }
}

/// SQLite repository for file categories.
#[derive(Debug, Clone)]
pub struct SqliteCategoryRepository {
    db: SqliteDatabase,
}

impl SqliteCategoryRepository {
    /// Creates a new [`SqliteCategoryRepository`].
    #[must_use]
    pub const fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

#[async_trait]
impl CategoryRepository for SqliteCategoryRepository {
    async fn list_all(&self, trace_id: TraceId) -> AppResult<Vec<CategoryRecord>> {
        self.db
            .with_conn(trace_id, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, name, extensions_json, folder FROM categories ORDER BY id ASC",
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    })
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let mut out = Vec::new();
                for item in rows.flatten() {
                    if let Ok(id) = CategoryId::new(item.0) {
                        let extensions: Vec<String> =
                            serde_json::from_str(&item.2).unwrap_or_default();
                        out.push(CategoryRecord {
                            id,
                            name: item.1,
                            extensions,
                            folder: PathBuf::from(item.3),
                        });
                    }
                }
                Ok(out)
            })
            .await
    }

    async fn upsert(&self, record: &CategoryRecord, trace_id: TraceId) -> AppResult<()> {
        let rec = record.clone();
        self.db
            .with_conn(trace_id, move |conn| {
                let exts_json =
                    serde_json::to_string(&rec.extensions).unwrap_or_else(|_| "[]".to_owned());
                conn.execute(
                    "INSERT INTO categories (id, name, extensions_json, folder)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        extensions_json = excluded.extensions_json,
                        folder = excluded.folder",
                    params![
                        rec.id.as_str(),
                        rec.name,
                        exts_json,
                        rec.folder.display().to_string()
                    ],
                )
                .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(())
            })
            .await
    }

    async fn find(&self, id: &CategoryId, trace_id: TraceId) -> AppResult<Option<CategoryRecord>> {
        let target_id = id.clone();
        self.db
            .with_conn(trace_id, move |conn| {
                let row = conn
                    .query_row(
                        "SELECT id, name, extensions_json, folder FROM categories WHERE id = ?1",
                        params![target_id.as_str()],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(row.and_then(|(id_s, name, exts_s, folder_s)| {
                    CategoryId::new(id_s).ok().map(|cid| CategoryRecord {
                        id: cid,
                        name,
                        extensions: serde_json::from_str(&exts_s).unwrap_or_default(),
                        folder: PathBuf::from(folder_s),
                    })
                }))
            })
            .await
    }
}

/// SQLite repository for scheduling queues.
#[derive(Debug, Clone)]
pub struct SqliteQueueRepository {
    db: SqliteDatabase,
}

impl SqliteQueueRepository {
    /// Creates a new [`SqliteQueueRepository`].
    #[must_use]
    pub const fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

#[async_trait]
impl QueueRepository for SqliteQueueRepository {
    async fn list_all(&self, trace_id: TraceId) -> AppResult<Vec<QueueRecord>> {
        self.db
            .with_conn(trace_id, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, name, max_parallel, speed_limit_bps, enabled, schedule_json, post_action
                         FROM queues ORDER BY id ASC",
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i32>(2)?,
                            r.get::<_, Option<i64>>(3)?,
                            r.get::<_, i32>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, Option<String>>(6)?,
                        ))
                    })
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let mut out = Vec::new();
                for item in rows.flatten() {
                    if let Ok(qid) = QueueId::new(item.0) {
                        out.push(QueueRecord {
                            id: qid,
                            name: item.1,
                            max_parallel: u8::try_from(item.2.clamp(1, 32)).unwrap_or(3),
                            speed_limit_bps: item
                                .3
                                .and_then(|v| u64::try_from(v).ok().filter(|&n| n > 0).and_then(SafeJsUint::try_new)),
                            enabled: item.4 != 0,
                            schedule_json: item.5,
                            post_action: item.6,
                        });
                    }
                }
                Ok(out)
            })
            .await
    }

    async fn upsert(&self, record: &QueueRecord, trace_id: TraceId) -> AppResult<()> {
        let rec = record.clone();
        self.db
            .with_conn(trace_id, move |conn| {
                let speed_i64 = rec
                    .speed_limit_bps
                    .and_then(|v| (v.get() > 0).then(|| i64::try_from(v.get()).ok()).flatten());
                conn.execute(
                    "INSERT INTO queues (id, name, max_parallel, speed_limit_bps, enabled, schedule_json, post_action)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        max_parallel = excluded.max_parallel,
                        speed_limit_bps = excluded.speed_limit_bps,
                        enabled = excluded.enabled,
                        schedule_json = excluded.schedule_json,
                        post_action = excluded.post_action",
                    params![
                        rec.id.as_str(),
                        rec.name,
                        i32::from(rec.max_parallel.clamp(1, 32)),
                        speed_i64,
                        i32::from(rec.enabled),
                        rec.schedule_json,
                        rec.post_action
                    ],
                )
                .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(())
            })
            .await
    }

    async fn find(&self, id: &QueueId, trace_id: TraceId) -> AppResult<Option<QueueRecord>> {
        let target_id = id.clone();
        self.db
            .with_conn(trace_id, move |conn| {
                let row = conn
                    .query_row(
                        "SELECT id, name, max_parallel, speed_limit_bps, enabled, schedule_json, post_action
                         FROM queues WHERE id = ?1",
                        params![target_id.as_str()],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, i32>(2)?,
                                r.get::<_, Option<i64>>(3)?,
                                r.get::<_, i32>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(row.and_then(|(id_s, name, max_p, speed, enabled, sched, post)| {
                    QueueId::new(id_s).ok().map(|qid| QueueRecord {
                        id: qid,
                        name,
                        max_parallel: u8::try_from(max_p.clamp(1, 32)).unwrap_or(3),
                        speed_limit_bps: speed
                            .and_then(|v| u64::try_from(v).ok().filter(|&n| n > 0).and_then(SafeJsUint::try_new)),
                        enabled: enabled != 0,
                        schedule_json: sched,
                        post_action: post,
                    })
                }))
            })
            .await
    }

    async fn delete(&self, id: &QueueId, trace_id: TraceId) -> AppResult<bool> {
        vortex_domain::Queue::ensure_deletable(id)?;
        let target_id = id.clone();
        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn.transaction().map_err(|e| map_sql_err(&e, trace_id))?;
                tx.execute(
                    "UPDATE downloads SET queue_id = ?1 WHERE queue_id = ?2",
                    params![QueueId::MAIN_ID, target_id.as_str()],
                )
                .map_err(|e| map_sql_err(&e, trace_id))?;
                let affected = tx
                    .execute(
                        "DELETE FROM queues WHERE id = ?1",
                        params![target_id.as_str()],
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(affected > 0)
            })
            .await
    }
}

/// SQLite audit trail repository (`download_events` table, 90-day auto-retention — `P1-T08`).
#[derive(Debug, Clone)]
pub struct SqliteEventLogRepository {
    db: SqliteDatabase,
}

impl SqliteEventLogRepository {
    /// Creates a new [`SqliteEventLogRepository`].
    #[must_use]
    pub const fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

#[async_trait]
impl EventLogRepository for SqliteEventLogRepository {
    async fn append(&self, events: &[DomainEventEnvelope], trace_id: TraceId) -> AppResult<()> {
        if events.is_empty() {
            return Ok(());
        }
        let batch = events.to_vec();
        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn.transaction().map_err(|e| map_sql_err(&e, trace_id))?;
                {
                    let mut stmt = tx
                        .prepare_cached(
                            "INSERT OR IGNORE INTO download_events
                             (event_id, download_id, trace_id, kind, payload_json, at_ms)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        )
                        .map_err(|e| map_sql_err(&e, trace_id))?;
                    for env in &batch {
                        let payload =
                            serde_json::to_string(&env.event).unwrap_or_else(|_| "{}".to_owned());
                        let kind = event_kind_slug(&env.event);
                        stmt.execute(params![
                            env.event_id.to_string(),
                            env.download_id.to_string(),
                            env.trace_id.to_string(),
                            kind,
                            payload,
                            env.timestamp_ms
                        ])
                        .map_err(|e| map_sql_err(&e, trace_id))?;
                    }
                }
                // Automatic 90-day retention sweep anchored on latest batch timestamp (`P1-T08`)
                if let Some(latest_ts) = batch.last().map(|e| e.timestamp_ms) {
                    let cutoff = latest_ts.saturating_sub(EVENT_RETENTION_MS);
                    let _ = tx.execute(
                        "DELETE FROM download_events WHERE at_ms < ?1",
                        params![cutoff],
                    );
                }
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(())
            })
            .await
    }

    async fn list_for_download(
        &self,
        id: DownloadId,
        limit: usize,
        trace_id: TraceId,
    ) -> AppResult<Vec<DomainEventEnvelope>> {
        let cap = i64::try_from(limit.min(10_000)).unwrap_or(500);
        self.db
            .with_conn(trace_id, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT event_id, download_id, trace_id, payload_json, at_ms
                         FROM download_events
                         WHERE download_id = ?1
                         ORDER BY seq ASC
                         LIMIT ?2",
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let rows = stmt
                    .query_map(params![id.to_string(), cap], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let mut out = Vec::new();
                for item in rows.flatten() {
                    if let (Ok(eid), Ok(did), Ok(tid), Ok(event)) = (
                        EventId::parse(&item.0),
                        DownloadId::parse(&item.1),
                        item.2.parse::<TraceId>(),
                        serde_json::from_str::<DomainEvent>(&item.3),
                    ) {
                        out.push(DomainEventEnvelope {
                            event_id: eid,
                            download_id: did,
                            trace_id: tid,
                            timestamp_ms: item.4,
                            event,
                        });
                    }
                }
                Ok(out)
            })
            .await
    }

    async fn prune_before(&self, cutoff_unix_ms: i64, trace_id: TraceId) -> AppResult<u64> {
        self.db
            .with_conn(trace_id, move |conn| {
                let deleted = conn
                    .execute(
                        "DELETE FROM download_events WHERE at_ms < ?1",
                        params![cutoff_unix_ms],
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(u64::try_from(deleted).unwrap_or(0))
            })
            .await
    }
}

const fn event_kind_slug(evt: &DomainEvent) -> &'static str {
    match evt {
        DomainEvent::DownloadAdded { .. } => "download_added",
        DomainEvent::ProbeStarted => "probe_started",
        DomainEvent::ProbeCompleted { .. } => "probe_completed",
        DomainEvent::DownloadQueued { .. } => "download_queued",
        DomainEvent::SegmentStarted { .. } => "segment_started",
        DomainEvent::SegmentSplit { .. } => "segment_split",
        DomainEvent::ProgressTick { .. } => "progress_tick",
        DomainEvent::DownloadPaused { .. } => "download_paused",
        DomainEvent::DownloadResumed => "download_resumed",
        DomainEvent::RetryScheduled { .. } => "retry_scheduled",
        DomainEvent::LinkExpired { .. } => "link_expired",
        DomainEvent::LinkRefreshed { .. } => "link_refreshed",
        DomainEvent::PostProcessingStarted { .. } => "post_processing_started",
        DomainEvent::VerificationStarted => "verification_started",
        DomainEvent::VerificationPassed { .. } => "verification_passed",
        DomainEvent::VerificationFailed { .. } => "verification_failed",
        DomainEvent::DownloadCompleted { .. } => "download_completed",
        DomainEvent::DownloadFailed { .. } => "download_failed",
    }
}

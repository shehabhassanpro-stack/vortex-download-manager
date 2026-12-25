//! SQLite category and scheduling queue repositories (`P1-T08`, `P2-T13`, `C2-056`, `C2-059`).

use std::path::PathBuf;

use async_trait::async_trait;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use vortex_application::{
    AppResult, CategoryRecord, CategoryRepository, QueueRecord, QueueRepository,
};
use vortex_domain::{CategoryId, Queue, QueueId};
use vortex_error::{SafeJsUint, TraceId};

use crate::db::{SqliteDatabase, map_sql_err};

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
            .with_reader(trace_id, move |conn| {
                let mut stmt = conn
                    .prepare_cached(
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
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                tx.execute(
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
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))
            })
            .await
    }

    async fn find(&self, id: &CategoryId, trace_id: TraceId) -> AppResult<Option<CategoryRecord>> {
        let target_id = id.clone();
        self.db
            .with_reader(trace_id, move |conn| {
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

type RawQueueRow = (
    String,
    String,
    i32,
    Option<i64>,
    i32,
    Option<String>,
    Option<String>,
);

fn map_queue_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawQueueRow> {
    Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, i32>(2)?,
        r.get::<_, Option<i64>>(3)?,
        r.get::<_, i32>(4)?,
        r.get::<_, Option<String>>(5)?,
        r.get::<_, Option<String>>(6)?,
    ))
}

fn decode_queue_record(item: RawQueueRow) -> Option<QueueRecord> {
    let qid = QueueId::new(item.0).ok()?;
    Some(QueueRecord {
        id: qid,
        name: item.1,
        max_parallel: u8::try_from(item.2.clamp(1, 32)).unwrap_or(3),
        speed_limit_bps: item.3.and_then(|v| {
            u64::try_from(v)
                .ok()
                .filter(|&n| n > 0)
                .and_then(SafeJsUint::try_new)
        }),
        enabled: item.4 != 0,
        schedule_json: item.5,
        post_action: item.6,
    })
}

#[async_trait]
impl QueueRepository for SqliteQueueRepository {
    async fn list_all(&self, trace_id: TraceId) -> AppResult<Vec<QueueRecord>> {
        self.db
            .with_reader(trace_id, move |conn| {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT id, name, max_parallel, speed_limit_bps, enabled, schedule_json, post_action
                         FROM queues ORDER BY id ASC",
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let rows = stmt
                    .query_map([], map_queue_row)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(rows.flatten().filter_map(decode_queue_record).collect())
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
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                tx.execute(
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
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))
            })
            .await
    }

    async fn find(&self, id: &QueueId, trace_id: TraceId) -> AppResult<Option<QueueRecord>> {
        let target_id = id.clone();
        self.db
            .with_reader(trace_id, move |conn| {
                let row = conn
                    .query_row(
                        "SELECT id, name, max_parallel, speed_limit_bps, enabled, schedule_json, post_action
                         FROM queues WHERE id = ?1",
                        params![target_id.as_str()],
                        map_queue_row,
                    )
                    .optional()
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(row.and_then(decode_queue_record))
            })
            .await
    }

    async fn delete(&self, id: &QueueId, trace_id: TraceId) -> AppResult<bool> {
        Queue::ensure_deletable(id)?;
        let target_id = id.clone();
        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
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

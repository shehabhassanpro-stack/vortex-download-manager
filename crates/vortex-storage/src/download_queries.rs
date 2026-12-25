//! Indexed `DownloadRepository` query & narrow atomic checksum-verification helpers (`C1-083`, `C1-085`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, OptionalExtension, ToSql, params};
use vortex_application::{AppResult, DownloadListFilter, normalize_url_for_dedupe};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Download, DownloadId, DownloadState, PersistedDownload,
    Priority, QueueId, RangeSet, Resource, ResumeValidators, SegmentMap, Timestamps,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db::{SqliteDatabase, map_sql_err};

pub(crate) const SELECT_DOWNLOAD_COLS: &str = "
    SELECT id, url, final_url, referrer, top_level_site, user_agent, mime_type,
           headers_json, has_secrets, file_name, save_dir, total_size, supports_range,
           state_json, validators_json, priority, queue_id, category_id, expected_hash,
           created_at_ms, started_at_ms, updated_at_ms, completed_at_ms
    FROM downloads
";

#[derive(Debug)]
pub(crate) struct RawDownloadRow {
    pub(crate) id: String,
    url: String,
    final_url: Option<String>,
    referrer: Option<String>,
    top_level_site: Option<String>,
    user_agent: Option<String>,
    mime_type: Option<String>,
    headers_json: String,
    has_secrets: i32,
    file_name: String,
    save_dir: String,
    total_size: Option<i64>,
    supports_range: i32,
    state_json: String,
    validators_json: String,
    priority: i32,
    queue_id: String,
    category_id: String,
    expected_hash: Option<String>,
    created_at_ms: i64,
    started_at_ms: Option<i64>,
    updated_at_ms: i64,
    completed_at_ms: Option<i64>,
}

pub(crate) fn read_raw_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawDownloadRow> {
    Ok(RawDownloadRow {
        id: row.get(0)?,
        url: row.get(1)?,
        final_url: row.get(2)?,
        referrer: row.get(3)?,
        top_level_site: row.get(4)?,
        user_agent: row.get(5)?,
        mime_type: row.get(6)?,
        headers_json: row.get(7)?,
        has_secrets: row.get(8)?,
        file_name: row.get(9)?,
        save_dir: row.get(10)?,
        total_size: row.get(11)?,
        supports_range: row.get(12)?,
        state_json: row.get(13)?,
        validators_json: row.get(14)?,
        priority: row.get(15)?,
        queue_id: row.get(16)?,
        category_id: row.get(17)?,
        expected_hash: row.get(18)?,
        created_at_ms: row.get(19)?,
        started_at_ms: row.get(20)?,
        updated_at_ms: row.get(21)?,
        completed_at_ms: row.get(22)?,
    })
}

pub(crate) fn decode_row_with_segments(
    conn: &Connection,
    raw: RawDownloadRow,
) -> Result<Download, String> {
    let id = DownloadId::parse(&raw.id).map_err(|e| e.to_string())?;
    let state: DownloadState =
        serde_json::from_str(&raw.state_json).map_err(|e| format!("bad state_json: {e}"))?;
    let validators: ResumeValidators = serde_json::from_str(&raw.validators_json)
        .map_err(|e| format!("bad validators_json: {e}"))?;
    let headers: BTreeMap<String, String> =
        serde_json::from_str(&raw.headers_json).map_err(|e| format!("bad headers_json: {e}"))?;
    let queue_id = QueueId::new(raw.queue_id).map_err(|e| e.to_string())?;
    let category_id = CategoryId::new(raw.category_id).map_err(|e| e.to_string())?;
    let expected_hash = match raw.expected_hash.as_deref() {
        Some(spec) => Some(Checksum::parse_prefixed(spec).map_err(|e| e.to_string())?),
        None => None,
    };
    let total_size = match raw.total_size {
        Some(v) => Some(u64::try_from(v).map_err(|_| format!("negative total_size: {v}"))?),
        None => None,
    };
    let mut stmt = conn
        .prepare_cached(
            "SELECT start_byte, end_byte FROM segments WHERE download_id = ?1 ORDER BY start_byte ASC",
        )
        .map_err(|e| e.to_string())?;
    let seg_rows = stmt
        .query_map(params![raw.id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(|e| e.to_string())?;
    let mut completed = RangeSet::new();
    for seg_res in seg_rows {
        let (s, e) = seg_res.map_err(|err| err.to_string())?;
        let start = u64::try_from(s).map_err(|err| err.to_string())?;
        let end = u64::try_from(e).map_err(|err| err.to_string())?;
        completed.insert(ByteRange::try_new(start, end).ok_or("invalid segment range")?);
    }
    let trace = TraceId::from_unix_ms(raw.updated_at_ms);
    let segments =
        SegmentMap::from_completed(total_size, raw.supports_range != 0, completed, trace)
            .map_err(|e| e.to_string())?;
    let times = Timestamps::from_parts(
        raw.created_at_ms,
        raw.started_at_ms,
        raw.updated_at_ms,
        raw.completed_at_ms,
    )
    .map_err(|e| e.to_string())?;
    let persisted = PersistedDownload {
        id,
        resource: Resource {
            url: raw.url,
            final_url: raw.final_url,
            referrer: raw.referrer,
            top_level_site: raw.top_level_site,
            user_agent: raw.user_agent,
            mime_type: raw.mime_type,
            headers,
            has_secret_credentials: raw.has_secrets != 0,
            validators,
            max_chunk_lease_bytes: None,
        },
        save_dir: PathBuf::from(raw.save_dir),
        file_name: raw.file_name,
        state,
        segments,
        priority: Priority::from_i32(raw.priority),
        category_id,
        queue_id,
        expected_hash,
        times,
    };
    Download::from_persisted(persisted, trace).map_err(|e| e.to_string())
}

pub(crate) async fn update_verified_checksum_in_db(
    db: &SqliteDatabase,
    id: DownloadId,
    verified: Option<Checksum>,
    updated_at_ms: i64,
    trace_id: TraceId,
) -> AppResult<bool> {
    db.with_conn(trace_id, move |conn| {
        let tx = conn.transaction().map_err(|e| map_sql_err(&e, trace_id))?;
        let id_str = id.to_string();
        let state_json_opt: Option<String> = tx
            .query_row(
                "SELECT state_json FROM downloads WHERE id = ?1 AND quarantined = 0 AND state_slug = 'completed'",
                params![id_str],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sql_err(&e, trace_id))?;
        let Some(raw_state) = state_json_opt else {
            return Ok(false);
        };
        let state: DownloadState = serde_json::from_str(&raw_state).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Corrupt state_json in completed download {id}: {e}"),
            )
        })?;
        let DownloadState::Completed {
            completed_at_ms,
            final_size_bytes,
            ..
        } = state
        else {
            return Ok(false);
        };
        let new_state = DownloadState::Completed {
            completed_at_ms,
            final_size_bytes,
            verified_checksum: verified.clone(),
        };
        let new_state_json = serde_json::to_string(&new_state).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed serializing updated Completed state: {e}"),
            )
        })?;
        let affected = if let Some(cs) = verified {
            tx.execute(
                "UPDATE downloads SET expected_hash = ?1, state_json = ?2, updated_at_ms = ?3
                 WHERE id = ?4 AND quarantined = 0 AND state_slug = 'completed'",
                params![cs.to_string(), new_state_json, updated_at_ms, id_str],
            )
            .map_err(|e| map_sql_err(&e, trace_id))?
        } else {
            tx.execute(
                "UPDATE downloads SET state_json = ?1, updated_at_ms = ?2
                 WHERE id = ?3 AND quarantined = 0 AND state_slug = 'completed'",
                params![new_state_json, updated_at_ms, id_str],
            )
            .map_err(|e| map_sql_err(&e, trace_id))?
        };
        tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
        Ok(affected > 0)
    })
    .await
}

pub(crate) async fn update_queue_and_priority_in_db(
    db: &SqliteDatabase,
    id: DownloadId,
    queue_id: Option<QueueId>,
    priority: Option<Priority>,
    updated_at_ms: i64,
    trace_id: TraceId,
) -> AppResult<bool> {
    db.with_conn(trace_id, move |conn| {
        let q_str = queue_id.as_ref().map(|q| q.as_str().to_owned());
        let prio_i32 = priority.map(Priority::as_i32);
        let affected = conn
            .execute(
                "UPDATE downloads
                 SET queue_id = COALESCE(?1, queue_id),
                     priority = COALESCE(?2, priority),
                     updated_at_ms = ?3
                 WHERE id = ?4 AND quarantined = 0",
                params![q_str, prio_i32, updated_at_ms, id.to_string()],
            )
            .map_err(|e| map_sql_err(&e, trace_id))?;
        Ok(affected > 0)
    })
    .await
}

pub(crate) async fn exists_non_terminal_with_url_in_db(
    db: &SqliteDatabase,
    normalized_url: String,
    trace_id: TraceId,
) -> AppResult<bool> {
    db.with_conn(trace_id, move |conn| {
        let escaped = escape_like_literal(&normalized_url);
        let frag_prefix = format!("{escaped}#%");
        let mut stmt = conn
            .prepare_cached(
                "SELECT url, final_url FROM downloads
                 WHERE quarantined = 0
                   AND state_slug NOT IN ('completed', 'cancelled', 'failed')
                   AND (url = ?1 OR final_url = ?1
                        OR url LIKE ?2 ESCAPE '\\' OR final_url LIKE ?2 ESCAPE '\\'
                        OR lower(url) = lower(?1) OR lower(final_url) = lower(?1))
                 LIMIT 16",
            )
            .map_err(|e| map_sql_err(&e, trace_id))?;
        let rows = stmt
            .query_map(params![normalized_url, frag_prefix], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .map_err(|e| map_sql_err(&e, trace_id))?;
        for row in rows.flatten() {
            if normalize_url_for_dedupe(&row.0) == normalized_url
                || row
                    .1
                    .as_deref()
                    .is_some_and(|f| normalize_url_for_dedupe(f) == normalized_url)
            {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await
}

pub(crate) async fn find_by_normalized_url_in_db(
    db: &SqliteDatabase,
    q_counter: Arc<AtomicU64>,
    normalized_url: String,
    file_name: Option<String>,
    trace_id: TraceId,
) -> AppResult<Option<Download>> {
    db.with_conn(trace_id, move |conn| {
        let escaped = escape_like_literal(&normalized_url);
        let frag_prefix = format!("{escaped}#%");
        let sql_url = format!(
            "{SELECT_DOWNLOAD_COLS}
             WHERE quarantined = 0
               AND (url = ?1 OR final_url = ?1
                    OR url LIKE ?2 ESCAPE '\\' OR final_url LIKE ?2 ESCAPE '\\')
             ORDER BY created_at_ms DESC LIMIT 4"
        );
        let url_rows = query_raw_rows(conn, &sql_url, &[&normalized_url, &frag_prefix], trace_id)?;
        if let Some(dl) = decode_first_healthy(conn, &q_counter, url_rows, trace_id) {
            return Ok(Some(dl));
        }
        if let Some(name) = file_name {
            let lower_name = name.to_lowercase();
            let sql_name = format!(
                "{SELECT_DOWNLOAD_COLS}
                 WHERE quarantined = 0 AND lower(file_name) = ?1
                 ORDER BY created_at_ms DESC LIMIT 4"
            );
            let name_rows = query_raw_rows(conn, &sql_name, &[&lower_name], trace_id)?;
            return Ok(decode_first_healthy(conn, &q_counter, name_rows, trace_id));
        }
        Ok(None)
    })
    .await
}

pub(crate) async fn list_filtered_page_in_db(
    db: &SqliteDatabase,
    q_counter: Arc<AtomicU64>,
    filter: DownloadListFilter,
    trace_id: TraceId,
) -> AppResult<Vec<Download>> {
    db.with_conn(trace_id, move |conn| {
        let mut sql = format!("{SELECT_DOWNLOAD_COLS} WHERE quarantined = 0");
        let mut owned_vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(st) = filter.state_slug {
            owned_vals.push(rusqlite::types::Value::Text(st));
            let _ = write!(sql, " AND state_slug = ?{}", owned_vals.len());
        }
        if let Some(cat) = filter.category_id {
            owned_vals.push(rusqlite::types::Value::Text(cat));
            let _ = write!(sql, " AND category_id = ?{}", owned_vals.len());
        }
        if let Some(q) = filter.queue_id {
            owned_vals.push(rusqlite::types::Value::Text(q));
            let _ = write!(sql, " AND queue_id = ?{}", owned_vals.len());
        }
        sql.push_str(" ORDER BY created_at_ms DESC");
        if let Some(limit) = filter.limit {
            let lim = i64::try_from(limit).unwrap_or(i64::MAX);
            owned_vals.push(rusqlite::types::Value::Integer(lim));
            let _ = write!(sql, " LIMIT ?{}", owned_vals.len());
            if let Some(offset) = filter.offset {
                let off = i64::try_from(offset).unwrap_or(i64::MAX);
                owned_vals.push(rusqlite::types::Value::Integer(off));
                let _ = write!(sql, " OFFSET ?{}", owned_vals.len());
            }
        }
        let param_refs: Vec<&dyn ToSql> = owned_vals.iter().map(|v| v as &dyn ToSql).collect();
        let raw_rows = query_raw_rows(conn, &sql, &param_refs, trace_id)?;
        Ok(decode_all_healthy(conn, &q_counter, raw_rows, trace_id))
    })
    .await
}

fn escape_like_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn query_raw_rows(
    conn: &Connection,
    sql: &str,
    params_slice: &[&dyn ToSql],
    trace_id: TraceId,
) -> AppResult<Vec<RawDownloadRow>> {
    let mut stmt = conn.prepare(sql).map_err(|e| map_sql_err(&e, trace_id))?;
    let mapped = stmt
        .query_map(params_slice, read_raw_row)
        .map_err(|e| map_sql_err(&e, trace_id))?;
    Ok(mapped.filter_map(Result::ok).collect())
}

fn decode_first_healthy(
    conn: &Connection,
    q_counter: &AtomicU64,
    rows: Vec<RawDownloadRow>,
    trace_id: TraceId,
) -> Option<Download> {
    for raw in rows {
        let row_id = raw.id.clone();
        match decode_row_with_segments(conn, raw) {
            Ok(dl) => return Some(dl),
            Err(reason) => quarantine_row(conn, q_counter, &row_id, &reason, trace_id),
        }
    }
    None
}

fn decode_all_healthy(
    conn: &Connection,
    q_counter: &AtomicU64,
    rows: Vec<RawDownloadRow>,
    trace_id: TraceId,
) -> Vec<Download> {
    let mut downloads = Vec::with_capacity(rows.len());
    for raw in rows {
        let row_id = raw.id.clone();
        match decode_row_with_segments(conn, raw) {
            Ok(dl) => downloads.push(dl),
            Err(reason) => quarantine_row(conn, q_counter, &row_id, &reason, trace_id),
        }
    }
    downloads
}

fn quarantine_row(
    conn: &Connection,
    q_counter: &AtomicU64,
    row_id: &str,
    reason: &str,
    trace_id: TraceId,
) {
    tracing::error!(
        error_code = %ErrorCode::DbCorruptOrIncompatible,
        %trace_id,
        download_id = %row_id,
        %reason,
        "Poison-Pill download record isolated and quarantined"
    );
    let _ = conn.execute(
        "UPDATE downloads SET quarantined = 1 WHERE id = ?1",
        params![row_id],
    );
    q_counter.fetch_add(1, Ordering::Relaxed);
}

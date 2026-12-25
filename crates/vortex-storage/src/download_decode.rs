//! Raw SQLite `downloads` row extraction, `O(1)` batched `segments` hydration (`C2-056`),
//! and Poison-Pill quarantine helpers (`C2-057`).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, ToSql, TransactionBehavior, params};
use vortex_application::AppResult;
use vortex_domain::{
    ByteRange, CategoryId, Checksum, Download, DownloadId, DownloadState, PersistedDownload,
    Priority, QueueId, RangeSet, Resource, ResumeValidators, SegmentMap, Timestamps,
};
use vortex_error::{ErrorCode, TraceId};

use crate::db::{SqliteDatabase, map_sql_err};

pub(crate) const SELECT_DOWNLOAD_COLS: &str = "
    SELECT rowid, id, url, final_url, referrer, top_level_site, user_agent, mime_type,
           headers_json, has_secrets, file_name, save_dir, total_size, supports_range,
           state_json, validators_json, priority, queue_id, category_id, expected_hash,
           created_at_ms, started_at_ms, updated_at_ms, completed_at_ms, max_chunk_lease_bytes
    FROM downloads
";

#[derive(Debug)]
pub(crate) struct RawDownloadRow {
    pub(crate) rowid: i64,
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
    max_chunk_lease_bytes: Option<i64>,
}

#[derive(Debug)]
pub(crate) struct PoisonedRow {
    pub(crate) rowid: i64,
    pub(crate) id: Option<String>,
    pub(crate) reason: String,
}

#[derive(Debug)]
pub(crate) enum RowExtract {
    Valid(Box<RawDownloadRow>),
    Poisoned(PoisonedRow),
}

pub(crate) fn extract_row_or_poison(row: &rusqlite::Row<'_>) -> rusqlite::Result<RowExtract> {
    let rowid: i64 = row.get(0)?;
    let id_opt = row.get::<_, String>(1).ok();
    match read_raw_columns(rowid, row) {
        Ok(raw) => Ok(RowExtract::Valid(Box::new(raw))),
        Err(err) => Ok(RowExtract::Poisoned(PoisonedRow {
            rowid,
            id: id_opt,
            reason: format!("raw SQLite column extraction error: {err}"),
        })),
    }
}

fn read_raw_columns(rowid: i64, row: &rusqlite::Row<'_>) -> rusqlite::Result<RawDownloadRow> {
    Ok(RawDownloadRow {
        rowid,
        id: row.get(1)?,
        url: row.get(2)?,
        final_url: row.get(3)?,
        referrer: row.get(4)?,
        top_level_site: row.get(5)?,
        user_agent: row.get(6)?,
        mime_type: row.get(7)?,
        headers_json: row.get(8)?,
        has_secrets: row.get(9)?,
        file_name: row.get(10)?,
        save_dir: row.get(11)?,
        total_size: row.get(12)?,
        supports_range: row.get(13)?,
        state_json: row.get(14)?,
        validators_json: row.get(15)?,
        priority: row.get(16)?,
        queue_id: row.get(17)?,
        category_id: row.get(18)?,
        expected_hash: row.get(19)?,
        created_at_ms: row.get(20)?,
        started_at_ms: row.get(21)?,
        updated_at_ms: row.get(22)?,
        completed_at_ms: row.get(23)?,
        max_chunk_lease_bytes: row.get(24)?,
    })
}

pub(crate) fn decode_row_with_preloaded_segments(
    raw: RawDownloadRow,
    segments_entry: Option<Result<RangeSet, String>>,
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
    let max_chunk_lease_bytes = match raw.max_chunk_lease_bytes {
        Some(v) => Some(
            u64::try_from(v)
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| format!("invalid max_chunk_lease_bytes: {v}"))?,
        ),
        None => None,
    };
    let completed = match segments_entry {
        Some(Ok(rs)) => rs,
        Some(Err(err)) => return Err(err),
        None => RangeSet::new(),
    };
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
            max_chunk_lease_bytes,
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

pub(crate) fn query_extracted_rows(
    db: &SqliteDatabase,
    conn: &Connection,
    sql: &str,
    params_slice: &[&dyn ToSql],
    trace_id: TraceId,
) -> AppResult<Vec<RowExtract>> {
    db.record_read_query();
    let mut stmt = conn.prepare(sql).map_err(|e| map_sql_err(&e, trace_id))?;
    let mapped = stmt
        .query_map(params_slice, extract_row_or_poison)
        .map_err(|e| map_sql_err(&e, trace_id))?;
    let mut out = Vec::new();
    for item in mapped {
        out.push(item.map_err(|e| map_sql_err(&e, trace_id))?);
    }
    Ok(out)
}

pub(crate) fn load_all_segments_map(
    db: &SqliteDatabase,
    conn: &Connection,
    trace_id: TraceId,
) -> AppResult<HashMap<String, Result<RangeSet, String>>> {
    db.record_read_query();
    let mut stmt = conn
        .prepare_cached(
            "SELECT download_id, start_byte, end_byte
             FROM segments
             ORDER BY download_id ASC, start_byte ASC",
        )
        .map_err(|e| map_sql_err(&e, trace_id))?;
    collect_segment_rows(&mut stmt, &[], trace_id)
}

pub(crate) fn load_segments_for_queue_map(
    db: &SqliteDatabase,
    conn: &Connection,
    queue_id: &str,
    trace_id: TraceId,
) -> AppResult<HashMap<String, Result<RangeSet, String>>> {
    db.record_read_query();
    let mut stmt = conn
        .prepare_cached(
            "SELECT s.download_id, s.start_byte, s.end_byte
             FROM segments s
             INNER JOIN downloads d ON d.id = s.download_id
             WHERE d.queue_id = ?1 AND d.quarantined = 0
             ORDER BY s.download_id ASC, s.start_byte ASC",
        )
        .map_err(|e| map_sql_err(&e, trace_id))?;
    collect_segment_rows(&mut stmt, &[&queue_id], trace_id)
}

pub(crate) fn load_segments_for_ids_map(
    db: &SqliteDatabase,
    conn: &Connection,
    ids: &[String],
    trace_id: TraceId,
) -> AppResult<HashMap<String, Result<RangeSet, String>>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    if ids.len() > 500 {
        return load_all_segments_map(db, conn, trace_id);
    }
    let mut sql = String::from(
        "SELECT download_id, start_byte, end_byte FROM segments WHERE download_id IN (",
    );
    for idx in 0..ids.len() {
        if idx > 0 {
            sql.push(',');
        }
        let _ = write!(sql, "?{}", idx + 1);
    }
    sql.push_str(") ORDER BY download_id ASC, start_byte ASC");
    db.record_read_query();
    let mut stmt = conn.prepare(&sql).map_err(|e| map_sql_err(&e, trace_id))?;
    let refs: Vec<&dyn ToSql> = ids.iter().map(|s| s as &dyn ToSql).collect();
    collect_segment_rows(&mut stmt, &refs, trace_id)
}

pub(crate) fn load_segments_for_single_id(
    db: &SqliteDatabase,
    conn: &Connection,
    id: &str,
    trace_id: TraceId,
) -> AppResult<Result<RangeSet, String>> {
    db.record_read_query();
    let mut stmt = conn
        .prepare_cached(
            "SELECT start_byte, end_byte FROM segments WHERE download_id = ?1 ORDER BY start_byte ASC",
        )
        .map_err(|e| map_sql_err(&e, trace_id))?;
    let rows = stmt
        .query_map(params![id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(|e| map_sql_err(&e, trace_id))?;
    let mut completed = RangeSet::new();
    for seg_res in rows {
        let Ok((s, e)) = seg_res else {
            return Ok(Err("corrupt segment column type".to_owned()));
        };
        let (Ok(start), Ok(end)) = (u64::try_from(s), u64::try_from(e)) else {
            return Ok(Err(format!("negative segment bounds: {s}..{e}")));
        };
        let Some(range) = ByteRange::try_new(start, end) else {
            return Ok(Err(format!("invalid segment range: {start}..{end}")));
        };
        completed.insert(range);
    }
    Ok(Ok(completed))
}

fn collect_segment_rows(
    stmt: &mut rusqlite::Statement<'_>,
    params_slice: &[&dyn ToSql],
    trace_id: TraceId,
) -> AppResult<HashMap<String, Result<RangeSet, String>>> {
    let rows = stmt
        .query_map(params_slice, |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(|e| map_sql_err(&e, trace_id))?;
    let mut by_id: HashMap<String, Result<RangeSet, String>> = HashMap::new();
    for item in rows {
        let (dl_id, s, e) = item.map_err(|err| map_sql_err(&err, trace_id))?;
        let entry = by_id.entry(dl_id).or_insert_with(|| Ok(RangeSet::new()));
        if let Ok(rs) = entry {
            match (u64::try_from(s), u64::try_from(e)) {
                (Ok(start), Ok(end)) => {
                    if let Some(range) = ByteRange::try_new(start, end) {
                        rs.insert(range);
                    } else {
                        *entry = Err(format!("invalid segment range: {start}..{end}"));
                    }
                }
                _ => *entry = Err(format!("negative segment bounds: {s}..{e}")),
            }
        }
    }
    Ok(by_id)
}

pub(crate) fn hydrate_with_id_lookup(
    db: &SqliteDatabase,
    conn: &Connection,
    rows: Vec<RowExtract>,
    trace_id: TraceId,
) -> AppResult<(Vec<Download>, Vec<PoisonedRow>)> {
    let ids: Vec<String> = rows
        .iter()
        .filter_map(|r| match r {
            RowExtract::Valid(raw) => Some(raw.id.clone()),
            RowExtract::Poisoned(_) => None,
        })
        .collect();
    let mut seg_map = load_segments_for_ids_map(db, conn, &ids, trace_id)?;
    Ok(hydrate_extracted_rows(rows, &mut seg_map))
}

pub(crate) fn hydrate_extracted_rows(
    rows: Vec<RowExtract>,
    seg_map: &mut HashMap<String, Result<RangeSet, String>>,
) -> (Vec<Download>, Vec<PoisonedRow>) {
    let mut downloads = Vec::with_capacity(rows.len());
    let mut poisoned = Vec::new();
    for item in rows {
        match item {
            RowExtract::Poisoned(p) => poisoned.push(p),
            RowExtract::Valid(raw) => {
                let rowid = raw.rowid;
                let download_id = raw.id.clone();
                let segs = seg_map.remove(&download_id);
                match decode_row_with_preloaded_segments(*raw, segs) {
                    Ok(dl) => downloads.push(dl),
                    Err(reason) => poisoned.push(PoisonedRow {
                        rowid,
                        id: Some(download_id),
                        reason,
                    }),
                }
            }
        }
    }
    (downloads, poisoned)
}

pub(crate) async fn quarantine_poisoned_rows(
    db: &SqliteDatabase,
    q_counter: &AtomicU64,
    poisoned: Vec<PoisonedRow>,
    trace_id: TraceId,
) -> AppResult<()> {
    if poisoned.is_empty() {
        return Ok(());
    }
    for row in &poisoned {
        tracing::error!(
            error_code = %ErrorCode::DbCorruptOrIncompatible,
            %trace_id,
            rowid = row.rowid,
            download_id = row.id.as_deref().unwrap_or("<corrupt-id>"),
            reason = %row.reason,
            "Poison-Pill download record isolated and quarantined"
        );
    }
    let affected_total = db
        .with_conn(trace_id, move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err(&e, trace_id))?;
            let mut total = 0_u64;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "UPDATE downloads SET quarantined = 1 WHERE rowid = ?1 AND quarantined = 0",
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                for row in &poisoned {
                    let changed = stmt
                        .execute(params![row.rowid])
                        .map_err(|e| map_sql_err(&e, trace_id))?;
                    total = total.saturating_add(u64::try_from(changed).unwrap_or(0));
                }
            }
            tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
            Ok(total)
        })
        .await?;
    if affected_total > 0 {
        q_counter.fetch_add(affected_total, Ordering::Relaxed);
    }
    Ok(())
}

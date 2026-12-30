//! Indexed `DownloadRepository` read queries and narrow atomic metadata updates (`C1-083`, `C1-085`, `C2-056`, `C2-057`).

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use rusqlite::{OptionalExtension, ToSql, TransactionBehavior, params};
use vortex_application::{AppResult, DownloadListFilter, normalize_url_for_dedupe};
use vortex_domain::{Checksum, Download, DownloadId, DownloadState, Priority, QueueId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db::{SqliteDatabase, map_sql_err};
use crate::download_decode::{
    PoisonedRow, RowExtract, SELECT_DOWNLOAD_COLS, decode_row_with_preloaded_segments,
    extract_row_or_poison, hydrate_extracted_rows, hydrate_with_id_lookup, load_all_segments_map,
    load_segments_for_ids_map, load_segments_for_queue_map, load_segments_for_single_id,
    quarantine_poisoned_rows, query_extracted_rows,
};

pub(crate) async fn find_download_in_db(
    db: &SqliteDatabase,
    q_counter: &Arc<AtomicU64>,
    id: DownloadId,
    trace_id: TraceId,
) -> AppResult<Option<Download>> {
    let db_ref = db.clone();
    let (dl_opt, poisoned) = db
        .with_reader(trace_id, move |conn| {
            let sql = format!("{SELECT_DOWNLOAD_COLS} WHERE id = ?1 AND quarantined = 0");
            db_ref.record_read_query();
            let extracted_opt = conn
                .query_row(&sql, params![id.to_string()], extract_row_or_poison)
                .optional()
                .map_err(|e| map_sql_err(&e, trace_id))?;
            let Some(extracted) = extracted_opt else {
                return Ok((None, Vec::new()));
            };
            match extracted {
                RowExtract::Poisoned(p) => Ok((None, vec![p])),
                RowExtract::Valid(raw) => {
                    let rowid = raw.rowid;
                    let download_id = raw.id.clone();
                    let segs = load_segments_for_single_id(&db_ref, conn, &download_id, trace_id)?;
                    match decode_row_with_preloaded_segments(*raw, Some(segs)) {
                        Ok(dl) => Ok((Some(dl), Vec::new())),
                        Err(reason) => Ok((
                            None,
                            vec![PoisonedRow {
                                rowid,
                                id: Some(download_id),
                                reason,
                            }],
                        )),
                    }
                }
            }
        })
        .await?;

    quarantine_poisoned_rows(db, q_counter, poisoned, trace_id).await?;
    Ok(dl_opt)
}

pub(crate) async fn list_all_in_db(
    db: &SqliteDatabase,
    q_counter: &Arc<AtomicU64>,
    trace_id: TraceId,
) -> AppResult<Vec<Download>> {
    let db_ref = db.clone();
    let (downloads, poisoned) = db
        .with_reader(trace_id, move |conn| {
            let sql =
                format!("{SELECT_DOWNLOAD_COLS} WHERE quarantined = 0 ORDER BY created_at_ms DESC");
            let extracted = query_extracted_rows(&db_ref, conn, &sql, &[], trace_id)?;
            let mut seg_map = load_all_segments_map(&db_ref, conn, trace_id)?;
            Ok(hydrate_extracted_rows(extracted, &mut seg_map))
        })
        .await?;

    quarantine_poisoned_rows(db, q_counter, poisoned, trace_id).await?;
    Ok(downloads)
}

pub(crate) async fn list_by_queue_in_db(
    db: &SqliteDatabase,
    q_counter: &Arc<AtomicU64>,
    queue_id: QueueId,
    trace_id: TraceId,
) -> AppResult<Vec<Download>> {
    let db_ref = db.clone();
    let q_str = queue_id.as_str().to_owned();
    let (downloads, poisoned) = db
        .with_reader(trace_id, move |conn| {
            let sql = format!(
                "{SELECT_DOWNLOAD_COLS}
                 WHERE queue_id = ?1 AND quarantined = 0
                 ORDER BY priority DESC, created_at_ms ASC"
            );
            let extracted = query_extracted_rows(&db_ref, conn, &sql, &[&q_str], trace_id)?;
            let mut seg_map = load_segments_for_queue_map(&db_ref, conn, &q_str, trace_id)?;
            Ok(hydrate_extracted_rows(extracted, &mut seg_map))
        })
        .await?;

    quarantine_poisoned_rows(db, q_counter, poisoned, trace_id).await?;
    Ok(downloads)
}

pub(crate) async fn list_filtered_page_in_db(
    db: &SqliteDatabase,
    q_counter: Arc<AtomicU64>,
    filter: DownloadListFilter,
    trace_id: TraceId,
) -> AppResult<Vec<Download>> {
    let db_ref = db.clone();
    let (downloads, poisoned) = db
        .with_reader(trace_id, move |conn| {
            let (sql, owned_vals) = build_filtered_query(&filter);
            let param_refs: Vec<&dyn ToSql> = owned_vals.iter().map(|v| v as &dyn ToSql).collect();
            let extracted = query_extracted_rows(&db_ref, conn, &sql, &param_refs, trace_id)?;
            let ids: Vec<String> = extracted
                .iter()
                .filter_map(|row| match row {
                    RowExtract::Valid(raw) => Some(raw.id.clone()),
                    RowExtract::Poisoned(_) => None,
                })
                .collect();
            let mut seg_map = load_segments_for_ids_map(&db_ref, conn, &ids, trace_id)?;
            Ok(hydrate_extracted_rows(extracted, &mut seg_map))
        })
        .await?;

    quarantine_poisoned_rows(db, &q_counter, poisoned, trace_id).await?;
    Ok(downloads)
}

pub(crate) async fn find_by_normalized_url_in_db(
    db: &SqliteDatabase,
    q_counter: Arc<AtomicU64>,
    normalized_url: String,
    file_name: Option<String>,
    trace_id: TraceId,
) -> AppResult<Option<Download>> {
    let db_ref = db.clone();
    let (found, poisoned) = db
        .with_reader(trace_id, move |conn| {
            let escaped = escape_like_literal(&normalized_url);
            let frag_prefix = format!("{escaped}#%");
            let sql_url = format!(
                "{SELECT_DOWNLOAD_COLS}
                 WHERE quarantined = 0
                   AND (url = ?1 OR final_url = ?1
                        OR url LIKE ?2 ESCAPE '\\' OR final_url LIKE ?2 ESCAPE '\\')
                 ORDER BY created_at_ms DESC LIMIT 4"
            );
            let url_rows = query_extracted_rows(
                &db_ref,
                conn,
                &sql_url,
                &[&normalized_url, &frag_prefix],
                trace_id,
            )?;
            let (mut dls, mut poisoned) =
                hydrate_with_id_lookup(&db_ref, conn, url_rows, trace_id)?;
            if let Some(first) = dls.drain(..).next() {
                return Ok((Some(first), poisoned));
            }
            if let Some(name) = file_name {
                let lower_name = name.to_lowercase();
                let sql_name = format!(
                    "{SELECT_DOWNLOAD_COLS}
                     WHERE quarantined = 0 AND lower(file_name) = ?1
                     ORDER BY created_at_ms DESC LIMIT 4"
                );
                let name_rows =
                    query_extracted_rows(&db_ref, conn, &sql_name, &[&lower_name], trace_id)?;
                let (mut name_dls, more_poisoned) =
                    hydrate_with_id_lookup(&db_ref, conn, name_rows, trace_id)?;
                poisoned.extend(more_poisoned);
                return Ok((name_dls.drain(..).next(), poisoned));
            }
            Ok((None, poisoned))
        })
        .await?;

    quarantine_poisoned_rows(db, &q_counter, poisoned, trace_id).await?;
    Ok(found)
}

pub(crate) async fn exists_non_terminal_with_url_in_db(
    db: &SqliteDatabase,
    normalized_url: String,
    trace_id: TraceId,
) -> AppResult<bool> {
    let db_ref = db.clone();
    db.with_reader(trace_id, move |conn| {
        let escaped = escape_like_literal(&normalized_url);
        let frag_prefix = format!("{escaped}#%");
        db_ref.record_read_query();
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

pub(crate) async fn update_verified_checksum_in_db(
    db: &SqliteDatabase,
    id: DownloadId,
    verified: Option<Checksum>,
    updated_at_ms: i64,
    trace_id: TraceId,
) -> AppResult<bool> {
    db.with_conn(trace_id, move |conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sql_err(&e, trace_id))?;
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

fn build_filtered_query(filter: &DownloadListFilter) -> (String, Vec<rusqlite::types::Value>) {
    let mut sql = format!("{SELECT_DOWNLOAD_COLS} WHERE quarantined = 0");
    let mut owned_vals: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(st) = &filter.state_slug {
        owned_vals.push(rusqlite::types::Value::Text(st.clone()));
        let _ = write!(sql, " AND state_slug = ?{}", owned_vals.len());
    }
    if let Some(cat) = &filter.category_id {
        owned_vals.push(rusqlite::types::Value::Text(cat.clone()));
        let _ = write!(sql, " AND category_id = ?{}", owned_vals.len());
    }
    if let Some(q) = &filter.queue_id {
        owned_vals.push(rusqlite::types::Value::Text(q.clone()));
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
    (sql, owned_vals)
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

pub(crate) const UPSERT_DOWNLOAD_SQL: &str = "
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

pub(crate) const INSERT_RECOVERED_DOWNLOAD_SQL: &str = "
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

//! Crash-atomic verified SQLite Online Backup creation, `u64` numeric recency discovery,
//! and rolling backup pruning (`C2-053`, `INV-DB-2`).

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::{Connection, backup::Backup};
use vortex_application::AppResult;
use vortex_domain::Clock;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db::{MAX_DB_BACKUPS, is_db_file_healthy, map_sql_err};

/// Parses a numeric `u64` backup timestamp from canonical `*.db.bak.<u64>` or legacy
/// `vortex-<u64>.db.bak` filenames, ignoring `.tmp` staging files (`C2-053`).
pub(crate) fn parse_backup_timestamp_u64(file_name: &str) -> Option<u64> {
    if Path::new(file_name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
    {
        return None;
    }
    if let Some((_, ts_str)) = file_name.rsplit_once(".db.bak.") {
        return ts_str.parse::<u64>().ok();
    }
    file_name
        .strip_prefix("vortex-")
        .and_then(|rest| rest.strip_suffix(".db.bak"))
        .and_then(|ts_str| ts_str.parse::<u64>().ok())
}

pub(crate) fn find_latest_healthy_backup(backup_dir: &Path, trace_id: TraceId) -> Option<PathBuf> {
    collect_sorted_backups(backup_dir)
        .into_iter()
        .rev()
        .map(|(_, path)| path)
        .find(|candidate| is_db_file_healthy(candidate, trace_id))
}

/// Writes an online backup into `vortex.db.bak.<ts>.<seq>.tmp`, verifies `PRAGMA quick_check(1)`,
/// flushes via `sync_all()`, atomically renames to `vortex.db.bak.<ts>`, and prunes old backups
/// beyond [`MAX_DB_BACKUPS`] sorted numerically by `u64` timestamp (`INV-DB-2`).
pub(crate) fn create_verified_backup_from_conn(
    src_conn: &Connection,
    backup_dir: &Path,
    clock: &dyn Clock,
    backup_seq: &AtomicU64,
    trace_id: TraceId,
) -> AppResult<PathBuf> {
    let ts = u64::try_from(clock.now_unix_ms().max(0)).unwrap_or(0);
    let seq = backup_seq.fetch_add(1, Ordering::Relaxed);
    let tmp_path = backup_dir.join(format!("vortex.db.bak.{ts}.{seq}.tmp"));
    let final_path = backup_dir.join(format!("vortex.db.bak.{ts}"));

    if let Err(err) = write_and_verify_backup_tmp(src_conn, &tmp_path, trace_id) {
        cleanup_tmp_backup(&tmp_path);
        return Err(err);
    }

    if let Err(e) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&tmp_path)
        .and_then(|f| f.sync_all())
    {
        cleanup_tmp_backup(&tmp_path);
        return Err(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed fsync on SQLite backup temp file: {e}"),
        ));
    }

    let _ = fs::remove_file(PathBuf::from(format!("{}-wal", tmp_path.display())));
    let _ = fs::remove_file(PathBuf::from(format!("{}-shm", tmp_path.display())));
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        cleanup_tmp_backup(&tmp_path);
        return Err(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed atomic backup rename: {e}"),
        ));
    }

    prune_old_backups(backup_dir);
    Ok(final_path)
}

fn write_and_verify_backup_tmp(
    src_conn: &Connection,
    tmp_path: &Path,
    trace_id: TraceId,
) -> AppResult<()> {
    let mut dst_conn = Connection::open(tmp_path).map_err(|e| map_sql_err(&e, trace_id))?;
    {
        let backup = Backup::new(src_conn, &mut dst_conn).map_err(|e| map_sql_err(&e, trace_id))?;
        backup
            .run_to_completion(128, Duration::from_millis(5), None)
            .map_err(|e| map_sql_err(&e, trace_id))?;
    }
    let check: String = dst_conn
        .query_row("PRAGMA quick_check(1);", [], |row| row.get(0))
        .map_err(|e| map_sql_err(&e, trace_id))?;
    if check != "ok" {
        return Err(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("SQLite backup verification failed: {check}"),
        ));
    }
    Ok(())
}

fn collect_sorted_backups(backup_dir: &Path) -> Vec<(u64, PathBuf)> {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return Vec::new();
    };
    let mut items: Vec<(u64, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            let name = path.file_name()?.to_str()?;
            let ts = parse_backup_timestamp_u64(name)?;
            Some((ts, path))
        })
        .collect();
    items.sort_by_key(|(ts, _)| *ts);
    items
}

fn cleanup_tmp_backup(tmp_path: &Path) {
    let _ = fs::remove_file(tmp_path);
    let _ = fs::remove_file(PathBuf::from(format!("{}-wal", tmp_path.display())));
    let _ = fs::remove_file(PathBuf::from(format!("{}-shm", tmp_path.display())));
}

fn prune_old_backups(backup_dir: &Path) {
    let baks = collect_sorted_backups(backup_dir);
    if baks.len() > MAX_DB_BACKUPS {
        let excess = baks.len() - MAX_DB_BACKUPS;
        for (_, old) in baks.into_iter().take(excess) {
            let _ = fs::remove_file(old);
        }
    }
}

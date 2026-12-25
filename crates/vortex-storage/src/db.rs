//! SQLite WAL database manager, strict corruption classification (`C2-053`), crash-atomic
//! verified Online Backups, bounded WAL reader pool (`C2-056`), and `schema v3` migrations (`C2-059`).

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rusqlite::{Connection, OpenFlags};
use vortex_application::{AppResult, DatabaseHealthPort};
use vortex_domain::Clock;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db_backup::{create_verified_backup_from_conn, find_latest_healthy_backup};
pub use crate::db_migrations::CURRENT_DB_SCHEMA_VERSION;
use crate::db_migrations::{run_migrations_sync, seed_defaults_sync};
pub use crate::db_pool::READ_POOL_SIZE;
use crate::db_pool::{BoundedReadPool, SQLITE_BUSY_TIMEOUT_MS};
use crate::sidecar_recovery::import_sidecars_from_dirs_sync;

/// Maximum number of rolling SQLite backup files retained alongside `vortex.db`.
pub const MAX_DB_BACKUPS: usize = 3;

/// Outcome report returned when opening and verifying `vortex.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbOpenReport {
    /// `true` if `vortex.db` failed confirmed corruption checks and was auto-recovered.
    pub recovered_from_corruption: bool,
    /// Path to the quarantined `.corrupt.<ts>` file if corruption occurred.
    pub quarantined_db_path: Option<PathBuf>,
    /// Number of `.vortex.meta` sidecar downloads re-imported during recovery.
    pub sidecars_imported: usize,
    /// Schema version active after migrations.
    pub schema_version: u32,
}

#[derive(Debug)]
enum IntegrityVerdict {
    Healthy,
    Corrupt(String),
    TransientOrIoError(VortexError),
}

/// Thread-safe SQLite WAL connection manager pairing a single serialized writer with a
/// bounded concurrent `SQLITE_OPEN_READ_ONLY` WAL reader pool (`C2-053`, `C2-056`).
#[derive(Debug, Clone)]
pub struct SqliteDatabase {
    db_path: PathBuf,
    backup_dir: PathBuf,
    conn: Arc<Mutex<Connection>>,
    read_pool: BoundedReadPool,
    clock: Arc<dyn Clock>,
    backup_seq: Arc<AtomicU64>,
}

impl SqliteDatabase {
    /// Opens `db_path`, executes strict `SQLITE_BUSY`-safe integrity verification (`C2-053`),
    /// auto-heals confirmed corruption from the numeric-latest verified backup + depth-2
    /// `.vortex.meta` sidecars, backs up before migrations, and initializes the WAL read pool.
    ///
    /// # Errors
    /// Returns `VTX-DISK-003` on sustained lock contention (without touching `db_path`),
    /// `VTX-DB-001` if `user_version > CURRENT_DB_SCHEMA_VERSION`, or mapped disk/DB errors.
    pub fn open_with_self_healing(
        db_path: &Path,
        scan_dirs: &[PathBuf],
        default_download_root: &Path,
        clock: Arc<dyn Clock>,
        trace_id: TraceId,
    ) -> AppResult<(Self, DbOpenReport)> {
        let backup_dir = ensure_db_directories(db_path, trace_id)?;
        let (recovered, quarantined_path) =
            check_and_heal_if_corrupt(db_path, &backup_dir, clock.as_ref(), trace_id)?;

        let mut writer = open_writer_connection(db_path, trace_id)?;
        let current_v = read_user_version(&writer, trace_id)?;

        if current_v > CURRENT_DB_SCHEMA_VERSION {
            return Err(VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!(
                    "Database schema version ({current_v}) is newer than supported version ({CURRENT_DB_SCHEMA_VERSION}); please update Vortex"
                ),
            ));
        }

        let backup_seq = Arc::new(AtomicU64::new(0));
        if current_v < CURRENT_DB_SCHEMA_VERSION {
            if current_v > 0 {
                let _ = create_verified_backup_from_conn(
                    &writer,
                    &backup_dir,
                    clock.as_ref(),
                    &backup_seq,
                    trace_id,
                )?;
            }
            run_migrations_sync(&mut writer, current_v, trace_id)?;
        }
        seed_defaults_sync(&mut writer, default_download_root, trace_id)?;

        let read_pool = BoundedReadPool::open(db_path, READ_POOL_SIZE, trace_id)?;
        let db = Self {
            db_path: db_path.to_path_buf(),
            backup_dir,
            conn: Arc::new(Mutex::new(writer)),
            read_pool,
            clock,
            backup_seq,
        };

        let mut sidecars_imported = 0;
        if recovered {
            let mut allowed_roots = scan_dirs.to_vec();
            if !allowed_roots.iter().any(|p| p == default_download_root) {
                allowed_roots.push(default_download_root.to_path_buf());
            }
            sidecars_imported =
                import_sidecars_from_dirs_sync(&db, scan_dirs, &allowed_roots, trace_id)?;
        }

        let report = DbOpenReport {
            recovered_from_corruption: recovered,
            quarantined_db_path: quarantined_path,
            sidecars_imported,
            schema_version: CURRENT_DB_SCHEMA_VERSION,
        };

        Ok((db, report))
    }

    /// Async wrapper offloading [`Self::open_with_self_healing`] onto `tokio::task::spawn_blocking` (`C2-056`).
    ///
    /// # Errors
    /// Propagates [`Self::open_with_self_healing`] errors or `VTX-BUG-001` if the blocking task panics.
    pub async fn open_with_self_healing_async(
        db_path: PathBuf,
        scan_dirs: Vec<PathBuf>,
        default_download_root: PathBuf,
        clock: Arc<dyn Clock>,
        trace_id: TraceId,
    ) -> AppResult<(Self, DbOpenReport)> {
        tokio::task::spawn_blocking(move || {
            Self::open_with_self_healing(
                &db_path,
                &scan_dirs,
                &default_download_root,
                clock,
                trace_id,
            )
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("SQLite open_with_self_healing task panicked: {join_err}"),
            )
        })?
    }

    /// Executes a synchronous write closure on the serialized WAL writer via `spawn_blocking`.
    ///
    /// # Errors
    /// Returns mapped SQLite/disk errors, `VTX-DB-001` on mutex poison, or `VTX-BUG-001` on panic.
    pub async fn with_conn<F, T>(&self, trace_id: TraceId, op: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn_arc = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn_arc.lock().map_err(|_| {
                VortexError::coded(
                    ErrorCode::DbCorruptOrIncompatible,
                    trace_id,
                    "SQLite connection mutex poisoned",
                )
            })?;
            op(&mut guard)
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("SQLite blocking task panicked: {join_err}"),
            )
        })?
    }

    /// Executes a read-only SQLite closure on the bounded WAL reader pool via `spawn_blocking` (`C2-056`).
    ///
    /// # Errors
    /// Returns mapped SQLite errors or `VTX-BUG-001` on pool/task failure.
    pub async fn with_reader<F, T>(&self, trace_id: TraceId, op: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.read_pool.with_reader(trace_id, op).await
    }

    /// Synchronous helper for internal startup/migration/test operations on the writer connection.
    pub(crate) fn with_conn_sync<F, T>(&self, trace_id: TraceId, op: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T>,
    {
        let mut guard = self.conn.lock().map_err(|_| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                "SQLite connection mutex poisoned",
            )
        })?;
        op(&mut guard)
    }

    /// Imports valid `.vortex.meta` sidecar files discovered in `scan_dirs` (non-clobbering,
    /// `TH-29`-checked, companion `.vortex`-verified — `C2-055`).
    ///
    /// # Errors
    /// Returns `VTX-DB-001` only if writing recovered rows into SQLite fails.
    pub fn import_sidecars_from_dirs(
        &self,
        scan_dirs: &[PathBuf],
        trace_id: TraceId,
    ) -> AppResult<usize> {
        import_sidecars_from_dirs_sync(self, scan_dirs, scan_dirs, trace_id)
    }

    /// Creates a crash-atomic verified SQLite Online Backup (`vortex.db.bak.<ts>`) and prunes
    /// older backups sorted by parsed `u64` timestamp beyond [`MAX_DB_BACKUPS`] (`C2-053`).
    ///
    /// # Errors
    /// Returns mapped SQLite/disk errors if backup, verification, `sync_all`, or rename fails.
    pub fn create_backup_sync(&self, trace_id: TraceId) -> AppResult<PathBuf> {
        self.with_conn_sync(trace_id, |src_conn| {
            create_verified_backup_from_conn(
                src_conn,
                &self.backup_dir,
                self.clock.as_ref(),
                &self.backup_seq,
                trace_id,
            )
        })
    }

    /// Exposes the underlying `vortex.db` file path.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Total read SQL statements executed on this database's read pool (used for `O(1)` query gates).
    #[must_use]
    pub fn read_query_count(&self) -> u64 {
        self.read_pool.read_query_count()
    }

    pub(crate) fn record_read_query(&self) {
        self.read_pool.record_read_query();
    }
}

#[async_trait]
impl DatabaseHealthPort for SqliteDatabase {
    async fn quick_check(&self, trace_id: TraceId) -> AppResult<bool> {
        self.with_reader(trace_id, move |conn| {
            let res: String = conn
                .query_row("PRAGMA quick_check(1);", [], |row| row.get(0))
                .map_err(|e| map_sql_err(&e, trace_id))?;
            Ok(res == "ok")
        })
        .await
    }

    async fn wal_checkpoint_truncate(&self, trace_id: TraceId) -> AppResult<()> {
        self.with_conn(trace_id, move |conn| {
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .map_err(|e| map_sql_err(&e, trace_id))
        })
        .await
    }

    async fn create_backup(&self, trace_id: TraceId) -> AppResult<PathBuf> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.create_backup_sync(trace_id))
            .await
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("Backup task panicked: {e}"),
                )
            })?
    }
}

pub(crate) fn is_db_file_healthy(db_path: &Path, trace_id: TraceId) -> bool {
    matches!(
        verify_file_integrity(db_path, trace_id),
        IntegrityVerdict::Healthy
    )
}

fn ensure_db_directories(db_path: &Path, trace_id: TraceId) -> AppResult<PathBuf> {
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                format!("Failed creating DB parent directory: {e}"),
            )
        })?;
    }
    let backup_dir = db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("backups");
    fs::create_dir_all(&backup_dir).map_err(|e| {
        VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed creating DB backup directory: {e}"),
        )
    })?;
    Ok(backup_dir)
}

fn check_and_heal_if_corrupt(
    db_path: &Path,
    backup_dir: &Path,
    clock: &dyn Clock,
    trace_id: TraceId,
) -> AppResult<(bool, Option<PathBuf>)> {
    if !db_path.exists() {
        return Ok((false, None));
    }
    match verify_file_integrity(db_path, trace_id) {
        IntegrityVerdict::Healthy => Ok((false, None)),
        IntegrityVerdict::TransientOrIoError(err) => Err(err),
        IntegrityVerdict::Corrupt(detail) => {
            let ts = clock.now_unix_ms();
            let corrupt_dest = db_path.with_extension(format!("db.corrupt.{ts}"));
            tracing::error!(
                error_code = %ErrorCode::DbCorruptOrIncompatible,
                %trace_id,
                reason = %detail,
                "Confirmed SQLite corruption; quarantining corrupt DB and restoring latest verified backup"
            );
            let _ = fs::rename(db_path, &corrupt_dest);
            let _ = fs::remove_file(PathBuf::from(format!("{}-wal", db_path.display())));
            let _ = fs::remove_file(PathBuf::from(format!("{}-shm", db_path.display())));

            if let Some(latest_backup) = find_latest_healthy_backup(backup_dir, trace_id) {
                restore_backup_atomically(&latest_backup, db_path, ts, trace_id)?;
            }
            Ok((true, Some(corrupt_dest)))
        }
    }
}

fn restore_backup_atomically(
    latest_backup: &Path,
    db_path: &Path,
    ts: i64,
    trace_id: TraceId,
) -> AppResult<()> {
    let restore_tmp = db_path.with_extension(format!("db.restore.{ts}.tmp"));
    fs::copy(latest_backup, &restore_tmp).map_err(|e| {
        let _ = fs::remove_file(&restore_tmp);
        VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed staging SQLite backup restore: {e}"),
        )
    })?;
    if let Err(e) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&restore_tmp)
        .and_then(|f| f.sync_all())
    {
        let _ = fs::remove_file(&restore_tmp);
        return Err(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed fsync on staged SQLite restore: {e}"),
        ));
    }
    fs::rename(&restore_tmp, db_path).map_err(|e| {
        let _ = fs::remove_file(&restore_tmp);
        VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Failed atomic SQLite backup restore rename: {e}"),
        )
    })
}

fn open_writer_connection(db_path: &Path, trace_id: TraceId) -> AppResult<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(db_path, flags).map_err(|e| map_sql_err(&e, trace_id))?;
    conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
        .map_err(|e| map_sql_err(&e, trace_id))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| map_sql_err(&e, trace_id))?;
    Ok(conn)
}

fn read_user_version(conn: &Connection, trace_id: TraceId) -> AppResult<u32> {
    conn.query_row("PRAGMA user_version;", [], |row| row.get::<_, u32>(0))
        .map_err(|e| map_sql_err(&e, trace_id))
}

fn is_confirmed_sqlite_corruption(err: &rusqlite::Error) -> bool {
    use rusqlite::ffi::{SQLITE_CORRUPT, SQLITE_NOTADB};
    err.sqlite_error()
        .is_some_and(|e| matches!(e.extended_code & 0xFF, SQLITE_CORRUPT | SQLITE_NOTADB))
}

fn verify_file_integrity(db_path: &Path, trace_id: TraceId) -> IntegrityVerdict {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match Connection::open_with_flags(db_path, flags) {
        Ok(c) => c,
        Err(e) if is_confirmed_sqlite_corruption(&e) => {
            return IntegrityVerdict::Corrupt(e.to_string());
        }
        Err(e) => return IntegrityVerdict::TransientOrIoError(map_sql_err(&e, trace_id)),
    };
    if let Err(e) = conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS)) {
        return IntegrityVerdict::TransientOrIoError(map_sql_err(&e, trace_id));
    }
    match conn.query_row("PRAGMA quick_check(1);", [], |row| row.get::<_, String>(0)) {
        Ok(res) if res == "ok" => IntegrityVerdict::Healthy,
        Ok(other) => IntegrityVerdict::Corrupt(format!("PRAGMA quick_check(1) returned `{other}`")),
        Err(e) if is_confirmed_sqlite_corruption(&e) => IntegrityVerdict::Corrupt(e.to_string()),
        Err(e) => IntegrityVerdict::TransientOrIoError(map_sql_err(&e, trace_id)),
    }
}

pub(crate) fn map_sql_err(err: &rusqlite::Error, trace_id: TraceId) -> VortexError {
    use rusqlite::ffi::{
        SQLITE_BUSY, SQLITE_CANTOPEN, SQLITE_FULL, SQLITE_LOCKED, SQLITE_PERM, SQLITE_READONLY,
    };
    let code = match err.sqlite_error().map(|e| e.extended_code & 0xFF) {
        Some(SQLITE_BUSY | SQLITE_LOCKED) => ErrorCode::DiskFileLocked,
        Some(SQLITE_FULL) => ErrorCode::DiskInsufficientSpace,
        Some(SQLITE_PERM | SQLITE_READONLY | SQLITE_CANTOPEN) => ErrorCode::DiskPermissionDenied,
        _ => ErrorCode::DbCorruptOrIncompatible,
    };
    VortexError::coded(code, trace_id, format!("SQLite error: {err}"))
}

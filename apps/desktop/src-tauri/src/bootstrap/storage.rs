//! Synchronous NTFS DACL hardening, SQLite WAL opening, and startup self-healing (`C4-002`, `C4-014`).

use std::path::Path;
use std::sync::Arc;

use vortex_application::{AppResult, ConfigPort};
use vortex_domain::SystemClock;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_platform::{enforce_owner_only_directory_acl, run_startup_self_healing};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteCategoryRepository, SqliteDatabase,
    SqliteDownloadRepository, SqliteEventLogRepository, SqliteQueueRepository,
};

use crate::runtime_adapters::prepare_hardened_data_dir;

pub(super) struct OpenedCoreStorage {
    pub(super) cfg_mgr: Arc<ConfigManager>,
    pub(super) db: SqliteDatabase,
    pub(super) dl_repo: Arc<SqliteDownloadRepository>,
    pub(super) cat_repo: Arc<SqliteCategoryRepository>,
    pub(super) queue_repo: Arc<SqliteQueueRepository>,
    pub(super) ev_repo: Arc<SqliteEventLogRepository>,
    pub(super) secrets: Arc<DpapiSecretStore>,
    pub(super) recovered_cfg: bool,
    pub(super) db_recovered: bool,
    pub(super) healed_downloads: usize,
}

pub(super) async fn harden_data_dir_sync(data_dir: &Path, boot_trace: TraceId) -> AppResult<()> {
    let hardened_dir = data_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        prepare_hardened_data_dir(&hardened_dir, enforce_owner_only_directory_acl, boot_trace)
    })
    .await
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            boot_trace,
            "Synchronous data_dir ACL hardening task failed",
        )
    })?
}

fn open_config_and_db_blocking(
    dir: &Path,
    clock: Arc<SystemClock>,
    boot_trace: TraceId,
) -> AppResult<(Arc<ConfigManager>, bool, SqliteDatabase, bool)> {
    let (cfg_mgr_raw, recovered_cfg) =
        ConfigManager::load_or_init(&dir.join("config.toml"), boot_trace)?;
    let cfg_mgr = Arc::new(cfg_mgr_raw);
    let initial_cfg = cfg_mgr.current();
    if let Err(err) = std::fs::create_dir_all(&initial_cfg.default_download_dir) {
        tracing::warn!(
            %boot_trace,
            error = %err,
            "Could not pre-create default download directory during startup"
        );
    }
    let (db, db_report) = SqliteDatabase::open_with_self_healing(
        &dir.join("vortex.db"),
        std::slice::from_ref(&initial_cfg.default_download_dir),
        &initial_cfg.default_download_dir,
        clock,
        boot_trace,
    )?;
    if db_report.recovered_from_corruption {
        tracing::warn!(
            %boot_trace,
            schema_version = db_report.schema_version,
            sidecars_imported = db_report.sidecars_imported,
            quarantined_db = db_report.quarantined_db_path.is_some(),
            "SQLite database auto-recovered from corruption during startup"
        );
    } else {
        tracing::info!(
            %boot_trace,
            schema_version = db_report.schema_version,
            sidecars_imported = db_report.sidecars_imported,
            "SQLite database opened healthy"
        );
    }
    Ok((
        cfg_mgr,
        recovered_cfg,
        db,
        db_report.recovered_from_corruption,
    ))
}

pub(super) async fn open_core_storage_and_heal(
    data_dir: &Path,
    clock: &Arc<SystemClock>,
    boot_trace: TraceId,
) -> AppResult<OpenedCoreStorage> {
    let dir_clone = data_dir.to_path_buf();
    let clock_clone = Arc::clone(clock);
    let (cfg_mgr, recovered_cfg, db, db_recovered) = tokio::task::spawn_blocking(move || {
        open_config_and_db_blocking(&dir_clone, clock_clone, boot_trace)
    })
    .await
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            boot_trace,
            "Storage initialization task failed",
        )
    })??;

    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let cat_repo = Arc::new(SqliteCategoryRepository::new(db.clone()));
    let queue_repo = Arc::new(SqliteQueueRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db.clone(), clock.clone()));

    let download_dir = cfg_mgr.current().default_download_dir.clone();
    let heal = run_startup_self_healing(
        dl_repo.as_ref(),
        std::slice::from_ref(&download_dir),
        clock.as_ref(),
        boot_trace,
    )
    .await?;

    Ok(OpenedCoreStorage {
        cfg_mgr,
        db,
        dl_repo,
        cat_repo,
        queue_repo,
        ev_repo,
        secrets,
        recovered_cfg,
        db_recovered,
        healed_downloads: heal.reconciled_dirty_ids.len() + heal.imported_sidecar_ids.len(),
    })
}

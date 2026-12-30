//! SQLite WAL persistence, bounded WAL reader pool, `schema v3` migrations, safe self-healing,
//! unified depth-2 sidecar recovery, Poison-Pill repositories, serialized atomic `ConfigManager`,
//! and volatile DPAPI/AEAD `SecretStore` (`crates/vortex-storage` — Level 3, `P1-T07` → `P1-T10`, `R2-T01`).

mod config_manager;
mod db;
mod db_backup;
mod db_migrations;
mod db_pool;
mod download_decode;
mod download_queries;
mod repos;
mod secrets;
mod secrets_codec;
mod sidecar_recovery;

pub use config_manager::ConfigManager;
pub use db::{DbOpenReport, SqliteDatabase};
pub use repos::{
    SqliteCategoryRepository, SqliteDownloadRepository, SqliteEventLogRepository,
    SqliteQueueRepository,
};
pub use secrets::DpapiSecretStore;
pub use sidecar_recovery::SidecarRecoveryReport;

#[cfg(any(test, feature = "test-utils"))]
pub use db::CURRENT_DB_SCHEMA_VERSION;
#[cfg(any(test, feature = "test-utils"))]
pub use secrets::{
    SECRET_BLOB_MAGIC_V2, load_or_create_master_key, seal_with_chacha20_poly1305,
    unseal_with_chacha20_poly1305,
};

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-storage"
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use rusqlite::Connection;
    use tempfile::tempdir;
    use vortex_application::{
        AppConfig, CategoryRepository, ConfigPort, DatabaseHealthPort, DownloadRepository,
        EventLogRepository, OriginPinnedCredentials, QueueRepository, SecretStore, SidecarMetadata,
    };
    use vortex_domain::{
        ByteRange, CategoryId, Download, DownloadCommand, DownloadId, FakeClock, Priority, QueueId,
        RangeSet, Resource, ResumeValidators, WorkerId,
    };
    use vortex_error::{ErrorCode, TraceId};
    use vortex_observability::{ExposeSecret, SecretString};

    use super::*;

    #[tokio::test]
    async fn sqlite_wal_migrations_poison_pill_isolation_and_sidecar_self_healing() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vortex.db");
        let downloads_dir = dir.path().join("Downloads");
        fs::create_dir_all(&downloads_dir).unwrap();
        let clock = Arc::new(FakeClock::new(1_764_094_000_000));
        let trace = TraceId::new();

        let (db, report) = SqliteDatabase::open_with_self_healing(
            &db_path,
            std::slice::from_ref(&downloads_dir),
            &downloads_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        assert!(!report.recovered_from_corruption);
        assert!(db.quick_check(trace).await.unwrap());

        let dl_repo = SqliteDownloadRepository::new(db.clone());
        let cat_repo = SqliteCategoryRepository::new(db.clone());
        let queue_repo = SqliteQueueRepository::new(db.clone());
        let evt_repo = SqliteEventLogRepository::new(db.clone());

        assert_eq!(cat_repo.list_all(trace).await.unwrap().len(), 7);
        assert_eq!(queue_repo.list_all(trace).await.unwrap().len(), 1);

        // Save healthy download + checkpoint + audit events
        let (mut dl, ev_added) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/archive.iso"),
            url_redacted: "https://cdn.example.com/archive.iso".to_owned(),
            save_dir: downloads_dir.clone(),
            file_name: "archive.iso".to_owned(),
            category_id: CategoryId::compressed(),
            queue_id: QueueId::main_queue(),
            priority: Priority::High,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: trace,
        })
        .unwrap();
        dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
        dl.apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(8_192),
                supports_range: true,
                validators: ResumeValidators::default(),
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            1_020,
            trace,
        )
        .unwrap();
        dl.apply(
            DownloadCommand::RecordProgress {
                worker_id: WorkerId::new(1),
                chunk: ByteRange::new(0, 4_096, trace).unwrap(),
                speed_fast_bps: 1000.0,
                speed_slow_bps: 1000.0,
                eta_secs: Some(4),
            },
            1_030,
            trace,
        )
        .unwrap();
        dl_repo.save(&dl, trace).await.unwrap();
        evt_repo.append(&[ev_added], trace).await.unwrap();
        assert_eq!(
            evt_repo
                .list_for_download(dl.id(), 50, trace)
                .await
                .unwrap()
                .len(),
            1
        );

        // Inject a Poison-Pill row with corrupted JSON directly into SQLite (`P1-T08`)
        db.with_conn(trace, |conn| {
            conn.execute(
                "INSERT INTO downloads (
                    id, url, headers_json, file_name, save_dir, downloaded, supports_range,
                    state_slug, state_json, validators_json, priority, queue_id, category_id,
                    created_at_ms, updated_at_ms, quarantined
                ) VALUES (
                    ?1, 'https://bad', '{not-json', 'bad.bin', 'D:/', 0, 0,
                    'pending', '{corrupt-state!', '{}', 2, 'main', 'other', 999, 999, 0
                )",
                rusqlite::params![DownloadId::new().to_string()],
            )
            .unwrap();
            Ok(())
        })
        .await
        .unwrap();

        // list_all() isolates & quarantines the poison pill while returning the healthy download!
        let listed = dl_repo.list_all(trace).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed.first().unwrap().id(), dl.id());
        assert_eq!(dl_repo.quarantined_count(), 1);

        // Create backup, write a `.vortex.meta` sidecar + companion `.vortex`, then corrupt `vortex.db` on disk!
        let _bak = db.create_backup(trace).await.unwrap();
        db.wal_checkpoint_truncate(trace).await.unwrap();
        drop(dl_repo);
        drop(cat_repo);
        drop(queue_repo);
        drop(evt_repo);
        drop(db);

        let sidecar_id = DownloadId::new();
        let mut sidecar_ranges = RangeSet::new();
        sidecar_ranges.insert(ByteRange::new(0, 2048, trace).unwrap());
        let sidecar = SidecarMetadata {
            version: 1,
            download_id: sidecar_id,
            url: "https://cdn.example.com/sidecar.zip".to_owned(),
            final_url: None,
            file_name: "sidecar.zip".to_owned(),
            save_dir: downloads_dir.clone(),
            total_size: Some(4096),
            supports_range: true,
            validators: ResumeValidators::default(),
            completed_ranges: sidecar_ranges,
            expected_hash: None,
            updated_at_ms: 2_000,
        };
        fs::write(downloads_dir.join("sidecar.zip.vortex"), vec![0_u8; 2048]).unwrap();
        fs::write(
            downloads_dir.join("sidecar.zip.vortex.meta"),
            serde_json::to_string_pretty(&sidecar).unwrap(),
        )
        .unwrap();

        // Corrupt `vortex.db` header bytes!
        fs::write(&db_path, b"CORRUPTED_GARBAGE_NOT_SQLITE_AT_ALL_00000000000").unwrap();

        let (healed_db, heal_report) = SqliteDatabase::open_with_self_healing(
            &db_path,
            std::slice::from_ref(&downloads_dir),
            &downloads_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        assert!(heal_report.recovered_from_corruption);
        assert!(heal_report.quarantined_db_path.unwrap().exists());
        assert_eq!(heal_report.sidecars_imported, 1);

        let healed_repo = SqliteDownloadRepository::new(healed_db.clone());
        assert!(healed_repo.find(dl.id(), trace).await.unwrap().is_some());
        assert!(healed_repo.find(sidecar_id, trace).await.unwrap().is_some());
        drop(healed_repo);
        drop(healed_db);

        // Verify newer `user_version` is cleanly rejected with `VTX-DB-001` (`P1-T07`)
        {
            let raw_conn = Connection::open(&db_path).unwrap();
            raw_conn
                .pragma_update(None, "user_version", 99_u32)
                .unwrap();
        }
        let err =
            SqliteDatabase::open_with_self_healing(&db_path, &[], &downloads_dir, clock, trace)
                .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DbCorruptOrIncompatible);
    }

    #[tokio::test]
    async fn config_manager_atomic_save_bak_recovery_and_hot_reload() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let trace = TraceId::new();

        let (mgr, recovered) = ConfigManager::load_or_init(&cfg_path, trace).unwrap();
        assert!(!recovered);
        let mut rx = mgr.subscribe();

        let updated = AppConfig {
            max_connections_per_download: 16,
            language: "en".to_owned(),
            ..AppConfig::default()
        };
        mgr.update(updated, trace).await.unwrap();
        assert!(rx.has_changed().unwrap());
        assert_eq!(rx.borrow_and_update().max_connections_per_download, 16);

        // Corrupt primary `config.toml`; verify automatic recovery from `config.toml.bak`!
        fs::write(&cfg_path, "invalid === [toml").unwrap();
        let (mgr2, recovered2) = ConfigManager::load_or_init(&cfg_path, trace).unwrap();
        assert!(recovered2);
        // `.bak` held initial valid config (`8` connections)
        assert_eq!(mgr2.current().max_connections_per_download, 8);
    }

    #[tokio::test]
    async fn dpapi_secret_store_encrypts_large_64kib_cookies_with_zero_plaintext_on_disk() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("secrets.db");
        let clock = Arc::new(FakeClock::default());
        let trace = TraceId::new();

        let (db, _) =
            SqliteDatabase::open_with_self_healing(&db_path, &[], dir.path(), clock.clone(), trace)
                .unwrap();
        let dl_repo = SqliteDownloadRepository::new(db.clone());
        let store = DpapiSecretStore::new(db, clock);

        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/archive.zip"),
            url_redacted: "https://cdn.example.com/archive.zip".to_owned(),
            save_dir: dir.path().to_path_buf(),
            file_name: "archive.zip".to_owned(),
            category_id: CategoryId::compressed(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: trace,
        })
        .unwrap();
        dl_repo.save(&dl, trace).await.unwrap();
        let id = dl.id();

        let canary_cookie = format!(
            "cf_clearance=SUPER_SECRET_CANARY_9911; pad={}",
            "x".repeat(8192)
        );
        let creds = OriginPinnedCredentials::new(
            "https://cdn.example.com/archive.zip",
            Some(SecretString::from(canary_cookie.clone())),
            Some(SecretString::from("Bearer TOP_SECRET_JWT_777".to_owned())),
        )
        .unwrap();
        store.store(id, &creds, trace).await.unwrap();

        // Inspect raw SQLite file + WAL on disk: ZERO plaintext occurrences of canary!
        let db_bytes = fs::read(&db_path).unwrap_or_default();
        let wal_bytes =
            fs::read(PathBuf::from(format!("{}-wal", db_path.display()))).unwrap_or_default();
        let combined = [db_bytes, wal_bytes].concat();
        let lossy = String::from_utf8_lossy(&combined);
        assert!(!lossy.contains("SUPER_SECRET_CANARY_9911"));
        assert!(!lossy.contains("TOP_SECRET_JWT_777"));

        // Decrypt back and verify exact match + TH-28 origin pinning!
        let loaded = store.load(id, trace).await.unwrap().unwrap();
        assert_eq!(loaded.cookies().unwrap().expose_secret(), canary_cookie);
        assert_eq!(
            loaded.authorization().unwrap().expose_secret(),
            "Bearer TOP_SECRET_JWT_777"
        );
        assert!(loaded.origin_matches("https://cdn.example.com/other/file.bin"));
        assert!(!loaded.origin_matches("https://evil.example.net/steal"));
        assert!(!loaded.origin_matches("http://cdn.example.com/downgrade"));

        store.delete(id, trace).await.unwrap();
        assert!(store.load(id, trace).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn sqlite_v1_to_v3_migration_creates_backup_and_enforces_queue_crud_and_main_guard() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy_v1.db");
        let downloads_dir = dir.path().join("Downloads");
        fs::create_dir_all(&downloads_dir).unwrap();
        let clock = Arc::new(FakeClock::new(1_764_094_000_000));
        let trace = TraceId::new();

        // Seed a genuine schema v1 database without `speed_limit_bps`, `enabled`, or `max_chunk_lease_bytes`
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE queues (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    max_parallel INTEGER NOT NULL DEFAULT 3,
                    schedule_json TEXT,
                    post_action TEXT
                 );
                 CREATE TABLE categories (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    extensions_json TEXT NOT NULL,
                    folder TEXT NOT NULL
                 );
                 CREATE TABLE downloads (
                    id TEXT PRIMARY KEY NOT NULL,
                    url TEXT NOT NULL,
                    final_url TEXT,
                    referrer TEXT,
                    top_level_site TEXT,
                    user_agent TEXT,
                    mime_type TEXT,
                    headers_json TEXT NOT NULL DEFAULT '{}',
                    has_secrets INTEGER NOT NULL DEFAULT 0,
                    file_name TEXT NOT NULL,
                    save_dir TEXT NOT NULL,
                    total_size INTEGER,
                    downloaded INTEGER NOT NULL DEFAULT 0,
                    supports_range INTEGER NOT NULL DEFAULT 0,
                    state_slug TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    validators_json TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 2,
                    queue_id TEXT NOT NULL REFERENCES queues(id),
                    category_id TEXT NOT NULL REFERENCES categories(id),
                    expected_hash TEXT,
                    created_at_ms INTEGER NOT NULL,
                    started_at_ms INTEGER,
                    updated_at_ms INTEGER NOT NULL,
                    completed_at_ms INTEGER,
                    quarantined INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE segments (
                    download_id TEXT NOT NULL REFERENCES downloads(id) ON DELETE CASCADE,
                    start_byte INTEGER NOT NULL,
                    end_byte INTEGER NOT NULL,
                    PRIMARY KEY (download_id, start_byte)
                 );
                 CREATE TABLE download_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    download_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE encrypted_secrets (
                    download_id TEXT PRIMARY KEY NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                 );
                 INSERT INTO queues (id, name, max_parallel, schedule_json, post_action)
                 VALUES ('main', 'Main Queue', 3, NULL, 'none');
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }

        let (db, report) =
            SqliteDatabase::open_with_self_healing(&db_path, &[], &downloads_dir, clock, trace)
                .unwrap();
        assert_eq!(report.schema_version, CURRENT_DB_SCHEMA_VERSION);
        assert!(!report.recovered_from_corruption);

        // Pre-migration backup was automatically created before upgrading v1 -> v3!
        let backups: Vec<_> = fs::read_dir(dir.path().join("backups"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(backups.len(), 1);

        let queue_repo = SqliteQueueRepository::new(db.clone());
        let dl_repo = SqliteDownloadRepository::new(db.clone());

        // Main queue migrated with default `enabled = true` and `speed_limit_bps = None`
        let main = queue_repo
            .find(&QueueId::main_queue(), trace)
            .await
            .unwrap()
            .unwrap();
        assert!(main.enabled);
        assert_eq!(main.speed_limit_bps, None);

        // Main queue cannot be deleted
        let del_main_err = queue_repo
            .delete(&QueueId::main_queue(), trace)
            .await
            .unwrap_err();
        assert_eq!(del_main_err.code(), ErrorCode::SecPolicyViolation);

        // Upsert custom overnight queue with speed limit + post-action
        let night_id = QueueId::new("night").unwrap();
        let night_queue = vortex_domain::Queue {
            id: night_id.clone(),
            name: "Nightly".to_owned(),
            max_parallel: 2,
            speed_limit_bps: Some(1_048_576),
            enabled: true,
            schedule: Some(vortex_domain::QueueSchedule::daily(22 * 60, 6 * 60).unwrap()),
            post_action: vortex_domain::PostCompleteAction::ShutdownSystem,
        };
        queue_repo
            .upsert(
                &vortex_application::QueueRecord::from_domain(&night_queue, trace).unwrap(),
                trace,
            )
            .await
            .unwrap();
        let loaded = queue_repo
            .find(&night_id, trace)
            .await
            .unwrap()
            .unwrap()
            .to_domain(trace)
            .unwrap();
        assert_eq!(loaded, night_queue);

        // Attach a download to `night`, then delete `night`: download safely reassigns to `main`!
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.com/night.iso"),
            url_redacted: "https://cdn.example.com/night.iso".to_owned(),
            save_dir: downloads_dir,
            file_name: "night.iso".to_owned(),
            category_id: CategoryId::compressed(),
            queue_id: night_id.clone(),
            priority: Priority::High,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: trace,
        })
        .unwrap();
        dl_repo.save(&dl, trace).await.unwrap();
        assert!(queue_repo.delete(&night_id, trace).await.unwrap());
        assert!(queue_repo.find(&night_id, trace).await.unwrap().is_none());

        let reassigned = dl_repo.find(dl.id(), trace).await.unwrap().unwrap();
        assert_eq!(reassigned.queue_id(), &QueueId::main_queue());
    }
}

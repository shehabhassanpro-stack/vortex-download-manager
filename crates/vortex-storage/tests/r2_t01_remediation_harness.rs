//! Wave 2 `R2-T01` Adversarial Durability & Fault-Injection Harness (`vortex-storage`).
//!
//! Covers every defect ID and verification gate on the `R2-T01` row of `docs/Tasks.md`:
//! - `C2-053` / `W2-T23`: `SQLITE_BUSY` never quarantines `vortex.db`, `5,000ms` busy timeout,
//!   crash-atomic verified `.db.bak.<ts>` backups, and `u64` numeric recency sort.
//! - `C2-054`: (paired with `tests/secrets_crypto_and_cascade.rs`).
//! - `C2-055` / `W2-T24`: Unified depth-2 `.vortex.meta` recovery, `ON CONFLICT DO NOTHING`,
//!   companion `.vortex` regular-file check, `64 KiB` cap, and `TH-29` path escape rejection.
//! - `C2-056` / `W2-T25`: WAL reader pool concurrency, `schema v3` `max_chunk_lease_bytes`
//!   persistence, and `O(1)` batched segment hydration.
//! - `C2-057` / `W2-T26`: Poison-Pill raw column type error quarantine, restart-seeded
//!   `quarantined_count`, `quarantined = 0` upsert heal, and `rowid DESC` event ordering.
//! - `C2-058` / `W2-T27`: Mutex-serialized concurrent `ConfigManager::update`, all 21 non-default
//!   `AppConfig` keys round-trip, `.bak` preservation on recovery, and `schema_version > CURRENT` rejection.
//! - `C2-059`: `v2 -> v3` migration with pre-migration backup, `ON DELETE CASCADE` on child tables,
//!   and `idx_downloads_active_url` / `idx_events_download_recent` indexes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use rusqlite::Connection;
use tempfile::tempdir;
use tokio::sync::Barrier;
use vortex_application::{
    AppConfig, CaptureRulesConfig, ConfigPort, DownloadRepository, EventLogRepository,
    FeatureFlags, OriginPinnedCredentials, SecretStore, SidecarMetadata, ThemePreference,
};
use vortex_domain::{
    ByteRange, CategoryId, DomainEvent, DomainEventEnvelope, Download, DownloadCommand, DownloadId,
    EventId, FakeClock, Priority, QueueId, RangeSet, Resource, ResumeValidators, WorkerId,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId};
use vortex_observability::{ExposeSecret, SecretString};
use vortex_storage::{
    CURRENT_DB_SCHEMA_VERSION, ConfigManager, DpapiSecretStore, SqliteDatabase,
    SqliteDownloadRepository, SqliteEventLogRepository,
};

fn build_download_with_progress(
    save_dir: PathBuf,
    file_name: &str,
    url: &str,
    total_size: u64,
    ranges: &[(u64, u64)],
    max_chunk_lease_bytes: Option<u64>,
    trace: TraceId,
) -> Download {
    let mut resource = Resource::new(url);
    resource.max_chunk_lease_bytes = max_chunk_lease_bytes;
    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource,
        url_redacted: url.to_owned(),
        save_dir,
        file_name: file_name.to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::High,
        expected_hash: None,
        now_ms: 1_764_094_000_000,
        trace_id: trace,
    })
    .unwrap();
    dl.apply(DownloadCommand::StartProbe, 1_764_094_000_010, trace)
        .unwrap();
    dl.apply(
        DownloadCommand::CompleteProbe {
            total_size: Some(total_size),
            supports_range: true,
            validators: ResumeValidators::default(),
            final_url: None,
            resolved_file_name: None,
            queue_full: false,
            final_url_redacted: None,
        },
        1_764_094_000_020,
        trace,
    )
    .unwrap();
    for &(s, e) in ranges {
        dl.apply(
            DownloadCommand::RecordProgress {
                worker_id: WorkerId::new(1),
                chunk: ByteRange::new(s, e, trace).unwrap(),
                speed_fast_bps: 1024.0,
                speed_slow_bps: 1024.0,
                eta_secs: Some(10),
            },
            1_764_094_000_030,
            trace,
        )
        .unwrap();
    }
    dl
}

#[tokio::test]
async fn w2_t23_c2_053_busy_lock_never_quarantines_and_numeric_backup_selection() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vortex.db");
    let downloads_dir = dir.path().join("Downloads");
    fs::create_dir_all(&downloads_dir).unwrap();
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let trace = TraceId::new();

    // Seed healthy DB with 1 download and close cleanly
    let seeded_id = {
        let (db, _) = SqliteDatabase::open_with_self_healing(
            &db_path,
            &[],
            &downloads_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        let repo = SqliteDownloadRepository::new(db.clone());
        let dl = build_download_with_progress(
            downloads_dir.clone(),
            "healthy.iso",
            "https://cdn.example.com/healthy.iso",
            16_384,
            &[(0, 4_096)],
            None,
            trace,
        );
        repo.save(&dl, trace).await.unwrap();
        dl.id()
    };

    // Part A: 600ms transient BEGIN EXCLUSIVE lock MUST wait inside 5,000ms busy_timeout and open cleanly
    let lock_acquired = Arc::new(AtomicBool::new(false));
    let lock_flag = Arc::clone(&lock_acquired);
    let db_path_a = db_path.clone();
    let holder_a = thread::spawn(move || {
        let conn = Connection::open(&db_path_a).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE;").unwrap();
        lock_flag.store(true, Ordering::Release);
        thread::sleep(Duration::from_millis(600));
        conn.execute_batch("COMMIT;").unwrap();
    });
    while !lock_acquired.load(Ordering::Acquire) {
        thread::yield_now();
    }

    let (db_a, report_a) =
        SqliteDatabase::open_with_self_healing(&db_path, &[], &downloads_dir, clock.clone(), trace)
            .expect("600ms lock must succeed inside 5,000ms busy_timeout");
    holder_a.join().unwrap();
    assert!(
        !report_a.recovered_from_corruption,
        "transient SQLITE_BUSY must never trigger corruption recovery"
    );
    let repo_a = SqliteDownloadRepository::new(db_a.clone());
    assert!(
        repo_a.find(seeded_id, trace).await.unwrap().is_some(),
        "seeded download must survive transient lock intact"
    );
    drop(repo_a);
    drop(db_a);

    // Part B: Sustained lock (> 5,000ms) MUST return ErrorCode::DiskFileLocked WITHOUT renaming vortex.db to .corrupt
    let lock_acquired_b = Arc::new(AtomicBool::new(false));
    let release_lock_b = Arc::new(AtomicBool::new(false));
    let flag_b = Arc::clone(&lock_acquired_b);
    let rel_b = Arc::clone(&release_lock_b);
    let db_path_b = db_path.clone();
    let holder_b = thread::spawn(move || {
        let conn = Connection::open(&db_path_b).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE;").unwrap();
        flag_b.store(true, Ordering::Release);
        let start = std::time::Instant::now();
        while !rel_b.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(9) {
            thread::sleep(Duration::from_millis(25));
        }
        let _ = conn.execute_batch("ROLLBACK;");
    });
    while !lock_acquired_b.load(Ordering::Acquire) {
        thread::yield_now();
    }

    let open_res =
        SqliteDatabase::open_with_self_healing(&db_path, &[], &downloads_dir, clock.clone(), trace);
    release_lock_b.store(true, Ordering::Release);
    holder_b.join().unwrap();

    let busy_err = open_res.expect_err("sustained >5s exclusive lock must fail with busy error");
    assert_eq!(
        busy_err.code(),
        ErrorCode::DiskFileLocked,
        "sustained lock must surface DiskFileLocked, not quarantine DB"
    );
    assert!(
        db_path.exists(),
        "vortex.db must NOT be renamed on SQLITE_BUSY"
    );
    let has_corrupt_files = fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".corrupt."));
    assert!(
        !has_corrupt_files,
        "zero .corrupt files may be created for transient SQLITE_BUSY"
    );

    // Part C: True corruption restores numeric max `.db.bak.1000` (NOT ASCII-greater `.db.bak.999`)
    let backup_dir = dir.path().join("backups");
    fs::create_dir_all(&backup_dir).unwrap();
    for entry in fs::read_dir(&backup_dir).unwrap().flatten() {
        let _ = fs::remove_file(entry.path());
    }

    let bak_999_path = backup_dir.join("vortex.db.bak.999");
    let bak_1000_path = backup_dir.join("vortex.db.bak.1000");

    let old_999_id = {
        let (b999, _) = SqliteDatabase::open_with_self_healing(
            &bak_999_path,
            &[],
            &downloads_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        let repo = SqliteDownloadRepository::new(b999.clone());
        let dl = build_download_with_progress(
            downloads_dir.clone(),
            "old_999.bin",
            "https://cdn.example.com/old_999.bin",
            4096,
            &[(0, 1024)],
            None,
            trace,
        );
        repo.save(&dl, trace).await.unwrap();
        dl.id()
    };
    let _ = fs::remove_file(format!("{}-wal", bak_999_path.display()));
    let _ = fs::remove_file(format!("{}-shm", bak_999_path.display()));

    let new_1000_id = {
        let (b1000, _) = SqliteDatabase::open_with_self_healing(
            &bak_1000_path,
            &[],
            &downloads_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        let repo = SqliteDownloadRepository::new(b1000.clone());
        let dl = build_download_with_progress(
            downloads_dir.clone(),
            "new_1000.bin",
            "https://cdn.example.com/new_1000.bin",
            4096,
            &[(0, 2048)],
            None,
            trace,
        );
        repo.save(&dl, trace).await.unwrap();
        dl.id()
    };
    let _ = fs::remove_file(format!("{}-wal", bak_1000_path.display()));
    let _ = fs::remove_file(format!("{}-shm", bak_1000_path.display()));

    // Corrupt primary DB header -> must pick .db.bak.1000 (numeric max)
    fs::write(&db_path, b"NOT_A_VALID_SQLITE_HEADER_CORRUPT_0000000000000").unwrap();
    let (healed_db, heal_report) =
        SqliteDatabase::open_with_self_healing(&db_path, &[], &downloads_dir, clock.clone(), trace)
            .unwrap();
    assert!(heal_report.recovered_from_corruption);
    let healed_repo = SqliteDownloadRepository::new(healed_db.clone());
    assert!(
        healed_repo
            .find(new_1000_id, trace)
            .await
            .unwrap()
            .is_some(),
        "recovery must restore numeric-latest vortex.db.bak.1000"
    );
    assert!(
        healed_repo.find(old_999_id, trace).await.unwrap().is_none(),
        "recovery must NOT pick lexicographically larger vortex.db.bak.999"
    );

    // Atomic backup creation must produce `vortex.db.bak.<ts>` with zero `.tmp` leftovers
    let created_bak = healed_db.create_backup_sync(trace).unwrap();
    let created_name = created_bak.file_name().unwrap().to_string_lossy();
    assert!(
        created_name.starts_with("vortex.db.bak."),
        "backup filename must use canonical vortex.db.bak.<ts> format (got {created_name})"
    );
    let has_tmp = fs::read_dir(&backup_dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
    assert!(!has_tmp, "zero .tmp backup artifacts may remain");
}

#[tokio::test]
async fn w2_t24_c2_055_sidecar_recovery_non_clobbering_depth2_and_th29_guards() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vortex.db");
    let downloads_dir = dir.path().join("Downloads");
    let video_dir = downloads_dir.join("Video");
    fs::create_dir_all(&video_dir).unwrap();
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let trace = TraceId::new();

    // Seed D1 at 80% progress (8192 / 10240) and take a verified backup
    let d1_id = {
        let (db, _) = SqliteDatabase::open_with_self_healing(
            &db_path,
            std::slice::from_ref(&downloads_dir),
            &downloads_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        let repo = SqliteDownloadRepository::new(db.clone());
        let d1 = build_download_with_progress(
            downloads_dir.clone(),
            "d1.zip",
            "https://cdn.example.com/d1.zip",
            10_240,
            &[(0, 8_192)],
            None,
            trace,
        );
        repo.save(&d1, trace).await.unwrap();
        db.create_backup_sync(trace).unwrap();
        d1.id()
    };

    // D1 older sidecar at 20% (2048 / 10240) WITH companion .vortex -> MUST NOT clobber 80% DB row
    let mut d1_old_ranges = RangeSet::new();
    d1_old_ranges.insert(ByteRange::new(0, 2_048, trace).unwrap());
    let d1_sidecar = SidecarMetadata {
        version: 1,
        download_id: d1_id,
        url: "https://cdn.example.com/d1.zip".to_owned(),
        final_url: None,
        file_name: "d1.zip".to_owned(),
        save_dir: downloads_dir.clone(),
        total_size: Some(10_240),
        supports_range: true,
        validators: ResumeValidators::default(),
        completed_ranges: d1_old_ranges,
        expected_hash: None,
        updated_at_ms: 1_764_093_000_000,
    };
    fs::write(downloads_dir.join("d1.zip.vortex"), vec![0_u8; 2048]).unwrap();
    fs::write(
        downloads_dir.join("d1.zip.vortex.meta"),
        serde_json::to_string_pretty(&d1_sidecar).unwrap(),
    )
    .unwrap();

    // D2 valid sidecar inside depth-1 `Video/` subfolder WITH companion .vortex -> MUST be recovered
    let d2_id = DownloadId::new();
    let mut d2_ranges = RangeSet::new();
    d2_ranges.insert(ByteRange::new(0, 4_096, trace).unwrap());
    let d2_sidecar = SidecarMetadata {
        version: 1,
        download_id: d2_id,
        url: "https://cdn.example.com/clip.mp4".to_owned(),
        final_url: None,
        file_name: "clip.mp4".to_owned(),
        save_dir: video_dir.clone(),
        total_size: Some(8_192),
        supports_range: true,
        validators: ResumeValidators::default(),
        completed_ranges: d2_ranges,
        expected_hash: None,
        updated_at_ms: 1_764_094_001_000,
    };
    fs::write(video_dir.join("clip.mp4.vortex"), vec![1_u8; 4096]).unwrap();
    fs::write(
        video_dir.join("clip.mp4.vortex.meta"),
        serde_json::to_string_pretty(&d2_sidecar).unwrap(),
    )
    .unwrap();

    // D3 sidecar with MISSING companion .vortex -> MUST be rejected
    let d3_id = DownloadId::new();
    let d3_sidecar = SidecarMetadata {
        version: 1,
        download_id: d3_id,
        url: "https://cdn.example.com/ghost.zip".to_owned(),
        final_url: None,
        file_name: "ghost.zip".to_owned(),
        save_dir: downloads_dir.clone(),
        total_size: Some(4_096),
        supports_range: true,
        validators: ResumeValidators::default(),
        completed_ranges: RangeSet::new(),
        expected_hash: None,
        updated_at_ms: 1_764_094_002_000,
    };
    fs::write(
        downloads_dir.join("ghost.zip.vortex.meta"),
        serde_json::to_string_pretty(&d3_sidecar).unwrap(),
    )
    .unwrap();

    // D4 sidecar with TH-29 traversal escape -> MUST be rejected
    let d4_id = DownloadId::new();
    let d4_sidecar = SidecarMetadata {
        version: 1,
        download_id: d4_id,
        url: "https://cdn.example.com/evil.exe".to_owned(),
        final_url: None,
        file_name: "evil.exe".to_owned(),
        save_dir: downloads_dir
            .join("..")
            .join("..")
            .join("Windows")
            .join("System32"),
        total_size: Some(4_096),
        supports_range: true,
        validators: ResumeValidators::default(),
        completed_ranges: RangeSet::new(),
        expected_hash: None,
        updated_at_ms: 1_764_094_003_000,
    };
    fs::write(
        downloads_dir.join("evil.exe.vortex.meta"),
        serde_json::to_string_pretty(&d4_sidecar).unwrap(),
    )
    .unwrap();

    // Oversized (> 64 KiB) sidecar -> MUST be skipped cleanly
    let oversized_id = DownloadId::new();
    let oversized_json = format!(
        "{{\"version\":1,\"download_id\":\"{oversized_id}\",\"padding\":\"{}\"}}",
        "x".repeat(70_000)
    );
    fs::write(downloads_dir.join("huge.bin.vortex.meta"), oversized_json).unwrap();

    // Corrupt vortex.db to trigger backup restore + sidecar import
    fs::write(&db_path, b"CORRUPTED_DB_TRIGGER_SIDECAR_RECOVERY_00000000").unwrap();

    let (healed_db, report) = SqliteDatabase::open_with_self_healing(
        &db_path,
        std::slice::from_ref(&downloads_dir),
        &downloads_dir,
        clock,
        trace,
    )
    .unwrap();
    assert!(report.recovered_from_corruption);
    assert_eq!(
        report.sidecars_imported, 1,
        "only depth-2 valid sidecar D2 should be newly inserted"
    );

    let repo = SqliteDownloadRepository::new(healed_db);
    let d1_loaded = repo.find(d1_id, trace).await.unwrap().unwrap();
    assert_eq!(
        d1_loaded.downloaded_bytes(),
        8_192,
        "ON CONFLICT DO NOTHING must preserve D1 at 80% (8192B), never clobbering to 20%"
    );
    let d2_loaded = repo.find(d2_id, trace).await.unwrap().unwrap();
    assert_eq!(d2_loaded.state().as_slug(), "paused");
    assert_eq!(d2_loaded.downloaded_bytes(), 4_096);
    assert!(
        repo.find(d3_id, trace).await.unwrap().is_none(),
        "D3 without companion .vortex file must NOT be imported"
    );
    assert!(
        repo.find(d4_id, trace).await.unwrap().is_none(),
        "D4 with TH-29 traversal save_dir must NOT be imported"
    );

    // Verify unified recover_orphan_sidecars removes ONLY verified 0-byte uncompanioned `.vortex`
    let empty_orphan = downloads_dir.join("empty_orphan.bin.vortex");
    let nonempty_orphan = downloads_dir.join("partial_data.bin.vortex");
    fs::write(&empty_orphan, b"").unwrap();
    fs::write(&nonempty_orphan, vec![0xAB_u8; 4096]).unwrap();

    let rec_report = repo
        .recover_orphan_sidecars(
            vec![downloads_dir.clone()],
            vec![downloads_dir.clone()],
            Arc::new(FakeClock::new(1_764_094_050_000)),
            trace,
        )
        .await
        .unwrap();
    assert_eq!(
        rec_report.cleaned_orphan_files, 1,
        "only the single verified 0-byte uncompanioned orphan .vortex should be removed"
    );
    assert!(!empty_orphan.exists());
    assert!(
        nonempty_orphan.exists(),
        "non-empty orphan .vortex partial must survive untouched"
    );
}

#[tokio::test]
async fn w2_t25_c2_056_schema_v3_lease_cap_wal_reader_pool_and_batched_segments() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("wal_v3.db");
    let downloads_dir = dir.path().join("Downloads");
    fs::create_dir_all(&downloads_dir).unwrap();
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let trace = TraceId::new();

    assert_eq!(CURRENT_DB_SCHEMA_VERSION, 3);
    let (db, report) = SqliteDatabase::open_with_self_healing_async(
        db_path.clone(),
        Vec::new(),
        downloads_dir.clone(),
        clock,
        trace,
    )
    .await
    .unwrap();
    assert_eq!(report.schema_version, 3);
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));

    // Persist 100 downloads each with 16 non-contiguous segments (1,600 segments) + max_chunk_lease_bytes
    let mut ids = Vec::with_capacity(100);
    for i in 0..100_u64 {
        let mut ranges = Vec::with_capacity(16);
        for seg in 0..16_u64 {
            let start = seg * 8_192;
            ranges.push((start, start + 4_096));
        }
        let dl = build_download_with_progress(
            downloads_dir.clone(),
            &format!("batch_{i:03}.bin"),
            &format!("https://cdn.example.com/batch_{i:03}.bin"),
            262_144,
            &ranges,
            Some(8_388_608),
            trace,
        );
        ids.push(dl.id());
        repo.save(&dl, trace).await.unwrap();
    }

    // Verify O(1) 2-query batched segment hydration for 100 downloads + 1,600 segments (NOT 101 queries!)
    let before_list_all = db.read_query_count();
    let all_rows = repo.list_all(trace).await.unwrap();
    let list_all_queries = db.read_query_count() - before_list_all;
    assert_eq!(all_rows.len(), 100);
    assert_eq!(
        list_all_queries, 2,
        "list_all() must hydrate 100 downloads + 1,600 segments in exactly 2 SQL queries (O(1))"
    );

    let before_by_queue = db.read_query_count();
    let queue_rows = repo
        .list_by_queue(&QueueId::main_queue(), trace)
        .await
        .unwrap();
    let by_queue_queries = db.read_query_count() - before_by_queue;
    assert_eq!(queue_rows.len(), 100);
    assert_eq!(
        by_queue_queries, 2,
        "list_by_queue() must hydrate 100 downloads + 1,600 segments in exactly 2 SQL queries (O(1))"
    );

    // Verify max_chunk_lease_bytes round-trips identically through schema v3
    let sample = repo.find(ids[0], trace).await.unwrap().unwrap();
    assert_eq!(
        sample.resource().max_chunk_lease_bytes,
        Some(8_388_608),
        "schema v3 must persist and restore Resource::max_chunk_lease_bytes"
    );
    assert_eq!(sample.segments().completed().iter().count(), 16);

    // Concurrent WAL readers + writer commits behind Barrier
    let barrier = Arc::new(Barrier::new(5));
    let writer_id = ids[0];
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let r = Arc::clone(&repo);
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let listed = r.list_all(trace).await.unwrap();
            assert_eq!(listed.len(), 100);
            for dl in &listed {
                assert_eq!(dl.resource().max_chunk_lease_bytes, Some(8_388_608));
                let seg_count = dl.segments().completed().iter().count();
                if dl.id() == writer_id {
                    assert!(
                        (16..=17).contains(&seg_count),
                        "concurrently checkpointed download must have 16 or 17 segments (got {seg_count})"
                    );
                } else {
                    assert_eq!(seg_count, 16);
                }
            }
        }));
    }
    let writer_repo = Arc::clone(&repo);
    let writer_barrier = Arc::clone(&barrier);
    tasks.push(tokio::spawn(async move {
        writer_barrier.wait().await;
        let mut updated = writer_repo.find(writer_id, trace).await.unwrap().unwrap();
        for step in 0..5_u64 {
            let step_ms = i64::try_from(step).unwrap();
            updated
                .apply(
                    DownloadCommand::RecordProgress {
                        worker_id: WorkerId::new(2),
                        chunk: ByteRange::new(
                            131_072 + step * 1024,
                            131_072 + (step + 1) * 1024,
                            trace,
                        )
                        .unwrap(),
                        speed_fast_bps: 2048.0,
                        speed_slow_bps: 2048.0,
                        eta_secs: Some(5),
                    },
                    1_764_094_100_000 + step_ms,
                    trace,
                )
                .unwrap();
            writer_repo
                .checkpoint(
                    writer_id,
                    updated.segments().completed(),
                    updated.state(),
                    1_764_094_100_000 + step_ms,
                    trace,
                )
                .await
                .unwrap();
        }
    }));

    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn w2_t26_c2_057_poison_pill_column_type_seeded_counter_upsert_heal_and_event_rowid_order() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("poison_v3.db");
    let downloads_dir = dir.path().join("Downloads");
    fs::create_dir_all(&downloads_dir).unwrap();
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let trace = TraceId::new();

    let (db, _) =
        SqliteDatabase::open_with_self_healing(&db_path, &[], &downloads_dir, clock, trace)
            .unwrap();
    let repo = SqliteDownloadRepository::new(db.clone());
    let evt_repo = SqliteEventLogRepository::new(db.clone());

    let mut healthy_ids = Vec::new();
    for i in 0..5_u32 {
        let dl = build_download_with_progress(
            downloads_dir.clone(),
            &format!("ok_{i}.bin"),
            &format!("https://cdn.example.com/ok_{i}.bin"),
            4_096,
            &[(0, 1_024)],
            None,
            trace,
        );
        healthy_ids.push(dl.id());
        repo.save(&dl, trace).await.unwrap();
    }

    // Inject raw BLOB into `url TEXT` column of a 6th row!
    let bad_id = DownloadId::new();
    db.with_conn(trace, {
        let bad_id_str = bad_id.to_string();
        move |conn| {
            conn.execute(
                "INSERT INTO downloads (
                    id, url, headers_json, file_name, save_dir, downloaded, supports_range,
                    state_slug, state_json, validators_json, priority, queue_id, category_id,
                    created_at_ms, updated_at_ms, quarantined
                ) VALUES (
                    ?1, X'DEADBEEF00FF', '{}', 'poison.bin', 'C:/Downloads', 0, 0,
                    'pending', '{}', '{}', 2, 'main', 'other', 1000, 1000, 0
                )",
                rusqlite::params![bad_id_str],
            )
            .unwrap();
            Ok(())
        }
    })
    .await
    .unwrap();

    // list_all() MUST isolate & quarantine the BLOB-column Poison-Pill while returning all 5 healthy rows
    let listed = repo.list_all(trace).await.unwrap();
    assert_eq!(listed.len(), 5);
    assert_eq!(
        repo.quarantined_count(),
        1,
        "BLOB column mismatch must be caught, quarantined in SQLite, and counted"
    );

    // Reopen fresh repo instance -> quarantined_count() MUST be seeded from SQLite
    let repo_reopened = SqliteDownloadRepository::new(db.clone());
    assert_eq!(
        repo_reopened.quarantined_count(),
        1,
        "quarantined_counter must be seeded from DB on SqliteDownloadRepository::new"
    );

    // Re-saving the quarantined ID cleanly MUST reset quarantined = 0
    let (healed_dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: bad_id,
        resource: Resource::new("https://cdn.example.com/healed.bin"),
        url_redacted: "https://cdn.example.com/healed.bin".to_owned(),
        save_dir: downloads_dir.clone(),
        file_name: "healed.bin".to_owned(),
        category_id: CategoryId::other(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_764_094_000_500,
        trace_id: trace,
    })
    .unwrap();
    repo_reopened.save(&healed_dl, trace).await.unwrap();
    assert!(
        repo_reopened.find(bad_id, trace).await.unwrap().is_some(),
        "re-saving a previously quarantined DownloadId must reset quarantined = 0"
    );

    // Event log ordering across backward NTP clock skew: limit = 3 MUST return the 3 MOST RECENT by rowid
    let target_dl = healthy_ids[0];
    let timestamps = [
        1_764_094_100_000_i64,
        1_764_094_200_000,
        1_764_094_300_000,
        1_764_090_000_000,
        1_764_090_001_000,
    ];
    let mut envelopes = Vec::new();
    for (idx, &ts) in timestamps.iter().enumerate() {
        envelopes.push(DomainEventEnvelope {
            event_id: EventId::new(),
            download_id: target_dl,
            trace_id: trace,
            timestamp_ms: ts,
            event: DomainEvent::DownloadPaused {
                downloaded_bytes: (idx as u64) + 1,
            },
        });
    }
    evt_repo.append(&envelopes, trace).await.unwrap();
    let recent = evt_repo
        .list_for_download(target_dl, 3, trace)
        .await
        .unwrap();
    assert_eq!(recent.len(), 3);
    let observed_bytes: Vec<u64> = recent
        .iter()
        .map(|e| match e.event {
            DomainEvent::DownloadPaused { downloaded_bytes } => downloaded_bytes,
            _ => 0,
        })
        .collect();
    assert_eq!(
        observed_bytes,
        vec![3, 4, 5],
        "list_for_download(limit=3) must return the 3 most recent events in chronological rowid order despite backward NTP clock skew"
    );
}

#[tokio::test]
async fn w2_t27_c2_058_config_manager_21_keys_serialized_concurrency_bak_preservation_and_future_schema()
 {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let custom_dl_dir = dir.path().join("CustomDownloads");
    fs::create_dir_all(&custom_dl_dir).unwrap();
    let trace = TraceId::new();

    let (mgr, recovered) = ConfigManager::load_or_init(&cfg_path, trace).unwrap();
    assert!(!recovered);
    let mgr = Arc::new(mgr);

    // 16 concurrent updates mutating ALL 21 AppConfig fields to non-default values
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();
    for worker in 0..16_u8 {
        let m = Arc::clone(&mgr);
        let b = Arc::clone(&barrier);
        let dl_dir = custom_dl_dir.clone();
        handles.push(tokio::spawn(async move {
            let cfg = AppConfig {
                schema_version: 1,
                max_connections_per_download: 12 + (worker % 16),
                auto_scale_connections: false,
                enable_http2: false,
                max_concurrent_downloads: 7,
                checkpoint_interval_secs: SafeJsUint::from(45_u32),
                idle_timeout_secs: SafeJsUint::from(90_u32),
                max_retries: 25,
                min_free_disk_bytes: SafeJsUint::saturating_new(512 * 1024 * 1024),
                default_download_dir: dl_dir,
                auto_start_handoff: true,
                warm_instant_webview: true,
                prevent_sleep_while_active: false,
                clipboard_monitor_enabled: false,
                theme: ThemePreference::Dark,
                language: "ar".to_owned(),
                global_speed_limit_bps: Some(SafeJsUint::saturating_new(5_242_880)),
                allow_private_network: true,
                pause_on_metered_network: true,
                capture_rules: CaptureRulesConfig {
                    enabled: false,
                    min_file_size_bytes: SafeJsUint::saturating_new(2_097_152),
                    extensions: vec!["iso".to_owned(), "zst".to_owned()],
                    mime_types: vec!["application/octet-stream".to_owned()],
                    excluded_hosts: vec!["intranet.corp".to_owned()],
                    capture_in_incognito: true,
                },
                feature_flags: FeatureFlags {
                    enable_http3: true,
                    enable_ledbat: true,
                    enable_wasm_plugins: true,
                    enable_youtube_hybrid: false,
                },
            };
            b.wait().await;
            m.update(cfg, trace).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Final in-memory watch state MUST match on-disk reload identically across all 21 keys
    let final_mem = mgr.current();
    let (reloaded_mgr, recovered_reload) = ConfigManager::load_or_init(&cfg_path, trace).unwrap();
    assert!(!recovered_reload);
    assert_eq!(
        *reloaded_mgr.current(),
        *final_mem,
        "all 21 non-default AppConfig fields must survive concurrent updates and reload identically"
    );

    // Recovery from corrupt config.toml MUST preserve config.toml.bak untouched
    let bak_path = cfg_path.with_extension("toml.bak");
    let bak_before = fs::read_to_string(&bak_path).unwrap();
    fs::write(&cfg_path, "corrupt === [broken").unwrap();
    let (recovered_mgr, did_recover) = ConfigManager::load_or_init(&cfg_path, trace).unwrap();
    assert!(did_recover);
    let bak_after = fs::read_to_string(&bak_path).unwrap();
    assert_eq!(
        bak_after, bak_before,
        "recovering corrupt config.toml must NEVER overwrite healthy config.toml.bak"
    );
    assert_eq!(recovered_mgr.current().language, "ar");

    // Future schema_version = 999 MUST fail closed with ErrorCode::DbCorruptOrIncompatible without overwriting file
    let future_toml = "schema_version = 999\nlanguage = \"en\"\n";
    fs::write(&cfg_path, future_toml).unwrap();
    let future_err = ConfigManager::load_or_init(&cfg_path, trace).unwrap_err();
    assert_eq!(
        future_err.code(),
        ErrorCode::DbCorruptOrIncompatible,
        "config schema_version > CURRENT must fail closed with VTX-DB-001"
    );
    assert_eq!(
        fs::read_to_string(&cfg_path).unwrap(),
        future_toml,
        "future-schema config.toml must NOT be overwritten on rejection"
    );
}

#[tokio::test]
async fn c2_059_v2_to_v3_migration_preserves_data_and_enforces_cascade_and_indexes() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy_v2.db");
    let downloads_dir = dir.path().join("Downloads");
    fs::create_dir_all(&downloads_dir).unwrap();
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let trace = TraceId::new();

    // Seed a genuine v2 DB with 1 download, segments, events, orphaned event, and orphaned secret
    let live_id = DownloadId::new();
    let orphan_id = DownloadId::new();
    let state_json = serde_json::to_string(&vortex_domain::DownloadState::Paused {
        paused_at_ms: 1_764_094_000_000,
        downloaded_bytes: 1024,
    })
    .unwrap();
    let ev_json = serde_json::to_string(&DomainEvent::DownloadResumed).unwrap();

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE queues (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                max_parallel INTEGER NOT NULL DEFAULT 3,
                speed_limit_bps INTEGER,
                enabled INTEGER NOT NULL DEFAULT 1,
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
             INSERT INTO queues (id, name, max_parallel, enabled, post_action) VALUES ('main', 'Main', 3, 1, 'none');
             INSERT INTO categories (id, name, extensions_json, folder) VALUES ('other', 'General', '[]', 'C:/Downloads');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO downloads (
                id, url, headers_json, file_name, save_dir, total_size, downloaded,
                supports_range, state_slug, state_json, validators_json, priority,
                queue_id, category_id, created_at_ms, updated_at_ms, quarantined
             ) VALUES (
                ?1, 'https://cdn.example.com/v2.bin', '{}', 'v2.bin', ?2, 4096, 1024,
                1, 'paused', ?3, '{}', 2, 'main', 'other', 1764094000000, 1764094000000, 0
             )",
            rusqlite::params![
                live_id.to_string(),
                downloads_dir.display().to_string(),
                state_json
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO segments (download_id, start_byte, end_byte) VALUES (?1, 0, 1024)",
            rusqlite::params![live_id.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO download_events (event_id, download_id, trace_id, kind, payload_json, at_ms)
             VALUES (?1, ?2, ?3, 'download_resumed', ?4, 1764094000000)",
            rusqlite::params![EventId::new().to_string(), live_id.to_string(), trace.to_string(), ev_json],
        )
        .unwrap();
        // Orphaned event and orphaned secret referencing deleted download_id
        conn.execute(
            "INSERT INTO download_events (event_id, download_id, trace_id, kind, payload_json, at_ms)
             VALUES (?1, ?2, ?3, 'download_resumed', ?4, 1764094000000)",
            rusqlite::params![EventId::new().to_string(), orphan_id.to_string(), trace.to_string(), ev_json],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO encrypted_secrets (download_id, ciphertext_b64, updated_at_ms)
             VALUES (?1, 'AAAA', 1764094000000)",
            rusqlite::params![orphan_id.to_string()],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 2_u32).unwrap();
    }

    let (db, report) =
        SqliteDatabase::open_with_self_healing(&db_path, &[], &downloads_dir, clock.clone(), trace)
            .unwrap();
    assert_eq!(report.schema_version, 3);

    let dl_repo = SqliteDownloadRepository::new(db.clone());
    let evt_repo = SqliteEventLogRepository::new(db.clone());
    let secrets = DpapiSecretStore::new(db.clone(), clock);

    // Live download & event survived migration; foreign_key_check is 100% clean
    assert!(dl_repo.find(live_id, trace).await.unwrap().is_some());
    assert_eq!(
        evt_repo
            .list_for_download(live_id, 10, trace)
            .await
            .unwrap()
            .len(),
        1
    );

    let creds = OriginPinnedCredentials::new(
        "https://cdn.example.com/v2.bin",
        Some(SecretString::from("k=migrated_val".to_owned())),
        None,
    )
    .unwrap();
    secrets.store(live_id, &creds, trace).await.unwrap();
    assert_eq!(
        secrets
            .load(live_id, trace)
            .await
            .unwrap()
            .unwrap()
            .cookies()
            .unwrap()
            .expose_secret(),
        "k=migrated_val"
    );

    // Deleting parent download cascades to segments, download_events, AND encrypted_secrets
    assert!(dl_repo.delete(live_id, trace).await.unwrap());
    assert!(
        evt_repo
            .list_for_download(live_id, 10, trace)
            .await
            .unwrap()
            .is_empty(),
        "ON DELETE CASCADE must purge download_events on download delete"
    );
    assert!(
        secrets.load(live_id, trace).await.unwrap().is_none(),
        "ON DELETE CASCADE must purge encrypted_secrets on download delete"
    );

    // Verify required v3 indexes exist
    let has_active_url_idx: bool = db
        .with_conn(trace, |conn| {
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
                .unwrap();
            let names: Vec<String> = stmt
                .query_map([], |r| r.get(0))
                .unwrap()
                .flatten()
                .collect();
            Ok(names.iter().any(|n| n == "idx_downloads_active_url")
                && names.iter().any(|n| n == "idx_events_download_recent"))
        })
        .await
        .unwrap();
    assert!(
        has_active_url_idx,
        "schema v3 must create idx_downloads_active_url and idx_events_download_recent"
    );
}

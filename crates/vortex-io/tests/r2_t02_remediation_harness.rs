//! `R2-T02` Adversarial Disk-I/O, Crash-Recovery, Durability & Concurrency Remediation Harness.
//!
//! Covers EVERY defect ID and verification gate on the `R2-T02` row of `docs/Tasks.md`:
//! - `C2-044` (`W2-T18`): Win32 IOCP heap-pinned `OVERLAPPED` cancel safety, `INVALID_FILE_SIZE` math, `finalize` handle lifetime
//! - `C2-045` (`BP01 §4.2`): Fail-closed handle-anchored `TH-29` guard, traversal/ADS/UNC/reserved names, read-only `read_existing_slice`
//! - `C2-046` (`W2-T19`): Monotonic epoch-fenced `SidecarCoordinator`, post-finalize fence, `16 MiB` `read_at` ceiling
//! - `C2-047` (`W2-T20`): Mount-point & UNC `volume_key`, `FAT16` (`2 GiB - 1`) before `FAT32`, atomic `reserve_guarded`, `LowDiskSpace` watchdog
//! - `C2-048` (`W2-T21`): Cancel-aware bounded `IntegrityVerifier` (`Semaphore(2)`, `4x2 MiB` pool, non-Rayon, `TH-29`)
//! - `C2-049` (`BP01 §4.2`): Duplicate `motw.rs` deleted (paired with `no_duplicate_motw_guard.rs`)
//! - `C2-050` (`W2-T22`): Strict `#[cfg(feature = "failpoints")]` zero-cost gate, Acquire/Release atomics, parallel `ScopedFailpoint`
//! - `C2-051` (`BP03 §5.2`): `AlignedSlabPool` `Semaphore` `EngineWriteBudget` (`32-64 MiB`) + zero-copy `Bytes::from_owner`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tempfile::tempdir;
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppEvent, EventBus, FileSink, FileSinkFactory, SidecarMetadata, VolumeSpaceLedger,
};
use vortex_domain::{ByteRange, Checksum, DownloadId, HashAlgorithm, RangeSet, ResumeValidators};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::{
    AlignedSlabPool, IntegrityVerifier, MAX_CONCURRENT_VERIFIERS, MAX_POOLED_HASH_BUFFERS,
    SECTOR_ALIGN_BYTES, SidecarCoordinator, SparseFileSinkFactory, VolumeSpaceManager,
    WIN32_INVALID_FILE_SIZE, decode_compressed_file_size, eval_failpoint, map_disk_io_error,
    spawn_disk_space_monitor_with_interval, volume_key,
};

struct RecordingEventBus {
    events: Mutex<Vec<AppEvent>>,
}

impl RecordingEventBus {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<AppEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl EventBus for RecordingEventBus {
    fn publish(&self, event: AppEvent) {
        self.events.lock().unwrap().push(event);
    }

    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<AppEvent> {
        let (_tx, rx) = tokio::sync::broadcast::channel(1);
        rx
    }
}

fn sample_sidecar(dir: &Path, file_name: &str, end: u64, updated_at_ms: i64) -> SidecarMetadata {
    let mut completed = RangeSet::new();
    if end > 0 {
        completed.insert(ByteRange::new(0, end, TraceId::new()).unwrap());
    }
    SidecarMetadata {
        version: 1,
        download_id: DownloadId::new(),
        url: "https://cdn.example.com/archive.bin".to_owned(),
        final_url: None,
        file_name: file_name.to_owned(),
        save_dir: dir.to_path_buf(),
        total_size: Some(end.max(1024)),
        supports_range: true,
        validators: ResumeValidators::default(),
        completed_ranges: completed,
        expected_hash: None,
        updated_at_ms,
    }
}

#[tokio::test]
async fn c2_044_w2_t18_win32_iocp_cancel_safety_and_compressed_size_math() {
    // (1) Verify `INVALID_FILE_SIZE` (`4 GiB - 1`) disambiguation in `decode_compressed_file_size`.
    assert_eq!(
        decode_compressed_file_size(WIN32_INVALID_FILE_SIZE, 0, 0),
        Ok(0xFFFF_FFFF)
    );
    assert_eq!(
        decode_compressed_file_size(WIN32_INVALID_FILE_SIZE, 1, 0),
        Ok(0x1_FFFF_FFFF)
    );
    assert_eq!(
        decode_compressed_file_size(WIN32_INVALID_FILE_SIZE, 0, 2),
        Err(2)
    );
    assert_eq!(decode_compressed_file_size(4096, 0, 2), Ok(4096));

    // (2) Structural check: heap-pinned IOCP dispatcher exists and unsafe OverlappedEventPool is gone.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let iocp_src = std::fs::read_to_string(manifest_dir.join("src").join("iocp.rs")).unwrap();
    assert!(
        iocp_src.contains("CreateIoCompletionPort")
            && iocp_src.contains("GetQueuedCompletionStatusEx")
            && iocp_src.contains("Box::into_raw"),
        "C2-044: iocp.rs must use CreateIoCompletionPort + GetQueuedCompletionStatusEx + Box::into_raw"
    );
    let sink_src = std::fs::read_to_string(manifest_dir.join("src").join("sink.rs")).unwrap();
    assert!(
        !sink_src.contains("OverlappedEventPool"),
        "C2-044: unsafe stack-OVERLAPPED OverlappedEventPool must be deleted from sink.rs"
    );

    // (3) 64 concurrent overlapped writes across tasks, abruptly cancelling 32 futures + exact SHA-256 on kept chunks.
    let dir = tempdir().unwrap();
    let temp_path = dir.path().join("iocp-stress.bin.vortex");
    let meta_path = dir.path().join("iocp-stress.bin.vortex.meta");
    let final_path = dir.path().join("iocp-stress.bin");
    let trace = TraceId::new();

    let factory = SparseFileSinkFactory::default();
    let sink = factory.open(&temp_path, &meta_path, trace).await.unwrap();
    let chunk_size: usize = 64 * 1024;
    let total_chunks: usize = 64;
    let total_bytes = (chunk_size * total_chunks) as u64;
    sink.prepare(Some(total_bytes), trace).await.unwrap();

    let mut keep_handles = Vec::new();
    let mut cancel_handles = Vec::new();
    for idx in 0..total_chunks {
        let s = Arc::clone(&sink);
        let offset = (idx * chunk_size) as u64;
        let fill = u8::try_from((idx % 251) + 1).unwrap();
        let data = Bytes::from(vec![fill; chunk_size]);
        let handle = tokio::spawn(async move { s.write_at(offset, data, trace).await });
        if idx % 2 == 1 {
            cancel_handles.push(handle);
        } else {
            keep_handles.push((idx, fill, handle));
        }
    }

    for (i, h) in cancel_handles.into_iter().enumerate() {
        if i % 4 == 0 {
            tokio::task::yield_now().await;
        }
        h.abort();
        let _ = h.await;
    }

    for (idx, fill, h) in keep_handles {
        h.await.unwrap().unwrap();
        let offset = (idx * chunk_size) as u64;
        let sample = sink.read_at(offset, 64, trace).await.unwrap();
        assert_eq!(&sample[..], &[fill; 64]);
    }

    let expected_hash = sink
        .verify_hash(HashAlgorithm::Sha256, trace)
        .await
        .unwrap();
    let final_size = sink.finalize(&final_path, trace).await.unwrap();
    assert_eq!(final_size, total_bytes);
    let actual_final_hash =
        IntegrityVerifier::compute_file_digest(&final_path, HashAlgorithm::Sha256, trace)
            .await
            .unwrap();
    assert_eq!(actual_final_hash, expected_hash);
}

#[tokio::test]
async fn c2_045_lexical_traversal_ads_reserved_names_and_unc_rejected() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let factory = SparseFileSinkFactory::default();

    let bad_paths = [
        dir.path().join("..").join("escape.vortex"),
        dir.path().join("payload.vortex:evil_ads"),
        dir.path().join("CON.vortex"),
        dir.path().join("CONIN$.vortex"),
        dir.path().join("NUL"),
        Path::new(r"\\127.0.0.1\c$\evil.vortex").to_path_buf(),
        Path::new(r"\\.\PhysicalDrive0").to_path_buf(),
    ];

    for bad in bad_paths {
        let meta = dir.path().join("bad.vortex.meta");
        let res = factory.open(&bad, &meta, trace).await;
        let err = res
            .err()
            .unwrap_or_else(|| panic!("C2-045: expected SecPolicyViolation for {}", bad.display()));
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "C2-045: wrong error code for {}",
            bad.display()
        );
    }
}

#[tokio::test]
async fn c2_046_w2_t19_epoch_fenced_sidecar_post_finalize_fence_and_read_at_16mib_cap() {
    let dir = tempdir().unwrap();
    let temp_path = dir.path().join("sidecar-race.bin.vortex");
    let meta_path = dir.path().join("sidecar-race.bin.vortex.meta");
    let final_path = dir.path().join("sidecar-race.bin");
    let trace = TraceId::new();

    let factory = SparseFileSinkFactory::default();
    let sink = factory
        .open_concrete_in_anchor(dir.path(), &temp_path, &meta_path, trace)
        .await
        .unwrap();
    sink.write_at(0, Bytes::from_static(b"PAYLOAD_FOR_SIDECAR"), trace)
        .await
        .unwrap();

    // (1) `read_at(0, 32 MiB)` and `u64::MAX` overflow MUST fail closed with BugInternalIsolated!
    let huge_err = sink.read_at(0, 32 * 1024 * 1024, trace).await.unwrap_err();
    assert_eq!(huge_err.code(), ErrorCode::BugInternalIsolated);
    let ovf_err = sink.read_at(u64::MAX, 64, trace).await.unwrap_err();
    assert_eq!(ovf_err.code(), ErrorCode::BugInternalIsolated);

    // (2) 16 concurrent `write_sidecar_fenced` tasks with shuffled epochs `1..=16`:
    //     epoch 16 wins deterministically with zero `.tmp` collisions!
    let coord = Arc::new(SidecarCoordinator::new(
        dir.path().to_path_buf(),
        dir.path().join("shuffled.vortex.meta"),
    ));
    let shuffled: [u64; 16] = [9, 2, 16, 4, 11, 1, 14, 7, 15, 3, 12, 6, 13, 8, 5, 10];
    let barrier = Arc::new(Barrier::new(shuffled.len()));
    let mut joins = tokio::task::JoinSet::new();
    for epoch in shuffled {
        let c = Arc::clone(&coord);
        let b = Arc::clone(&barrier);
        let sidecar = sample_sidecar(
            dir.path(),
            "shuffled.bin",
            epoch * 1024,
            epoch.cast_signed(),
        );
        joins.spawn(async move {
            b.wait().await;
            c.write_sidecar_fenced(&sidecar, epoch, trace).await
        });
    }
    while let Some(res) = joins.join_next().await {
        res.unwrap().unwrap();
    }
    let persisted: SidecarMetadata =
        serde_json::from_slice(&std::fs::read(dir.path().join("shuffled.vortex.meta")).unwrap())
            .unwrap();
    assert_eq!(
        persisted.updated_at_ms, 16,
        "C2-046: highest pre-finalize epoch 16 must win deterministically"
    );

    // (3) Delayed epoch 15 & epoch 99 writes AFTER `finalize()` MUST NOT resurrect `.vortex.meta`!
    let s10 = sample_sidecar(dir.path(), "sidecar-race.bin", 10, 10);
    sink.flush_durable_with_epoch(&s10, 10, trace)
        .await
        .unwrap();
    assert!(meta_path.exists());

    let final_size = sink.finalize(&final_path, trace).await.unwrap();
    assert_eq!(final_size, 19);
    assert!(!meta_path.exists());

    let delayed_15 = sample_sidecar(dir.path(), "sidecar-race.bin", 15, 15);
    sink.sidecar_coordinator()
        .write_sidecar_fenced(&delayed_15, 15, trace)
        .await
        .unwrap();
    let delayed_99 = sample_sidecar(dir.path(), "sidecar-race.bin", 99, 99);
    sink.sidecar_coordinator()
        .write_sidecar_fenced(&delayed_99, 99, trace)
        .await
        .unwrap();
    assert!(
        !meta_path.exists(),
        "C2-046: post-finalize sidecar write resurrected .vortex.meta!"
    );

    // (4) `verify_hash` after `finalize()` rejects cleanly instead of racing missing `.vortex`.
    let vh_err = sink
        .verify_hash(HashAlgorithm::Sha256, trace)
        .await
        .unwrap_err();
    assert_eq!(vh_err.code(), ErrorCode::BugInternalIsolated);
}

#[tokio::test]
async fn c2_047_w2_t20_unc_volume_key_fat16_locked_guards_and_low_disk_monitor() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();

    // (1) Distinct `\\?\UNC\` shares map to distinct normalized keys.
    let k1 = volume_key(Path::new(r"\\?\UNC\nas\media\a.bin"));
    let k2 = volume_key(Path::new(r"\\?\UNC\other\share\b.bin"));
    assert_ne!(k1, k2);
    assert_eq!(k1, r"\\NAS\MEDIA\");
    assert_eq!(k2, r"\\OTHER\SHARE\");

    // (2) `FAT16` and `FAT` cap at `2 GiB - 1`, strictly before `FAT32` (`4 GiB - 1`).
    let mgr = Arc::new(VolumeSpaceManager::new());
    let three_gib: u64 = 3 * 1024 * 1024 * 1024;
    for fs_name in ["FAT16", "FAT"] {
        mgr.set_simulated_fs_name(Some(fs_name.to_owned()));
        mgr.check_file_size_supported(dir.path(), i32::MAX as u64, trace)
            .unwrap();
        let err = mgr
            .check_file_size_supported(dir.path(), three_gib, trace)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiskFilesystemLimit);
    }
    mgr.set_simulated_fs_name(Some("FAT32".to_owned()));
    mgr.check_file_size_supported(dir.path(), three_gib, trace)
        .unwrap();
    assert_eq!(
        mgr.check_file_size_supported(dir.path(), u64::from(u32::MAX) + 1, trace)
            .unwrap_err()
            .code(),
        ErrorCode::DiskFilesystemLimit
    );

    // (3) 16 concurrent `reserve_guarded(100 MiB)` calls on a `500 MiB` volume -> at most 5 succeed,
    //     11 fail with DiskInsufficientSpace, `consume()` decrements atomically, Drop restores 100%.
    let mib = 1024 * 1024_u64;
    mgr.set_simulated_free_bytes(Some(500 * mib));
    let barrier = Arc::new(Barrier::new(16));
    let mut joins = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let m = Arc::clone(&mgr);
        let b = Arc::clone(&barrier);
        let p = dir.path().to_path_buf();
        joins.spawn(async move {
            b.wait().await;
            m.reserve_guarded_async(p, 100 * mib, 0, trace).await
        });
    }
    let mut guards = Vec::new();
    let mut rejected = 0_usize;
    while let Some(res) = joins.join_next().await {
        match res.unwrap() {
            Ok(g) => guards.push(g),
            Err(e) => {
                assert_eq!(e.code(), ErrorCode::DiskInsufficientSpace);
                rejected += 1;
            }
        }
    }
    assert_eq!(
        guards.len(),
        5,
        "C2-047: expected exactly 5 guards on 500 MiB"
    );
    assert_eq!(rejected, 11);
    assert_eq!(mgr.reserved_on_volume(dir.path()), 500 * mib);

    guards[0].consume(40 * mib);
    assert_eq!(guards[0].remaining_bytes(), 60 * mib);
    assert_eq!(mgr.reserved_on_volume(dir.path()), 460 * mib);

    drop(guards);
    assert_eq!(
        mgr.reserved_on_volume(dir.path()),
        0,
        "C2-047: dropping SpaceReservationGuards must restore 100% of volume reservation"
    );

    // (4) `NotFound` maps to `DiskPartialFileMissing` (not DiskVolumeDisconnected/DiskFileLocked).
    let nf_err = map_disk_io_error(
        &std::io::Error::from(std::io::ErrorKind::NotFound),
        &dir.path().join("missing.vortex"),
        trace,
    );
    assert_eq!(nf_err.code(), ErrorCode::DiskPartialFileMissing);

    // (5) `LowDiskSpace` watchdog offloads to blocking pool and emits AppEvent::LowDiskSpace.
    mgr.set_simulated_free_bytes(Some(64 * mib));
    let bus = Arc::new(RecordingEventBus::new());
    let (tx, rx) = tokio::sync::watch::channel(false);
    let monitor = spawn_disk_space_monitor_with_interval(
        Arc::clone(&mgr) as Arc<dyn VolumeSpaceLedger>,
        dir.path().to_path_buf(),
        256 * mib,
        Duration::from_millis(10),
        Arc::clone(&bus) as Arc<dyn EventBus>,
        rx,
    );
    tokio::time::sleep(Duration::from_millis(35)).await;
    let _ = tx.send(true);
    monitor.await.unwrap();
    assert!(
        bus.snapshot().iter().any(
            |ev| matches!(ev, AppEvent::LowDiskSpace { free_bytes, .. } if *free_bytes == 64 * mib)
        ),
        "C2-047: disk space monitor must emit AppEvent::LowDiskSpace"
    );
}

#[tokio::test]
async fn c2_048_w2_t21_integrity_verifier_semaphore_pool_cancellation_and_th29() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();

    // Create a deterministic 16 MiB file for concurrent verification & cancellation tests.
    let file_path = dir.path().join("verify-16mib.bin");
    let block = vec![0x3C_u8; 1024 * 1024];
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&file_path).unwrap();
        for _ in 0..16 {
            f.write_all(&block).unwrap();
        }
        f.sync_all().unwrap();
    }
    let expected_b3 =
        IntegrityVerifier::compute_file_digest(&file_path, HashAlgorithm::Blake3, trace)
            .await
            .unwrap();
    let checksum = Checksum::new(HashAlgorithm::Blake3, &expected_b3).unwrap();

    // Launch 6 concurrent `verify_file_cancellable` tasks; cancel #1 promptly and verify concurrency <= 2.
    let cancel_1 = CancellationToken::new();
    let cancel_1_trigger = cancel_1.clone();
    let peak_active = Arc::new(AtomicUsize::new(0));
    let peak_sampler = Arc::clone(&peak_active);
    let stop_sampler = CancellationToken::new();
    let stop_sampler_bg = stop_sampler.clone();
    let sampler = tokio::spawn(async move {
        while !stop_sampler_bg.is_cancelled() {
            let cur = IntegrityVerifier::active_verifier_count();
            peak_sampler.fetch_max(cur, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });

    let mut handles = Vec::new();
    for idx in 0..6_usize {
        let p = file_path.clone();
        let cs = checksum.clone();
        let tok = if idx == 0 {
            cancel_1.clone()
        } else {
            CancellationToken::new()
        };
        handles.push((
            idx,
            tokio::spawn(async move {
                IntegrityVerifier::verify_file_cancellable(&p, &cs, tok, trace).await
            }),
        ));
    }

    // Cancel task #0 immediately (or within 1ms).
    let cancel_start = Instant::now();
    cancel_1_trigger.cancel();

    let mut cancelled_elapsed = None;
    for (idx, h) in handles {
        let res = h.await.unwrap();
        if idx == 0 {
            // Task #0 either cancelled promptly or completed cleanly if it raced ahead; pre-cancelled token test below guarantees Err!
            if res.is_err() {
                cancelled_elapsed = Some(cancel_start.elapsed());
            }
        } else {
            assert_eq!(res.unwrap(), expected_b3);
        }
    }
    stop_sampler.cancel();
    let _ = sampler.await;

    assert!(
        peak_active.load(Ordering::Relaxed) <= MAX_CONCURRENT_VERIFIERS,
        "C2-048: active verifiers exceeded Semaphore(2) cap"
    );
    assert!(
        IntegrityVerifier::pooled_buffer_count() <= MAX_POOLED_HASH_BUFFERS,
        "C2-048: buffer pool exceeded 4x2 MiB cap"
    );
    if let Some(dt) = cancelled_elapsed {
        assert!(
            dt < Duration::from_secs(1),
            "cancelled verifier stalled: {dt:?}"
        );
    }

    // Pre-cancelled token MUST abort immediately without touching disk.
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let err = IntegrityVerifier::verify_file_cancellable(&file_path, &checksum, pre_cancel, trace)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::BugInternalIsolated);

    // NTFS directory junction rejection (`C2-045` + `C2-048`).
    #[cfg(windows)]
    {
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.bin"), b"SECRET").unwrap();
        let junction = dir.path().join("junc");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.display().to_string(),
                &outside.display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let err = IntegrityVerifier::compute_file_digest(
            &junction.join("secret.bin"),
            HashAlgorithm::Sha256,
            trace,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }
}

#[test]
fn c2_050_w2_t22_failpoints_default_noop_and_parallel_scoped_isolation() {
    let trace = TraceId::new();

    #[cfg(not(feature = "failpoints"))]
    {
        assert!(eval_failpoint("io.write_at", trace).is_ok());
        assert!(eval_failpoint("io.rename_sharing_violation", trace).is_ok());
    }

    #[cfg(feature = "failpoints")]
    {
        use std::sync::Barrier as StdBarrier;
        use vortex_io::{FailAction, ScopedFailpoint};

        let barrier = Arc::new(StdBarrier::new(8));
        let mut threads = Vec::new();
        for idx in 0..8_usize {
            let b = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                let name = format!("io.parallel_scoped_test_{idx}");
                b.wait();
                let guard = ScopedFailpoint::arm(
                    name.clone(),
                    FailAction::CountedError {
                        code: ErrorCode::DiskFileLocked,
                        remaining: 1,
                    },
                );
                let first = eval_failpoint(&name, trace).unwrap_err();
                assert_eq!(first.code(), ErrorCode::DiskFileLocked);
                // CountedError exhausted -> subsequent eval succeeds!
                assert!(eval_failpoint(&name, trace).is_ok());
                drop(guard);
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        for idx in 0..8_usize {
            assert!(eval_failpoint(&format!("io.parallel_scoped_test_{idx}"), trace).is_ok());
        }
    }
}

#[tokio::test]
async fn c2_051_bp03_aligned_slab_pool_from_owner_budget_and_zero_steady_state_alloc() {
    let trace = TraceId::new();
    let pool = AlignedSlabPool::new(64 * 1024, 4);
    assert_eq!(pool.slab_bytes(), 64 * 1024);
    assert_eq!(pool.max_slabs(), 4);
    assert_eq!(pool.total_budget_bytes(), 4 * 64 * 1024);
    assert_eq!(pool.available_slabs(), 4);

    let cancel = CancellationToken::new();
    let mut frozen_slabs = Vec::new();
    for i in 0..4_u8 {
        let mut slab = pool.acquire_slab(&cancel, trace).await.unwrap();
        assert!(slab.is_4k_aligned());
        assert!(slab.try_append(&vec![i + 1; 16 * 1024]));
        let bytes = slab.freeze();
        assert_eq!(bytes.len(), 16 * 1024);
        assert!(
            (bytes.as_ptr() as usize).is_multiple_of(SECTOR_ALIGN_BYTES),
            "C2-051: Bytes::from_owner must preserve 4 KiB pointer alignment with zero copy"
        );
        frozen_slabs.push(bytes);
    }

    assert_eq!(pool.available_slabs(), 0);
    assert!(
        pool.try_acquire_slab().is_none(),
        "C2-051: exhausted EngineWriteBudget must apply backpressure"
    );
    assert_eq!(pool.total_allocations(), 4);

    // 5th waiter cancels cleanly when cancelled while awaiting backpressure!
    let waiter_cancel = CancellationToken::new();
    let waiter_cancel_bg = waiter_cancel.clone();
    let pool_clone = pool.clone();
    let cancelled_waiter =
        tokio::spawn(async move { pool_clone.acquire_slab(&waiter_cancel_bg, trace).await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    waiter_cancel.cancel();
    assert!(cancelled_waiter.await.unwrap().is_err());

    // Dropping one frozen `Bytes` automatically returns BOTH the 4 KiB block and the Semaphore permit!
    let dropped = frozen_slabs.pop().unwrap();
    drop(dropped);
    assert_eq!(pool.available_slabs(), 1);
    assert_eq!(pool.pooled_free_count(), 1);

    let reused = pool.acquire_slab(&cancel, trace).await.unwrap();
    assert!(reused.is_4k_aligned());
    assert_eq!(
        pool.total_allocations(),
        4,
        "C2-051: steady-state reuse after Bytes drop must perform 0 new heap allocations"
    );
    drop(reused);
    drop(frozen_slabs);
    assert_eq!(pool.available_slabs(), 4);
    assert_eq!(pool.pooled_free_count(), 4);
}

#[tokio::test]
async fn adversarial_boundaries_zero_byte_unicode_overflow_and_zero_leakage_debug() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let factory = SparseFileSinkFactory::default();

    // (1) Zero-byte file lifecycle + non-ASCII Arabic/Unicode Windows filename.
    let temp_zero = dir.path().join("ملف-اختبار-Vortex-0B.bin.vortex");
    let meta_zero = dir.path().join("ملف-اختبار-Vortex-0B.bin.vortex.meta");
    let final_zero = dir.path().join("ملف-اختبار-Vortex-0B.bin");

    let sink = factory
        .open_concrete_in_anchor(dir.path(), &temp_zero, &meta_zero, trace)
        .await
        .unwrap();
    sink.prepare(Some(0), trace).await.unwrap();
    sink.write_at(0, Bytes::new(), trace).await.unwrap();
    assert!(sink.read_at(0, 0, trace).await.unwrap().is_empty());
    let sha_empty = sink
        .verify_hash(HashAlgorithm::Sha256, trace)
        .await
        .unwrap();
    assert_eq!(
        sha_empty,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // (2) Write offset overflow (`u64::MAX`) rejected cleanly.
    let ovf = sink
        .write_at(u64::MAX, Bytes::from_static(b"overflow"), trace)
        .await
        .unwrap_err();
    assert_eq!(ovf.code(), ErrorCode::BugInternalIsolated);

    // (3) Zero-Leakage Debug check: `%USERPROFILE%` scrubbed from Debug output!
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.is_empty()
    {
        let dbg_str = format!("{sink:?}");
        assert!(
            !dbg_str
                .to_ascii_lowercase()
                .contains(&profile.to_ascii_lowercase()),
            "Debug output leaked USERPROFILE: {dbg_str}"
        );
    }

    let final_len = sink.finalize(&final_zero, trace).await.unwrap();
    assert_eq!(final_len, 0);
    assert!(final_zero.exists());
}

#[test]
fn non_blocking_current_thread_runtime_ticks_during_heavy_io_and_hashing() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempdir().unwrap();
        let temp_path = dir.path().join("ticker.bin.vortex");
        let meta_path = dir.path().join("ticker.bin.vortex.meta");
        let trace = TraceId::new();

        let factory = SparseFileSinkFactory::default();
        let sink = factory.open(&temp_path, &meta_path, trace).await.unwrap();
        let payload = Bytes::from(vec![0x5A_u8; 4 * 1024 * 1024]);
        sink.prepare(Some(payload.len() as u64), trace)
            .await
            .unwrap();

        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_bg = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(2));
            loop {
                iv.tick().await;
                ticks_bg.fetch_add(1, Ordering::Relaxed);
            }
        });

        for _ in 0..4 {
            sink.write_at(0, payload.clone(), trace).await.unwrap();
            let _ = sink
                .verify_hash(HashAlgorithm::Blake3, trace)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        ticker.abort();
        assert!(
            ticks.load(Ordering::Relaxed) >= 4,
            "current_thread Tokio ticker stalled during disk I/O & hashing"
        );
    });
}

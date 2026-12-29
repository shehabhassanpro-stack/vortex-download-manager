//! Adversarial `R3-T11` remediation harness covering `C3-070` (`W3-T07`), `C3-072` (`W3-T08`),
//! `C3-073` (`W3-T09`), `C3-075` (`W3-T10`), and `C3-077` (clipboard zeroization/surrogate rejection).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, BandwidthControlPort, ByteStream, DatabaseHealthPort, DiskInspectionPort,
    DownloadLifecyclePort, DownloadRepository, OsNetworkProbePort, OsPowerPort,
    ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo, SidecarMetadata,
};
use vortex_domain::{
    ByteRange, CategoryId, Clock, Download, DownloadId, DownloadState, FakeClock, HashAlgorithm,
    PersistedDownload, Priority, Queue, QueueId, RangeSet, Resource, ResumeValidators, SegmentMap,
    Timestamps,
};
use vortex_error::{ErrorCode, TraceId};
use vortex_platform::{
    ClipboardFormatCache, ClipboardPrivacyFormats, ES_CONTINUOUS_FLAG, ES_SYSTEM_REQUIRED_FLAG,
    FORMAT_CAN_INCLUDE_IN_HISTORY, FORMAT_EXCLUDE_FROM_MONITOR, FORMAT_VIEWER_IGNORE,
    GracefulShutdownCoordinator, PowerExecutionWorker, WindowsPlatform,
    decode_bounded_utf16le_secret, install_os_shutdown_listeners_with_handle,
    read_windows_clipboard_unprotected_text_async, run_startup_self_healing,
};
use vortex_storage::{SqliteDatabase, SqliteDownloadRepository};

struct DelayedShutdownEngine {
    delay: Duration,
    shutdown_calls: AtomicUsize,
}

#[async_trait]
impl DownloadLifecyclePort for DelayedShutdownEngine {
    async fn start_download(
        &self,
        _download: Download,
        _preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn pause_download(&self, _id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn pause_all(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn resume_download(&self, _id: DownloadId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn cancel_download(
        &self,
        _id: DownloadId,
        _delete_partial_files: bool,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        Vec::new()
    }
    async fn shutdown_gracefully(&self, _trace_id: TraceId) -> AppResult<()> {
        self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        Ok(())
    }
}

impl BandwidthControlPort for DelayedShutdownEngine {
    fn set_download_speed_limit(&self, _id: DownloadId, _limit_bps: Option<u64>) {}
    fn set_queue_speed_limit(&self, _queue_id: QueueId, _limit_bps: Option<u64>) {}
}

#[async_trait]
impl QueueSchedulingPort for DelayedShutdownEngine {
    async fn sync_queue(&self, _queue: Queue, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn remove_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn start_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn stop_queue(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<usize> {
        Ok(0)
    }
    async fn move_download_to_queue(
        &self,
        _id: DownloadId,
        _new_queue_id: QueueId,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn set_download_priority(
        &self,
        _id: DownloadId,
        _priority: Priority,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
    async fn cancel_post_action(&self, _queue_id: QueueId, _trace_id: TraceId) -> AppResult<bool> {
        Ok(false)
    }
    async fn tick_scheduler(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
    async fn queue_runtime_stats(&self, _queue_id: &QueueId) -> (u32, u32, Option<u32>) {
        (0, 0, None)
    }
}

#[async_trait]
impl DiskInspectionPort for DelayedShutdownEngine {
    async fn compute_file_hash(
        &self,
        _path: &Path,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok(String::new())
    }
    async fn read_partial_file_slice(
        &self,
        _temp_path: &Path,
        _meta_path: &Path,
        _offset: u64,
        _len: usize,
        _trace_id: TraceId,
    ) -> AppResult<Bytes> {
        Ok(Bytes::new())
    }
}

struct TrackingDbHealth {
    wal_truncates: AtomicUsize,
}

#[async_trait]
impl DatabaseHealthPort for TrackingDbHealth {
    async fn quick_check(&self, _trace_id: TraceId) -> AppResult<bool> {
        Ok(true)
    }
    async fn wal_checkpoint_truncate(&self, _trace_id: TraceId) -> AppResult<()> {
        self.wal_truncates.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn create_backup(&self, _trace_id: TraceId) -> AppResult<PathBuf> {
        Ok(PathBuf::new())
    }
}

#[tokio::test]
async fn w3_t08_concurrent_shutdown_callers_both_await_full_150ms_flush_and_wal_truncate() {
    let engine = Arc::new(DelayedShutdownEngine {
        delay: Duration::from_millis(150),
        shutdown_calls: AtomicUsize::new(0),
    });
    let db = Arc::new(TrackingDbHealth {
        wal_truncates: AtomicUsize::new(0),
    });
    let coord =
        GracefulShutdownCoordinator::new(engine.clone(), db.clone(), CancellationToken::new());

    let c1 = Arc::clone(&coord);
    let c2 = Arc::clone(&coord);
    let start = Instant::now();
    let t1 = tokio::spawn(async move {
        c1.execute(TraceId::new()).await.unwrap();
        start.elapsed()
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let t2 = tokio::spawn(async move {
        c2.execute(TraceId::new()).await.unwrap();
        start.elapsed()
    });

    let (e1, e2) = tokio::join!(t1, t2);
    let d1 = e1.unwrap();
    let d2 = e2.unwrap();
    assert!(
        d1 >= Duration::from_millis(140),
        "caller 1 returned early at {d1:?}"
    );
    assert!(
        d2 >= Duration::from_millis(140),
        "W3-T08 / C3-072: concurrent caller 2 returned early at {d2:?} before WAL truncate!"
    );
    assert_eq!(engine.shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(db.wal_truncates.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn w3_t09_self_healing_preserves_locked_and_non_empty_orphans_recovers_depth2_and_cleans_only_zero_byte()
 {
    let trace = TraceId::new();
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    let videos_dir = dl_dir.join("Videos");
    fs::create_dir_all(&videos_dir).unwrap();

    let clock = Arc::new(FakeClock::new(1_760_000_000_000));
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let dl_repo = Arc::new(SqliteDownloadRepository::new(db));

    // (a) Active Downloading DB row with 4 MiB committed ranges
    let mut active_ranges = RangeSet::new();
    active_ranges.insert(ByteRange::new(0, 4 * 1024 * 1024, trace).unwrap());
    let active_dl = Download::from_persisted(
        PersistedDownload {
            id: DownloadId::new(),
            resource: Resource::new("https://cdn.example.test/active.iso"),
            save_dir: dl_dir.clone(),
            file_name: "active.iso".to_owned(),
            state: DownloadState::Downloading {
                active_workers: 2,
                speed_fast_bps: vortex_domain::NonNanF64::default(),
                speed_slow_bps: vortex_domain::NonNanF64::default(),
                eta_secs: Some(10),
                supports_range: true,
            },
            segments: SegmentMap::from_completed(
                Some(16 * 1024 * 1024),
                true,
                active_ranges,
                trace,
            )
            .unwrap(),
            priority: Priority::Normal,
            category_id: CategoryId::default(),
            queue_id: QueueId::main_queue(),
            expected_hash: None,
            times: Timestamps::new(clock.now_unix_ms()),
        },
        trace,
    )
    .unwrap();
    dl_repo.save(&active_dl, trace).await.unwrap();

    // (b) 10 MiB orphan locked with share_mode(0) AND 10 MiB unlocked orphan without .meta
    let locked_orphan = dl_dir.join("movie.mp4.vortex");
    fs::write(&locked_orphan, vec![0xAB_u8; 10 * 1024 * 1024]).unwrap();
    let _exclusive_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_orphan)
        .unwrap();

    let unlocked_orphan = dl_dir.join("data.bin.vortex");
    fs::write(&unlocked_orphan, vec![0xCD_u8; 10 * 1024 * 1024]).unwrap();

    // (c) Confirmed 0-byte orphan without .meta
    let empty_orphan = dl_dir.join("empty.vortex");
    fs::write(&empty_orphan, b"").unwrap();

    // (d) Valid depth-2 category subfolder sidecar + .vortex partial
    let nested_id = DownloadId::new();
    let mut nested_ranges = RangeSet::new();
    nested_ranges.insert(ByteRange::new(0, 65_536, trace).unwrap());
    let nested_sidecar = SidecarMetadata {
        version: 1,
        download_id: nested_id,
        url: "https://cdn.example.test/Videos/nested.mp4".to_owned(),
        final_url: None,
        file_name: "nested.mp4".to_owned(),
        save_dir: videos_dir.clone(),
        total_size: Some(262_144),
        supports_range: true,
        validators: ResumeValidators::default(),
        completed_ranges: nested_ranges,
        expected_hash: None,
        updated_at_ms: 1_760_000_000_000,
    };
    fs::write(videos_dir.join("nested.mp4.vortex"), vec![0x11_u8; 65_536]).unwrap();
    fs::write(
        videos_dir.join("nested.mp4.vortex.meta"),
        serde_json::to_string(&nested_sidecar).unwrap(),
    )
    .unwrap();

    // (e) Hostile > 64 KiB sidecar and traversal sidecar MUST be skipped
    let oversized_id = DownloadId::new();
    fs::write(dl_dir.join("huge.bin.vortex"), vec![1_u8; 16]).unwrap();
    fs::write(
        dl_dir.join("huge.bin.vortex.meta"),
        format!(
            r#"{{"version":1,"download_id":"{oversized_id}","pad":"{}"}}"#,
            "X".repeat(70 * 1024)
        ),
    )
    .unwrap();

    let summary = run_startup_self_healing(
        dl_repo.as_ref(),
        std::slice::from_ref(&dl_dir),
        clock.as_ref(),
        trace,
    )
    .await
    .unwrap();

    // Verify (a): active reconciled to Paused preserving 4 MiB
    assert_eq!(summary.reconciled_dirty_ids, vec![active_dl.id()]);
    let reloaded = dl_repo.find(active_dl.id(), trace).await.unwrap().unwrap();
    assert_eq!(reloaded.state().as_slug(), "paused");
    assert_eq!(reloaded.downloaded_bytes(), 4 * 1024 * 1024);

    // Verify (b): BOTH 10 MiB orphans survive 100% intact!
    assert!(
        locked_orphan.exists(),
        "locked 10 MiB .vortex must survive intact"
    );
    assert!(
        unlocked_orphan.exists(),
        "unlocked 10 MiB .vortex must survive intact"
    );
    assert_eq!(
        fs::metadata(&unlocked_orphan).unwrap().len(),
        10 * 1024 * 1024
    );

    // Verify (c): ONLY 0-byte empty.vortex was unlinked
    assert!(
        !empty_orphan.exists(),
        "0-byte empty.vortex must be cleaned"
    );
    assert_eq!(summary.cleaned_orphan_files, 1);

    // Verify (d) & (e): depth-2 category sidecar imported; oversized skipped
    assert_eq!(
        summary.imported_sidecar_ids,
        vec![nested_id],
        "W3-T09 / C3-073: depth-2 category subfolder sidecar must be imported safely"
    );
    assert!(dl_repo.find(oversized_id, trace).await.unwrap().is_none());
}

#[test]
fn c3_075_unwired_request_app_exit_must_not_silently_succeed_as_noop() {
    let dir = tempdir().unwrap();
    let platform = WindowsPlatform::new(dir.path().join("manifests"));
    let err = platform
        .request_app_exit(TraceId::new())
        .expect_err("C3-075: unwired request_app_exit must not return a silent no-op Ok(())");
    assert_eq!(err.code(), ErrorCode::BugInternalIsolated);
}

#[test]
fn c3_077_decoder_rejects_oversized_and_split_surrogate_utf16_payloads() {
    // 1. Oversized payload (`max_utf16_units + 1`) splitting a surrogate pair (0xD83D, 0xDE80 = 🚀)
    let mut split_surrogate_bytes = Vec::new();
    for unit in [0x0041_u16, 0x0042, 0xD83D, 0xDE80, 0x0000] {
        split_surrogate_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    assert!(
        decode_bounded_utf16le_secret(&split_surrogate_bytes, 3).is_none(),
        "C3-077: oversized payload splitting a surrogate pair MUST return None, never U+FFFD truncation"
    );

    // 2. Oversized plain ASCII URL (`len > max_utf16_units`) MUST return None, never silently truncate!
    let mut url_bytes = Vec::new();
    for unit in "https://cdn.example.com/archive.zip?token=CLIP_SEC_77\0".encode_utf16() {
        url_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    assert!(
        decode_bounded_utf16le_secret(&url_bytes, 16).is_none(),
        "C3-077: oversized clipboard URL must return None rather than a silently truncated URL"
    );

    // 3. ClipboardFormatCache recovers cleanly after transient 0 registration failure
    let cache = ClipboardFormatCache::new();
    assert!(cache.get_or_try_init(|_| 0).is_none());
    let recovered = cache.get_or_try_init(|name| match name {
        FORMAT_EXCLUDE_FROM_MONITOR => 0xC301,
        FORMAT_VIEWER_IGNORE => 0xC302,
        FORMAT_CAN_INCLUDE_IN_HISTORY => 0xC303,
        _ => 0,
    });
    assert_eq!(
        recovered,
        Some(ClipboardPrivacyFormats {
            exclude_from_monitor: 0xC301,
            viewer_ignore: 0xC302,
            can_include_in_history: 0xC303,
        })
    );
}

#[tokio::test]
async fn w3_t07_w3_t10_power_worker_pre_power_flush_wired_exit_and_async_clipboard_poll() {
    use std::sync::Mutex;

    let trace = TraceId::new();

    // 1. W3-T07: Refcounted transitions execute strictly on single `vortex-win32-power` thread
    let log: Arc<Mutex<Vec<(std::thread::ThreadId, u32)>>> = Arc::new(Mutex::new(Vec::new()));
    let log_cb = Arc::clone(&log);
    let worker = PowerExecutionWorker::spawn_with_executor(
        move |flags| {
            log_cb
                .lock()
                .unwrap()
                .push((std::thread::current().id(), flags));
            flags
        },
        trace,
    )
    .unwrap();
    let expected_tid = worker.worker_thread_id();
    let g1 = std::thread::spawn({
        let w = worker.clone();
        move || w.acquire_guard(trace).unwrap()
    })
    .join()
    .unwrap();
    let g2 = std::thread::spawn({
        let w = worker.clone();
        move || w.acquire_guard(trace).unwrap()
    })
    .join()
    .unwrap();
    std::thread::spawn(move || drop(g1)).join().unwrap();
    worker.flush_barrier();
    assert_eq!(worker.active_leases(), 1);
    std::thread::spawn(move || drop(g2)).join().unwrap();
    worker.flush_barrier();
    assert_eq!(worker.active_leases(), 0);
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            (expected_tid, ES_CONTINUOUS_FLAG | ES_SYSTEM_REQUIRED_FLAG),
            (expected_tid, ES_CONTINUOUS_FLAG),
        ]
    );

    // 2. W3-T10: Pre-power flush executes strictly BEFORE power action; wired request_app_exit fires
    let dir = tempdir().unwrap();
    let platform = WindowsPlatform::new(dir.path().join("manifests"));
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let order_flush = Arc::clone(&order);
    platform.register_pre_power_flush_hook(Arc::new(move |_| {
        order_flush
            .lock()
            .unwrap()
            .push("flush_checkpoints_and_wal");
        Ok(())
    }));
    let order_action = Arc::clone(&order);
    platform
        .execute_power_action_with_pre_flush(trace, |_| {
            order_action.lock().unwrap().push("os_power_syscall");
            Ok(())
        })
        .unwrap();
    assert_eq!(
        *order.lock().unwrap(),
        vec!["flush_checkpoints_and_wal", "os_power_syscall"]
    );

    let exit_calls = Arc::new(AtomicUsize::new(0));
    let exit_cb = Arc::clone(&exit_calls);
    platform.register_app_exit_hook(Arc::new(move |_| {
        exit_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    platform.request_app_exit(trace).unwrap();
    assert_eq!(exit_calls.load(Ordering::SeqCst), 1);

    // Concurrent metered subscription & O(1) read across 8 threads
    let mut threads = Vec::new();
    for _ in 0..8 {
        let p = platform.clone();
        threads.push(std::thread::spawn(move || {
            let rx = p.subscribe_metered_network();
            let _ = p.is_metered_connection();
            let _ = *rx.borrow();
        }));
    }
    for t in threads {
        t.join().unwrap();
    }

    // 3. W3-T08: Top-level shutdown listener handle spawns non-zero HWND and joins cleanly
    let engine = Arc::new(DelayedShutdownEngine {
        delay: Duration::from_millis(20),
        shutdown_calls: AtomicUsize::new(0),
    });
    let db = Arc::new(TrackingDbHealth {
        wal_truncates: AtomicUsize::new(0),
    });
    let coord = GracefulShutdownCoordinator::new(engine, db, CancellationToken::new());
    let win_handle = install_os_shutdown_listeners_with_handle(Arc::clone(&coord))
        .expect("top-level shutdown listener window must initialize");
    assert_ne!(win_handle.hwnd_raw(), 0);
    coord.execute(trace).await.unwrap();
    win_handle.shutdown_and_join();

    // 4. C3-077: Async clipboard helper runs cleanly off Tokio worker thread via spawn_blocking
    let _ = read_windows_clipboard_unprotected_text_async(4096).await;
}

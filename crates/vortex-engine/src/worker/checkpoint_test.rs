//! Dedicated unit test suite for `worker::checkpoint` (`ADR-008`, `ADR-022`, `C2-035`, `C2-040`, `C2-043`).

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
mod checkpoint_unit_tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;
    use tempfile::tempdir;
    use tokio::sync::{Notify, Semaphore, watch};
    use vortex_application::{
        AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream,
        DesktopShellPort, DownloadRepository, EventBus, FileSink, NativeHostRegistryPort,
        OriginPinnedCredentials, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
        OsSecurityPort, ProbeOutcome, ResourceRequest, SecretStore, SidecarMetadata,
        SleepInhibitorGuard, TransportMetrics,
    };
    use vortex_domain::{
        ByteRange, CategoryId, Clock, Download, DownloadCommand, DownloadId, FakeClock,
        HashAlgorithm, Priority, QueueId, RangeSet, Resource,
    };
    use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
    use vortex_io::SparseFileSinkFactory;
    use vortex_observability::SecretString;
    use vortex_storage::{SqliteDatabase, SqliteDownloadRepository, SqliteEventLogRepository};

    use super::super::{
        CheckpointCoordinator, execute_durable_checkpoint, resolve_checkpoint_join,
    };
    use crate::actors::{BroadcastEventBus, PersistenceHandle};
    use crate::host_capability::SmartHostProfileCache;
    use crate::rate_limiter::HierarchicalRateLimiter;
    use crate::worker::{EngineContext, TOTAL_WRITE_PERMITS};

    struct NoopSleep;
    impl SleepInhibitorGuard for NoopSleep {}
    struct DummyPlatform;
    impl OsIdentityPort for DummyPlatform {
        fn current_user_sid(&self, _: TraceId) -> AppResult<String> {
            Ok("S-1-5-21-CP".to_owned())
        }
    }
    impl OsPowerPort for DummyPlatform {
        fn acquire_sleep_inhibitor(&self, _: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
            Ok(Box::new(NoopSleep))
        }
        fn request_system_sleep(&self, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_system_shutdown(&self, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_app_exit(&self, _: TraceId) -> AppResult<()> {
            Ok(())
        }
    }
    #[async_trait]
    impl OsSecurityPort for DummyPlatform {
        async fn apply_motw_and_av_scan(
            &self,
            _: &Path,
            _: &str,
            _: Option<&str>,
            _: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        fn enforce_owner_only_dir_acl(&self, _: &Path, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn verify_open_file_handle(
            &self,
            _: &std::fs::File,
            anchor: &Path,
            _: TraceId,
        ) -> AppResult<PathBuf> {
            Ok(anchor.to_path_buf())
        }
        fn bind_pid_to_kill_on_close_job(
            &self,
            _: u32,
            _: TraceId,
        ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
            struct NoopJob;
            impl vortex_application::ChildJobGuard for NoopJob {}
            Ok(Box::new(NoopJob))
        }
    }
    impl NativeHostRegistryPort for DummyPlatform {
        fn register_native_hosts(
            &self,
            _: &Path,
            _: &[String],
            _: TraceId,
        ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
            Ok(vec![])
        }
        fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
            vec![]
        }
    }
    impl OsNetworkProbePort for DummyPlatform {
        fn is_internet_available(&self) -> bool {
            true
        }
        fn is_metered_connection(&self) -> bool {
            false
        }
    }
    impl DesktopShellPort for DummyPlatform {
        fn free_disk_bytes(&self, _: &Path, _: TraceId) -> Option<u64> {
            None
        }
        fn pick_folder(&self, _: Option<&Path>, _: TraceId) -> AppResult<Option<PathBuf>> {
            Ok(None)
        }
        fn reveal_in_file_manager(&self, _: &Path, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_file_safely(&self, _: &Path, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_url_in_browser(&self, _: &str, _: TraceId) -> AppResult<()> {
            Ok(())
        }
    }
    impl OsClipboardPort for DummyPlatform {
        fn clipboard_sequence_number(&self) -> u32 {
            0
        }
        fn read_clipboard_unprotected_text(&self, _: usize) -> Option<SecretString> {
            None
        }
        fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
            dest.fill(0xA5);
            Ok(())
        }
    }

    struct DummySecrets;
    #[async_trait]
    impl SecretStore for DummySecrets {
        async fn store(
            &self,
            _: DownloadId,
            _: &OriginPinnedCredentials,
            _: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        async fn load(
            &self,
            _: DownloadId,
            _: TraceId,
        ) -> AppResult<Option<OriginPinnedCredentials>> {
            Ok(None)
        }
        async fn delete(&self, _: DownloadId, _: TraceId) -> AppResult<()> {
            Ok(())
        }
    }

    struct DummySource;
    #[async_trait]
    impl ByteSource for DummySource {
        async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
            Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "unused",
            ))
        }
        async fn open_range(
            &self,
            req: &ResourceRequest,
            _: ByteRange,
        ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
            Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "unused",
            ))
        }
        fn report_slow_peer(&self, _: std::net::IpAddr) {}
        fn quarantine_slow_peer(&self, _: &str, _: std::net::IpAddr, _: Duration) {}
    }

    struct SpyCheckpointSink {
        fenced_epochs: Mutex<Vec<(u64, bool, u64)>>,
        fenced_cancelled: AtomicBool,
        fail_flush: AtomicBool,
        block_flush: Option<Arc<Notify>>,
        flush_entered: Arc<Notify>,
    }

    impl SpyCheckpointSink {
        fn new(block_flush: Option<Arc<Notify>>) -> Arc<Self> {
            Arc::new(Self {
                fenced_epochs: Mutex::new(Vec::new()),
                fenced_cancelled: AtomicBool::new(false),
                fail_flush: AtomicBool::new(false),
                block_flush,
                flush_entered: Arc::new(Notify::new()),
            })
        }

        fn recorded_epochs(&self) -> Vec<(u64, bool, u64)> {
            self.fenced_epochs.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl FileSink for SpyCheckpointSink {
        async fn prepare(&self, _: Option<u64>, _: TraceId) -> AppResult<bool> {
            Ok(true)
        }
        async fn truncate_to_zero(&self, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn write_at(&self, _: u64, _: Bytes, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn read_at(&self, _: u64, _: usize, _: TraceId) -> AppResult<Bytes> {
            Ok(Bytes::new())
        }
        async fn flush_durable(&self, _: &SidecarMetadata, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn flush_durable_concurrent(&self, _: &SidecarMetadata, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn flush_durable_fenced(
            &self,
            sidecar: &SidecarMetadata,
            epoch: u64,
            concurrent: bool,
            trace_id: TraceId,
        ) -> AppResult<()> {
            self.flush_entered.notify_waiters();
            if let Some(gate) = &self.block_flush {
                gate.notified().await;
            }
            if self.fail_flush.load(Ordering::SeqCst) {
                return Err(VortexError::coded(
                    ErrorCode::DiskInsufficientSpace,
                    trace_id,
                    "injected ENOSPC on fenced flush",
                ));
            }
            let total = sidecar.completed_ranges.total_bytes();
            self.fenced_epochs
                .lock()
                .unwrap()
                .push((epoch, concurrent, total));
            Ok(())
        }
        async fn fence_cancelled(&self) {
            self.fenced_cancelled.store(true, Ordering::SeqCst);
        }
        async fn verify_hash(&self, _: HashAlgorithm, _: TraceId) -> AppResult<String> {
            Ok(String::new())
        }
        async fn finalize(&self, _: &Path, _: TraceId) -> AppResult<u64> {
            Ok(0)
        }
    }

    fn build_cp_ctx(
        dir: &Path,
        clock: Arc<FakeClock>,
        cfg: AppConfig,
    ) -> (
        EngineContext,
        Arc<SqliteDownloadRepository>,
        tokio::task::JoinHandle<()>,
    ) {
        let trace = TraceId::new();
        let (db, _) = SqliteDatabase::open_with_self_healing(
            &dir.join("cp.db"),
            &[],
            dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
        let ev_repo = Arc::new(SqliteEventLogRepository::new(db));
        let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
        let (persistence, p_join) = PersistenceHandle::spawn(repo.clone(), ev_repo, bus);
        let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
        let ctx = EngineContext {
            byte_source: Arc::new(DummySource),
            sink_factory: Arc::new(SparseFileSinkFactory::default()),
            persistence,
            secret_store: Arc::new(DummySecrets),
            platform: Arc::new(DummyPlatform),
            clock: clock.clone(),
            config_rx: cfg_rx,
            host_capabilities: Arc::new(SmartHostProfileCache::new(clock.clone())),
            rate_limiter: Arc::new(HierarchicalRateLimiter::new(None, clock)),
            bbr_saturation_rollbacks: Arc::new(AtomicU64::new(0)),
            write_budget: Arc::new(Semaphore::new(TOTAL_WRITE_PERMITS)),
        };
        (ctx, repo, p_join)
    }

    fn make_downloading(dir: &Path, total: u64, trace: TraceId) -> Download {
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new("https://cp.example/file.bin"),
            url_redacted: "https://cp.example/file.bin".to_owned(),
            save_dir: dir.to_path_buf(),
            file_name: "file.bin".to_owned(),
            category_id: CategoryId::other(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: trace,
        })
        .unwrap();
        let _ = dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
        let _ = dl
            .apply(
                DownloadCommand::CompleteProbe {
                    total_size: Some(total),
                    supports_range: true,
                    validators: vortex_domain::ResumeValidators::default(),
                    final_url: None,
                    resolved_file_name: None,
                    queue_full: false,
                    final_url_redacted: None,
                },
                1_020,
                trace,
            )
            .unwrap();
        dl
    }

    #[tokio::test]
    async fn maybe_spawn_paced_honors_60s_interval_128mib_dirty_threshold_and_single_inflight() {
        let dir = tempdir().unwrap();
        let trace = TraceId::new();
        let clock = Arc::new(FakeClock::new(10_000));
        let cfg = AppConfig {
            checkpoint_interval_secs: SafeJsUint::from(60_u32),
            ..AppConfig::default()
        };
        let (ctx, repo, p_join) = build_cp_ctx(dir.path(), clock.clone(), cfg.clone());
        let mut dl = make_downloading(dir.path(), 256 * 1024 * 1024, trace);
        repo.save(&dl, trace).await.unwrap();

        let spy = SpyCheckpointSink::new(None);
        let sink: Arc<dyn FileSink> = spy.clone();
        let mut coord = CheckpointCoordinator::new(&RangeSet::new(), clock.monotonic_ns());
        assert_eq!(coord.durable_total_bytes(), 0);

        // 1. Dirty 4 MiB (< 128 MiB) at t = 10s (< 60s configured interval) -> MUST NOT spawn!
        dl.record_completed_range(ByteRange::try_new(0, 4 * 1024 * 1024).unwrap(), trace)
            .unwrap();
        clock.advance_ms(10_000);
        coord.maybe_spawn_paced(&dl, &sink, &cfg, &ctx, trace);
        assert_eq!(spy.recorded_epochs().len(), 0);

        // 2. Advance to t = 60s -> spawns epoch 1 concurrently!
        clock.advance_ms(50_000);
        coord.maybe_spawn_paced(&dl, &sink, &cfg, &ctx, trace);
        coord.await_inflight(trace).await.unwrap();
        assert_eq!(coord.durable_total_bytes(), 4 * 1024 * 1024);
        assert_eq!(spy.recorded_epochs(), vec![(1, true, 4 * 1024 * 1024)]);

        // 3. Add 128 MiB dirty bytes and advance ONLY 4s -> triggers dirty-page threshold (epoch 2)!
        dl.record_completed_range(
            ByteRange::try_new(4 * 1024 * 1024, 132 * 1024 * 1024).unwrap(),
            trace,
        )
        .unwrap();
        clock.advance_ms(4_000);
        coord.maybe_spawn_paced(&dl, &sink, &cfg, &ctx, trace);
        coord.await_inflight(trace).await.unwrap();
        assert_eq!(coord.durable_total_bytes(), 132 * 1024 * 1024);
        assert_eq!(
            spy.recorded_epochs(),
            vec![(1, true, 4 * 1024 * 1024), (2, true, 132 * 1024 * 1024)]
        );

        let _ = ctx.persistence.shutdown_and_flush(trace).await;
        let _ = p_join.await;
    }

    #[tokio::test]
    async fn abort_and_fence_for_cancel_and_drop_abort_delayed_background_checkpoint() {
        let dir = tempdir().unwrap();
        let trace = TraceId::new();
        let clock = Arc::new(FakeClock::new(10_000));
        let cfg = AppConfig {
            checkpoint_interval_secs: SafeJsUint::from(5_u32),
            ..AppConfig::default()
        };
        let (ctx, repo, p_join) = build_cp_ctx(dir.path(), clock.clone(), cfg.clone());
        let mut dl = make_downloading(dir.path(), 8 * 1024 * 1024, trace);
        dl.record_completed_range(ByteRange::try_new(0, 2 * 1024 * 1024).unwrap(), trace)
            .unwrap();
        repo.save(&dl, trace).await.unwrap();

        let gate = Arc::new(Notify::new());
        let spy = SpyCheckpointSink::new(Some(Arc::clone(&gate)));
        let sink: Arc<dyn FileSink> = spy.clone();
        let mut coord = CheckpointCoordinator::new(&RangeSet::new(), clock.monotonic_ns());

        clock.advance_ms(6_000);
        coord.maybe_spawn_paced(&dl, &sink, &cfg, &ctx, trace);
        spy.flush_entered.notified().await;

        // Second `maybe_spawn_paced` while first is in-flight is a no-op (single-in-flight!)
        coord.maybe_spawn_paced(&dl, &sink, &cfg, &ctx, trace);

        // Cancel immediately aborts background task AND fences the sink permanently (`C2-035`)!
        coord.abort_and_fence_for_cancel(&sink).await;
        assert!(spy.fenced_cancelled.load(Ordering::SeqCst));
        assert_eq!(spy.recorded_epochs().len(), 0);

        // Also test `Drop` (`AbortOnDrop`) on a fresh coordinator with a blocked background task!
        let spy2 = SpyCheckpointSink::new(Some(Arc::new(Notify::new())));
        let sink2: Arc<dyn FileSink> = spy2.clone();
        let mut coord2 = CheckpointCoordinator::new(&RangeSet::new(), 0);
        coord2.maybe_spawn_paced(&dl, &sink2, &cfg, &ctx, trace);
        spy2.flush_entered.notified().await;
        drop(coord2);
        assert_eq!(spy2.recorded_epochs().len(), 0);

        let _ = ctx.persistence.shutdown_and_flush(trace).await;
        let _ = p_join.await;
    }

    #[tokio::test]
    async fn execute_durable_checkpoint_enforces_flush_before_commit_and_propagates_errors() {
        let dir = tempdir().unwrap();
        let trace = TraceId::new();
        let clock = Arc::new(FakeClock::new(20_000));
        let cfg = AppConfig::default();
        let (ctx, repo, p_join) = build_cp_ctx(dir.path(), clock.clone(), cfg);
        let mut dl = make_downloading(dir.path(), 4 * 1024 * 1024, trace);
        dl.record_completed_range(ByteRange::try_new(0, 1024 * 1024).unwrap(), trace)
            .unwrap();
        repo.save(&dl, trace).await.unwrap();

        let spy = SpyCheckpointSink::new(None);
        let sink: Arc<dyn FileSink> = spy.clone();

        // 1. Flush failure aborts BEFORE SQLite commit (`ADR-008` Flush-Before-Commit)!
        spy.fail_flush.store(true, Ordering::SeqCst);
        let completed = dl.segments().completed().clone();
        let err = execute_durable_checkpoint(&dl, &completed, 1, &sink, &ctx, vec![], trace)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiskInsufficientSpace);

        // 2. Clean flush writes exclusive epoch 2 (`concurrent = false`) and commits to SQLite!
        spy.fail_flush.store(false, Ordering::SeqCst);
        execute_durable_checkpoint(&dl, &completed, 2, &sink, &ctx, vec![], trace)
            .await
            .unwrap();
        assert_eq!(spy.recorded_epochs(), vec![(2, false, 1024 * 1024)]);

        // 3. Under `--features failpoints`, `engine::mid_checkpoint` fires between Flush & Commit!
        #[cfg(feature = "failpoints")]
        {
            let _fp = crate::failpoints::ScopedFailpoint::arm(
                "engine::mid_checkpoint",
                crate::failpoints::FailAction::CountedError {
                    code: ErrorCode::DbCorruptOrIncompatible,
                    remaining: 1,
                },
            );
            let fp_err = execute_durable_checkpoint(&dl, &completed, 3, &sink, &ctx, vec![], trace)
                .await
                .unwrap_err();
            assert_eq!(fp_err.code(), ErrorCode::DbCorruptOrIncompatible);
            assert_eq!(spy.recorded_epochs().len(), 2);
        }

        // 4. `resolve_checkpoint_join` maps task panics to `VTX-BUG-001`!
        let panicking = tokio::spawn(async { panic!("simulated checkpoint panic") });
        let panic_err = resolve_checkpoint_join(panicking.await, trace).unwrap_err();
        assert_eq!(panic_err.code(), ErrorCode::BugInternalIsolated);

        let _ = ctx.persistence.shutdown_and_flush(trace).await;
        let _ = p_join.await;
    }

    #[test]
    fn next_epoch_is_strictly_monotonic() {
        let mut coord = CheckpointCoordinator::new(&RangeSet::new(), 0);
        assert_eq!(coord.next_epoch(), 1);
        assert_eq!(coord.next_epoch(), 2);
        assert_eq!(coord.next_epoch(), 3);
    }
}

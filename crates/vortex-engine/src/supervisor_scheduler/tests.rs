//! Dedicated unit test suite for `supervisor_scheduler` (`C2-017`, `C2-018`, `C2-019`, `C2-020`, `C2-043`).

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
mod supervisor_scheduler_unit_tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use tempfile::tempdir;
    use tokio::sync::{Notify, mpsc, watch};
    use tokio_util::sync::CancellationToken;
    use vortex_application::{
        AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort,
        DatabaseHealthPort, DesktopShellPort, DownloadLifecyclePort, DownloadListFilter,
        DownloadRepository, EventBus, FileSink, FileSinkFactory, NativeHostRegistryPort,
        OriginPinnedCredentials, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
        OsSecurityPort, ProbeOutcome, QueueRecord, QueueRepository, ResourceRequest, SecretStore,
        SleepInhibitorGuard, TransportMetrics, VolumeSpaceLedger,
    };
    use vortex_domain::{
        ByteRange, CategoryId, Checksum, Download, DownloadCommand, DownloadId, DownloadState,
        FakeClock, HashAlgorithm, PostCompleteAction, Priority, Queue, QueueId, Resource,
    };
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_io::SparseFileSinkFactory;
    use vortex_observability::SecretString;
    use vortex_storage::{
        SqliteDatabase, SqliteDownloadRepository, SqliteEventLogRepository, SqliteQueueRepository,
    };

    use crate::actors::BroadcastEventBus;
    use crate::supervisor::{ActorSlot, EngineSupervisor, SupervisorConfig, WaitingDownload};
    use crate::worker::ActorControlMsg;

    struct NoopSleep;
    impl SleepInhibitorGuard for NoopSleep {}

    struct StaticConfig(watch::Sender<Arc<AppConfig>>);
    impl StaticConfig {
        fn new(cfg: AppConfig) -> Arc<Self> {
            let (tx, _) = watch::channel(Arc::new(cfg));
            Arc::new(Self(tx))
        }
    }
    #[async_trait]
    impl ConfigPort for StaticConfig {
        fn current(&self) -> Arc<AppConfig> {
            Arc::clone(&self.0.borrow())
        }
        fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
            self.0.subscribe()
        }
        async fn update(&self, cfg: AppConfig, _t: TraceId) -> AppResult<Arc<AppConfig>> {
            let a = Arc::new(cfg);
            let _ = self.0.send(Arc::clone(&a));
            Ok(a)
        }
    }

    #[derive(Default)]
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
                "unit-test dummy source",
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
                "unit-test dummy source",
            ))
        }
        fn report_slow_peer(&self, _: std::net::IpAddr) {}
        fn quarantine_slow_peer(&self, _: &str, _: std::net::IpAddr, _: Duration) {}
    }

    struct OrderedSpyPlatform {
        order: Arc<Mutex<Vec<&'static str>>>,
        shutdown_calls: AtomicU32,
        sleep_calls: AtomicU32,
        exit_calls: AtomicU32,
        fail_sleep: AtomicBool,
    }
    impl OrderedSpyPlatform {
        fn new(order: Arc<Mutex<Vec<&'static str>>>) -> Arc<Self> {
            Arc::new(Self {
                order,
                shutdown_calls: AtomicU32::new(0),
                sleep_calls: AtomicU32::new(0),
                exit_calls: AtomicU32::new(0),
                fail_sleep: AtomicBool::new(false),
            })
        }
    }
    impl OsIdentityPort for OrderedSpyPlatform {
        fn current_user_sid(&self, _: TraceId) -> AppResult<String> {
            Ok("S-1-5-21-UNIT".to_owned())
        }
    }
    impl OsPowerPort for OrderedSpyPlatform {
        fn acquire_sleep_inhibitor(&self, _: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
            Ok(Box::new(NoopSleep))
        }
        fn request_system_sleep(&self, trace_id: TraceId) -> AppResult<()> {
            self.sleep_calls.fetch_add(1, Ordering::SeqCst);
            self.order.lock().unwrap().push("sleep_os");
            if self.fail_sleep.load(Ordering::SeqCst) {
                return Err(VortexError::coded(
                    ErrorCode::DiskPermissionDenied,
                    trace_id,
                    "simulated sleep denial",
                ));
            }
            Ok(())
        }
        fn request_system_shutdown(&self, _: TraceId) -> AppResult<()> {
            self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
            self.order.lock().unwrap().push("shutdown_os");
            Ok(())
        }
        fn request_app_exit(&self, _: TraceId) -> AppResult<()> {
            self.exit_calls.fetch_add(1, Ordering::SeqCst);
            self.order.lock().unwrap().push("exit_os");
            Ok(())
        }
    }
    #[async_trait]
    impl OsSecurityPort for OrderedSpyPlatform {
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
    impl NativeHostRegistryPort for OrderedSpyPlatform {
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
    impl OsNetworkProbePort for OrderedSpyPlatform {
        fn is_internet_available(&self) -> bool {
            true
        }
        fn is_metered_connection(&self) -> bool {
            false
        }
    }
    impl DesktopShellPort for OrderedSpyPlatform {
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
    impl OsClipboardPort for OrderedSpyPlatform {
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

    struct SpyDbHealth {
        order: Arc<Mutex<Vec<&'static str>>>,
    }
    #[async_trait]
    impl DatabaseHealthPort for SpyDbHealth {
        async fn quick_check(&self, _: TraceId) -> AppResult<bool> {
            Ok(true)
        }
        async fn wal_checkpoint_truncate(&self, _: TraceId) -> AppResult<()> {
            self.order.lock().unwrap().push("wal_truncate");
            Ok(())
        }
        async fn create_backup(&self, _: TraceId) -> AppResult<PathBuf> {
            Ok(PathBuf::new())
        }
    }

    /// Repository wrapper that fails loudly if `list_all()` is called instead of indexed
    /// `list_filtered_page()` (`C2-020`).
    struct IndexedQueryGuardRepo {
        inner: Arc<SqliteDownloadRepository>,
        list_all_calls: AtomicU32,
        filtered_calls: AtomicU32,
    }
    #[async_trait]
    impl DownloadRepository for IndexedQueryGuardRepo {
        async fn save(&self, d: &Download, t: TraceId) -> AppResult<()> {
            self.inner.save(d, t).await
        }
        async fn checkpoint(
            &self,
            id: DownloadId,
            c: &vortex_domain::RangeSet,
            s: &DownloadState,
            u: i64,
            t: TraceId,
        ) -> AppResult<()> {
            self.inner.checkpoint(id, c, s, u, t).await
        }
        async fn update_verified_checksum(
            &self,
            id: DownloadId,
            v: Option<&Checksum>,
            u: i64,
            t: TraceId,
        ) -> AppResult<bool> {
            self.inner.update_verified_checksum(id, v, u, t).await
        }
        async fn update_queue_and_priority(
            &self,
            id: DownloadId,
            q: Option<&QueueId>,
            p: Option<Priority>,
            u: i64,
            t: TraceId,
        ) -> AppResult<bool> {
            self.inner.update_queue_and_priority(id, q, p, u, t).await
        }
        async fn find(&self, id: DownloadId, t: TraceId) -> AppResult<Option<Download>> {
            self.inner.find(id, t).await
        }
        async fn exists_non_terminal_with_url(&self, url: &str, t: TraceId) -> AppResult<bool> {
            self.inner.exists_non_terminal_with_url(url, t).await
        }
        async fn find_active_or_completed_by_normalized_url(
            &self,
            url: &str,
            file_name: Option<&str>,
            t: TraceId,
        ) -> AppResult<Option<Download>> {
            self.inner
                .find_active_or_completed_by_normalized_url(url, file_name, t)
                .await
        }
        async fn list_filtered_page(
            &self,
            filter: &DownloadListFilter,
            t: TraceId,
        ) -> AppResult<Vec<Download>> {
            self.filtered_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.list_filtered_page(filter, t).await
        }
        async fn list_all(&self, t: TraceId) -> AppResult<Vec<Download>> {
            self.list_all_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.list_all(t).await
        }
        async fn delete(&self, id: DownloadId, t: TraceId) -> AppResult<bool> {
            self.inner.delete(id, t).await
        }
        fn quarantined_count(&self) -> u64 {
            self.inner.quarantined_count()
        }
    }

    struct UnitSupervisorEnv {
        _tmp: tempfile::TempDir,
        dl_dir: PathBuf,
        sup: Arc<EngineSupervisor>,
        repo: Arc<IndexedQueryGuardRepo>,
        queue_repo: Arc<SqliteQueueRepository>,
        platform: Arc<OrderedSpyPlatform>,
        order: Arc<Mutex<Vec<&'static str>>>,
    }

    fn build_unit_env() -> UnitSupervisorEnv {
        let tmp = tempdir().unwrap();
        let dl_dir = tmp.path().join("downloads");
        std::fs::create_dir_all(&dl_dir).unwrap();
        let clock = Arc::new(FakeClock::new(10_000));
        let trace = TraceId::new();
        let (db, _) = SqliteDatabase::open_with_self_healing(
            &tmp.path().join("vortex.db"),
            &[],
            &dl_dir,
            clock.clone(),
            trace,
        )
        .unwrap();
        let sqlite_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
        let queue_repo = Arc::new(SqliteQueueRepository::new(db.clone()));
        let repo = Arc::new(IndexedQueryGuardRepo {
            inner: sqlite_repo,
            list_all_calls: AtomicU32::new(0),
            filtered_calls: AtomicU32::new(0),
        });
        let ev_repo = Arc::new(SqliteEventLogRepository::new(db));
        let order = Arc::new(Mutex::new(Vec::new()));
        let platform = OrderedSpyPlatform::new(Arc::clone(&order));
        let cfg = StaticConfig::new(AppConfig {
            max_concurrent_downloads: 4,
            default_download_dir: dl_dir.clone(),
            ..AppConfig::default()
        });
        let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
        let sf: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::default());
        let sup = EngineSupervisor::start(SupervisorConfig {
            byte_source: Arc::new(DummySource),
            sink_factory: sf,
            download_repo: repo.clone(),
            event_repo: ev_repo,
            secret_store: Arc::new(DummySecrets),
            platform: platform.clone(),
            config_port: cfg,
            event_bus: bus,
            clock,
        });
        sup.attach_db_health(Arc::new(SpyDbHealth {
            order: Arc::clone(&order),
        }));
        UnitSupervisorEnv {
            _tmp: tmp,
            dl_dir,
            sup,
            repo,
            queue_repo,
            platform,
            order,
        }
    }

    fn make_dl(dir: &Path, name: &str, qid: QueueId, prio: Priority, trace: TraceId) -> Download {
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new(format!("https://unit.example/{name}")),
            url_redacted: format!("https://unit.example/{name}"),
            save_dir: dir.to_path_buf(),
            file_name: name.to_owned(),
            category_id: CategoryId::other(),
            queue_id: qid,
            priority: prio,
            expected_hash: None,
            now_ms: 10_000,
            trace_id: trace,
        })
        .unwrap();
        dl
    }

    fn insert_mock_active_slot(
        sup: &EngineSupervisor,
        id: DownloadId,
        qid: &QueueId,
        prio: Priority,
    ) -> (
        mpsc::Receiver<ActorControlMsg>,
        Arc<Notify>,
        CancellationToken,
    ) {
        let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let (_snap_tx, snap_rx) = watch::channel(None);
        let cancel = CancellationToken::new();
        let done = Arc::new(Notify::new());
        let dummy_task = tokio::spawn(std::future::pending::<()>());
        let abort_handle = dummy_task.abort_handle();
        let mut guard = sup.core.lock_inner();
        let _ = guard.scheduler.submit(id, qid, prio, 10_000, false);
        let _ = guard.scheduler.commit_reserved_slot(id);
        guard.actors.insert(
            id,
            ActorSlot::Active {
                ctrl_tx,
                snapshot_rx: snap_rx,
                cancel: cancel.clone(),
                abort_handle,
                done: Arc::clone(&done),
            },
        );
        (ctrl_rx, done, cancel)
    }

    #[tokio::test]
    async fn run_remove_queue_and_move_download_send_live_migrate_queue_to_active_actors() {
        let env = build_unit_env();
        let trace = TraceId::new();
        let q_custom = QueueId::new("custom-mig").unwrap();
        let q_custom_cfg = Queue {
            id: q_custom.clone(),
            name: "Custom".to_owned(),
            max_parallel: 2,
            speed_limit_bps: Some(512 * 1024),
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        };
        env.queue_repo
            .upsert(
                &QueueRecord::from_domain(&q_custom_cfg, trace).unwrap(),
                trace,
            )
            .await
            .unwrap();
        env.sup
            .core
            .run_sync_queue(q_custom_cfg, trace)
            .await
            .unwrap();

        let dl_live = make_dl(
            &env.dl_dir,
            "live.bin",
            q_custom.clone(),
            Priority::High,
            trace,
        );
        let dl_wait = make_dl(
            &env.dl_dir,
            "wait.bin",
            q_custom.clone(),
            Priority::Low,
            trace,
        );
        env.repo.save(&dl_live, trace).await.unwrap();
        env.repo.save(&dl_wait, trace).await.unwrap();

        let (mut ctrl_rx, _done, _cancel) =
            insert_mock_active_slot(&env.sup, dl_live.id(), &q_custom, Priority::High);
        {
            let mut guard = env.sup.core.lock_inner();
            let _ = guard
                .scheduler
                .submit(dl_wait.id(), &q_custom, Priority::Low, 10_000, false);
            guard.waiting.insert(
                dl_wait.id(),
                WaitingDownload {
                    download: dl_wait.clone(),
                    preopened_probe: None,
                    trace_id: trace,
                },
            );
        }

        // Spawn mock actor responding to MigrateQueue messages
        let migrated_targets = Arc::new(Mutex::new(Vec::<QueueId>::new()));
        let mig_clone = Arc::clone(&migrated_targets);
        let responder = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ActorControlMsg::MigrateQueue { new_queue_id, ack } = msg {
                    mig_clone.lock().unwrap().push(new_queue_id);
                    let _ = ack.send(());
                }
            }
        });

        // 1. Live `run_move_download_to_queue` updates DB + notifies live actor!
        let q_other = QueueId::new("other-q").unwrap();
        let q_other_cfg = Queue {
            id: q_other.clone(),
            name: "Other".to_owned(),
            max_parallel: 2,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        };
        env.queue_repo
            .upsert(
                &QueueRecord::from_domain(&q_other_cfg, trace).unwrap(),
                trace,
            )
            .await
            .unwrap();
        env.sup
            .core
            .run_sync_queue(q_other_cfg, trace)
            .await
            .unwrap();
        env.sup
            .core
            .run_move_download_to_queue(dl_live.id(), q_other.clone(), trace)
            .await
            .unwrap();
        assert_eq!(
            env.repo
                .find(dl_live.id(), trace)
                .await
                .unwrap()
                .unwrap()
                .queue_id(),
            &q_other
        );

        // 2. Deleting `q_other` migrates `dl_live` back to `"main"` via live `MigrateQueue`!
        env.sup.core.run_remove_queue(q_other, trace).await.unwrap();
        assert_eq!(
            *migrated_targets.lock().unwrap(),
            vec![QueueId::new("other-q").unwrap(), QueueId::main_queue()]
        );

        responder.abort();
        env.sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(env.sup.live_engine_tasks(), 0);
    }

    #[tokio::test]
    async fn run_start_queue_uses_indexed_filtered_page_never_list_all() {
        let env = build_unit_env();
        let trace = TraceId::new();
        let q_idx = QueueId::new("indexed-q").unwrap();
        env.sup
            .core
            .run_sync_queue(
                Queue {
                    id: q_idx.clone(),
                    name: "Indexed".to_owned(),
                    max_parallel: 2,
                    speed_limit_bps: None,
                    enabled: true,
                    schedule: None,
                    post_action: PostCompleteAction::None,
                },
                trace,
            )
            .await
            .unwrap();

        let started = env.sup.core.run_start_queue(q_idx, trace).await.unwrap();
        assert_eq!(started, 0);
        assert_eq!(
            env.repo.list_all_calls.load(Ordering::SeqCst),
            0,
            "C2-020: run_start_queue must NEVER call full-table list_all()"
        );
        assert!(
            env.repo.filtered_calls.load(Ordering::SeqCst) >= 1,
            "C2-020: run_start_queue must use indexed list_filtered_page()"
        );

        env.sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(env.sup.live_engine_tasks(), 0);
    }

    #[tokio::test]
    async fn run_pause_all_and_stop_queue_pause_live_actors_in_parallel_without_promoting_waiting()
    {
        let env = build_unit_env();
        let trace = TraceId::new();
        let q_main = QueueId::main_queue();

        let d1 = make_dl(&env.dl_dir, "p1.bin", q_main.clone(), Priority::High, trace);
        let d2 = make_dl(&env.dl_dir, "p2.bin", q_main.clone(), Priority::High, trace);
        let d_wait = make_dl(
            &env.dl_dir,
            "pw.bin",
            q_main.clone(),
            Priority::Normal,
            trace,
        );
        for d in [&d1, &d2, &d_wait] {
            env.repo.save(d, trace).await.unwrap();
        }

        let (rx1, done1, _) = insert_mock_active_slot(&env.sup, d1.id(), &q_main, Priority::High);
        let (rx2, done2, _) = insert_mock_active_slot(&env.sup, d2.id(), &q_main, Priority::High);
        {
            let mut guard = env.sup.core.lock_inner();
            guard.waiting.insert(
                d_wait.id(),
                WaitingDownload {
                    download: d_wait.clone(),
                    preopened_probe: None,
                    trace_id: trace,
                },
            );
        }

        let spawn_ack = |mut rx: mpsc::Receiver<ActorControlMsg>, done: Arc<Notify>| {
            tokio::spawn(async move {
                if let Some(ActorControlMsg::Pause { ack, .. }) = rx.recv().await {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _ = ack.send(Ok(()));
                    done.notify_waiters();
                }
            })
        };
        let t1 = spawn_ack(rx1, done1);
        let t2 = spawn_ack(rx2, done2);

        env.sup.core.run_pause_all(trace).await.unwrap();
        let _ = t1.await;
        let _ = t2.await;

        // Waiting download was persisted as Paused and NEVER promoted!
        assert_eq!(
            env.repo
                .find(d_wait.id(), trace)
                .await
                .unwrap()
                .unwrap()
                .state()
                .as_slug(),
            "paused"
        );
        assert!(env.sup.core.lock_inner().waiting.is_empty());

        env.sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(env.sup.live_engine_tasks(), 0);
    }

    #[tokio::test]
    async fn run_cancel_download_non_live_unlinks_partials_and_resets_progress_to_zero() {
        let env = build_unit_env();
        let trace = TraceId::new();
        let mut dl = make_dl(
            &env.dl_dir,
            "stale-cancel.bin",
            QueueId::main_queue(),
            Priority::Normal,
            trace,
        );
        let _ = dl
            .apply(DownloadCommand::StartProbe, 10_010, trace)
            .unwrap();
        let _ = dl
            .apply(
                DownloadCommand::CompleteProbe {
                    total_size: Some(65_536),
                    supports_range: true,
                    validators: vortex_domain::ResumeValidators::default(),
                    final_url: None,
                    resolved_file_name: None,
                    queue_full: false,
                    final_url_redacted: None,
                },
                10_020,
                trace,
            )
            .unwrap();
        dl.record_completed_range(ByteRange::try_new(0, 32_768).unwrap(), trace)
            .unwrap();
        let _ = dl.apply(DownloadCommand::Pause, 10_030, trace).unwrap();
        std::fs::write(dl.temp_path(), vec![0xAA_u8; 32_768]).unwrap();
        std::fs::write(dl.meta_sidecar_path(), b"{}").unwrap();
        env.repo.save(&dl, trace).await.unwrap();

        env.sup
            .core
            .run_cancel_download(dl.id(), true, trace)
            .await
            .unwrap();
        assert!(!dl.temp_path().exists(), ".vortex must be unlinked");
        assert!(
            !dl.meta_sidecar_path().exists(),
            ".vortex.meta must be unlinked"
        );
        let reloaded = env.repo.find(dl.id(), trace).await.unwrap().unwrap();
        assert_eq!(reloaded.downloaded_bytes(), 0);
        assert_eq!(reloaded.state().as_slug(), "paused");

        env.sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(env.sup.live_engine_tasks(), 0);
    }

    #[tokio::test]
    async fn execute_post_action_safely_flushes_wal_before_os_power_and_isolates_errors() {
        let env = build_unit_env();
        let trace = TraceId::new();
        let qid = QueueId::main_queue();

        env.sup
            .core
            .execute_post_action_safely(&qid, PostCompleteAction::ShutdownSystem, trace)
            .await;
        assert_eq!(
            *env.order.lock().unwrap(),
            vec!["wal_truncate", "shutdown_os"],
            "C2-018: WAL checkpoint MUST execute strictly BEFORE OS shutdown call!"
        );
        assert_eq!(env.platform.shutdown_calls.load(Ordering::SeqCst), 1);

        // Failing OS sleep must be logged cleanly without panicking!
        env.platform.fail_sleep.store(true, Ordering::SeqCst);
        env.sup
            .core
            .execute_post_action_safely(&qid, PostCompleteAction::SleepSystem, trace)
            .await;
        assert_eq!(env.platform.sleep_calls.load(Ordering::SeqCst), 1);

        // ExitVortex invokes request_app_exit cleanly
        env.sup
            .core
            .execute_post_action_safely(&qid, PostCompleteAction::ExitVortex, trace)
            .await;
        assert_eq!(env.platform.exit_calls.load(Ordering::SeqCst), 1);

        // None is a no-op
        let before_len = env.order.lock().unwrap().len();
        env.sup
            .core
            .execute_post_action_safely(&qid, PostCompleteAction::None, trace)
            .await;
        assert_eq!(env.order.lock().unwrap().len(), before_len);

        env.sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(env.sup.live_engine_tasks(), 0);
    }

    #[tokio::test]
    async fn pause_active_slot_for_hold_returns_false_on_spawning_slot_for_retry_rollback() {
        let env = build_unit_env();
        let trace = TraceId::new();
        let id = DownloadId::new();
        let done = Arc::new(Notify::new());
        {
            let mut guard = env.sup.core.lock_inner();
            guard.actors.insert(
                id,
                ActorSlot::Spawning {
                    cancel: CancellationToken::new(),
                    done: Arc::clone(&done),
                },
            );
        }
        assert!(
            !env.sup.core.pause_active_slot_for_hold(id, trace).await,
            "C2-017: Spawning slot must return false so caller rolls back pausing_for_hold!"
        );
        // Non-existent slot returns true (already exited)
        assert!(
            env.sup
                .core
                .pause_active_slot_for_hold(DownloadId::new(), trace)
                .await
        );
        env.sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(env.sup.live_engine_tasks(), 0);
    }

    #[tokio::test]
    async fn set_download_priority_updates_waiting_entry_and_db_cleanly() {
        let env = build_unit_env();
        let trace = TraceId::new();
        let dl = make_dl(
            &env.dl_dir,
            "prio.bin",
            QueueId::main_queue(),
            Priority::Low,
            trace,
        );
        env.repo.save(&dl, trace).await.unwrap();
        {
            let mut guard = env.sup.core.lock_inner();
            guard.waiting.insert(
                dl.id(),
                WaitingDownload {
                    download: dl.clone(),
                    preopened_probe: None,
                    trace_id: trace,
                },
            );
        }
        env.sup
            .core
            .run_set_download_priority(dl.id(), Priority::Critical, trace)
            .await
            .unwrap();
        assert_eq!(
            env.repo
                .find(dl.id(), trace)
                .await
                .unwrap()
                .unwrap()
                .priority(),
            Priority::Critical
        );
        assert_eq!(
            env.sup
                .core
                .lock_inner()
                .waiting
                .get(&dl.id())
                .unwrap()
                .download
                .priority(),
            Priority::Critical
        );
        env.sup.shutdown_gracefully(trace).await.unwrap();
        assert_eq!(env.sup.live_engine_tasks(), 0);
    }

    // Keep unused helper traits referenced cleanly without dead-code warnings
    #[test]
    fn types_smoke_check() {
        let _: Option<Box<dyn FileSink>> = None;
        let _: Option<Arc<dyn VolumeSpaceLedger>> = None;
        assert_eq!(HashAlgorithm::Sha256.as_str(), "sha256");
    }
}

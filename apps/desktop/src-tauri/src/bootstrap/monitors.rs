//! Supervised background monitors, Named Pipe IPC server, and shutdown hooks (`C4-004`, `C4-005`, `C4-014`).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppEvent, AppResult, ApplicationService, ConfigPort, EventBus, FileSinkFactory,
    VolumeSpaceLedger, spawn_clipboard_monitor,
};
use vortex_domain::SystemClock;
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_ipc::{IpcServerState, PipeServerInstanceFactory, spawn_ipc_server_with_state};
use vortex_observability::{ObservabilityHandle, sanitize_path_for_export};
use vortex_platform::{
    GracefulShutdownCoordinator, ValidatedSid, WindowsPlatform, create_owner_only_pipe_server,
    query_current_user_validated_sid, spawn_connectivity_monitor, user_named_pipe_path,
};
use vortex_storage::ConfigManager;

struct OwnerSidPipeFactory {
    pipe_name: String,
    user_sid: String,
}

impl PipeServerInstanceFactory for OwnerSidPipeFactory {
    fn create_instance(
        &self,
        first_instance: bool,
        trace_id: TraceId,
    ) -> AppResult<NamedPipeServer> {
        create_owner_only_pipe_server(&self.pipe_name, &self.user_sid, first_instance, trace_id)
    }
}

/// Bundled dependencies for [`spawn_supervised_monitors_and_ipc`] (eliminating >7-arg sprawl).
pub(super) struct MonitorSpawnDeps<'a> {
    pub(super) shutdown: &'a Arc<GracefulShutdownCoordinator>,
    pub(super) app: &'a Arc<ApplicationService>,
    pub(super) cfg_mgr: &'a Arc<ConfigManager>,
    pub(super) platform: &'a Arc<WindowsPlatform>,
    pub(super) sink_factory: &'a Arc<SparseFileSinkFactory>,
    pub(super) bus_dyn: &'a Arc<dyn EventBus>,
    pub(super) clock: &'a Arc<SystemClock>,
    pub(super) pipe_active: Arc<AtomicBool>,
    pub(super) ipc_state: Arc<IpcServerState>,
    pub(super) pipe_sid_override: Option<&'a str>,
    pub(super) dev_allow_private: bool,
    pub(super) boot_trace: TraceId,
}

pub(super) fn wire_shutdown_hooks(
    shutdown: &Arc<GracefulShutdownCoordinator>,
    app: &Arc<ApplicationService>,
    platform: &Arc<WindowsPlatform>,
    observability: Option<&Arc<ObservabilityHandle>>,
) {
    // Stage-4 Pre-WAL hook: permanently purge all pending deletions before WAL truncation (`C4-004`).
    let purge_app = Arc::clone(app);
    shutdown.register_pre_wal_hook(Arc::new(move |tid| {
        let svc = Arc::clone(&purge_app);
        Box::pin(async move {
            let purged = svc.purge_deletions(true, tid).await;
            if purged > 0 {
                tracing::debug!(%tid, purged, "Purged pending soft-deletions prior to WAL truncation");
            }
        })
    }));

    // Stage-6 Post-WAL hook: flush ObservabilityHandle logs cleanly (`C4-004`).
    if let Some(obs) = observability {
        let obs_flush = Arc::clone(obs);
        shutdown.register_post_wal_hook(Arc::new(move || {
            obs_flush.flush();
        }));
    }

    // R3-T11 Pre-Power Flush Hook: flush checkpoints strictly BEFORE OS Sleep / Shutdown syscalls!
    let power_shutdown = Arc::clone(shutdown);
    let rt_handle = tokio::runtime::Handle::current();
    platform.register_pre_power_flush_hook(Arc::new(move |tid| {
        rt_handle.block_on(power_shutdown.execute(tid))
    }));
}

pub(super) fn spawn_supervised_monitors_and_ipc(deps: MonitorSpawnDeps<'_>) -> AppResult<String> {
    let root_cancel = deps.shutdown.token();

    // 1. Live config-aware 3-second disk space watchdog (`C4-005`)
    let disk_mon = spawn_config_aware_disk_space_monitor(
        deps.sink_factory.space_ledger(),
        deps.cfg_mgr.subscribe(),
        Duration::from_secs(3),
        Arc::clone(deps.bus_dyn),
        root_cancel.child_token(),
    );
    deps.shutdown.register_background_task(disk_mon);

    // 2. Real Win32 MTA `INetworkListManager::GetConnectivity` monitor (`C4-005`)
    let allow_priv_flag = Arc::new(AtomicBool::new(
        deps.cfg_mgr.current().allow_private_network || deps.dev_allow_private,
    ));
    let conn_probe = deps
        .platform
        .connectivity_probe(Arc::clone(&allow_priv_flag));
    let conn_mon = spawn_connectivity_monitor(
        deps.platform.online_flag(),
        conn_probe,
        Arc::clone(deps.bus_dyn),
        Duration::from_secs(10),
        root_cancel.child_token(),
    );
    deps.shutdown.register_background_task(conn_mon);

    // 3. ADR-019 privacy-first clipboard monitor
    let clipboard_mon = spawn_clipboard_monitor(
        deps.platform.clone(),
        deps.cfg_mgr.clone(),
        Arc::clone(deps.bus_dyn),
        deps.clock.clone(),
        deps.app.clone(),
        root_cancel.child_token(),
    );
    deps.shutdown.register_background_task(clipboard_mon);

    // 4. 15-second reaper: purge expired deletions + evict expired staged probes & link refresh (`C4-005`)
    let reaper_join = spawn_periodic_reaper(
        Arc::clone(deps.app),
        deps.cfg_mgr.subscribe(),
        allow_priv_flag,
        deps.dev_allow_private,
        root_cancel.child_token(),
    );
    deps.shutdown.register_background_task(reaper_join);

    // 5. Owner-SID Named Pipe IPC Server (`C4-002`, `C4-004`)
    let real_os_sid: ValidatedSid = query_current_user_validated_sid(deps.boot_trace)?;
    let user_sid = deps
        .pipe_sid_override
        .map_or_else(|| real_os_sid.as_str().to_owned(), str::to_owned);
    let pipe_path = user_named_pipe_path(&user_sid);
    let pipe_factory = Arc::new(OwnerSidPipeFactory {
        pipe_name: pipe_path.clone(),
        user_sid: real_os_sid.as_str().to_owned(),
    });
    let ipc_join = spawn_ipc_server_with_state(
        pipe_factory,
        Arc::clone(deps.app),
        Arc::clone(deps.bus_dyn),
        deps.pipe_active,
        deps.ipc_state,
        root_cancel.child_token(),
        deps.boot_trace,
    )?;
    deps.shutdown.register_background_task(ipc_join);

    Ok(pipe_path)
}

fn spawn_periodic_reaper(
    reaper_app: Arc<ApplicationService>,
    mut cfg_rx: watch::Receiver<Arc<AppConfig>>,
    allow_priv_flag: Arc<AtomicBool>,
    dev_allow_private: bool,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                changed = cfg_rx.changed() => {
                    if changed.is_ok() {
                        let next = cfg_rx.borrow_and_update().allow_private_network || dev_allow_private;
                        allow_priv_flag.store(next, Ordering::Relaxed);
                    }
                }
                _ = ticker.tick() => {
                    let purged = reaper_app.purge_expired_deletions(TraceId::new()).await;
                    let evicted = reaper_app.evict_expired_staged_probes().await;
                    let expired_refresh = reaper_app.evict_expired_link_refresh_sessions().await;
                    if evicted > 0 || purged > 0 || expired_refresh > 0 {
                        tracing::info!(
                            evicted,
                            purged,
                            expired_refresh,
                            "Periodic reaper evicted expired probes, link refreshes, and deletions"
                        );
                    }
                }
            }
        }
    })
}

/// Spawns a live `AppConfig`-subscribing disk space watchdog re-anchoring immediately when
/// `default_download_dir` or `min_free_disk_bytes` changes (`C4-005`).
pub(super) fn spawn_config_aware_disk_space_monitor(
    ledger: Arc<dyn VolumeSpaceLedger>,
    mut config_rx: watch::Receiver<Arc<AppConfig>>,
    poll_interval: Duration,
    event_bus: Arc<dyn EventBus>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval.max(Duration::from_millis(50)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                changed = config_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let cfg = Arc::clone(&config_rx.borrow_and_update());
                    check_disk_once(
                        &ledger,
                        &cfg.default_download_dir,
                        cfg.min_free_disk_bytes.get(),
                        &event_bus,
                    )
                    .await;
                }
                _ = ticker.tick() => {
                    let cfg = Arc::clone(&config_rx.borrow());
                    check_disk_once(
                        &ledger,
                        &cfg.default_download_dir,
                        cfg.min_free_disk_bytes.get(),
                        &event_bus,
                    )
                    .await;
                }
            }
        }
    })
}

async fn check_disk_once(
    ledger: &Arc<dyn VolumeSpaceLedger>,
    monitored_dir: &Path,
    min_free_bytes: u64,
    event_bus: &Arc<dyn EventBus>,
) {
    let check_ledger = Arc::clone(ledger);
    let check_dir = monitored_dir.to_path_buf();
    let free_res = tokio::task::spawn_blocking(move || {
        check_ledger.available_bytes(&check_dir, TraceId::new())
    })
    .await;
    if let Ok(Ok(free)) = free_res
        && free < min_free_bytes
    {
        tracing::warn!(
            error_code = %ErrorCode::DiskInsufficientSpace,
            dir = %sanitize_path_for_export(&monitored_dir.display().to_string(), None),
            free_bytes = free,
            "Live disk monitor detected free space below safety threshold"
        );
        event_bus.publish(AppEvent::LowDiskSpace {
            target_dir: monitored_dir.to_path_buf(),
            free_bytes: free,
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use vortex_application::SpaceReservationId;

    use super::*;

    struct FakeLedger {
        probed_dirs: Mutex<Vec<PathBuf>>,
    }

    impl VolumeSpaceLedger for FakeLedger {
        fn reserve(
            &self,
            _target_dir: &Path,
            _bytes: u64,
            _min_free_reserve: u64,
            _trace_id: TraceId,
        ) -> AppResult<SpaceReservationId> {
            Ok(SpaceReservationId(1))
        }

        fn record_written(&self, _reservation: SpaceReservationId, _delta_bytes: u64) {}

        fn release(&self, _reservation: SpaceReservationId) {}

        fn check_file_size_supported(
            &self,
            _target_dir: &Path,
            _file_size_bytes: u64,
            _trace_id: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }

        fn available_bytes(&self, target_dir: &Path, _trace_id: TraceId) -> AppResult<u64> {
            self.probed_dirs
                .lock()
                .unwrap()
                .push(target_dir.to_path_buf());
            Ok(1024)
        }
    }

    #[tokio::test]
    async fn config_aware_disk_monitor_reanchors_immediately_on_default_download_dir_update() {
        let initial_cfg = AppConfig::default();
        let (tx, rx) = watch::channel(Arc::new(initial_cfg.clone()));
        let bus = Arc::new(vortex_engine::BroadcastEventBus::default());
        let mut sub = bus.subscribe_dual_plane();
        let ledger = Arc::new(FakeLedger {
            probed_dirs: Mutex::new(Vec::new()),
        });
        let cancel = CancellationToken::new();

        let handle = spawn_config_aware_disk_space_monitor(
            ledger.clone(),
            rx,
            Duration::from_secs(60),
            bus,
            cancel.clone(),
        );

        let new_dir = PathBuf::from(r"D:\VortexHotReloadTest");
        let mut updated = initial_cfg;
        updated.default_download_dir = new_dir.clone();
        tx.send(Arc::new(updated)).unwrap();

        let mut saw_new_dir = false;
        for _ in 0..4 {
            if let Ok(vortex_engine::EventRecvOutcome::Event(AppEvent::LowDiskSpace {
                target_dir,
                ..
            })) = tokio::time::timeout(Duration::from_secs(2), sub.recv()).await
                && target_dir == new_dir
            {
                saw_new_dir = true;
                break;
            }
        }
        assert!(
            saw_new_dir,
            "disk space monitor must re-anchor immediately to updated default_download_dir"
        );
        cancel.cancel();
        handle.await.unwrap();
    }
}

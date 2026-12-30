//! Composition Root for Vortex Desktop (`apps/desktop/src-tauri/src/bootstrap.rs` — `P1-T30`, `R4-T01`).
//!
//! Wires all Hexagonal Level 3 adapters (`vortex-net`, `vortex-proto-ftp`, `vortex-storage`,
//! `vortex-io`, `vortex-platform`, `vortex-ipc`, `vortex-engine`, `vortex-media`) into
//! [`ApplicationService`] and executes the hardened Startup, Self-Healing, Live Hot-Reload, and
//! 6-Stage Graceful Shutdown wiring (`C4-002`, `C4-004`, `C4-005`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppResult, ApplicationDeps, ApplicationService, ByteSource, ConfigPort, EventBus,
    FileSinkFactory, MediaEnginePort, NativeHostRegistryPort, spawn_clipboard_monitor,
};
use vortex_domain::SystemClock;
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_ipc::{PipeServerInstanceFactory, spawn_ipc_server};
use vortex_observability::{
    FlightRecorder, LocalMetrics, ObservabilityConfig, ObservabilityHandle, init_observability,
};
use vortex_platform::{
    DiagnosticBundleBuilder, DiagnosticsDeps, GracefulShutdownCoordinator, OFFICIAL_EXTENSION_ID,
    ValidatedSid, WindowsPlatform, create_owner_only_pipe_server, enforce_owner_only_directory_acl,
    install_os_shutdown_listeners, query_current_user_validated_sid, run_startup_self_healing,
    spawn_connectivity_monitor, user_named_pipe_path,
};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteCategoryRepository, SqliteDatabase,
    SqliteDownloadRepository, SqliteEventLogRepository, SqliteQueueRepository,
};

use crate::runtime_adapters::{
    BootDiagnosticsNotice, HotReloadByteSource, HotReloadMediaEngine, prepare_hardened_data_dir,
    resolve_runtime_env_overrides, spawn_config_aware_disk_space_monitor,
};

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

/// Live booted Vortex Core state shared with Tauri commands, System Tray, and Event Forwarder.
pub struct BootstrappedCore {
    /// Application CQRS-lite use case facade.
    pub app: Arc<ApplicationService>,
    /// Live engine supervisor (exposed for per-download speed limit commands).
    pub engine: Arc<EngineSupervisor>,
    /// Diagnostics builder supporting preview-token-verified exports.
    pub diagnostics: Arc<DiagnosticBundleBuilder>,
    /// Windows OS platform adapter (for `request_app_exit` & pre-power hooks).
    pub platform: Arc<WindowsPlatform>,
    /// Dual-plane event bus (`<= 10Hz` coalesced progress + lossless lifecycle events).
    pub event_bus: Arc<BroadcastEventBus>,
    /// Graceful 6-stage shutdown coordinator (`<= 5s` flush + `PRAGMA wal_checkpoint(TRUNCATE)`).
    pub shutdown: Arc<GracefulShutdownCoordinator>,
    /// Observability handle kept alive until `RunEvent::Exit` flushes `core.jsonl` cleanly.
    pub observability: Option<Arc<ObservabilityHandle>>,
    /// Process-wide cache-line-padded local metrics registry (`C1-019`).
    pub metrics: Arc<LocalMetrics>,
    /// Hardened `%LOCALAPPDATA%\Vortex` root directory.
    pub data_dir: PathBuf,
    /// Active Named Pipe path (`\\.\pipe\vortex-core-<SID>`).
    pub pipe_path: String,
    /// Explicit startup recovery & diagnostics notice (`C4-005`).
    pub boot_notice: BootDiagnosticsNotice,
}

impl std::fmt::Debug for BootstrappedCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrappedCore")
            .field("pipe_path", &self.pipe_path)
            .field("boot_notice", &self.boot_notice)
            .field("metrics", &self.metrics.snapshot())
            .finish_non_exhaustive()
    }
}

/// Resolves `%LOCALAPPDATA%\Vortex` (honoring `VORTEX_DATA_DIR` strictly in debug/test builds — `C4-002`).
#[must_use]
pub fn resolve_data_dir() -> PathBuf {
    if let Some(override_dir) = resolve_runtime_env_overrides().data_dir {
        return override_dir;
    }
    std::env::var_os("LOCALAPPDATA").map_or_else(
        || PathBuf::from(".vortex-data"),
        |base| PathBuf::from(base).join("Vortex"),
    )
}

/// Boots the complete Vortex Core runtime following `Vortex-Architecture-Design.md` §24.2 & `R4-T01`.
///
/// # Errors
/// Fails closed if Owner-Only DACL hardening, SQLite, TLS, or Owner-SID Named Pipe init fails.
pub async fn boot_vortex_core(data_dir: &Path) -> AppResult<BootstrappedCore> {
    let env_overrides = resolve_runtime_env_overrides();
    boot_vortex_core_with_sid(
        data_dir,
        env_overrides.pipe_sid_override.as_deref(),
        env_overrides.allow_private_network,
    )
    .await
}

struct OpenedCoreStorage {
    cfg_mgr: Arc<ConfigManager>,
    db: SqliteDatabase,
    dl_repo: Arc<SqliteDownloadRepository>,
    cat_repo: Arc<SqliteCategoryRepository>,
    queue_repo: Arc<SqliteQueueRepository>,
    ev_repo: Arc<SqliteEventLogRepository>,
    secrets: Arc<DpapiSecretStore>,
    recovered_cfg: bool,
    db_recovered: bool,
    healed_downloads: usize,
}

async fn open_core_storage_and_heal(
    data_dir: &Path,
    clock: &Arc<SystemClock>,
    boot_trace: TraceId,
) -> AppResult<OpenedCoreStorage> {
    let dir_clone = data_dir.to_path_buf();
    let clock_clone = Arc::clone(clock);
    let (cfg_mgr, recovered_cfg, db, db_report) = tokio::task::spawn_blocking(move || {
        let (cfg_mgr_raw, recovered_cfg) =
            ConfigManager::load_or_init(&dir_clone.join("config.toml"), boot_trace)?;
        let cfg_mgr = Arc::new(cfg_mgr_raw);
        let initial_cfg = cfg_mgr.current();
        let _ = std::fs::create_dir_all(&initial_cfg.default_download_dir);
        let (db, db_report) = SqliteDatabase::open_with_self_healing(
            &dir_clone.join("vortex.db"),
            std::slice::from_ref(&initial_cfg.default_download_dir),
            &initial_cfg.default_download_dir,
            clock_clone,
            boot_trace,
        )?;
        Ok::<_, VortexError>((cfg_mgr, recovered_cfg, db, db_report))
    })
    .await
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            boot_trace,
            "Storage initialization task failed",
        )
    })??;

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
        db_recovered: db_report.recovered_from_corruption,
        healed_downloads: heal.reconciled_dirty_ids.len() + heal.imported_sidecar_ids.len(),
    })
}

struct AssembledCore {
    app: Arc<ApplicationService>,
    engine: Arc<EngineSupervisor>,
    diagnostics: Arc<DiagnosticBundleBuilder>,
    event_bus: Arc<BroadcastEventBus>,
    sink_factory: Arc<SparseFileSinkFactory>,
    shutdown: Arc<GracefulShutdownCoordinator>,
}

struct CoreObsInit {
    observability: Option<Arc<ObservabilityHandle>>,
    metrics: Arc<LocalMetrics>,
    flight_recorder: FlightRecorder,
    log_dir: PathBuf,
    obs_ok: bool,
    pipe_active: Arc<AtomicBool>,
}

async fn harden_data_dir_sync(data_dir: &Path, boot_trace: TraceId) -> AppResult<()> {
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

fn build_diagnostics_builder(
    st: &OpenedCoreStorage,
    sink_factory: &SparseFileSinkFactory,
    platform: &Arc<WindowsPlatform>,
    obs: &CoreObsInit,
    clock: &Arc<SystemClock>,
) -> Arc<DiagnosticBundleBuilder> {
    Arc::new(DiagnosticBundleBuilder::new(DiagnosticsDeps {
        config_port: st.cfg_mgr.clone(),
        download_repo: st.dl_repo.clone(),
        db_health: Arc::new(st.db.clone()),
        space_ledger: sink_factory.space_ledger(),
        platform: platform.clone(),
        flight_recorder: obs.flight_recorder.clone(),
        observability: obs.observability.clone(),
        log_dir: obs.log_dir.clone(),
        pipe_active_flag: Arc::clone(&obs.pipe_active),
        clock: clock.clone(),
    }))
}

async fn assemble_core_services(
    data_dir: &Path,
    st: OpenedCoreStorage,
    platform: &Arc<WindowsPlatform>,
    clock: &Arc<SystemClock>,
    obs: &CoreObsInit,
    dev_allow_private: bool,
    boot_trace: TraceId,
) -> AppResult<AssembledCore> {
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let byte_source: Arc<dyn ByteSource> = Arc::new(HotReloadByteSource::new(
        clock.clone(),
        st.cfg_mgr.subscribe(),
        dev_allow_private,
    )?);
    let event_bus = Arc::new(BroadcastEventBus::default());
    let bus_dyn: Arc<dyn EventBus> = event_bus.clone();
    let engine = EngineSupervisor::start(SupervisorConfig {
        byte_source: Arc::clone(&byte_source),
        sink_factory: sink_factory.clone(),
        download_repo: st.dl_repo.clone(),
        event_repo: st.ev_repo.clone(),
        secret_store: st.secrets.clone(),
        platform: platform.clone(),
        config_port: st.cfg_mgr.clone(),
        event_bus: Arc::clone(&bus_dyn),
        clock: clock.clone(),
    });
    let diagnostics = build_diagnostics_builder(&st, &sink_factory, platform, obs, clock);
    let root_cancel = CancellationToken::new();
    let media_engine: Arc<dyn MediaEnginePort> = Arc::new(HotReloadMediaEngine::new(
        data_dir.join("toolchains"),
        Arc::clone(&byte_source),
        sink_factory.clone(),
        platform.clone(),
        root_cancel.child_token(),
        st.cfg_mgr.subscribe(),
        dev_allow_private,
    ));
    let app = Arc::new(
        ApplicationService::new(ApplicationDeps {
            byte_source,
            engine: engine.clone(),
            download_repo: st.dl_repo,
            category_repo: st.cat_repo,
            event_repo: st.ev_repo,
            secret_store: st.secrets,
            config_port: st.cfg_mgr,
            platform: platform.clone(),
            diagnostics: diagnostics.clone(),
            event_bus: bus_dyn,
            clock: clock.clone(),
        })
        .with_queue_repo(st.queue_repo)
        .with_media_engine(media_engine)
        .with_sink_factory(sink_factory.clone()),
    );
    app.sync_queues_to_engine(boot_trace).await?;
    if let Err(err) = app.prune_expired_event_logs(boot_trace).await {
        tracing::warn!(
            trace_id = %boot_trace,
            error_code = %err.code(),
            "Startup 90-day audit event log retention prune failed"
        );
    }
    let shutdown = GracefulShutdownCoordinator::new(engine.clone(), Arc::new(st.db), root_cancel);
    wire_shutdown_hooks(&shutdown, &app, platform, obs.observability.as_ref());
    install_os_shutdown_listeners(Arc::clone(&shutdown));
    Ok(AssembledCore {
        app,
        engine,
        diagnostics,
        event_bus,
        sink_factory,
        shutdown,
    })
}

async fn boot_vortex_core_with_sid(
    data_dir: &Path,
    pipe_sid_override: Option<&str>,
    dev_allow_private: bool,
) -> AppResult<BootstrappedCore> {
    let boot_trace = TraceId::new();
    // Synchronous fail-closed Owner-Only NTFS DACL BEFORE creating logs/config/SQLite/IPC (`C4-002`).
    harden_data_dir_sync(data_dir, boot_trace).await?;

    let obs = init_core_observability(data_dir);
    let clock = Arc::new(SystemClock::new());
    let st = open_core_storage_and_heal(data_dir, &clock, boot_trace).await?;
    let (cfg_mgr, recovered_cfg, db_recovered, healed_downloads) = (
        Arc::clone(&st.cfg_mgr),
        st.recovered_cfg,
        st.db_recovered,
        st.healed_downloads,
    );
    let platform = Arc::new(WindowsPlatform::new(data_dir.join("manifests")));
    let plat_reg = Arc::clone(&platform);
    let native_host_error_code = tokio::task::spawn_blocking(move || {
        register_sibling_bridge_best_effort(&plat_reg, boot_trace)
    })
    .await
    .ok()
    .flatten();

    let assembled = assemble_core_services(
        data_dir,
        st,
        &platform,
        &clock,
        &obs,
        dev_allow_private,
        boot_trace,
    )
    .await?;
    let bus_dyn: Arc<dyn EventBus> = assembled.event_bus.clone();
    let pipe_path = spawn_supervised_monitors_and_ipc(
        &assembled.shutdown,
        &assembled.app,
        &cfg_mgr,
        &platform,
        &assembled.sink_factory,
        &bus_dyn,
        &clock,
        Arc::clone(&obs.pipe_active),
        pipe_sid_override,
        dev_allow_private,
        boot_trace,
    )?;

    Ok(BootstrappedCore {
        app: assembled.app,
        engine: assembled.engine,
        diagnostics: assembled.diagnostics,
        platform,
        event_bus: assembled.event_bus,
        shutdown: assembled.shutdown,
        observability: obs.observability,
        metrics: obs.metrics,
        data_dir: data_dir.to_path_buf(),
        pipe_path,
        boot_notice: BootDiagnosticsNotice {
            observability_ok: obs.obs_ok,
            config_recovered: recovered_cfg,
            db_recovered,
            healed_downloads,
            native_host_error_code,
        },
    })
}

fn init_core_observability(data_dir: &Path) -> CoreObsInit {
    let log_dir = data_dir.join("logs");
    let obs_cfg = ObservabilityConfig::production(log_dir.clone(), "core");
    let observability = init_observability(&obs_cfg).ok().map(Arc::new);
    let obs_ok = observability.is_some();
    let metrics = observability.as_ref().map_or_else(
        || Arc::new(LocalMetrics::default()),
        |o| Arc::clone(o.metrics()),
    );
    let flight_recorder = observability.as_ref().map_or_else(
        || FlightRecorder::new(2_000, None),
        |o| o.flight_recorder().clone(),
    );
    CoreObsInit {
        observability,
        metrics,
        flight_recorder,
        log_dir,
        obs_ok,
        pipe_active: Arc::new(AtomicBool::new(false)),
    }
}

fn register_sibling_bridge_best_effort(
    platform: &WindowsPlatform,
    trace_id: TraceId,
) -> Option<String> {
    let self_exe = std::env::current_exe().ok()?;
    let bridge_exe = self_exe.parent()?.join("vortex-bridge.exe");
    if !bridge_exe.exists() {
        return None;
    }
    // Preserve clean MSI/NSIS `$INSTDIR` registrations when all 4 HKCU browser keys already
    // resolve to our sibling `vortex-bridge.exe` (zero split-brain / zero MSI repair churn — `C5-016`).
    if platform.native_hosts_match_bridge_exe(&bridge_exe) {
        return None;
    }
    let ext_ids = vec![OFFICIAL_EXTENSION_ID.to_owned()];
    if let Err(err) = platform.register_native_hosts(&bridge_exe, &ext_ids, trace_id) {
        let code = err.code().to_string();
        tracing::warn!(
            error_code = %code,
            "Failed reconciling Windows Native Messaging host registration"
        );
        return Some(code);
    }
    None
}

fn wire_shutdown_hooks(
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
            let _ = svc.purge_deletions(true, tid).await;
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

#[allow(clippy::too_many_arguments)]
fn spawn_supervised_monitors_and_ipc(
    shutdown: &Arc<GracefulShutdownCoordinator>,
    app: &Arc<ApplicationService>,
    cfg_mgr: &Arc<ConfigManager>,
    platform: &Arc<WindowsPlatform>,
    sink_factory: &Arc<SparseFileSinkFactory>,
    bus_dyn: &Arc<dyn EventBus>,
    clock: &Arc<SystemClock>,
    pipe_active: Arc<AtomicBool>,
    pipe_sid_override: Option<&str>,
    dev_allow_private: bool,
    boot_trace: TraceId,
) -> AppResult<String> {
    let root_cancel = shutdown.token();

    // 1. Live config-aware 3-second disk space watchdog (`C4-005`)
    let disk_mon = spawn_config_aware_disk_space_monitor(
        sink_factory.space_ledger(),
        cfg_mgr.subscribe(),
        Duration::from_secs(3),
        Arc::clone(bus_dyn),
        root_cancel.child_token(),
    );
    shutdown.register_background_task(disk_mon);

    // 2. Real Win32 MTA `INetworkListManager::GetConnectivity` monitor (`C4-005`)
    let allow_priv_flag = Arc::new(AtomicBool::new(
        cfg_mgr.current().allow_private_network || dev_allow_private,
    ));
    let conn_probe = platform.connectivity_probe(Arc::clone(&allow_priv_flag));
    let conn_mon = spawn_connectivity_monitor(
        platform.online_flag(),
        conn_probe,
        Arc::clone(bus_dyn),
        Duration::from_secs(10),
        root_cancel.child_token(),
    );
    shutdown.register_background_task(conn_mon);

    // 3. ADR-019 privacy-first clipboard monitor
    let clipboard_mon = spawn_clipboard_monitor(
        platform.clone(),
        cfg_mgr.clone(),
        Arc::clone(bus_dyn),
        clock.clone(),
        app.clone(),
        root_cancel.child_token(),
    );
    shutdown.register_background_task(clipboard_mon);

    // 4. 15-second reaper: purge expired deletions + evict expired staged probes & link refresh (`C4-005`)
    let reaper_join = spawn_periodic_reaper(
        Arc::clone(app),
        cfg_mgr.subscribe(),
        allow_priv_flag,
        dev_allow_private,
        root_cancel.child_token(),
    );
    shutdown.register_background_task(reaper_join);

    // 5. Owner-SID Named Pipe IPC Server (`C4-002`, `C4-004`)
    let real_os_sid: ValidatedSid = query_current_user_validated_sid(boot_trace)?;
    let user_sid = pipe_sid_override.map_or_else(|| real_os_sid.as_str().to_owned(), str::to_owned);
    let pipe_path = user_named_pipe_path(&user_sid);
    let pipe_factory = Arc::new(OwnerSidPipeFactory {
        pipe_name: pipe_path.clone(),
        user_sid: real_os_sid.as_str().to_owned(),
    });
    let ipc_join = spawn_ipc_server(
        pipe_factory,
        Arc::clone(app),
        Arc::clone(bus_dyn),
        pipe_active,
        root_cancel.child_token(),
        boot_trace,
    )?;
    shutdown.register_background_task(ipc_join);

    Ok(pipe_path)
}

fn spawn_periodic_reaper(
    reaper_app: Arc<ApplicationService>,
    mut cfg_rx: watch::Receiver<Arc<AppConfig>>,
    allow_priv_flag: Arc<AtomicBool>,
    dev_allow_private: bool,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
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
                    let _ = reaper_app.evict_expired_link_refresh_sessions().await;
                    if evicted > 0 || purged > 0 {
                        tracing::info!(
                            evicted,
                            purged,
                            "Periodic reaper evicted expired probes and purged expired deletions"
                        );
                    }
                }
            }
        }
    })
}

/// Verifies all layered workspace crates are reachable from the single Composition Root.
#[must_use]
pub fn wired_layers() -> (u32, [&'static str; 8]) {
    let trace = TraceId::new();
    let negotiated = vortex_ipc::negotiate_version(
        vortex_ipc::PROTOCOL_VERSION,
        vortex_ipc::PROTOCOL_VERSION,
        vortex_ipc::MIN_SUPPORTED_PROTOCOL_VERSION,
        vortex_ipc::PROTOCOL_VERSION,
        trace,
    )
    .unwrap_or(vortex_ipc::PROTOCOL_VERSION);
    (
        negotiated,
        [
            vortex_domain::layer_name(),
            vortex_application::layer_name(),
            vortex_engine::layer_name(),
            vortex_net::layer_name(),
            vortex_proto_ftp::layer_name(),
            vortex_storage::layer_name(),
            vortex_io::layer_name(),
            vortex_platform::layer_name(),
        ],
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vortex_ipc::{
        MAX_CONSECUTIVE_RATE_LIMIT_VIOLATIONS, MAX_PIPE_FRAME_BYTES, PROTOCOL_VERSION,
        decode_frame, encode_frame, proto, serve_ipc_stream,
    };

    use super::*;

    #[tokio::test]
    async fn ipc_server_disconnects_persistent_rate_limit_flooder_th32() {
        let root_dir = std::env::temp_dir().join(format!("vortex-flood-test-{}", TraceId::new()));
        let data_dir = root_dir.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let unique_sid = format!("S-1-5-21-FLOOD-{}", TraceId::new());
        let core = boot_vortex_core_with_sid(&data_dir, Some(&unique_sid), true)
            .await
            .unwrap();

        let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let bus: Arc<dyn EventBus> = core.event_bus.clone();
        let srv = tokio::spawn(serve_ipc_stream(
            server_io,
            Arc::clone(&core.app),
            bus,
            cancel.clone(),
        ));

        let make_env = |body: proto::envelope::Body| proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: TraceId::new().to_string(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 1_000,
            body: Some(body),
        };

        let hello_raw = encode_frame(
            &make_env(proto::envelope::Body::Hello(proto::HelloRequest {
                client_kind: "cli".to_owned(),
                client_version: "0.1.0".to_owned(),
                min_supported_v: PROTOCOL_VERSION,
                max_supported_v: PROTOCOL_VERSION,
                capabilities: vec![],
            })),
            MAX_PIPE_FRAME_BYTES,
        )
        .unwrap();
        client_io.write_all(&hello_raw).await.unwrap();
        client_io.flush().await.unwrap();
        let mut hdr = [0_u8; 4];
        client_io.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_le_bytes(hdr) as usize;
        let mut body = vec![0_u8; len];
        client_io.read_exact(&mut body).await.unwrap();
        let ack = decode_frame(&[&hdr[..], &body[..]].concat(), MAX_PIPE_FRAME_BYTES).unwrap();
        assert!(matches!(ack.body, Some(proto::envelope::Body::HelloAck(_))));

        let mut rate_limit_errors = 0_u32;
        let mut disconnected = false;
        for i in 0..80_i64 {
            let raw = encode_frame(
                &make_env(proto::envelope::Body::Ping(proto::Ping { sent_at_ms: i })),
                MAX_PIPE_FRAME_BYTES,
            )
            .unwrap();
            if client_io.write_all(&raw).await.is_err() {
                disconnected = true;
                break;
            }
            let mut rh = [0_u8; 4];
            if client_io.read_exact(&mut rh).await.is_err() {
                disconnected = true;
                break;
            }
            let rlen = u32::from_le_bytes(rh) as usize;
            let mut rbody = vec![0_u8; rlen];
            if client_io.read_exact(&mut rbody).await.is_err() {
                disconnected = true;
                break;
            }
            let reply =
                decode_frame(&[&rh[..], &rbody[..]].concat(), MAX_PIPE_FRAME_BYTES).unwrap();
            if let Some(proto::envelope::Body::Error(e)) = reply.body
                && e.code == "VTX-IPC-004"
            {
                rate_limit_errors += 1;
            }
        }
        assert_eq!(rate_limit_errors, MAX_CONSECUTIVE_RATE_LIMIT_VIOLATIONS);
        assert!(
            disconnected
                || tokio::time::timeout(Duration::from_secs(2), srv)
                    .await
                    .is_ok(),
            "IPC server must disconnect persistent flooder after 3 consecutive VTX-IPC-004 rejections"
        );
        cancel.cancel();
        core.shutdown.execute(TraceId::new()).await.unwrap();
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[tokio::test]
    async fn w4_t02_boot_registers_all_background_tasks_and_drains_cleanly_on_shutdown() {
        let root_dir =
            std::env::temp_dir().join(format!("vortex-shutdown-test-{}", TraceId::new()));
        let data_dir = root_dir.join("data");
        let unique_sid = format!("S-1-5-21-SHUTDOWN-{}", TraceId::new());

        let core = boot_vortex_core_with_sid(&data_dir, Some(&unique_sid), true)
            .await
            .unwrap();

        // Hardened subdirs must already exist synchronously on boot (`C4-002`)
        assert!(data_dir.join("logs").is_dir());
        assert!(data_dir.join("webview2").is_dir());

        // Shutdown drains all 5 registered background tasks, purges deletions, truncates WAL, flushes obs
        core.shutdown.execute(TraceId::new()).await.unwrap();
        assert!(core.shutdown.is_completed());
        if let Some(handle) = core.shutdown.take_shutdown_window() {
            handle.shutdown_and_join();
        }
        let _ = std::fs::remove_dir_all(&root_dir);
    }
}

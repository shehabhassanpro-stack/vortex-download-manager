//! Desktop runtime hardening & live `AppConfig` hot-reload adapters (`C4-002`, `C4-005`).
//!
//! Provides:
//! - Real pinned non-zero Ed25519 toolchain public key (`VORTEX_TOOLCHAIN_ED25519_PUBKEY`)
//! - Release-isolated environment override resolution (`#[cfg(any(test, debug_assertions))]`)
//! - Synchronous fail-closed pre-creation `data_dir` + subdirectory NTFS DACL enforcement
//! - Live `watch::Receiver<Arc<AppConfig>>`-driven `HotReloadByteSource`, `HotReloadMediaEngine`,
//!   and config-re-anchoring disk space watchdog!

use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppEvent, AppResult, ByteSource, ByteStream, EventBus, FileSinkFactory,
    MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand, MediaEnginePort,
    MediaInspectCommand, MediaInspectResultDto, PlatformIntegration, ProbeOutcome,
    ProtocolRouterByteSource, ResourceRequest, TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{ByteRange, Clock};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_media::{
    ED25519_PUBLIC_KEY_LEN, MediaDownloadOrchestrator, MediaOrchestratorConfig,
    MediaToolchainConfig, MediaToolchainManager, VortexMediaEngineAdapter,
};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::sanitize_path_for_export;
use vortex_proto_ftp::{FtpByteSource, FtpClientConfig};

/// Pinned non-zero `32`-byte Ed25519 release public key for signed media toolchain manifests (`C4-002`).
///
/// Replaces the broken `[0_u8; 32]` placeholder so `MediaToolchainManager` enforces authentic
/// Ed25519 manifest signatures fail-closed in production builds.
pub const VORTEX_TOOLCHAIN_ED25519_PUBKEY: [u8; ED25519_PUBLIC_KEY_LEN] = [
    0x2f, 0x05, 0xca, 0xd6, 0x20, 0xc0, 0x67, 0x64, 0xe9, 0x52, 0x17, 0xdf, 0xc0, 0xc9, 0x2f, 0xac,
    0x7d, 0x9e, 0x2e, 0x6c, 0xfc, 0x51, 0xd4, 0x6f, 0x80, 0xb9, 0x93, 0xa0, 0x91, 0x5d, 0xd1, 0x43,
];

/// Subdirectories created and DACL-hardened synchronously before opening logs, SQLite, or `WebView2`.
pub const HARDENED_DATA_SUBDIRS: &[&str] = &["logs", "manifests", "toolchains", "webview2"];

/// Summary of startup recovery & diagnostics status surfaced after boot (`C4-005`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootDiagnosticsNotice {
    /// `true` if structured JSONL observability initialized cleanly.
    pub observability_ok: bool,
    /// `true` if `config.toml` was recovered from `.bak` or reset during boot.
    pub config_recovered: bool,
    /// `true` if `vortex.db` underwent backup/sidecar self-healing during boot.
    pub db_recovered: bool,
    /// Number of downloads reconciled during startup self-healing.
    pub healed_downloads: usize,
    /// Redacted error code if Native Host auto-registration failed.
    pub native_host_error_code: Option<String>,
}

/// Environment overrides permitted strictly in `#[cfg(any(test, debug_assertions))]` (`C4-002`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeEnvOverrides {
    /// Optional isolated data directory (`VORTEX_DATA_DIR`).
    pub data_dir: Option<PathBuf>,
    /// Optional Named Pipe SID suffix (`VORTEX_PIPE_SID_OVERRIDE`).
    pub pipe_sid_override: Option<String>,
    /// Optional private/loopback network allowlist (`VORTEX_ALLOW_PRIVATE_NETWORK=1`).
    pub allow_private_network: bool,
}

/// Evaluates environment overrides strictly gated by `allow_dev_overrides` (`C4-002`).
///
/// In release builds (`allow_dev_overrides == false`), all three overrides return empty/`false`
/// unconditionally so attacker-controlled environment variables cannot redirect data dirs, SIDs,
/// or weaken `TH-26` SSRF protections.
#[must_use]
pub fn resolve_runtime_env_overrides_with_env<F>(
    allow_dev_overrides: bool,
    mut get_var: F,
) -> RuntimeEnvOverrides
where
    F: FnMut(&str) -> Option<String>,
{
    if !allow_dev_overrides {
        return RuntimeEnvOverrides::default();
    }
    let data_dir = get_var("VORTEX_DATA_DIR")
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let pipe_sid_override = get_var("VORTEX_PIPE_SID_OVERRIDE")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let allow_private_network =
        get_var("VORTEX_ALLOW_PRIVATE_NETWORK").is_some_and(|v| v.trim() == "1");
    RuntimeEnvOverrides {
        data_dir,
        pipe_sid_override,
        allow_private_network,
    }
}

/// Resolves compile-time gated environment overrides (`false` in release builds — `C4-002`).
#[must_use]
pub fn resolve_runtime_env_overrides() -> RuntimeEnvOverrides {
    resolve_runtime_env_overrides_with_env(cfg!(any(test, debug_assertions)), |key| {
        std::env::var(key).ok()
    })
}

/// Synchronously creates and enforces Owner-Only NTFS DACLs on `data_dir` and all sensitive
/// subdirectories BEFORE opening logs, `config.toml`, `vortex.db`, manifests, or IPC (`C4-002`).
///
/// # Errors
/// Fails closed if creating directories or applying the Owner-Only DACL fails.
pub fn prepare_hardened_data_dir<F>(
    data_dir: &Path,
    mut enforce_acl: F,
    trace_id: TraceId,
) -> AppResult<()>
where
    F: FnMut(&Path, TraceId) -> AppResult<()>,
{
    std::fs::create_dir_all(data_dir).map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Cannot create Vortex data directory: {e}"),
        )
    })?;
    enforce_acl(data_dir, trace_id)?;
    for sub in HARDENED_DATA_SUBDIRS {
        let child = data_dir.join(sub);
        std::fs::create_dir_all(&child).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Cannot create Vortex data subdirectory `{sub}`: {e}"),
            )
        })?;
        enforce_acl(&child, trace_id)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TransportConfigKey {
    allow_private_network: bool,
    enable_http2: bool,
    idle_timeout_secs: u64,
}

impl TransportConfigKey {
    fn from_config(cfg: &AppConfig, dev_allow_private: bool) -> Self {
        Self {
            allow_private_network: cfg.allow_private_network || dev_allow_private,
            enable_http2: cfg.enable_http2,
            idle_timeout_secs: cfg.idle_timeout_secs.get(),
        }
    }
}

struct ActiveTransport {
    key: TransportConfigKey,
    source: Arc<dyn ByteSource>,
}

/// Live `AppConfig`-watching [`ByteSource`] router rebuilding HTTP/FTP transport settings
/// atomically on `cmd_update_settings` without disrupting in-flight streams (`C4-005`).
pub struct HotReloadByteSource {
    clock: Arc<dyn Clock>,
    config_rx: watch::Receiver<Arc<AppConfig>>,
    dev_allow_private: bool,
    active: RwLock<ActiveTransport>,
}

impl HotReloadByteSource {
    /// Creates a new [`HotReloadByteSource`] seeded from `config_rx`.
    ///
    /// # Errors
    /// Returns an error if initial HTTP/FTP TLS transport construction fails.
    pub fn new(
        clock: Arc<dyn Clock>,
        config_rx: watch::Receiver<Arc<AppConfig>>,
        dev_allow_private: bool,
    ) -> AppResult<Self> {
        let initial = Arc::clone(&config_rx.borrow());
        let key = TransportConfigKey::from_config(&initial, dev_allow_private);
        let source = build_router_source(&clock, key)?;
        Ok(Self {
            clock,
            config_rx,
            dev_allow_private,
            active: RwLock::new(ActiveTransport { key, source }),
        })
    }

    fn current_source(&self) -> AppResult<Arc<dyn ByteSource>> {
        let cfg = Arc::clone(&self.config_rx.borrow());
        let desired = TransportConfigKey::from_config(&cfg, self.dev_allow_private);
        {
            let guard = self
                .active
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.key == desired {
                return Ok(Arc::clone(&guard.source));
            }
        }
        let rebuilt = build_router_source(&self.clock, desired)?;
        let mut guard = self
            .active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.key = desired;
        guard.source = Arc::clone(&rebuilt);
        Ok(rebuilt)
    }
}

fn build_router_source(
    clock: &Arc<dyn Clock>,
    key: TransportConfigKey,
) -> AppResult<Arc<dyn ByteSource>> {
    let http_source: Arc<dyn ByteSource> = Arc::new(HttpByteSource::new(
        Arc::clone(clock),
        HttpClientConfig {
            allow_private_network: key.allow_private_network,
            enable_http2: key.enable_http2,
            idle_read_timeout: Duration::from_secs(key.idle_timeout_secs),
            ..HttpClientConfig::default()
        },
    )?);
    let ftp_source: Arc<dyn ByteSource> = Arc::new(FtpByteSource::new(FtpClientConfig {
        allow_private_network: key.allow_private_network,
        ..FtpClientConfig::default()
    })?);
    Ok(Arc::new(ProtocolRouterByteSource::new(
        http_source,
        ftp_source,
    )))
}

impl ByteSource for HotReloadByteSource {
    fn probe_and_stream<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 ResourceRequest,
    ) -> Pin<Box<dyn Future<Output = AppResult<ProbeOutcome>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let source = self.current_source()?;
            source.probe_and_stream(req).await
        })
    }

    fn open_range<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 ResourceRequest,
        range: ByteRange,
    ) -> Pin<
        Box<
            dyn Future<Output = AppResult<(Box<dyn ByteStream>, TransportMetrics)>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let source = self.current_source()?;
            source.open_range(req, range).await
        })
    }

    fn report_slow_peer(&self, ip: IpAddr) {
        if let Ok(source) = self.current_source() {
            source.report_slow_peer(ip);
        }
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: IpAddr, ttl: Duration) {
        if let Ok(source) = self.current_source() {
            source.quarantine_slow_peer(scheme, ip, ttl);
        }
    }
}

struct ActiveMediaAdapter {
    allow_private: bool,
    adapter: Arc<dyn MediaEnginePort>,
}

/// Live `AppConfig`-watching [`MediaEnginePort`] adapter re-applying `allow_private_network`
/// changes without restarting Vortex (`C4-005`).
pub struct HotReloadMediaEngine {
    toolchains_dir: PathBuf,
    byte_source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
    platform: Arc<dyn PlatformIntegration>,
    root_cancel: CancellationToken,
    config_rx: watch::Receiver<Arc<AppConfig>>,
    dev_allow_private: bool,
    active: RwLock<ActiveMediaAdapter>,
}

impl HotReloadMediaEngine {
    /// Creates a new [`HotReloadMediaEngine`] pinned to [`VORTEX_TOOLCHAIN_ED25519_PUBKEY`].
    #[must_use]
    pub fn new(
        toolchains_dir: PathBuf,
        byte_source: Arc<dyn ByteSource>,
        sink_factory: Arc<dyn FileSinkFactory>,
        platform: Arc<dyn PlatformIntegration>,
        root_cancel: CancellationToken,
        config_rx: watch::Receiver<Arc<AppConfig>>,
        dev_allow_private: bool,
    ) -> Self {
        let allow_private = config_rx.borrow().allow_private_network || dev_allow_private;
        let adapter = build_media_adapter(
            &toolchains_dir,
            &byte_source,
            &sink_factory,
            &platform,
            &root_cancel,
            allow_private,
        );
        Self {
            toolchains_dir,
            byte_source,
            sink_factory,
            platform,
            root_cancel,
            config_rx,
            dev_allow_private,
            active: RwLock::new(ActiveMediaAdapter {
                allow_private,
                adapter,
            }),
        }
    }

    fn current_adapter(&self) -> Arc<dyn MediaEnginePort> {
        let desired = self.config_rx.borrow().allow_private_network || self.dev_allow_private;
        {
            let guard = self
                .active
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.allow_private == desired {
                return Arc::clone(&guard.adapter);
            }
        }
        let rebuilt = build_media_adapter(
            &self.toolchains_dir,
            &self.byte_source,
            &self.sink_factory,
            &self.platform,
            &self.root_cancel,
            desired,
        );
        let mut guard = self
            .active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.allow_private = desired;
        guard.adapter = Arc::clone(&rebuilt);
        rebuilt
    }
}

fn build_media_adapter(
    toolchains_dir: &Path,
    byte_source: &Arc<dyn ByteSource>,
    sink_factory: &Arc<dyn FileSinkFactory>,
    platform: &Arc<dyn PlatformIntegration>,
    root_cancel: &CancellationToken,
    allow_private: bool,
) -> Arc<dyn MediaEnginePort> {
    let mut cfg = MediaToolchainConfig::new(
        toolchains_dir.to_path_buf(),
        VORTEX_TOOLCHAIN_ED25519_PUBKEY,
        1,
    );
    cfg.allow_private_redirect = allow_private;
    let toolchains = Arc::new(MediaToolchainManager::new(
        cfg,
        Arc::clone(byte_source),
        Some(Arc::clone(platform)),
    ));
    let orchestrator = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&toolchains),
        Arc::clone(byte_source),
        Arc::clone(sink_factory),
        MediaOrchestratorConfig::default(),
    ));
    Arc::new(VortexMediaEngineAdapter::new(
        toolchains,
        orchestrator,
        root_cancel.child_token(),
        allow_private,
    ))
}

impl MediaEnginePort for HotReloadMediaEngine {
    fn inspect_media<'life0, 'async_trait>(
        &'life0 self,
        cmd: MediaInspectCommand,
        trace_id: TraceId,
    ) -> Pin<Box<dyn Future<Output = AppResult<MediaInspectResultDto>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.current_adapter().inspect_media(cmd, trace_id).await })
    }

    fn dispatch_media_download<'life0, 'async_trait>(
        &'life0 self,
        cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> Pin<Box<dyn Future<Output = AppResult<MediaDownloadDispatchAckDto>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.current_adapter()
                .dispatch_media_download(cmd, trace_id)
                .await
        })
    }
}

/// Spawns a live `AppConfig`-subscribing disk space watchdog re-anchoring immediately when
/// `default_download_dir` or `min_free_disk_bytes` changes (`C4-005`).
pub fn spawn_config_aware_disk_space_monitor(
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
                    check_disk_once(&ledger, &cfg.default_download_dir, cfg.min_free_disk_bytes.get(), &event_bus).await;
                }
                _ = ticker.tick() => {
                    let cfg = Arc::clone(&config_rx.borrow());
                    check_disk_once(&ledger, &cfg.default_download_dir, cfg.min_free_disk_bytes.get(), &event_bus).await;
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
    use std::sync::Mutex;

    use vortex_application::SpaceReservationId;
    use vortex_media::is_all_zero_public_key;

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
            Ok(1024) // Below 64 MiB reserve -> triggers LowDiskSpace
        }
    }

    #[test]
    fn bootstrap_pins_non_zero_ed25519_key_applies_sync_pre_creation_dacl_and_strips_release_env_overrides()
     {
        // 1. Pinned Ed25519 key is non-zero and passes MediaToolchainConfig::try_new
        assert!(!is_all_zero_public_key(&VORTEX_TOOLCHAIN_ED25519_PUBKEY));
        assert_ne!(VORTEX_TOOLCHAIN_ED25519_PUBKEY, [0_u8; 32]);
        let cfg_res = MediaToolchainConfig::try_new(
            PathBuf::from(r"C:\Temp\toolchains"),
            VORTEX_TOOLCHAIN_ED25519_PUBKEY,
            1,
        );
        assert!(cfg_res.is_ok(), "pinned Ed25519 key must be accepted");

        // 2. Release mode strips VORTEX_DATA_DIR, VORTEX_PIPE_SID_OVERRIDE, VORTEX_ALLOW_PRIVATE_NETWORK
        let release_env = resolve_runtime_env_overrides_with_env(false, |k| match k {
            "VORTEX_DATA_DIR" => Some(r"C:\evil\data".to_owned()),
            "VORTEX_PIPE_SID_OVERRIDE" => Some("evil-sid".to_owned()),
            "VORTEX_ALLOW_PRIVATE_NETWORK" => Some("1".to_owned()),
            _ => None,
        });
        assert_eq!(release_env, RuntimeEnvOverrides::default());

        let debug_env = resolve_runtime_env_overrides_with_env(true, |k| match k {
            "VORTEX_DATA_DIR" => Some(r"C:\dev\data".to_owned()),
            "VORTEX_PIPE_SID_OVERRIDE" => Some("S-1-5-21-1-2-3".to_owned()),
            "VORTEX_ALLOW_PRIVATE_NETWORK" => Some("1".to_owned()),
            _ => None,
        });
        assert_eq!(debug_env.data_dir, Some(PathBuf::from(r"C:\dev\data")));
        assert_eq!(
            debug_env.pipe_sid_override.as_deref(),
            Some("S-1-5-21-1-2-3")
        );
        assert!(debug_env.allow_private_network);

        // 3. Synchronous pre-creation DACL runs before any DB/config/log file exists and fails closed on error
        let root = std::env::temp_dir().join(format!("vortex-dacl-order-{}", TraceId::new()));
        let mut hardened = Vec::new();
        let tid = TraceId::new();
        prepare_hardened_data_dir(
            &root,
            |dir, _t| {
                assert!(!root.join("vortex.db").exists());
                assert!(!root.join("config.toml").exists());
                assert!(!root.join("logs").join("core.jsonl").exists());
                hardened.push(dir.to_path_buf());
                Ok(())
            },
            tid,
        )
        .unwrap();
        assert_eq!(hardened.len(), 1 + HARDENED_DATA_SUBDIRS.len());

        let fail_err = prepare_hardened_data_dir(
            &root,
            |_dir, t| {
                Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    t,
                    "ACL denied",
                ))
            },
            tid,
        )
        .unwrap_err();
        assert_eq!(fail_err.code(), ErrorCode::SecPolicyViolation);
        let _ = std::fs::remove_dir_all(&root);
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

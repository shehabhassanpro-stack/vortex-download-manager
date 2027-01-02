//! Application layer ports (traits), configuration contracts, DTOs, and CQRS-lite use cases
//! (`crates/vortex-application` — Level 2, `P1-T06`, `P1-T21`, `R5-T05`).
//!
//! Strictly depends only on Level 0 (`vortex-error`) and Level 1 (`vortex-domain`, `vortex-observability`).
//! Organizes internal submodules privately behind a curated crate-root public surface (`C1-086`).

#![forbid(unsafe_code)]

mod clipboard_monitor;
mod config;
mod dto;
mod link_refresh;
mod link_refresh_session;
mod media_port;
mod media_use_cases;
mod origin_credentials;
mod ports;
mod queue_use_cases;
mod router;
mod use_cases;

/// Canonical result alias for application use cases and ports.
pub type AppResult<T> = Result<T, vortex_error::VortexError>;

/// Layer identifier used by downstream adapter smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_domain::layer_name();
    "vortex-application"
}

pub use bytes::Bytes;
#[cfg(any(test, feature = "test-utils"))]
pub use clipboard_monitor::{
    CLIPBOARD_DEDUPE_CAPACITY, CLIPBOARD_DEDUPE_TTL_MS, ClipboardMonitor,
    spawn_clipboard_monitor_with_interval,
};
pub use clipboard_monitor::{
    ClipboardDuplicateChecker, normalize_url_for_dedupe, spawn_clipboard_monitor,
};
pub use config::{
    AppConfig, CURRENT_CONFIG_SCHEMA_VERSION, CaptureRulesConfig, FeatureFlags, ThemePreference,
};
pub use dto::{
    AddDownloadPreviewDto, AlwaysFalse, BrowserHandoffResultDto, BrowserIntegrationStatusDto,
    ChecksumVerificationDto, ClipboardDetectedKind, ClipboardUrlDetectedDto,
    DiagnosticBundleReportDto, DiagnosticFilePreviewDto, DownloadDetailsDto, DownloadSummaryDto,
    DuplicateMatchDto, HealthStatusDto, LinkRefreshLaunchMode, LinkRefreshSessionDto, LogEntryDto,
    PostActionCountdownDto, ProgressSnapshotDto, QueueDto, RuntimeOverviewDto,
    SLAB_POOL_BUDGET_BYTES, StagedDownloadDto, UpsertQueueCommand, sanitize_speed_bps,
};
pub use link_refresh::LinkRefreshCandidateCommand;
#[cfg(any(test, feature = "test-utils"))]
pub use link_refresh::{
    LINK_REFRESH_AUTO_TIMEOUT, LINK_REFRESH_MANUAL_TIMEOUT, LINK_REFRESH_SESSION_TTL_MS,
    LinkRefreshSession,
};
pub use media_port::{
    MediaBatchDispatchRequestDto, MediaDetectedNoticeDto, MediaDownloadDispatchAckDto,
    MediaDownloadDispatchCommand, MediaEnginePort, MediaFormatChoice, MediaInspectCommand,
    MediaInspectResultDto, MediaPlaylistEntryDto, MediaSourceKind, MediaStreamOptionDto,
    MediaSubtitleOptionDto,
};
pub use origin_credentials::OriginPinnedCredentials;
pub use ports::{
    AppEvent, BandwidthControlPort, ByteSource, ByteStream, ByteStreamExt, CategoryRecord,
    CategoryRepository, ChildJobGuard, ClipboardPollOutcome, ConfigPort, DatabaseHealthPort,
    DesktopShellPort, DiagnosticsPort, DiskInspectionPort, DownloadLifecyclePort,
    DownloadListFilter, DownloadRepository, EngineControlPort, EventBus, EventLogRepository,
    FallbackReason, FileSink, FileSinkFactory, LinkRefreshBeginPayload, NativeHostRegistryPort,
    NextChunkFuture, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, PlatformIntegration, ProbeOutcome, QueueRecord, QueueRepository,
    QueueSchedulingPort, ResourceInfo, ResourceRequest, SecretStore, SidecarMetadata,
    SleepInhibitorGuard, SpaceReservationId, TransportMetrics, VolumeSpaceLedger, WriteSlabMut,
    WriteSlabPort, next_stream_chunk,
};
pub use router::ProtocolRouterByteSource;
#[cfg(any(test, feature = "test-utils"))]
pub use use_cases::MAX_STAGED_PROBES;
pub use use_cases::{
    AddDownloadCommand, ApplicationDeps, ApplicationService, BrowserHandoffCommand,
    DownloadFilterDto, EVENT_LOG_RETENTION_MS, PrepareAddInput,
};
pub use vortex_domain::DownloadId;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use vortex_domain::{CategoryId, Download, DownloadId, Priority, QueueId, Resource};
    use vortex_error::{SafeJsUint, TraceId};

    use super::*;

    #[test]
    fn default_app_config_validates_and_rejects_out_of_range_mutations() {
        let tid = TraceId::new();
        let cfg = AppConfig::default();
        cfg.validate(tid).unwrap();
        assert!(cfg.clipboard_monitor_enabled);

        let round_trip: AppConfig =
            serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert!(round_trip.clipboard_monitor_enabled);
        assert!(serde_json::from_str::<AppConfig>("{}").is_err());

        let bad_conn = AppConfig {
            max_connections_per_download: 64,
            ..cfg.clone()
        };
        assert!(bad_conn.validate(tid).is_err());

        let bad_disk = AppConfig {
            min_free_disk_bytes: SafeJsUint::from(1024_u32),
            ..cfg.clone()
        };
        assert!(bad_disk.validate(tid).is_err());

        let bad_lang = AppConfig {
            language: "fr".to_owned(),
            ..cfg
        };
        assert!(bad_lang.validate(tid).is_err());
    }

    #[test]
    fn dto_projection_redacts_sensitive_urls_and_preserves_512_bins() {
        let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: Resource::new(
                "https://user:pass@cdn.example.com/file.iso?token=secret99&v=1",
            ),
            url_redacted: "https://cdn.example.com/file.iso?token=[REDACTED]&v=1".to_owned(),
            save_dir: PathBuf::from("D:/Downloads"),
            file_name: "file.iso".to_owned(),
            category_id: CategoryId::compressed(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: TraceId::new(),
        })
        .unwrap();

        let details = DownloadDetailsDto::from_domain(&dl);
        assert!(!details.summary.display_url.contains("secret99"));
        assert!(!details.summary.display_url.contains("pass"));
        assert_eq!(details.bins.len(), 512);
        assert_eq!(FallbackReason::WafTlsBound.as_str(), "waf_tls_bound");
        assert_eq!(FallbackReason::SingleUseToken.as_str(), "single_use_token");
    }
}

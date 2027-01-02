//! System health, diagnostics, logs, and multi-queue DTOs (`P1-T23`, `P2-T13`, `C1-073`).

use serde::{Deserialize, Serialize};
use vortex_domain::{PostCompleteAction, QueueId, QueueSchedule};
use vortex_error::SafeJsUint;

/// Native Messaging host registration status for a specific browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct BrowserIntegrationStatusDto {
    /// Browser name (`"Brave"`, `"Chrome"`, `"Edge"`, `"Firefox"`).
    pub browser: String,
    /// Whether `HKCU` registry key and manifest JSON exist and point to `vortex-bridge.exe`.
    pub registered: bool,
    /// Sanitized manifest file path.
    pub manifest_path: String,
}

/// System-wide Self-Health Check report (`Design-System.md` §4.4 & `P1-T23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Frozen flat boolean tauri-specta wire contract in apps/desktop/ui/src/bindings/generated.ts"
)]
pub struct HealthStatusDto {
    /// Core actor supervisor healthy.
    pub core_ok: bool,
    /// SQLite `PRAGMA quick_check` passed.
    pub db_ok: bool,
    /// Named Pipe listener active.
    pub pipe_ok: bool,
    /// Free bytes on default download volume.
    pub free_disk_bytes: SafeJsUint,
    /// Quarantined poison-pill records count.
    pub quarantined_records: SafeJsUint,
    /// Whether runtime `DEBUG` mode is currently active.
    pub debug_mode_active: bool,
    /// Per-browser Native Messaging registration status.
    pub browsers: Vec<BrowserIntegrationStatusDto>,
}

/// Single file entry shown in the Diagnostic Bundle Preview Modal (`§22.4` & `P1-T23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct DiagnosticFilePreviewDto {
    /// Archive entry name (e.g., `"logs/core.jsonl"`, `"system_info.json"`).
    pub name: String,
    /// Uncompressed redacted byte length.
    pub size_bytes: SafeJsUint,
    /// First sanitized preview lines so user sees exactly what is inside before saving.
    pub preview_excerpt: String,
}

/// Preview manifest returned before or upon generating a sanitized `.zip` diagnostic bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct DiagnosticBundleReportDto {
    /// Output `.zip` path (if written) or suggested filename.
    pub bundle_path: String,
    /// Included redacted files.
    pub files: Vec<DiagnosticFilePreviewDto>,
    /// Total `.zip` size in bytes.
    pub total_zip_bytes: SafeJsUint,
}

/// Redacted live log line surfaced in the Diagnostics Drawer (`P1-T34`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct LogEntryDto {
    /// RFC-3339 timestamp.
    pub timestamp: String,
    /// Severity (`"INFO"`, `"WARN"`, `"ERROR"`, `"DEBUG"`).
    pub level: String,
    /// Module target.
    pub target: String,
    /// Redacted message text.
    pub message: String,
    /// Optional correlation `trace_id`.
    pub trace_id: Option<String>,
}

/// Live per-queue scheduling state and configuration projected for UI & Tauri Specta (`P2-T13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct QueueDto {
    /// Unique queue identifier (`"main"`, `"night"`, ...).
    pub id: QueueId,
    /// Human-readable display name.
    pub name: String,
    /// Maximum simultaneous active downloads in this queue (`1..=32`).
    pub max_parallel: u8,
    /// Optional per-queue bandwidth limit in bytes/sec (`None` = unlimited).
    pub speed_limit_bps: Option<SafeJsUint>,
    /// Whether this queue is enabled for scheduling.
    pub enabled: bool,
    /// Optional daily/weekly time window (supports overnight midnight-spanning windows).
    pub schedule: Option<QueueSchedule>,
    /// Safe post-completion action triggered after a cancellable `30s` countdown.
    pub post_action: PostCompleteAction,
    /// `true` for the protected built-in Main Queue (`"main"`).
    pub is_main: bool,
    /// `true` if the queue's time window is currently open.
    pub window_open: bool,
    /// Number of active downloads currently running in this queue.
    pub active_count: u32,
    /// Number of downloads currently queued/waiting in this queue.
    pub queued_count: u32,
    /// Active post-action countdown seconds remaining (`1..=30`), if any.
    pub pending_post_action_secs: Option<u32>,
}

/// Typed command payload for creating or updating a scheduling queue (`P2-T13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct UpsertQueueCommand {
    /// Queue identifier (`1..=64` chars, e.g., `"night"` or `"main"`).
    pub id: QueueId,
    /// Display name (`1..=64` chars).
    pub name: String,
    /// Max parallel active downloads (`1..=32`).
    pub max_parallel: u8,
    /// Optional per-queue speed cap in bytes/sec (`None` or `Some(0)` = unlimited).
    pub speed_limit_bps: Option<SafeJsUint>,
    /// Whether scheduling is enabled for this queue.
    pub enabled: bool,
    /// Optional time-window schedule.
    pub schedule: Option<QueueSchedule>,
    /// Safe post-completion action (`None`, `ExitVortex`, `SleepSystem`, `ShutdownSystem`).
    pub post_action: PostCompleteAction,
}

/// Fixed process-wide `AlignedSlabPool` / `EngineWriteBudget` ceiling (`32 MiB` — `ADR-021`, `UI-03`).
pub const SLAB_POOL_BUDGET_BYTES: u64 = 33_554_432;

/// Lightweight cached runtime overview for Workspace Status Bar, Storage Gauge & Diagnostics (`UI-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct RuntimeOverviewDto {
    /// Canonical semantic release version (`env!("CARGO_PKG_VERSION")`, e.g. `"1.0.0"`).
    pub app_version: String,
    /// Normalized volume root for `default_download_dir` (e.g. `"C:\\"`).
    pub volume_root: String,
    /// Available free bytes to caller on `default_download_dir` volume (`5s` TTL cached).
    pub volume_free_bytes: Option<SafeJsUint>,
    /// Total capacity bytes on `default_download_dir` volume (`5s` TTL cached).
    pub volume_total_bytes: Option<SafeJsUint>,
    /// Number of currently authenticated Named Pipe IPC clients (`0..=16`).
    pub connected_ipc_clients: u32,
    /// Most recent authenticated extension `client_kind` (`"extension-brave"`, `"extension-firefox"`, etc.).
    pub active_extension_kind: Option<String>,
    /// Byte size of adjacent/staged `vortex-bridge.exe`, if present on disk.
    pub bridge_binary_bytes: Option<SafeJsUint>,
    /// Fixed process-wide `AlignedSlabPool` / `EngineWriteBudget` ceiling (`33,554,432` B = `32 MiB`).
    pub slab_pool_budget_bytes: SafeJsUint,
}

/// Live state of an active 30-second cancellable post-completion countdown (`P2-T13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct PostActionCountdownDto {
    /// Queue whose completed run triggered this countdown.
    pub queue_id: QueueId,
    /// Safe post-completion action pending execution.
    pub action: PostCompleteAction,
    /// Seconds remaining before execution (`0..=30`).
    pub seconds_remaining: u32,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn health_and_post_action_dtos_roundtrip_json() {
        let status = HealthStatusDto {
            core_ok: true,
            db_ok: true,
            pipe_ok: true,
            free_disk_bytes: SafeJsUint::from(1_048_576_u32),
            quarantined_records: SafeJsUint::from(0_u32),
            debug_mode_active: false,
            browsers: vec![BrowserIntegrationStatusDto {
                browser: "Brave".to_owned(),
                registered: true,
                manifest_path: "<LOCALAPPDATA>/manifest.json".to_owned(),
            }],
        };
        let encoded = serde_json::to_string(&status).unwrap();
        let decoded: HealthStatusDto = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, status);

        let countdown = PostActionCountdownDto {
            queue_id: QueueId::main_queue(),
            action: PostCompleteAction::SleepSystem,
            seconds_remaining: 30,
        };
        let dec_cd: PostActionCountdownDto =
            serde_json::from_str(&serde_json::to_string(&countdown).unwrap()).unwrap();
        assert_eq!(dec_cd, countdown);

        let overview = RuntimeOverviewDto {
            app_version: "1.0.0".to_owned(),
            volume_root: r"C:\".to_owned(),
            volume_free_bytes: Some(SafeJsUint::saturating_new(1_200_000_000_000)),
            volume_total_bytes: Some(SafeJsUint::saturating_new(2_000_000_000_000)),
            connected_ipc_clients: 1,
            active_extension_kind: Some("extension-brave".to_owned()),
            bridge_binary_bytes: Some(SafeJsUint::from(718_336_u32)),
            slab_pool_budget_bytes: SafeJsUint::saturating_new(SLAB_POOL_BUDGET_BYTES),
        };
        let dec_ov: RuntimeOverviewDto =
            serde_json::from_str(&serde_json::to_string(&overview).unwrap()).unwrap();
        assert_eq!(dec_ov, overview);
        assert_eq!(dec_ov.slab_pool_budget_bytes.get(), 33_554_432);
    }
}

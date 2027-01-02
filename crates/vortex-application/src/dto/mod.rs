//! Read-model DTOs crossing Tauri (`tauri-specta`) and IPC boundaries (`P1-T06`, `C1-073`, `C1-074`).

mod clipboard;
mod downloads;
mod system;

pub use clipboard::{
    AlwaysFalse, ClipboardDetectedKind, ClipboardUrlDetectedDto, LinkRefreshLaunchMode,
    LinkRefreshSessionDto,
};
pub use downloads::{
    AddDownloadPreviewDto, BrowserHandoffResultDto, ChecksumVerificationDto, DownloadDetailsDto,
    DownloadSummaryDto, DuplicateMatchDto, ProgressSnapshotDto, StagedDownloadDto,
    sanitize_speed_bps,
};
pub use system::{
    BrowserIntegrationStatusDto, DiagnosticBundleReportDto, DiagnosticFilePreviewDto,
    HealthStatusDto, LogEntryDto, PostActionCountdownDto, QueueDto, RuntimeOverviewDto,
    SLAB_POOL_BUDGET_BYTES, UpsertQueueCommand,
};

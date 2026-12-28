//! Operating system integration behind `PlatformIntegration` & `DiagnosticsPort` traits
//! (`crates/vortex-platform` — Level 3, `P1-T22` → `P1-T23`).
//!
//! Provides:
//! - Genuine Windows Owner-SID resolution (`OpenProcessToken` + `ConvertSidToStringSidW`)
//! - Single-Instance Named Mutex (`Local\VortexDownloadManager_SingleInstance_<SID>`)
//! - Owner-SID Named Pipe Server Factory (`D:P(A;;GA;;;<SID>)` + `PIPE_REJECT_REMOTE_CLIENTS`)
//! - `HKCU` Native Messaging manifest registration (`Brave`, `Chrome`, `Edge` — zero Admin)
//! - Startup Self-Healing (`dirty active -> Paused` + `.vortex.meta` re-import)
//! - Graceful Shutdown Coordinator (`<= 5s` flush + `WM_QUERYENDSESSION`/`WM_ENDSESSION` + `wal_checkpoint(TRUNCATE)`)
//! - `SetThreadExecutionState` Sleep Prevention & Internet Connectivity Monitor
//! - Self-Health Check & Zero-Leakage `.zip` [`DiagnosticBundleBuilder`]

pub mod clipboard;
pub mod diagnostics;
pub mod handle_guard;
pub mod job_object;
pub mod lifecycle;
pub mod motw;
pub mod power_network;
pub mod windows_os;
mod windows_os_security;
mod windows_os_shell;

pub use clipboard::{
    CF_UNICODETEXT_FORMAT, ClipboardPrivacyFormats, FORMAT_CAN_INCLUDE_IN_HISTORY,
    FORMAT_EXCLUDE_FROM_MONITOR, FORMAT_VIEWER_IGNORE, cached_privacy_formats,
    can_include_in_history_allows, decode_bounded_utf16le_secret,
    get_windows_clipboard_sequence_number, read_windows_clipboard_unprotected_text,
};
pub use diagnostics::{DiagnosticBundleBuilder, crc32_ieee};
pub use handle_guard::{NTFS_MAX_EXTENDED_PATH_UTF16, verify_open_file_handle};
pub use job_object::{Win32ChildJobGuard, bind_pid_to_kill_on_close_job};
pub use lifecycle::{
    GracefulShutdownCoordinator, SelfHealingSummary, install_os_shutdown_listeners,
    run_startup_self_healing, spawn_connectivity_monitor,
};
pub use power_network::{
    is_nlm_cost_metered, query_windows_metered_connection, request_windows_shutdown,
    request_windows_sleep,
};
pub use windows_os::{
    FIREFOX_NATIVE_HOST_MANIFEST_FILE, NATIVE_HOST_NAME, OFFICIAL_EXTENSION_ID,
    OFFICIAL_FIREFOX_EXTENSION_ID, SingleInstanceGuard, SingleInstanceOutcome, WindowsPlatform,
    WindowsSleepGuard, create_owner_only_pipe_server, query_current_user_sid, user_named_pipe_path,
    verify_connected_pipe_owner_sid,
};

/// Crate identifier verified by workspace smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-platform"
}

//! Operating system integration behind `PlatformIntegration` & `DiagnosticsPort` traits
//! (`crates/vortex-platform` — Level 3, `P1-T22` → `P1-T23`, `R3-T10`, `R3-T11`, `R5-T09`).
//!
//! Provides:
//! - Validated Windows Owner-SID resolution (`OpenProcessToken` + `ConvertSidToStringSidW`)
//! - Owner-SID Single-Instance Named Mutex (`Local\VortexDownloadManager_SingleInstance_<SID>`)
//! - Owner-SID Named Pipe Server Factory (`D:P(A;;GA;;;<SID>)` + `PIPE_REJECT_REMOTE_CLIENTS`)
//! - Handle-anchored `SetSecurityInfo` Owner-Only NTFS DACLs (`Owner SID` + `SYSTEM`, `SE_DACL_PROTECTED`)
//! - Dedicated `vortex-win32-sta` COM STA worker thread for Shell/FileDialog and fail-closed `IAttachmentExecute` MotW/AV (`VTX-SEC-003` / `VTX-SEC-001`)
//! - Dedicated `vortex-win32-power` refcounted `SetThreadExecutionState` worker & `vortex-win32-mta` `INetworkCostManager` watcher
//! - Hidden top-level `WM_QUERYENDSESSION`/`WM_ENDSESSION` shutdown window & shared 6-stage shutdown barrier
//! - Tamper-verified `HKCU` Native Messaging manifest registration (`Brave`, `Chrome`, `Edge`, `Firefox` — zero Admin)
//! - Hardened Startup Self-Healing, Zeroized ADR-019 Clipboard & Zero-Leakage Diagnostics ZIP builder (`<USERPROFILE>`, `contains_residual_unredacted_secret`)

mod clipboard;
mod diagnostics;
mod handle_guard;
mod job_object;
mod lifecycle;
mod motw;
mod self_healing;
mod shutdown_window;
mod win32;
mod windows_os;

// Production public API
pub use diagnostics::{DiagnosticBundleBuilder, DiagnosticPreviewToken, DiagnosticsDeps};
pub use handle_guard::verify_open_file_handle;
pub use job_object::bind_pid_to_kill_on_close_job;
pub use lifecycle::{
    GracefulShutdownCoordinator, SelfHealingSummary, ShutdownWindowHandle,
    install_os_shutdown_listeners, run_startup_self_healing, spawn_connectivity_monitor,
};
pub use motw::build_zone_identifier_content;
pub use win32::acl::enforce_owner_only_directory_acl;
pub use win32::file_dialog::pick_folder_com_sta;
pub use win32::guards::{SingleInstanceGuard, SingleInstanceOutcome};
pub use win32::manifest::{NATIVE_HOST_NAME, OFFICIAL_EXTENSION_ID, OFFICIAL_FIREFOX_EXTENSION_ID};
pub use win32::pipe::user_named_pipe_path;
#[cfg(windows)]
pub use win32::pipe::{create_owner_only_pipe_server, verify_connected_pipe_owner_sid};
pub use win32::sid::{ValidatedSid, query_current_user_sid, query_current_user_validated_sid};
pub use windows_os::WindowsPlatform;

// Integration-test & verification helpers (`C3-081` — gated behind `test-utils`)
#[cfg(any(test, feature = "test-utils"))]
pub use clipboard::{
    ClipboardFormatCache, ClipboardPrivacyFormats, FORMAT_CAN_INCLUDE_IN_HISTORY,
    FORMAT_EXCLUDE_FROM_MONITOR, FORMAT_VIEWER_IGNORE, decode_bounded_utf16le_secret,
    read_windows_clipboard_unprotected_text, read_windows_clipboard_unprotected_text_async,
};
#[cfg(any(test, feature = "test-utils"))]
pub use diagnostics::assert_entry_zero_leakage;
#[cfg(any(test, feature = "test-utils"))]
pub use lifecycle::install_os_shutdown_listeners_with_handle;
#[cfg(any(test, feature = "test-utils"))]
pub use motw::{
    AttachmentExecuteStage, HR_ACCESS_DENIED, HR_SECURITY_PROBLEM, HR_VIRUS_DELETED,
    HR_VIRUS_INFECTED, apply_motw_and_av, map_attachment_execute_hresult,
    write_zone_identifier_ads,
};
#[cfg(any(test, feature = "test-utils"))]
pub use win32::com_sta::sta_worker_thread_id;
#[cfg(any(test, feature = "test-utils"))]
pub use win32::dacl_audit::{KernelDaclAudit, inspect_path_kernel_dacl};
#[cfg(all(windows, any(test, feature = "test-utils")))]
pub use win32::dacl_audit::{inspect_handle_kernel_dacl, run_with_excluded_clipboard_for_test};
#[cfg(any(test, feature = "test-utils"))]
pub use win32::file_dialog::FOLDER_DIALOG_OPTIONS;
#[cfg(any(test, feature = "test-utils"))]
pub use win32::manifest::{
    FIREFOX_NATIVE_HOST_MANIFEST_FILE, build_chromium_manifest_json, build_firefox_manifest_json,
    is_valid_chromium_extension_id, is_valid_firefox_extension_id,
};
#[cfg(any(test, feature = "test-utils"))]
pub use win32::registry_io::{
    HkcuTestKeyGuard, read_hkcu_default_sz, write_hkcu_default_expand_sz,
};
#[cfg(any(test, feature = "test-utils"))]
pub use win32::shell::{
    query_free_disk_bytes, validate_and_canonicalize_browser_url, validate_open_file_target,
};
#[cfg(any(test, feature = "test-utils"))]
pub use win32::shell_explorer::{build_explorer_select_command, resolve_system_explorer_exe};
#[cfg(any(test, feature = "test-utils"))]
pub use win32::sid::try_to_wide_nul;
#[cfg(any(test, feature = "test-utils"))]
pub use win32::sleep::{
    ES_CONTINUOUS_FLAG, ES_SYSTEM_REQUIRED_FLAG, PowerExecutionWorker, WindowsSleepGuard,
};

/// Crate identifier verified by workspace smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-platform"
}

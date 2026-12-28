//! Operating system integration behind `PlatformIntegration` & `DiagnosticsPort` traits
//! (`crates/vortex-platform` — Level 3, `P1-T22` → `P1-T23`, `R3-T10`, `R3-T11`).
//!
//! Provides:
//! - Validated Windows Owner-SID resolution (`OpenProcessToken` + `ConvertSidToStringSidW`)
//! - Owner-SID Single-Instance Named Mutex (`Local\VortexDownloadManager_SingleInstance_<SID>`)
//! - Owner-SID Named Pipe Server Factory (`D:P(A;;GA;;;<SID>)` + `PIPE_REJECT_REMOTE_CLIENTS`)
//! - Handle-anchored `SetSecurityInfo` Owner-Only NTFS DACLs (`Owner SID` + `SYSTEM`, `SE_DACL_PROTECTED`)
//! - Dedicated `vortex-win32-sta` COM STA worker thread for Shell/FileDialog and fail-closed `IAttachmentExecute` MotW/AV
//! - Dedicated `vortex-win32-power` refcounted `SetThreadExecutionState` worker & `vortex-win32-mta` `INetworkCostManager` watcher
//! - Hidden top-level `WM_QUERYENDSESSION`/`WM_ENDSESSION` shutdown window & shared 6-stage shutdown barrier
//! - Tamper-verified `HKCU` Native Messaging manifest registration (`Brave`, `Chrome`, `Edge`, `Firefox` — zero Admin)
//! - Hardened Startup Self-Healing, Zeroized ADR-019 Clipboard & Zero-Leakage Diagnostics ZIP builder

pub mod clipboard;
pub mod com_sta;
pub mod diagnostics;
mod diagnostics_io;
mod diagnostics_zip;
pub mod handle_guard;
pub mod job_object;
pub mod lifecycle;
pub mod motw;
pub mod native_hosts;
mod native_hosts_reg;
pub mod power_network;
mod power_privilege;
pub mod power_worker;
mod self_healing;
mod shell_ops;
mod shutdown_window;
mod win32_dacl;
mod win32_guards;
mod win32_path;
pub mod win32_security;
pub mod windows_os;

pub use clipboard::{
    CF_UNICODETEXT_FORMAT, ClipboardFormatCache, ClipboardPrivacyFormats,
    FORMAT_CAN_INCLUDE_IN_HISTORY, FORMAT_EXCLUDE_FROM_MONITOR, FORMAT_VIEWER_IGNORE,
    MAX_OPEN_CLIPBOARD_ATTEMPTS, cached_privacy_formats, can_include_in_history_allows,
    decode_bounded_utf16le_secret, get_windows_clipboard_sequence_number,
    poll_windows_clipboard_if_changed, read_windows_clipboard_unprotected_text,
    read_windows_clipboard_unprotected_text_async,
};
pub use com_sta::{
    FOLDER_DIALOG_OPTIONS, build_explorer_select_command, open_file_with_shell_execute,
    open_safe_url_with_shell_execute, pick_folder_com_sta, query_free_disk_bytes,
    resolve_system_explorer_exe, reveal_in_windows_explorer, sta_worker_thread_id,
    validate_and_canonicalize_browser_url, validate_open_file_target,
};
pub use diagnostics::{
    DIAGNOSTIC_LOG_TAIL_MAX_BYTES, DIAGNOSTIC_LOG_TAIL_MAX_LINES, DIAGNOSTIC_PREVIEW_TTL_NS,
    DiagnosticBundleBuilder, DiagnosticPreviewToken, MAX_DIAGNOSTIC_ARCHIVE_ENTRIES,
    MAX_DIAGNOSTIC_ARCHIVE_UNCOMPRESSED_BYTES, assert_entry_zero_leakage, crc32_ieee,
};
pub use handle_guard::{NTFS_MAX_EXTENDED_PATH_UTF16, verify_open_file_handle};
pub use job_object::{Win32ChildJobGuard, bind_pid_to_kill_on_close_job};
pub use lifecycle::{
    GracefulShutdownCoordinator, MAX_SELF_HEAL_SCAN_DEPTH, MAX_SELF_HEAL_SIDECAR_BYTES,
    OS_SHUTDOWN_BARRIER_TIMEOUT, SelfHealingSummary, ShutdownWindowHandle,
    install_os_shutdown_listeners, install_os_shutdown_listeners_with_handle,
    run_startup_self_healing, spawn_connectivity_monitor,
};
pub use motw::{
    AttachmentExecuteStage, HR_ACCESS_DENIED, HR_SECURITY_PROBLEM, HR_VIRUS_DELETED,
    HR_VIRUS_INFECTED, apply_motw_and_av, apply_motw_and_av_with_file_name,
    build_zone_identifier_content, map_attachment_execute_hresult, write_zone_identifier_ads,
};
pub use native_hosts::{
    FIREFOX_NATIVE_HOST_MANIFEST_FILE, HkcuTestKeyGuard, NATIVE_HOST_NAME, OFFICIAL_EXTENSION_ID,
    OFFICIAL_FIREFOX_EXTENSION_ID, TEST_REGISTRY_PREFIX_ROOT, build_chromium_manifest_json,
    build_firefox_manifest_json, is_valid_chromium_extension_id, is_valid_firefox_extension_id,
    read_hkcu_default_sz, write_hkcu_default_expand_sz,
};
pub use power_network::{
    MTA_METERED_POLL_INTERVAL, MtaNetworkCostWorker, NLM_CONNECTIVITY_IPV4_INTERNET,
    NLM_CONNECTIVITY_IPV4_LOCALNETWORK, NLM_CONNECTIVITY_IPV6_INTERNET,
    NLM_CONNECTIVITY_IPV6_LOCALNETWORK, ScopedShutdownPrivilegeGuard, is_nlm_connectivity_online,
    is_nlm_cost_metered, is_shutdown_privilege_enabled, query_windows_connectivity_flags,
    query_windows_metered_connection, request_windows_shutdown, request_windows_sleep,
};
pub use power_worker::{
    ES_CONTINUOUS_FLAG, ES_SYSTEM_REQUIRED_FLAG, PowerExecutionWorker, WindowsSleepGuard,
};
pub use win32_security::{
    KernelDaclAudit, SingleInstanceGuard, SingleInstanceOutcome, ValidatedSid,
    enforce_owner_only_directory_acl, inspect_path_kernel_dacl, query_current_user_sid,
    query_current_user_validated_sid, try_to_wide_nul, user_named_pipe_path,
    user_named_pipe_path_validated,
};
#[cfg(windows)]
pub use win32_security::{
    create_owner_only_pipe_server, create_owner_only_pipe_server_validated,
    inspect_handle_kernel_dacl, verify_connected_pipe_owner_sid,
};
pub use windows_os::WindowsPlatform;

/// Crate identifier verified by workspace smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-platform"
}

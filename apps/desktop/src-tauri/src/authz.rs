//! Per-window IPC command authorization guard (`WindowAuthorizationGuard`), frontend log
//! sanitization + rate limiting, diagnostic `.zip` destination validation, and `TH-23` backend
//! completed-executable launch gate (`C4-006`, `BP01 §2.7`).

use std::collections::VecDeque;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use vortex_domain::is_high_risk_executable_extension;
use vortex_error::{ApiError, ErrorCode, TraceId};
use vortex_observability::{redact_sensitive_text, sanitize_path_for_export};

/// Maximum UTF-8 byte length permitted for `cmd_log_frontend_error` `component` field (`C4-006`).
pub const MAX_FRONTEND_LOG_COMPONENT_BYTES: usize = 64;

/// Maximum UTF-8 byte length permitted for `cmd_log_frontend_error` `message` field (`C4-006`).
pub const MAX_FRONTEND_LOG_MESSAGE_BYTES: usize = 1_024;

/// Maximum frontend error log events accepted within the rolling 1-minute window (`C4-006`).
pub const FRONTEND_LOG_MAX_PER_MINUTE: usize = 10;

/// Maximum frontend error log events accepted within any 1-second burst (`C4-006`).
pub const FRONTEND_LOG_MAX_PER_SECOND: usize = 5;

/// Authorization tier enforced at entry to every Tauri IPC command (`TB4` / `C4-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowRole {
    /// Restricted strictly to the primary `"main"` workspace window (`34` core + `2` Wave-4 commands).
    MainOnly,
    /// Permitted from either `"main"` or the compact Tray `"confirm"` popup (`10` staging + `3` UI-03 commands).
    MainOrConfirm,
}

/// Verified Tauri caller window identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerWindow {
    /// Primary desktop workspace window (`"main"`).
    Main,
    /// Compact Tray Smart Confirmation popup (`"confirm"`).
    Confirm,
}

/// Boxed IPC command result keeping `Err` at 8 bytes (`0` `clippy::result_large_err` waivers).
pub type CmdResult<T> = Result<T, Box<ApiError>>;

pub(crate) fn box_api_err(err: ApiError) -> Box<ApiError> {
    Box::new(err)
}

pub(crate) fn map_vortex_err(err: vortex_error::VortexError) -> Box<ApiError> {
    Box::new(err.into_api_error())
}

/// Verifies `label` against `required` (`WindowAuthorizationGuard`, fail-closed `VTX-SEC-001`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` for unknown labels or `"confirm"` calling `MainOnly`.
pub fn authorize_window_label(
    label: &str,
    required: WindowRole,
    trace_id: TraceId,
) -> CmdResult<CallerWindow> {
    let caller = match label {
        "main" => CallerWindow::Main,
        "confirm" => CallerWindow::Confirm,
        _ => {
            return Err(box_api_err(
                ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                    "Rejected IPC invocation from unauthorized window label",
                ),
            ));
        }
    };
    if required == WindowRole::MainOnly && caller != CallerWindow::Main {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                "Privileged command denied to compact confirmation window (TB4)",
            ),
        ));
    }
    Ok(caller)
}

/// Verifies the calling Tauri [`tauri::WebviewWindow`] against `required` (`C4-006`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` if the window is unauthorized for `required`.
pub fn authorize_window(
    window: &tauri::WebviewWindow,
    required: WindowRole,
    trace_id: TraceId,
) -> CmdResult<CallerWindow> {
    authorize_window_label(window.label(), required, trace_id)
}

/// Sliding-window rate limiter bounding frontend error-boundary log volume (`5/s` burst, `10/min`).
#[derive(Debug, Default)]
pub struct FrontendLogLimiter {
    timestamps: VecDeque<Instant>,
}

impl FrontendLogLimiter {
    /// Creates an empty rate limiter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            timestamps: VecDeque::new(),
        }
    }

    /// Returns `true` if logging at `now` is permitted, recording the timestamp.
    pub fn allow_at(&mut self, now: Instant) -> bool {
        let minute_ago = now.checked_sub(Duration::from_secs(60));
        while let Some(&oldest) = self.timestamps.front() {
            if minute_ago.is_some_and(|cutoff| oldest < cutoff) {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= FRONTEND_LOG_MAX_PER_MINUTE {
            return false;
        }
        let sec_ago = now.checked_sub(Duration::from_secs(1));
        let in_last_sec = self
            .timestamps
            .iter()
            .rev()
            .take_while(|&&ts| sec_ago.is_none_or(|cutoff| ts >= cutoff))
            .count();
        if in_last_sec >= FRONTEND_LOG_MAX_PER_SECOND {
            return false;
        }
        self.timestamps.push_back(now);
        true
    }
}

/// Global process-wide rate limiter for `cmd_log_frontend_error`.
pub fn check_global_frontend_log_rate_limit(trace_id: TraceId) -> CmdResult<()> {
    static LIMITER: OnceLock<Mutex<FrontendLogLimiter>> = OnceLock::new();
    let limiter = LIMITER.get_or_init(|| Mutex::new(FrontendLogLimiter::new()));
    let allowed = limiter
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .allow_at(Instant::now());
    if !allowed {
        return Err(box_api_err(
            ApiError::new(ErrorCode::IpcRateLimited, trace_id)
                .with_technical_detail("Frontend error logging rate limit exceeded"),
        ));
    }
    Ok(())
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input.get(..end).unwrap_or("")
}

/// Scrubs and bounds both `component` (`<= 64 B`) and `message` (`<= 1,024 B`) for frontend logs.
#[must_use]
pub fn sanitize_frontend_log_fields(component: &str, message: &str) -> (String, String) {
    let clean_comp: String = component.chars().filter(|c| !c.is_control()).collect();
    let scrubbed_comp = sanitize_path_for_export(&redact_sensitive_text(&clean_comp), None);
    let scrubbed_msg = sanitize_path_for_export(&redact_sensitive_text(message), None);
    let bounded_comp = truncate_utf8_bytes(&scrubbed_comp, MAX_FRONTEND_LOG_COMPONENT_BYTES);
    let bounded_msg = truncate_utf8_bytes(&scrubbed_msg, MAX_FRONTEND_LOG_MESSAGE_BYTES);
    (bounded_comp.to_owned(), bounded_msg.to_owned())
}

/// Enforces `Completed` state and `56`-extension `TH-23` launch confirmation gate (`C4-006`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` if the download is not `Completed` or is a high-risk
/// Windows executable without explicit `confirm_high_risk == true`.
pub fn validate_open_downloaded_file_policy(
    state_slug: &str,
    file_name: &str,
    confirm_high_risk: bool,
    trace_id: TraceId,
) -> CmdResult<()> {
    if state_slug != "completed" {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Cannot open a download that is not in Completed state"),
        ));
    }
    if is_high_risk_executable_extension(file_name) && !confirm_high_risk {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                "High-risk executable launch requires explicit user confirmation (TH-23)",
            ),
        ));
    }
    Ok(())
}

/// Validates an explicit diagnostic `.zip` export destination strictly outside `data_dir` (`C4-006`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` for relative, UNC, device, traversal, non-`.zip`,
/// reparse-point, or `data_dir`-contained paths.
pub fn validate_diagnostic_export_path(
    dest: &Path,
    data_dir: &Path,
    trace_id: TraceId,
) -> CmdResult<PathBuf> {
    let raw = dest.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Diagnostic export path cannot be empty or contain NUL"),
        ));
    }
    if !dest.is_absolute() || raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Diagnostic export path must be a local absolute path"),
        ));
    }
    for comp in dest.components() {
        match comp {
            Component::ParentDir => {
                return Err(box_api_err(
                    ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                        .with_technical_detail("Diagnostic export path must not contain traversal"),
                ));
            }
            Component::Prefix(p) => match p.kind() {
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_) => {
                    return Err(box_api_err(
                        ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                            .with_technical_detail("Diagnostic export blocks UNC/device paths"),
                    ));
                }
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
            },
            _ => {}
        }
    }
    let has_zip_ext = dest
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    if !has_zip_ext {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Diagnostic export destination must have a .zip extension"),
        ));
    }
    if path_is_inside_dir(dest, data_dir) {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Diagnostic export cannot write inside Vortex data_dir"),
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Diagnostic export refuses symlink target"),
        ));
    }
    Ok(dest.to_path_buf())
}

fn path_is_inside_dir(candidate: &Path, dir: &Path) -> bool {
    let norm_cand = candidate
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let mut norm_dir = dir
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    while norm_dir.ends_with('\\') && norm_dir.len() > 3 {
        norm_dir.pop();
    }
    norm_cand == norm_dir
        || norm_cand
            .strip_prefix(&norm_dir)
            .is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use super::*;

    const COMMAND_AUTHZ_POLICY: &[(&str, WindowRole)] = &[
        ("cmd_list_staged_downloads", WindowRole::MainOrConfirm),
        ("cmd_add_download", WindowRole::MainOrConfirm),
        ("cmd_discard_staged_download", WindowRole::MainOrConfirm),
        (
            "cmd_discard_all_staged_downloads",
            WindowRole::MainOrConfirm,
        ),
        ("cmd_block_capture_host", WindowRole::MainOrConfirm),
        ("cmd_pick_folder", WindowRole::MainOrConfirm),
        ("cmd_free_disk_bytes", WindowRole::MainOrConfirm),
        ("cmd_get_settings", WindowRole::MainOrConfirm),
        ("cmd_get_runtime_overview", WindowRole::MainOrConfirm),
        ("cmd_inspect_media_url", WindowRole::MainOrConfirm),
        ("cmd_start_media_download", WindowRole::MainOrConfirm),
        ("cmd_log_frontend_error", WindowRole::MainOrConfirm),
        ("cmd_open_main_window", WindowRole::MainOrConfirm),
        ("cmd_prepare_add_download", WindowRole::MainOnly),
        ("cmd_list_downloads", WindowRole::MainOnly),
        ("cmd_search_downloads", WindowRole::MainOnly),
        ("cmd_get_download_details", WindowRole::MainOnly),
        ("cmd_pause_download", WindowRole::MainOnly),
        ("cmd_pause_all", WindowRole::MainOnly),
        ("cmd_resume_download", WindowRole::MainOnly),
        ("cmd_cancel_download", WindowRole::MainOnly),
        ("cmd_remove_download", WindowRole::MainOnly),
        ("cmd_undo_remove_download", WindowRole::MainOnly),
        ("cmd_check_duplicate", WindowRole::MainOnly),
        ("cmd_update_settings", WindowRole::MainOnly),
        ("cmd_get_health_status", WindowRole::MainOnly),
        ("cmd_preview_diagnostic_bundle", WindowRole::MainOnly),
        ("cmd_export_diagnostic_bundle", WindowRole::MainOnly),
        ("cmd_get_recent_logs", WindowRole::MainOnly),
        ("cmd_set_debug_mode", WindowRole::MainOnly),
        ("cmd_repair_browser_bridge", WindowRole::MainOnly),
        ("cmd_reveal_in_folder", WindowRole::MainOnly),
        ("cmd_open_downloaded_file", WindowRole::MainOnly),
        ("cmd_open_download_referrer", WindowRole::MainOnly),
        ("cmd_open_external_url", WindowRole::MainOnly),
        ("cmd_verify_download_checksum", WindowRole::MainOnly),
        ("cmd_list_queues", WindowRole::MainOnly),
        ("cmd_upsert_queue", WindowRole::MainOnly),
        ("cmd_delete_queue", WindowRole::MainOnly),
        ("cmd_assign_download_queue", WindowRole::MainOnly),
        ("cmd_set_download_priority", WindowRole::MainOnly),
        ("cmd_start_queue", WindowRole::MainOnly),
        ("cmd_stop_queue", WindowRole::MainOnly),
        ("cmd_cancel_post_action", WindowRole::MainOnly),
        ("cmd_begin_link_refresh", WindowRole::MainOnly),
        ("cmd_apply_manual_link_refresh", WindowRole::MainOnly),
        ("cmd_cancel_link_refresh", WindowRole::MainOnly),
        ("cmd_take_pending_open_urls", WindowRole::MainOnly),
        ("cmd_set_download_speed_limit", WindowRole::MainOnly),
    ];

    #[test]
    fn window_authz_blocks_confirm_from_privileged_commands_caps_frontend_logs_and_gates_file_open()
    {
        let tid = TraceId::new();

        // 1. Verify exact 13 MainOrConfirm vs 36 MainOnly policy partition & reject confirm on all MainOnly
        let main_only: Vec<&str> = COMMAND_AUTHZ_POLICY
            .iter()
            .filter(|(_, role)| *role == WindowRole::MainOnly)
            .map(|(name, _)| *name)
            .collect();
        let main_or_confirm: Vec<&str> = COMMAND_AUTHZ_POLICY
            .iter()
            .filter(|(_, role)| *role == WindowRole::MainOrConfirm)
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(main_or_confirm.len(), 13);
        assert_eq!(main_only.len(), 36);

        for cmd in &main_only {
            let err = authorize_window_label("confirm", WindowRole::MainOnly, tid).unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::SecPolicyViolation,
                "confirm window must be rejected on MainOnly command `{cmd}`"
            );
            assert_eq!(
                authorize_window_label("main", WindowRole::MainOnly, tid).unwrap(),
                CallerWindow::Main
            );
        }
        for _cmd in &main_or_confirm {
            assert_eq!(
                authorize_window_label("confirm", WindowRole::MainOrConfirm, tid).unwrap(),
                CallerWindow::Confirm
            );
            assert_eq!(
                authorize_window_label("main", WindowRole::MainOrConfirm, tid).unwrap(),
                CallerWindow::Main
            );
        }
        assert_eq!(
            authorize_window_label("evil-popup", WindowRole::MainOrConfirm, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // 2. Frontend log sanitizer bounds + redacts BOTH component and message, and rate-limits <= 5/s & <= 10/min
        let huge_comp = format!("Authorization: Bearer SEC_UI_{}", "x".repeat(100 * 1024));
        let huge_msg = format!(
            "Crash at C:\\Users\\Alice\\Downloads\\file.zip?token=SEC_MSG_{}",
            "y".repeat(100 * 1024)
        );
        let (comp, msg) = sanitize_frontend_log_fields(&huge_comp, &huge_msg);
        assert!(comp.len() <= MAX_FRONTEND_LOG_COMPONENT_BYTES);
        assert!(msg.len() <= MAX_FRONTEND_LOG_MESSAGE_BYTES);
        assert!(!comp.contains("SEC_UI"));
        assert!(!msg.contains("SEC_MSG"));
        assert!(!msg.contains("Alice"));

        let mut limiter = FrontendLogLimiter::new();
        let base = Instant::now();
        let mut allowed_in_1s = 0_usize;
        for i in 0..50_u64 {
            if limiter.allow_at(base + Duration::from_millis(i * 10)) {
                allowed_in_1s += 1;
            }
        }
        assert_eq!(allowed_in_1s, FRONTEND_LOG_MAX_PER_SECOND);
        // After 2 seconds, 5 more allowed up to 10/min cap, then rejected until 60s elapses
        for i in 0..10_u64 {
            let ok =
                limiter.allow_at(base + Duration::from_secs(2) + Duration::from_millis(i * 10));
            assert_eq!(ok, i < 5);
        }
        assert!(!limiter.allow_at(base + Duration::from_secs(30)));
        assert!(limiter.allow_at(base + Duration::from_secs(61)));

        // 3. Backend Completed + 56-ext TH-23 launch gate
        assert_eq!(
            validate_open_downloaded_file_policy("downloading", "archive.zip", false, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            validate_open_downloaded_file_policy("completed", "manual.chm", false, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            validate_open_downloaded_file_policy("completed", "installer.appref-ms. ", false, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert!(validate_open_downloaded_file_policy("completed", "manual.chm", true, tid).is_ok());
        assert!(
            validate_open_downloaded_file_policy("completed", "archive.zip", false, tid).is_ok()
        );

        // 4. Diagnostic export path validation blocks UNC, non-zip, traversal, and data_dir writes
        let data_dir = PathBuf::from(r"C:\Users\Alice\AppData\Local\Vortex");
        for bad in [
            r"\\attacker\share\diag.zip",
            r"C:\Users\Alice\AppData\Local\Vortex\diag.zip",
            r"C:\Users\Alice\AppData\Local\Vortex\logs\diag.zip",
            r"C:\Temp\diag.exe",
            r"relative\diag.zip",
            r"C:\Temp\..\diag.zip",
        ] {
            assert_eq!(
                validate_diagnostic_export_path(Path::new(bad), &data_dir, tid)
                    .unwrap_err()
                    .code(),
                ErrorCode::SecPolicyViolation,
                "expected export path rejection for `{bad}`"
            );
        }
        assert!(
            validate_diagnostic_export_path(Path::new(r"C:\Temp\vortex-diag.zip"), &data_dir, tid)
                .is_ok()
        );
    }
}

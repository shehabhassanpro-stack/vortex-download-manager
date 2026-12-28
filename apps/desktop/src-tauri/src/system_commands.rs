//! System, diagnostics, staging, and OS shell Tauri v2 IPC commands (`C4-004`, `C4-006`, `C4-007`).
//!
//! Separated from `commands.rs` to keep every module cleanly below `450` Prod LOC while enforcing
//! `WindowAuthorizationGuard`, single-flight modal `HWND` folder selection, non-blocking offload,
//! rate-limited/scrubbed frontend error logs, and `TH-23` backend completed-executable gating.

#![allow(
    clippy::result_large_err,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc,
    clippy::redundant_closure_for_method_calls
)]

use std::path::PathBuf;
use std::sync::OnceLock;

use tauri::{AppHandle, Emitter, State, WebviewWindow};
use tauri_specta::Event as SpectaEvent;
use vortex_application::{
    AppConfig, BrowserIntegrationStatusDto, ChecksumVerificationDto, DiagnosticBundleReportDto,
    HealthStatusDto, LogEntryDto, StagedDownloadDto,
};
use vortex_domain::DownloadId;
use vortex_error::{ApiError, ErrorCode, SafeJsUint, TraceId};
use vortex_platform::{DiagnosticPreviewToken, OFFICIAL_EXTENSION_ID, pick_folder_com_sta};

use crate::authz::{
    WindowRole, authorize_window, check_global_frontend_log_rate_limit,
    sanitize_frontend_log_fields, validate_diagnostic_export_path,
    validate_open_downloaded_file_policy,
};
use crate::command_helpers::{
    FolderPickerGate, PendingOpenUrlBuffer, parse_download_id, strict_path_to_utf8,
    validate_free_disk_dir, validate_optional_save_dir,
};
use crate::commands::CoreState;

fn folder_picker_gate() -> &'static FolderPickerGate {
    static GATE: OnceLock<FolderPickerGate> = OnceLock::new();
    GATE.get_or_init(FolderPickerGate::new)
}

#[cfg(windows)]
fn extract_owner_hwnd(window: &WebviewWindow) -> Option<isize> {
    window.hwnd().ok().map(|h| h.0 as isize)
}

#[cfg(not(windows))]
fn extract_owner_hwnd(_window: &WebviewWindow) -> Option<isize> {
    None
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_get_settings(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<AppConfig, ApiError> {
    authorize_window(&window, WindowRole::MainOrConfirm, TraceId::new())?;
    Ok((*state.app.current_config()).clone())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_update_settings(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    new_config: AppConfig,
) -> Result<AppConfig, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let updated = state
        .app
        .update_settings(new_config, tid)
        .await
        .map_err(|e| e.into_api_error())?;
    Ok((*updated).clone())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_get_health_status(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<HealthStatusDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .get_health_status(tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_preview_diagnostic_bundle(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<DiagnosticBundleReportDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .get_diagnostic_summary(tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_export_diagnostic_bundle(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    dest_zip_path: Option<String>,
    preview_token: Option<String>,
) -> Result<DiagnosticBundleReportDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let raw_target = dest_zip_path.filter(|s| !s.trim().is_empty()).map_or_else(
        || {
            state
                .app
                .current_config()
                .default_download_dir
                .join(format!("vortex-diagnostics-{tid}.zip"))
        },
        PathBuf::from,
    );
    let data_dir = state.data_dir.clone();
    let target = tokio::task::spawn_blocking(move || {
        validate_diagnostic_export_path(&raw_target, &data_dir, tid)
    })
    .await
    .map_err(|_| {
        ApiError::new(ErrorCode::BugInternalIsolated, tid)
            .with_technical_detail("Diagnostic export path validator failed")
    })??;

    if let Some(tok_raw) = preview_token.filter(|s| !s.trim().is_empty()) {
        let tok_ref = DiagnosticPreviewToken::from_raw(tok_raw);
        return state
            .diagnostics
            .export_bundle_with_token(&tok_ref, &target, tid)
            .await
            .map_err(|e| e.into_api_error());
    }
    state
        .app
        .export_diagnostic_bundle(&target, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_get_recent_logs(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    limit: u32,
) -> Result<Vec<LogEntryDto>, ApiError> {
    authorize_window(&window, WindowRole::MainOnly, TraceId::new())?;
    Ok(state.app.recent_logs(limit as usize))
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_set_debug_mode(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    enabled: bool,
) -> Result<bool, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .set_debug_mode(enabled, tid)
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_repair_browser_bridge(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<Vec<BrowserIntegrationStatusDto>, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let bridge_exe = tokio::task::spawn_blocking(move || {
        let self_exe = std::env::current_exe().map_err(|_| {
            ApiError::new(ErrorCode::DiskPermissionDenied, tid)
                .with_technical_detail("Cannot resolve executable path for bridge repair")
        })?;
        Ok::<PathBuf, ApiError>(self_exe.parent().map_or_else(
            || PathBuf::from("vortex-bridge.exe"),
            |p| p.join("vortex-bridge.exe"),
        ))
    })
    .await
    .map_err(|_| {
        ApiError::new(ErrorCode::BugInternalIsolated, tid)
            .with_technical_detail("Bridge path resolution task failed")
    })??;
    let ext_ids = vec![OFFICIAL_EXTENSION_ID.to_owned()];
    state
        .app
        .repair_browser_integration(&bridge_exe, &ext_ids, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_log_frontend_error(
    window: WebviewWindow,
    component: String,
    message: String,
) -> Result<String, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    check_global_frontend_log_rate_limit(tid)?;
    let (clean_comp, clean_msg) = sanitize_frontend_log_fields(&component, &message);
    tracing::error!(
        %tid,
        frontend_component = %clean_comp,
        detail = %clean_msg,
        "Caught React Error Boundary fault in Desktop UI"
    );
    Ok(tid.to_string())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_list_staged_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<Vec<StagedDownloadDto>, ApiError> {
    authorize_window(&window, WindowRole::MainOrConfirm, TraceId::new())?;
    Ok(state.app.list_staged_downloads().await)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_discard_staged_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    staged_id: String,
) -> Result<bool, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let did = parse_download_id(&staged_id, tid)?;
    state
        .app
        .discard_staged_download(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_discard_all_staged_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<u32, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let count = state
        .app
        .discard_all_staged_downloads(tid)
        .await
        .map_err(|e| e.into_api_error())?;
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_block_capture_host(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    staged_id: String,
    host: String,
) -> Result<AppConfig, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let did = parse_download_id(&staged_id, tid)?;
    let updated = state
        .app
        .block_capture_host_and_discard(did, host, tid)
        .await
        .map_err(|e| e.into_api_error())?;
    Ok((*updated).clone())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_free_disk_bytes(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    dir: String,
) -> Result<Option<SafeJsUint>, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let valid_dir = validate_free_disk_dir(&dir, tid)?;
    Ok(state
        .app
        .free_disk_bytes_for_dir(&valid_dir, tid)
        .await
        .map(SafeJsUint::saturating_new))
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_pick_folder(
    window: WebviewWindow,
    initial_dir: Option<String>,
) -> Result<Option<String>, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let Some(_guard) = folder_picker_gate().try_acquire() else {
        return Ok(None);
    };
    let init = validate_optional_save_dir(initial_dir, tid)?;
    let owner_hwnd = extract_owner_hwnd(&window);
    let picked =
        tokio::task::spawn_blocking(move || pick_folder_com_sta(init.as_deref(), owner_hwnd, tid))
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::BugInternalIsolated, tid)
                    .with_technical_detail("Folder picker background task failed")
            })?
            .map_err(|e| e.into_api_error())?;
    picked.map(|p| strict_path_to_utf8(p, tid)).transpose()
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_reveal_in_folder(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .reveal_in_folder(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_open_downloaded_file(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    confirm_high_risk: Option<bool>,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    let details = state
        .app
        .get_download_details(did, tid)
        .await
        .map_err(|e| e.into_api_error())?;
    validate_open_downloaded_file_policy(
        &details.summary.state_slug,
        &details.summary.file_name,
        confirm_high_risk.unwrap_or(false),
        tid,
    )?;
    state
        .app
        .open_downloaded_file(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_open_main_window(window: WebviewWindow, app: AppHandle) -> Result<(), ApiError> {
    authorize_window(&window, WindowRole::MainOrConfirm, TraceId::new())?;
    crate::webview_policy::open_or_focus_main_window(&app);
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_open_download_referrer(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .open_download_referrer(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_open_external_url(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .open_external_url(&url, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_verify_download_checksum(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    expected_checksum: String,
) -> Result<ChecksumVerificationDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .verify_download_checksum(did, &expected_checksum, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_take_pending_open_urls(
    window: WebviewWindow,
    app: AppHandle,
    pending: State<'_, PendingOpenUrlBuffer>,
) -> Result<Vec<String>, ApiError> {
    authorize_window(&window, WindowRole::MainOnly, TraceId::new())?;
    let urls = pending.take_pending_urls_and_mark_ready();
    if let Some(notice) = pending.take_pending_clipboard() {
        let typed = crate::events::ClipboardUrlDetectedEvent(notice.clone());
        let _ = typed.emit_to(&app, "main");
        let _ = app.emit_to("main", "vortex://clipboard-url-detected", &notice);
    }
    Ok(urls)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_set_download_speed_limit(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    limit_bps: Option<SafeJsUint>,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did: DownloadId = parse_download_id(&id, tid)?;
    let cap = match limit_bps.map(SafeJsUint::get) {
        Some(0) => {
            return Err(ApiError::new(ErrorCode::SecPolicyViolation, tid)
                .with_technical_detail("Download speed limit must be None or >= 1 byte/sec"));
        }
        other => other,
    };
    state.engine.set_download_speed_limit(did, cap);
    Ok(())
}

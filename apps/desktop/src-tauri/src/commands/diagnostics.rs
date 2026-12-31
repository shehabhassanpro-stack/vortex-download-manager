//! Diagnostics, health check, log viewer, bridge repair, and frontend error logging commands (`P1-T34`, `C4-006`, `C4-014`).

use std::path::{Path, PathBuf};

use tauri::{State, WebviewWindow};
use vortex_application::{
    BrowserIntegrationStatusDto, DiagnosticBundleReportDto, HealthStatusDto, LogEntryDto,
};
use vortex_error::{ApiError, ErrorCode, TraceId};
use vortex_platform::{DiagnosticPreviewToken, OFFICIAL_EXTENSION_ID};

use crate::authz::{
    CmdResult, WindowRole, authorize_window, box_api_err, check_global_frontend_log_rate_limit,
    map_vortex_err, sanitize_frontend_log_fields, validate_diagnostic_export_path,
};
use crate::commands::CoreState;

fn resolve_export_target_raw(
    dest_zip_path: Option<String>,
    default_download_dir: &Path,
    trace_id: TraceId,
) -> PathBuf {
    dest_zip_path.filter(|s| !s.trim().is_empty()).map_or_else(
        || default_download_dir.join(format!("vortex-diagnostics-{trace_id}.zip")),
        PathBuf::from,
    )
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_get_health_status(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<HealthStatusDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .get_health_status(tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_preview_diagnostic_bundle(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<DiagnosticBundleReportDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .get_diagnostic_summary(tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_export_diagnostic_bundle(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    dest_zip_path: Option<String>,
    preview_token: Option<String>,
) -> CmdResult<DiagnosticBundleReportDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let default_dir = state.app.current_config().default_download_dir.clone();
    let raw_target = resolve_export_target_raw(dest_zip_path, &default_dir, tid);
    let data_dir = state.data_dir.clone();
    let target = tokio::task::spawn_blocking(move || {
        validate_diagnostic_export_path(&raw_target, &data_dir, tid)
    })
    .await
    .map_err(|_| {
        box_api_err(
            ApiError::new(ErrorCode::BugInternalIsolated, tid)
                .with_technical_detail("Diagnostic export path validator failed"),
        )
    })??;

    if let Some(tok_raw) = preview_token.filter(|s| !s.trim().is_empty()) {
        let tok_ref = DiagnosticPreviewToken::from_raw(tok_raw);
        return state
            .diagnostics
            .export_bundle_with_token(&tok_ref, &target, tid)
            .await
            .map_err(map_vortex_err);
    }
    state
        .app
        .export_diagnostic_bundle(&target, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_get_recent_logs(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    limit: u32,
) -> CmdResult<Vec<LogEntryDto>> {
    authorize_window(&window, WindowRole::MainOnly, TraceId::new())?;
    Ok(state.app.recent_logs(limit as usize))
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_set_debug_mode(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    enabled: bool,
) -> CmdResult<bool> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .set_debug_mode(enabled, tid)
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_repair_browser_bridge(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<Vec<BrowserIntegrationStatusDto>> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let bridge_exe = tokio::task::spawn_blocking(move || {
        let self_exe = std::env::current_exe().map_err(|_| {
            box_api_err(
                ApiError::new(ErrorCode::DiskPermissionDenied, tid)
                    .with_technical_detail("Cannot resolve executable path for bridge repair"),
            )
        })?;
        Ok::<PathBuf, Box<ApiError>>(self_exe.parent().map_or_else(
            || PathBuf::from("vortex-bridge.exe"),
            |p| p.join("vortex-bridge.exe"),
        ))
    })
    .await
    .map_err(|_| {
        box_api_err(
            ApiError::new(ErrorCode::BugInternalIsolated, tid)
                .with_technical_detail("Bridge path resolution task failed"),
        )
    })??;
    let ext_ids = vec![OFFICIAL_EXTENSION_ID.to_owned()];
    state
        .app
        .repair_browser_integration(&bridge_exe, &ext_ids, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_log_frontend_error(
    window: WebviewWindow,
    component: String,
    message: String,
) -> CmdResult<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_export_target_defaults_to_trace_scoped_zip_and_honors_explicit_path() {
        let tid = TraceId::new();
        let default_dir = Path::new(r"C:\Downloads");
        let default_path = resolve_export_target_raw(None, default_dir, tid);
        assert_eq!(
            default_path,
            default_dir.join(format!("vortex-diagnostics-{tid}.zip"))
        );

        let blank_path = resolve_export_target_raw(Some("   ".to_owned()), default_dir, tid);
        assert_eq!(blank_path, default_path);

        let explicit =
            resolve_export_target_raw(Some(r"D:\Exports\custom.zip".to_owned()), default_dir, tid);
        assert_eq!(explicit, PathBuf::from(r"D:\Exports\custom.zip"));
    }
}

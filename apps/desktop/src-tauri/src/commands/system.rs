//! Settings, runtime overview, disk probing, folder picker, OS shell open/reveal, and cold-boot
//! URL drain commands (`C4-004`, `C4-006`, `C4-007`, `C4-014`, `UI-03`).

use std::path::Path;
use std::sync::OnceLock;

use tauri::{AppHandle, Emitter, State, WebviewWindow};
use tauri_specta::Event as SpectaEvent;
use vortex_application::{AppConfig, RuntimeOverviewDto};
use vortex_error::{ApiError, ErrorCode, SafeJsUint, TraceId};
use vortex_platform::pick_folder_com_sta;

use crate::authz::{
    CmdResult, WindowRole, authorize_window, box_api_err, map_vortex_err,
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

fn probe_bridge_binary_bytes_in_dir(exe_dir: &Path) -> Option<u64> {
    for candidate in [
        exe_dir.join("vortex-bridge.exe"),
        exe_dir.join("resources").join("vortex-bridge.exe"),
    ] {
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() > 0
        {
            return Some(meta.len());
        }
    }
    None
}

fn resolve_bridge_binary_bytes() -> Option<u64> {
    let self_exe = std::env::current_exe().ok()?;
    let exe_dir = self_exe.parent()?;
    probe_bridge_binary_bytes_in_dir(exe_dir)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_get_runtime_overview(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<RuntimeOverviewDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let (connected_ipc_clients, active_extension_kind) = state.ipc_state.ipc_client_snapshot();
    let bridge_binary_bytes = tokio::task::spawn_blocking(resolve_bridge_binary_bytes)
        .await
        .ok()
        .flatten();
    Ok(state
        .app
        .get_runtime_overview(
            env!("CARGO_PKG_VERSION").to_owned(),
            connected_ipc_clients,
            active_extension_kind,
            bridge_binary_bytes,
            tid,
        )
        .await)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_get_settings(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<AppConfig> {
    authorize_window(&window, WindowRole::MainOrConfirm, TraceId::new())?;
    Ok((*state.app.current_config()).clone())
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_update_settings(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    new_config: AppConfig,
) -> CmdResult<AppConfig> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let updated = state
        .app
        .update_settings(new_config, tid)
        .await
        .map_err(map_vortex_err)?;
    Ok((*updated).clone())
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_free_disk_bytes(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    dir: String,
) -> CmdResult<Option<SafeJsUint>> {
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
pub(crate) async fn cmd_pick_folder(
    window: WebviewWindow,
    initial_dir: Option<String>,
) -> CmdResult<Option<String>> {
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
                box_api_err(
                    ApiError::new(ErrorCode::BugInternalIsolated, tid)
                        .with_technical_detail("Folder picker background task failed"),
                )
            })?
            .map_err(map_vortex_err)?;
    picked.map(|p| strict_path_to_utf8(p, tid)).transpose()
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_reveal_in_folder(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .reveal_in_folder(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_open_downloaded_file(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    confirm_high_risk: Option<bool>,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    let details = state
        .app
        .get_download_details(did, tid)
        .await
        .map_err(map_vortex_err)?;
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
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_open_main_window(window: WebviewWindow, app: AppHandle) -> CmdResult<()> {
    authorize_window(&window, WindowRole::MainOrConfirm, TraceId::new())?;
    crate::webview_policy::open_or_focus_main_window(&app);
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_open_download_referrer(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .open_download_referrer(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_open_external_url(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .open_external_url(&url, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_take_pending_open_urls(
    window: WebviewWindow,
    app: AppHandle,
    pending: State<'_, PendingOpenUrlBuffer>,
) -> CmdResult<Vec<String>> {
    authorize_window(&window, WindowRole::MainOnly, TraceId::new())?;
    let urls = pending.take_pending_urls_and_mark_ready();
    if let Some(notice) = pending.take_pending_clipboard() {
        let typed = crate::events::ClipboardUrlDetectedEvent(notice.clone());
        if let Err(err) = typed.emit_to(&app, "main") {
            tracing::debug!(error = %err, "Failed emitting pending clipboard typed event");
        }
        if let Err(err) = app.emit_to("main", "vortex://clipboard-url-detected", &notice) {
            tracing::debug!(error = %err, "Failed emitting pending clipboard channel event");
        }
    }
    Ok(urls)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn bridge_binary_probe_reads_non_empty_file_and_ignores_zero_byte_sentinel() {
        let root = std::env::temp_dir().join(format!("vortex-bridge-probe-{}", TraceId::new()));
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(probe_bridge_binary_bytes_in_dir(&root), None);

        let bridge = root.join("vortex-bridge.exe");
        std::fs::write(&bridge, b"").unwrap();
        assert_eq!(probe_bridge_binary_bytes_in_dir(&root), None);

        std::fs::write(&bridge, b"MZ-bridge-payload").unwrap();
        assert_eq!(probe_bridge_binary_bytes_in_dir(&root), Some(17));

        let _ = std::fs::remove_dir_all(&root);
    }
}

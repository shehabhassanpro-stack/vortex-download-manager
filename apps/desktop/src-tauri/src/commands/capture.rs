//! Browser-capture staging queue Tauri v2 IPC commands (`P1.5-T03`, `C4-006`, `C4-014`).

use tauri::{State, WebviewWindow};
use vortex_application::{AppConfig, StagedDownloadDto};
use vortex_error::TraceId;

use crate::authz::{CmdResult, WindowRole, authorize_window, map_vortex_err};
use crate::command_helpers::parse_download_id;
use crate::commands::CoreState;

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_list_staged_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<Vec<StagedDownloadDto>> {
    authorize_window(&window, WindowRole::MainOrConfirm, TraceId::new())?;
    Ok(state.app.list_staged_downloads().await)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_discard_staged_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    staged_id: String,
) -> CmdResult<bool> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let did = parse_download_id(&staged_id, tid)?;
    state
        .app
        .discard_staged_download(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_discard_all_staged_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<u32> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let count = state
        .app
        .discard_all_staged_downloads(tid)
        .await
        .map_err(map_vortex_err)?;
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_block_capture_host(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    staged_id: String,
    host: String,
) -> CmdResult<AppConfig> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let did = parse_download_id(&staged_id, tid)?;
    let updated = state
        .app
        .block_capture_host_and_discard(did, host, tid)
        .await
        .map_err(map_vortex_err)?;
    Ok((*updated).clone())
}

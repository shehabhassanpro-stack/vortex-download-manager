//! Typed Tauri v2 Specta commands for Link Refresh (`SADD §8.7`, `P2-T14`, `C4-006`, `C4-007`).

#![allow(
    clippy::result_large_err,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc,
    clippy::redundant_closure_for_method_calls
)]

use tauri::{State, WebviewWindow};
use vortex_application::{DownloadSummaryDto, LinkRefreshSessionDto};
use vortex_error::{ApiError, TraceId};

use crate::authz::{WindowRole, authorize_window};
use crate::command_helpers::parse_download_id;
use crate::commands::CoreState;

#[tauri::command]
#[specta::specta]
pub async fn cmd_begin_link_refresh(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    download_id: String,
) -> Result<LinkRefreshSessionDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&download_id, tid)?;
    state
        .app
        .begin_link_refresh(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_apply_manual_link_refresh(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    download_id: String,
    new_url: String,
) -> Result<DownloadSummaryDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&download_id, tid)?;
    state
        .app
        .apply_manual_link_refresh(did, new_url, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_cancel_link_refresh(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    download_id: String,
) -> Result<bool, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&download_id, tid)?;
    Ok(state.app.cancel_link_refresh(did).await)
}

//! Typed Tauri v2 Specta commands for Multi-Queue Scheduler CRUD, queue/priority assignment,
//! queue start/stop, and `30-second` post-action cancellation (`P2-T13`, `C4-006`, `C4-007`).

#![allow(
    clippy::result_large_err,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc
)]

use tauri::{State, WebviewWindow};
use vortex_application::{DownloadSummaryDto, QueueDto, UpsertQueueCommand};
use vortex_domain::Priority;
use vortex_error::{ApiError, TraceId, VortexError};

use crate::authz::{WindowRole, authorize_window};
use crate::command_helpers::{parse_download_id, parse_queue_id};
use crate::commands::CoreState;

#[tauri::command]
#[specta::specta]
pub async fn cmd_list_queues(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<Vec<QueueDto>, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .list_queues(tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_upsert_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    req: UpsertQueueCommand,
) -> Result<QueueDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .upsert_queue(req, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_delete_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> Result<bool, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&id, tid)?;
    state
        .app
        .delete_queue(&qid, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_assign_download_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    queue_id: String,
) -> Result<DownloadSummaryDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state
        .app
        .assign_download_queue(did, qid, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_set_download_priority(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    priority: Priority,
) -> Result<DownloadSummaryDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .set_download_priority(did, priority, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_start_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    queue_id: String,
) -> Result<u32, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state
        .app
        .start_queue(qid, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_stop_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    queue_id: String,
) -> Result<u32, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state
        .app
        .stop_queue(qid, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_cancel_post_action(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    queue_id: String,
) -> Result<bool, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state
        .app
        .cancel_post_action(qid, tid)
        .await
        .map_err(VortexError::into_api_error)
}

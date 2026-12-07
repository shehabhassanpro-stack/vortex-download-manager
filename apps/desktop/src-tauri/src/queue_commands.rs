//! Typed Tauri v2 Specta commands for Multi-Queue Scheduler CRUD, queue/priority assignment,
//! queue start/stop, and `30-second` post-action cancellation (`P2-T13` / `SADD §8.10`).

#![allow(
    clippy::result_large_err,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc
)]

use tauri::State;
use vortex_application::{DownloadSummaryDto, QueueDto, UpsertQueueCommand};
use vortex_domain::{DownloadId, Priority, QueueId};
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::commands::CoreState;

fn parse_download_id(raw: &str, trace_id: TraceId) -> Result<DownloadId, ApiError> {
    DownloadId::parse(raw).map_err(|_| {
        ApiError::new(ErrorCode::ResNotFound, trace_id)
            .with_technical_detail(format!("Invalid DownloadId UUID: {raw}"))
    })
}

fn parse_queue_id(raw: &str) -> Result<QueueId, ApiError> {
    QueueId::new(raw).map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_list_queues(state: State<'_, CoreState>) -> Result<Vec<QueueDto>, ApiError> {
    state
        .0
        .list_queues(TraceId::new())
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_upsert_queue(
    state: State<'_, CoreState>,
    req: UpsertQueueCommand,
) -> Result<QueueDto, ApiError> {
    state
        .0
        .upsert_queue(req, TraceId::new())
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_delete_queue(state: State<'_, CoreState>, id: String) -> Result<bool, ApiError> {
    let qid = parse_queue_id(&id)?;
    state
        .0
        .delete_queue(&qid, TraceId::new())
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_assign_download_queue(
    state: State<'_, CoreState>,
    id: String,
    queue_id: String,
) -> Result<DownloadSummaryDto, ApiError> {
    let tid = TraceId::new();
    let did = parse_download_id(&id, tid)?;
    let qid = parse_queue_id(&queue_id)?;
    state
        .0
        .assign_download_queue(did, qid, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_set_download_priority(
    state: State<'_, CoreState>,
    id: String,
    priority: Priority,
) -> Result<DownloadSummaryDto, ApiError> {
    let tid = TraceId::new();
    let did = parse_download_id(&id, tid)?;
    state
        .0
        .set_download_priority(did, priority, tid)
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_start_queue(
    state: State<'_, CoreState>,
    queue_id: String,
) -> Result<u32, ApiError> {
    let qid = parse_queue_id(&queue_id)?;
    state
        .0
        .start_queue(qid, TraceId::new())
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_stop_queue(
    state: State<'_, CoreState>,
    queue_id: String,
) -> Result<u32, ApiError> {
    let qid = parse_queue_id(&queue_id)?;
    state
        .0
        .stop_queue(qid, TraceId::new())
        .await
        .map_err(VortexError::into_api_error)
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_cancel_post_action(
    state: State<'_, CoreState>,
    queue_id: String,
) -> Result<bool, ApiError> {
    let qid = parse_queue_id(&queue_id)?;
    state
        .0
        .cancel_post_action(qid, TraceId::new())
        .await
        .map_err(VortexError::into_api_error)
}

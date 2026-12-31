//! Typed Tauri v2 Specta commands for Multi-Queue Scheduler CRUD, queue/priority assignment,
//! queue start/stop, and `30-second` post-action cancellation (`P2-T13`, `C4-006`, `C4-007`, `C4-014`).

use tauri::{State, WebviewWindow};
use vortex_application::{DownloadSummaryDto, QueueDto, UpsertQueueCommand};
use vortex_domain::Priority;
use vortex_error::TraceId;

use crate::authz::{CmdResult, WindowRole, authorize_window, map_vortex_err};
use crate::command_helpers::{parse_download_id, parse_queue_id};
use crate::commands::CoreState;

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_list_queues(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<Vec<QueueDto>> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state.app.list_queues(tid).await.map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_upsert_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    req: UpsertQueueCommand,
) -> CmdResult<QueueDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .upsert_queue(req, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_delete_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> CmdResult<bool> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&id, tid)?;
    state
        .app
        .delete_queue(&qid, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_assign_download_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    queue_id: String,
) -> CmdResult<DownloadSummaryDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state
        .app
        .assign_download_queue(did, qid, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_set_download_priority(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    priority: Priority,
) -> CmdResult<DownloadSummaryDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .set_download_priority(did, priority, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_start_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    queue_id: String,
) -> CmdResult<u32> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state
        .app
        .start_queue(qid, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_stop_queue(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    queue_id: String,
) -> CmdResult<u32> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state.app.stop_queue(qid, tid).await.map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_cancel_post_action(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    queue_id: String,
) -> CmdResult<bool> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let qid = parse_queue_id(&queue_id, tid)?;
    state
        .app
        .cancel_post_action(qid, tid)
        .await
        .map_err(map_vortex_err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn queue_command_parsers_reject_invalid_ids_with_caller_trace_and_zero_echo() {
        let tid = TraceId::new();
        let bad_q = parse_queue_id("bad\0<secret>", tid).unwrap_err();
        assert_eq!(bad_q.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(bad_q.trace_id(), tid);
        assert!(!bad_q.technical_detail().contains("<secret>"));

        let empty_q = parse_queue_id("   ", tid).unwrap_err();
        assert_eq!(empty_q.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(empty_q.trace_id(), tid);

        let valid_q = parse_queue_id("night-batch", tid).unwrap();
        assert_eq!(valid_q.as_str(), "night-batch");

        let bad_dl = parse_download_id("not-a-valid-uuid", tid).unwrap_err();
        assert_eq!(bad_dl.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(bad_dl.trace_id(), tid);
    }
}

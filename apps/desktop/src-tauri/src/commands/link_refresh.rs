//! Typed Tauri v2 Specta commands for Link Refresh (`SADD §8.7`, `P2-T14`, `C4-006`, `C4-007`, `C4-014`).

use tauri::{State, WebviewWindow};
use vortex_application::{DownloadSummaryDto, LinkRefreshSessionDto};
use vortex_error::TraceId;

use crate::authz::{CmdResult, WindowRole, authorize_window, map_vortex_err};
use crate::command_helpers::parse_download_id;
use crate::commands::CoreState;

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_begin_link_refresh(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    download_id: String,
) -> CmdResult<LinkRefreshSessionDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&download_id, tid)?;
    state
        .app
        .begin_link_refresh(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_apply_manual_link_refresh(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    download_id: String,
    new_url: String,
) -> CmdResult<DownloadSummaryDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&download_id, tid)?;
    state
        .app
        .apply_manual_link_refresh(did, new_url, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_cancel_link_refresh(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    download_id: String,
) -> CmdResult<bool> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&download_id, tid)?;
    Ok(state.app.cancel_link_refresh(did).await)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_domain::DownloadId;
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn link_refresh_commands_enforce_uuid_parsing_and_trace_propagation() {
        let tid = TraceId::new();
        let err = parse_download_id("bad-refresh-id?token=SECRET", tid).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(err.trace_id(), tid);
        assert!(!err.technical_detail().contains("SECRET"));

        let valid = DownloadId::new();
        assert_eq!(parse_download_id(&valid.to_string(), tid).unwrap(), valid);
    }
}

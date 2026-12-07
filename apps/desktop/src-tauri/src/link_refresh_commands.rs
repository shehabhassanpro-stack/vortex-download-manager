//! Typed Tauri v2 Specta commands for Link Refresh (`SADD §8.7` / `P2-T14`).
//!
//! Separated from `commands.rs` to keep every module cleanly below `650` LOC while exporting
//! strongly-typed bindings to `apps/desktop/ui/src/bindings/generated.ts`.

#![allow(
    clippy::result_large_err,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc,
    clippy::redundant_closure_for_method_calls
)]

use tauri::State;
use vortex_application::{DownloadSummaryDto, LinkRefreshSessionDto};
use vortex_domain::DownloadId;
use vortex_error::{ApiError, ErrorCode, TraceId};

use crate::commands::CoreState;

fn parse_refresh_download_id(raw: &str, trace_id: TraceId) -> Result<DownloadId, ApiError> {
    DownloadId::parse(raw).map_err(|_| {
        ApiError::new(ErrorCode::ResNotFound, trace_id)
            .with_technical_detail(format!("Invalid DownloadId UUID: {raw}"))
    })
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_begin_link_refresh(
    state: State<'_, CoreState>,
    download_id: String,
) -> Result<LinkRefreshSessionDto, ApiError> {
    let tid = TraceId::new();
    let did = parse_refresh_download_id(&download_id, tid)?;
    state
        .0
        .begin_link_refresh(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_apply_manual_link_refresh(
    state: State<'_, CoreState>,
    download_id: String,
    new_url: String,
) -> Result<DownloadSummaryDto, ApiError> {
    let tid = TraceId::new();
    let did = parse_refresh_download_id(&download_id, tid)?;
    state
        .0
        .apply_manual_link_refresh(did, new_url, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_cancel_link_refresh(
    state: State<'_, CoreState>,
    download_id: String,
) -> Result<bool, ApiError> {
    let tid = TraceId::new();
    let did = parse_refresh_download_id(&download_id, tid)?;
    Ok(state.0.cancel_link_refresh(did).await)
}

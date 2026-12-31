//! Core download CRUD, transfer control, checksum verification, and speed limit commands (`C4-006`, `C4-007`, `C4-014`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};
use vortex_application::{
    AddDownloadCommand, AddDownloadPreviewDto, ChecksumVerificationDto, DownloadDetailsDto,
    DownloadFilterDto, DownloadSummaryDto, DuplicateMatchDto, PrepareAddInput, StagedDownloadDto,
};
use vortex_domain::{Checksum, DownloadId, Priority, QueueId, parse_checksum_manifest};
use vortex_error::{ApiError, ErrorCode, SafeJsUint, TraceId};

use crate::authz::{
    CallerWindow, CmdResult, WindowRole, authorize_window, box_api_err, map_vortex_err,
};
use crate::command_helpers::{
    parse_download_id, parse_optional_category_id, parse_queue_id, validate_optional_save_dir,
};
use crate::commands::CoreState;

/// Typed input DTO for `cmd_add_download` (`tauri-specta`, `C4-007`).
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct AddDownloadRequestDto {
    /// Optional staged warm stream ID from `cmd_prepare_add_download` (`0ms` start!).
    pub staged_id: Option<String>,
    /// Target URL.
    pub url: String,
    /// Optional explicit filename.
    pub file_name: Option<String>,
    /// Optional explicit save directory.
    pub save_dir: Option<String>,
    /// Optional category slug.
    pub category_id: Option<String>,
    /// Optional target scheduling queue slug (defaults to `"main"` — `C4-007`).
    pub queue_id: Option<String>,
    /// Optional download scheduling priority (defaults to `Priority::Normal` — `C4-007`).
    pub priority: Option<Priority>,
    /// Optional checksum (`"sha256:..."` / `"blake3:..."` or checksum manifest text).
    pub expected_checksum: Option<String>,
    /// Start immediately (`true`) or add to queue paused (`false`).
    pub auto_start: bool,
    /// Overwrite existing file instead of auto-numbering.
    pub overwrite_existing: bool,
}

/// Validates and maps an [`AddDownloadRequestDto`] into an [`AddDownloadCommand`] (`C4-006`, `C4-007`).
pub(crate) fn build_validated_add_command(
    caller: CallerWindow,
    req: AddDownloadRequestDto,
    browser_staged: &[StagedDownloadDto],
    trace_id: TraceId,
) -> CmdResult<AddDownloadCommand> {
    let staged_id = match &req.staged_id {
        Some(s) if !s.trim().is_empty() => Some(parse_download_id(s, trace_id)?),
        _ => None,
    };
    let matched_staged = staged_id.and_then(|sid| {
        let needle = sid.to_string();
        browser_staged
            .iter()
            .find(|entry| entry.staged_id == needle)
    });
    if caller == CallerWindow::Confirm && matched_staged.is_none() {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                "Confirm window may only commit an active browser-captured staged_id (C4-006)",
            ),
        ));
    }

    let category_id = parse_optional_category_id(req.category_id.as_deref(), trace_id)?;
    let queue_id = match req.queue_id.as_deref().map(str::trim) {
        None | Some("") => Some(QueueId::main_queue()),
        Some(raw_q) => Some(parse_queue_id(raw_q, trace_id)?),
    };
    let save_dir = validate_optional_save_dir(req.save_dir, trace_id)?;
    let explicit_file_name = req.file_name.filter(|s| !s.trim().is_empty());
    let manifest_name = explicit_file_name
        .as_deref()
        .or_else(|| matched_staged.map(|s| s.suggested_file_name.as_str()));

    let expected_hash = match &req.expected_checksum {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed = Checksum::parse_user_input(raw).or_else(|parse_err| {
                manifest_name
                    .and_then(|fname| parse_checksum_manifest(raw, fname, None))
                    .ok_or(parse_err)
            });
            Some(parsed.map_err(map_vortex_err)?)
        }
        _ => None,
    };

    Ok(AddDownloadCommand {
        staged_id,
        url: req.url,
        referrer: None,
        user_agent: None,
        headers: BTreeMap::new(),
        cookies: None,
        authorization: None,
        file_name: explicit_file_name,
        save_dir,
        category_id,
        queue_id,
        priority: req.priority.unwrap_or(Priority::Normal),
        expected_hash,
        auto_start: req.auto_start,
        overwrite_existing: req.overwrite_existing,
    })
}

pub(crate) fn validate_speed_limit_cap(
    limit_bps: Option<SafeJsUint>,
    trace_id: TraceId,
) -> CmdResult<Option<u64>> {
    match limit_bps.map(SafeJsUint::get) {
        Some(0) => Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Download speed limit must be None or >= 1 byte/sec"),
        )),
        other => Ok(other),
    }
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_prepare_add_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
) -> CmdResult<AddDownloadPreviewDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .prepare_add_download(
            PrepareAddInput {
                url,
                ..PrepareAddInput::default()
            },
            tid,
        )
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_add_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    req: AddDownloadRequestDto,
) -> CmdResult<DownloadSummaryDto> {
    let tid = TraceId::new();
    let caller = authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let needs_staged = caller == CallerWindow::Confirm
        || (req
            .staged_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && req.expected_checksum.is_some()
            && req.file_name.as_deref().is_none_or(|s| s.trim().is_empty()));
    let browser_staged = if needs_staged {
        state.app.list_staged_downloads().await
    } else {
        Vec::new()
    };
    let cmd = build_validated_add_command(caller, req, &browser_staged, tid)?;
    state
        .app
        .add_download(cmd, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_list_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    filter: Option<DownloadFilterDto>,
) -> CmdResult<Vec<DownloadSummaryDto>> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .list_downloads(filter, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_search_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    query: String,
) -> CmdResult<Vec<DownloadSummaryDto>> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .search_downloads(&query, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_get_download_details(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> CmdResult<DownloadDetailsDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .get_download_details(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_pause_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .pause_download(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_pause_all(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state.app.pause_all(tid).await.map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_resume_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .resume_download(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_cancel_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    delete_partial_files: bool,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .cancel_download(did, delete_partial_files, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_remove_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    delete_completed_file: bool,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .remove_download(did, delete_completed_file, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_undo_remove_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> CmdResult<DownloadSummaryDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .undo_remove_download(did, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_check_duplicate(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
    file_name: Option<String>,
) -> CmdResult<Option<DuplicateMatchDto>> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .check_duplicate(&url, file_name.as_deref(), tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_verify_download_checksum(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    expected_checksum: String,
) -> CmdResult<ChecksumVerificationDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .verify_download_checksum(did, &expected_checksum, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_set_download_speed_limit(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    limit_bps: Option<SafeJsUint>,
) -> CmdResult<()> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did: DownloadId = parse_download_id(&id, tid)?;
    let cap = validate_speed_limit_cap(limit_bps, tid)?;
    state.engine.set_download_speed_limit(did, cap);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_domain::{CategoryId, ContentSecurityAssessment, DownloadId};
    use vortex_error::SafeJsInt;

    use super::*;
    use crate::command_helpers::FolderPickerGate;

    fn sample_req() -> AddDownloadRequestDto {
        AddDownloadRequestDto {
            staged_id: None,
            url: "https://cdn.example/app.zip".to_owned(),
            file_name: None,
            save_dir: None,
            category_id: None,
            queue_id: None,
            priority: None,
            expected_checksum: None,
            auto_start: true,
            overwrite_existing: false,
        }
    }

    #[test]
    fn commands_validate_strictly_preserve_queue_priority_and_guard_picker() {
        let tid = TraceId::new();

        let bad_id_err = parse_download_id("not-a-uuid-<secret>", tid).unwrap_err();
        assert_eq!(bad_id_err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(bad_id_err.trace_id(), tid);
        assert!(!bad_id_err.technical_detail().contains("<secret>"));

        let mut bad_cat = sample_req();
        bad_cat.category_id = Some("bad\0".to_owned());
        assert_eq!(
            build_validated_add_command(CallerWindow::Main, bad_cat, &[], tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        let mut bad_unc = sample_req();
        bad_unc.save_dir = Some(r"\\evil\share".to_owned());
        assert_eq!(
            build_validated_add_command(CallerWindow::Main, bad_unc, &[], tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mut good = sample_req();
        good.queue_id = Some("night".to_owned());
        good.priority = Some(Priority::High);
        let cmd = build_validated_add_command(CallerWindow::Main, good, &[], tid).unwrap();
        assert_eq!(cmd.queue_id.as_ref().map(QueueId::as_str), Some("night"));
        assert_eq!(cmd.priority, Priority::High);

        assert_eq!(
            build_validated_add_command(CallerWindow::Confirm, sample_req(), &[], tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let sid = DownloadId::new();
        let staged_dto = StagedDownloadDto {
            staged_id: sid.to_string(),
            display_url: "https://cdn.example/release.tar.gz".to_owned(),
            suggested_file_name: "release.tar.gz".to_owned(),
            category_id: CategoryId::new("compressed").unwrap(),
            suggested_save_dir: r"C:\Downloads".to_owned(),
            total_size: Some(SafeJsUint::saturating_new(1024)),
            supports_range: true,
            free_disk_bytes: None,
            security: ContentSecurityAssessment::default(),
            duplicate: None,
            source: "browser".to_owned(),
            burst_quarantined: false,
            created_at_ms: SafeJsInt::saturating_new(1000),
            expires_at_ms: SafeJsInt::saturating_new(2000),
            server_checksum: None,
        };
        let mut manifest_req = sample_req();
        manifest_req.staged_id = Some(sid.to_string());
        manifest_req.expected_checksum = Some(format!("{}  release.tar.gz", "a".repeat(64)));
        let parsed =
            build_validated_add_command(CallerWindow::Confirm, manifest_req, &[staged_dto], tid)
                .unwrap();
        assert!(parsed.expected_hash.is_some());

        let minimal_json =
            r#"{"url":"https://cdn.example/a.zip","autoStart":true,"overwriteExisting":false}"#;
        let parsed_json: AddDownloadRequestDto = serde_json::from_str(minimal_json).unwrap();
        assert!(parsed_json.queue_id.is_none());
        assert!(parsed_json.priority.is_none());

        assert_eq!(
            validate_speed_limit_cap(Some(SafeJsUint::saturating_new(0)), tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            validate_speed_limit_cap(Some(SafeJsUint::saturating_new(65_536)), tid).unwrap(),
            Some(65_536)
        );
        assert_eq!(validate_speed_limit_cap(None, tid).unwrap(), None);

        let gate = FolderPickerGate::new();
        let first = gate.try_acquire();
        assert!(first.is_some());
        assert!(gate.try_acquire().is_none());
        drop(first);
    }
}

//! Core download lifecycle Tauri v2 IPC Commands & `tauri-specta` builder (`P1-T30`, `R4-T01`).
//!
//! Enforces `WindowAuthorizationGuard` (`C4-006`) and strict single-`TraceId` input validation
//! (`C4-007`) on every command. System, diagnostics, staging, and shell commands live in
//! [`crate::system_commands`] to keep every module cleanly below `450` Prod LOC.

#![allow(
    clippy::result_large_err,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc,
    clippy::redundant_closure_for_method_calls
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};
use vortex_application::{
    AddDownloadCommand, AddDownloadPreviewDto, ApplicationService, DownloadDetailsDto,
    DownloadFilterDto, DownloadSummaryDto, DuplicateMatchDto, EngineControlPort, PrepareAddInput,
    StagedDownloadDto,
};
use vortex_domain::{Checksum, Priority, QueueId, parse_checksum_manifest};
use vortex_error::{ApiError, ErrorCode, TraceId};
use vortex_platform::DiagnosticBundleBuilder;

use crate::authz::{CallerWindow, WindowRole, authorize_window};
use crate::command_helpers::{
    parse_download_id, parse_optional_category_id, parse_queue_id, validate_optional_save_dir,
};

/// Shared Tauri state holding [`ApplicationService`], diagnostics, engine control, and `data_dir`.
pub struct CoreState {
    /// Primary application use-case facade.
    pub app: Arc<ApplicationService>,
    /// Diagnostics builder supporting preview-token-verified exports (`C4-006`).
    pub diagnostics: Arc<DiagnosticBundleBuilder>,
    /// Live engine supervisor control port for per-download speed caps (`C4-007`).
    pub engine: Arc<dyn EngineControlPort>,
    /// Hardened Vortex data directory boundary (blocked as diagnostic export target).
    pub data_dir: PathBuf,
}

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
///
/// Enforces:
/// - `CallerWindow::Confirm` MUST reference an existing browser-captured `staged_id` (`C4-006`).
/// - Invalid `staged_id`, `category_id`, `queue_id`, or `save_dir` fail closed with `SecPolicyViolation`.
/// - Manifest checksum parsing resolves filename from `req.file_name` OR matched staged `suggested_file_name`.
pub fn build_validated_add_command(
    caller: CallerWindow,
    req: AddDownloadRequestDto,
    browser_staged: &[StagedDownloadDto],
    trace_id: TraceId,
) -> Result<AddDownloadCommand, ApiError> {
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
        return Err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                "Confirm window may only commit an active browser-captured staged_id (C4-006)",
            ),
        );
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
            Some(parsed.map_err(|e| e.into_api_error())?)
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

#[tauri::command]
#[specta::specta]
pub async fn cmd_prepare_add_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
) -> Result<AddDownloadPreviewDto, ApiError> {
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
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_add_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    req: AddDownloadRequestDto,
) -> Result<DownloadSummaryDto, ApiError> {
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
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_list_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    filter: Option<DownloadFilterDto>,
) -> Result<Vec<DownloadSummaryDto>, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .list_downloads(filter, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_search_downloads(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    query: String,
) -> Result<Vec<DownloadSummaryDto>, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .search_downloads(&query, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_get_download_details(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> Result<DownloadDetailsDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .get_download_details(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_pause_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .pause_download(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_pause_all(
    window: WebviewWindow,
    state: State<'_, CoreState>,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .pause_all(tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_resume_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .resume_download(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_cancel_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    delete_partial_files: bool,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .cancel_download(did, delete_partial_files, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_remove_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
    delete_completed_file: bool,
) -> Result<(), ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .remove_download(did, delete_completed_file, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_undo_remove_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    id: String,
) -> Result<DownloadSummaryDto, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    let did = parse_download_id(&id, tid)?;
    state
        .app
        .undo_remove_download(did, tid)
        .await
        .map_err(|e| e.into_api_error())
}

#[tauri::command]
#[specta::specta]
pub async fn cmd_check_duplicate(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
    file_name: Option<String>,
) -> Result<Option<DuplicateMatchDto>, ApiError> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOnly, tid)?;
    state
        .app
        .check_duplicate(&url, file_name.as_deref(), tid)
        .await
        .map_err(|e| e.into_api_error())
}

/// Builds the [`tauri_specta::Builder`] collecting all `46` typed commands and `13` typed events.
#[must_use]
pub fn build_specta_builder() -> tauri_specta::Builder<tauri::Wry> {
    tauri_specta::Builder::<tauri::Wry>::new()
        .disable_serde_phases()
        .commands(tauri_specta::collect_commands![
            cmd_prepare_add_download,
            cmd_add_download,
            cmd_list_downloads,
            cmd_search_downloads,
            cmd_get_download_details,
            cmd_pause_download,
            cmd_pause_all,
            cmd_resume_download,
            cmd_cancel_download,
            cmd_remove_download,
            cmd_undo_remove_download,
            cmd_check_duplicate,
            crate::system_commands::cmd_get_settings,
            crate::system_commands::cmd_update_settings,
            crate::system_commands::cmd_get_health_status,
            crate::system_commands::cmd_preview_diagnostic_bundle,
            crate::system_commands::cmd_export_diagnostic_bundle,
            crate::system_commands::cmd_get_recent_logs,
            crate::system_commands::cmd_set_debug_mode,
            crate::system_commands::cmd_repair_browser_bridge,
            crate::system_commands::cmd_log_frontend_error,
            crate::system_commands::cmd_list_staged_downloads,
            crate::system_commands::cmd_discard_staged_download,
            crate::system_commands::cmd_discard_all_staged_downloads,
            crate::system_commands::cmd_block_capture_host,
            crate::system_commands::cmd_free_disk_bytes,
            crate::system_commands::cmd_pick_folder,
            crate::system_commands::cmd_reveal_in_folder,
            crate::system_commands::cmd_open_downloaded_file,
            crate::system_commands::cmd_open_main_window,
            crate::system_commands::cmd_open_download_referrer,
            crate::system_commands::cmd_open_external_url,
            crate::system_commands::cmd_verify_download_checksum,
            crate::system_commands::cmd_take_pending_open_urls,
            crate::system_commands::cmd_set_download_speed_limit,
            crate::queue_commands::cmd_list_queues,
            crate::queue_commands::cmd_upsert_queue,
            crate::queue_commands::cmd_delete_queue,
            crate::queue_commands::cmd_assign_download_queue,
            crate::queue_commands::cmd_set_download_priority,
            crate::queue_commands::cmd_start_queue,
            crate::queue_commands::cmd_stop_queue,
            crate::queue_commands::cmd_cancel_post_action,
            crate::link_refresh_commands::cmd_begin_link_refresh,
            crate::link_refresh_commands::cmd_apply_manual_link_refresh,
            crate::link_refresh_commands::cmd_cancel_link_refresh,
        ])
        .events(tauri_specta::collect_events![
            crate::events::ProgressBatchEvent,
            crate::events::DomainChangedEvent,
            crate::events::StagedChangedEvent,
            crate::events::OpenUrlEvent,
            crate::events::PostActionCountdownEvent,
            crate::events::PostActionCancelledEvent,
            crate::events::MeteredNetworkChangedEvent,
            crate::events::ClipboardUrlDetectedEvent,
            crate::events::StateResyncRequiredEvent,
            crate::events::LowDiskSpaceEvent,
            crate::events::ConnectivityChangedEvent,
            crate::events::ConfigChangedEvent,
            crate::events::MediaDetectedEvent,
        ])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use specta_typescript::Typescript;
    use vortex_domain::{CategoryId, ContentSecurityAssessment, DownloadId};
    use vortex_error::{SafeJsInt, SafeJsUint};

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

        // 1. Invalid UUID fails with SecPolicyViolation + zero secret echo
        let bad_id_err = parse_download_id("not-a-uuid-<secret>", tid).unwrap_err();
        assert_eq!(bad_id_err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(bad_id_err.trace_id(), tid);
        assert!(!bad_id_err.technical_detail().contains("<secret>"));

        // 2. Invalid category_id & UNC save_dir fail with SecPolicyViolation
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

        // 3. Valid queue_id + Priority::High propagate into AddDownloadCommand
        let mut good = sample_req();
        good.queue_id = Some("night".to_owned());
        good.priority = Some(Priority::High);
        let cmd = build_validated_add_command(CallerWindow::Main, good, &[], tid).unwrap();
        assert_eq!(cmd.queue_id.as_ref().map(QueueId::as_str), Some("night"));
        assert_eq!(cmd.priority, Priority::High);

        // 4. Confirm window CANNOT submit un-staged manual URL (`C4-006`)
        let manual_from_confirm = sample_req();
        assert_eq!(
            build_validated_add_command(CallerWindow::Confirm, manual_from_confirm, &[], tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // 5. Confirm window WITH valid staged_id resolves manifest checksum from staged filename (`C4-007`)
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

        // 6. Omitting optional queueId/priority in JSON still deserializes cleanly (`C4-011`)
        let minimal_json =
            r#"{"url":"https://cdn.example/a.zip","autoStart":true,"overwriteExisting":false}"#;
        let parsed_json: AddDownloadRequestDto = serde_json::from_str(minimal_json).unwrap();
        assert!(parsed_json.queue_id.is_none());
        assert!(parsed_json.priority.is_none());

        // 7. Single-flight folder picker gate blocks concurrent duplicate modal dialog
        let gate = FolderPickerGate::new();
        let first = gate.try_acquire();
        assert!(first.is_some());
        assert!(gate.try_acquire().is_none());
        drop(first);
    }

    struct TempBindingFile(PathBuf);

    impl Drop for TempBindingFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn normalize_lf(input: &str) -> String {
        input.replace("\r\n", "\n")
    }

    fn should_update_bindings() -> bool {
        ["VORTEX_UPDATE_BINDINGS", "VORTEX_REGEN_BINDINGS"]
            .into_iter()
            .any(|key| {
                std::env::var_os(key).is_some_and(|val| !val.is_empty() && val.as_os_str() != "0")
            })
    }

    fn first_diff_summary(expected: &str, actual: &str) -> String {
        for (idx, (e, a)) in expected.lines().zip(actual.lines()).enumerate() {
            if e != a {
                return format!(
                    "line {} differs:\n  generated: {e}\n  committed: {a}",
                    idx + 1
                );
            }
        }
        format!(
            "line count differs: generated={} lines vs committed={} lines",
            expected.lines().count(),
            actual.lines().count()
        )
    }

    #[test]
    fn export_specta_typescript_bindings_to_ui() {
        let out_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ui/src/bindings/generated.ts");
        let tmp_file = TempBindingFile(
            std::env::temp_dir().join(format!("vortex-specta-check-{}.ts", TraceId::new())),
        );
        let exporter = Typescript::default()
            .header("/* Auto-generated by tauri-specta (P1.6-T08). Do not edit manually. */\n");
        build_specta_builder()
            .export(exporter, &tmp_file.0)
            .expect("tauri-specta TypeScript bindings export must succeed with zero errors");

        let generated = normalize_lf(&std::fs::read_to_string(&tmp_file.0).unwrap());
        drop(tmp_file);

        if should_update_bindings() {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&out_path, generated.as_bytes()).unwrap();
        } else {
            let committed = normalize_lf(&std::fs::read_to_string(&out_path).unwrap_or_default());
            assert!(
                generated == committed,
                "generated.ts drifted ({}) — run `VORTEX_UPDATE_BINDINGS=1 cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked` to regenerate (read-only CI gate; disk untouched)",
                first_diff_summary(&generated, &committed)
            );
        }

        // W4-R4-05 / C4-010 / C4-011 structural invariants on generated.ts:
        assert!(
            !generated.contains("_Serialize") && !generated.contains("_Deserialize"),
            "generated.ts must not contain Specta _Serialize/_Deserialize split types"
        );
        for required_non_null in [
            "downloaded_bytes: number",
            "created_at_ms: number",
            "checkpoint_interval_secs: number",
            "idle_timeout_secs: number",
            "min_free_disk_bytes: number",
            "detected_at_ms: number",
            "expires_at_ms: number",
            "quarantined_records: number",
            "total_zip_bytes: number",
        ] {
            assert!(
                generated.contains(required_non_null),
                "expected non-nullable numeric field `{required_non_null}` in generated.ts"
            );
        }
        assert!(generated.contains("export type ApiError"));
        assert!(generated.contains("suggestedActions"));
        for required_cmd in [
            "cmd_prepare_add_download",
            "cmd_add_download",
            "cmd_check_duplicate",
            "cmd_cancel_download",
            "cmd_open_download_referrer",
            "cmd_open_external_url",
            "cmd_verify_download_checksum",
            "cmd_take_pending_open_urls",
            "cmd_set_download_speed_limit",
            "cmd_list_queues",
            "cmd_upsert_queue",
            "cmd_delete_queue",
            "cmd_assign_download_queue",
            "cmd_set_download_priority",
            "cmd_start_queue",
            "cmd_stop_queue",
            "cmd_cancel_post_action",
            "cmd_begin_link_refresh",
            "cmd_apply_manual_link_refresh",
            "cmd_cancel_link_refresh",
        ] {
            assert!(
                generated.contains(required_cmd),
                "missing command `{required_cmd}` in generated.ts"
            );
        }
        for required_event in [
            "progressBatchEvent",
            "domainChangedEvent",
            "stagedChangedEvent",
            "openUrlEvent",
            "postActionCountdownEvent",
            "postActionCancelledEvent",
            "meteredNetworkChangedEvent",
            "clipboardUrlDetectedEvent",
            "stateResyncRequiredEvent",
            "lowDiskSpaceEvent",
            "connectivityChangedEvent",
            "configChangedEvent",
            "mediaDetectedEvent",
        ] {
            assert!(
                generated.contains(required_event),
                "missing typed event `{required_event}` in generated.ts"
            );
        }
        assert!(generated.contains("export type ClipboardUrlDetectedDto"));
        assert!(generated.contains("export type ClipboardDetectedKind"));
        assert!(generated.contains("export type ClipboardMediaKind"));
    }
}

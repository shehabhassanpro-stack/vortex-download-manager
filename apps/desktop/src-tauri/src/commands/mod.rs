//! Typed Tauri v2 IPC command modules & `tauri-specta` builder (`P1-T30`, `R4-T01`, `R5-T10`, `UI-03`).
//!
//! Organized by domain slice (`downloads`, `capture`, `diagnostics`, `media`, `system`, `queues`,
//! `link_refresh`) so every module stays cleanly `<= 260` Prod LOC and enforces
//! `WindowAuthorizationGuard` (`C4-006`) + single-`TraceId` validation (`C4-007`).

pub(crate) mod capture;
pub(crate) mod diagnostics;
pub(crate) mod downloads;
pub(crate) mod link_refresh;
pub(crate) mod media;
pub(crate) mod queues;
pub(crate) mod system;

use std::path::PathBuf;
use std::sync::Arc;

use vortex_application::{ApplicationService, EngineControlPort};
use vortex_ipc::IpcServerState;
use vortex_platform::DiagnosticBundleBuilder;

/// Shared Tauri state holding [`ApplicationService`], diagnostics, engine control, IPC state, and `data_dir`.
pub struct CoreState {
    /// Primary application use-case facade.
    pub app: Arc<ApplicationService>,
    /// Diagnostics builder supporting preview-token-verified exports (`C4-006`).
    pub diagnostics: Arc<DiagnosticBundleBuilder>,
    /// Live engine supervisor control port for per-download speed caps (`C4-007`).
    pub engine: Arc<dyn EngineControlPort>,
    /// Live Named Pipe IPC server state tracking authenticated client count and kind (`UI-03`).
    pub ipc_state: Arc<IpcServerState>,
    /// Hardened Vortex data directory boundary (blocked as diagnostic export target).
    pub data_dir: PathBuf,
}

/// Builds the [`tauri_specta::Builder`] collecting all `49` typed commands and `13` typed events.
#[must_use]
pub fn build_specta_builder() -> tauri_specta::Builder<tauri::Wry> {
    tauri_specta::Builder::<tauri::Wry>::new()
        .disable_serde_phases()
        .commands(tauri_specta::collect_commands![
            downloads::cmd_prepare_add_download,
            downloads::cmd_add_download,
            downloads::cmd_list_downloads,
            downloads::cmd_search_downloads,
            downloads::cmd_get_download_details,
            downloads::cmd_pause_download,
            downloads::cmd_pause_all,
            downloads::cmd_resume_download,
            downloads::cmd_cancel_download,
            downloads::cmd_remove_download,
            downloads::cmd_undo_remove_download,
            downloads::cmd_check_duplicate,
            system::cmd_get_settings,
            system::cmd_update_settings,
            system::cmd_get_runtime_overview,
            diagnostics::cmd_get_health_status,
            diagnostics::cmd_preview_diagnostic_bundle,
            diagnostics::cmd_export_diagnostic_bundle,
            diagnostics::cmd_get_recent_logs,
            diagnostics::cmd_set_debug_mode,
            diagnostics::cmd_repair_browser_bridge,
            diagnostics::cmd_log_frontend_error,
            capture::cmd_list_staged_downloads,
            capture::cmd_discard_staged_download,
            capture::cmd_discard_all_staged_downloads,
            capture::cmd_block_capture_host,
            system::cmd_free_disk_bytes,
            system::cmd_pick_folder,
            system::cmd_reveal_in_folder,
            system::cmd_open_downloaded_file,
            system::cmd_open_main_window,
            system::cmd_open_download_referrer,
            system::cmd_open_external_url,
            downloads::cmd_verify_download_checksum,
            system::cmd_take_pending_open_urls,
            downloads::cmd_set_download_speed_limit,
            queues::cmd_list_queues,
            queues::cmd_upsert_queue,
            queues::cmd_delete_queue,
            queues::cmd_assign_download_queue,
            queues::cmd_set_download_priority,
            queues::cmd_start_queue,
            queues::cmd_stop_queue,
            queues::cmd_cancel_post_action,
            link_refresh::cmd_begin_link_refresh,
            link_refresh::cmd_apply_manual_link_refresh,
            link_refresh::cmd_cancel_link_refresh,
            media::cmd_inspect_media_url,
            media::cmd_start_media_download,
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
    use vortex_error::TraceId;

    use super::*;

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

        // W4-R4-05 / C4-010 / C4-011 / UI-03 structural invariants on generated.ts:
        assert_generated_ts_invariants(&generated);
    }

    fn assert_generated_ts_invariants(generated: &str) {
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
            "slab_pool_budget_bytes: number",
            "connected_ipc_clients: number",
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
            "cmd_get_runtime_overview",
            "cmd_inspect_media_url",
            "cmd_start_media_download",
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
        for required_type in [
            "export type ClipboardUrlDetectedDto",
            "export type ClipboardDetectedKind",
            "export type ClipboardMediaKind",
            "export type RuntimeOverviewDto",
            "export type MediaInspectResultDto",
            "export type DesktopMediaDownloadReqDto",
        ] {
            assert!(
                generated.contains(required_type),
                "missing type `{required_type}` in generated.ts"
            );
        }
    }
}

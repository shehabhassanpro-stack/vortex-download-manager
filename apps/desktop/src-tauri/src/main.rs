//! Vortex Desktop Composition Root & Tauri 2 Shell (`vortex.exe` — `P1-T30`, `R4-T01`, `R5-T10`).
//!
//! Enforces:
//! - `#![forbid(unsafe_code)]` across the entire desktop host crate (`R4-T01`)
//! - Microsoft Research [`mimalloc`] global allocator (`ADR-001` / `§16.1`)
//! - Owner-SID verified `Hello -> HelloAck` Single-Instance forwarding (`R3-T09` / `C4-002`)
//! - Exact-port `WebView2` origin lock & Destroy-on-Close System Tray residency (`C4-001` / `ADR-005`)
//! - Lag-safe `DualPlaneEventBus` forwarding, cold-boot `PendingOpenUrlBuffer`, and deterministic
//!   6-stage shutdown + `ExitCleanupGuard` resource release inside `RunEvent::Exit` (`C4-003`..`C4-005`)!

#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod authz;
mod bootstrap;
mod command_helpers;
mod commands;
mod event_types;
mod events;
mod runtime_adapters;
mod single_instance;
mod tray;
mod webview_policy;

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mimalloc::MiMalloc;
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};
use vortex_error::TraceId;
use vortex_observability::ObservabilityHandle;
use vortex_platform::{GracefulShutdownCoordinator, SingleInstanceGuard, SingleInstanceOutcome};

use crate::bootstrap::{BootstrappedCore, boot_vortex_core, resolve_data_dir};
use crate::command_helpers::PendingOpenUrlBuffer;
use crate::commands::{CoreState, build_specta_builder};
use crate::events::{TauriDesktopEventSink, run_desktop_event_loop};
use crate::single_instance::{forward_to_existing_instance_and_exit, resolve_instance_sid};
use crate::tray::{build_system_tray, wire_os_and_platform_exit_hooks};
use crate::webview_policy::{WebViewDataDir, open_or_focus_main_window};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// Deterministic resource-release guard executed inside `RunEvent::Exit` BEFORE Tauri calls
/// `std::process::exit(0)` (preventing skipped `Drop` on logs & Single-Instance Mutex — `C4-004`).
pub struct ExitCleanupGuard {
    shutdown: Arc<GracefulShutdownCoordinator>,
    rt_handle: tokio::runtime::Handle,
    observability: Mutex<Option<Arc<ObservabilityHandle>>>,
    single_instance: Mutex<Option<SingleInstanceGuard>>,
}

impl ExitCleanupGuard {
    /// Creates a new [`ExitCleanupGuard`].
    #[must_use]
    pub const fn new(
        shutdown: Arc<GracefulShutdownCoordinator>,
        rt_handle: tokio::runtime::Handle,
        observability: Option<Arc<ObservabilityHandle>>,
        single_instance: SingleInstanceGuard,
    ) -> Self {
        Self {
            shutdown,
            rt_handle,
            observability: Mutex::new(observability),
            single_instance: Mutex::new(Some(single_instance)),
        }
    }

    /// Runs idempotent 6-stage shutdown, tears down OS shutdown window, flushes logs, and releases
    /// [`SingleInstanceGuard`] synchronously before process exit (`C4-004`).
    pub fn cleanup_before_process_exit(&self) {
        if let Err(err) = self
            .rt_handle
            .block_on(self.shutdown.execute(TraceId::new()))
        {
            tracing::warn!(error_code = %err.code(), "ExitCleanupGuard shutdown reported errors");
        }
        if let Some(wnd) = self.shutdown.take_shutdown_window() {
            wnd.shutdown_and_join();
        }
        if let Some(obs) = self
            .observability
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            obs.flush();
            drop(obs);
        }
        drop(
            self.single_instance
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CliFlags {
    background_only: bool,
    headless_core: bool,
    cli_open_url: Option<String>,
}

fn parse_cli_flags_from<I, S>(args: I) -> CliFlags
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let collected: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let background_only = collected.iter().any(|a| a == "--background");
    let headless_core = collected.iter().any(|a| a == "--headless-core");
    let cli_open_url = collected
        .iter()
        .find(|a| a.starts_with("http://") || a.starts_with("https://"))
        .cloned();
    CliFlags {
        background_only,
        headless_core,
        cli_open_url,
    }
}

fn run_headless_core(
    rt: &tokio::runtime::Runtime,
    core: BootstrappedCore,
    single_instance: SingleInstanceGuard,
) -> ExitCode {
    rt.block_on(async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "Failed waiting for Ctrl+C in headless core mode");
        }
        if let Err(err) = core.shutdown.execute(TraceId::new()).await {
            tracing::warn!(error_code = %err.code(), "Headless core shutdown reported errors");
        }
    });
    if let Some(wnd) = core.shutdown.take_shutdown_window() {
        wnd.shutdown_and_join();
    }
    if let Some(obs) = core.observability {
        obs.flush();
    }
    drop(single_instance);
    ExitCode::SUCCESS
}

fn handle_main_window_event(
    window: &tauri::Window,
    event: &WindowEvent,
    pending_urls: &PendingOpenUrlBuffer,
) {
    match event {
        WindowEvent::CloseRequested { api, .. } if window.label() == "main" => {
            let state = window.state::<CoreState>();
            if state.app.current_config().warm_instant_webview {
                api.prevent_close();
                if let Err(err) = window.hide() {
                    tracing::debug!(error = %err, "Failed hiding warm main window to tray");
                }
            }
        }
        WindowEvent::Destroyed if window.label() == "main" => {
            pending_urls.mark_not_ready();
        }
        _ => {}
    }
}

fn setup_desktop_runtime(
    handle: &AppHandle,
    core: &BootstrappedCore,
    setup_pending: PendingOpenUrlBuffer,
    rt_setup: &tokio::runtime::Handle,
    user_quit_requested: Arc<AtomicBool>,
    background_only: bool,
) -> tauri::Result<()> {
    let initial_cfg = core.app.current_config();
    let (tray_icon, tray_items) = build_system_tray(
        handle,
        &initial_cfg.language,
        Arc::clone(&core.app),
        Arc::clone(&core.shutdown),
        Arc::clone(&user_quit_requested),
    )?;
    wire_os_and_platform_exit_hooks(handle, core, &user_quit_requested);

    let sink = Arc::new(TauriDesktopEventSink::new(
        handle.clone(),
        tray_icon,
        tray_items,
        Arc::clone(&core.app),
        Arc::clone(&core.shutdown),
        user_quit_requested,
    ));
    let fwd_join = rt_setup.spawn(run_desktop_event_loop(
        core.event_bus.subscribe_dual_plane(),
        sink,
        setup_pending,
        initial_cfg,
        core.shutdown.token(),
    ));
    core.shutdown.register_background_task(fwd_join);

    if !background_only {
        open_or_focus_main_window(handle);
    }
    Ok(())
}

fn run_tauri_shell(
    rt_handle: tokio::runtime::Handle,
    core: BootstrappedCore,
    single_instance: SingleInstanceGuard,
    flags: &CliFlags,
) -> ExitCode {
    tauri::async_runtime::set(rt_handle.clone());
    let pending_urls = PendingOpenUrlBuffer::new();
    if let Some(url) = flags.cli_open_url.as_deref()
        && !pending_urls.enqueue_url_if_valid(url)
    {
        tracing::warn!("Rejected invalid CLI startup URL argument");
    }
    let background_only = flags.background_only;
    let user_quit_requested = Arc::new(AtomicBool::new(false));
    let quit_flag_run = Arc::clone(&user_quit_requested);
    let exit_cleanup = ExitCleanupGuard::new(
        Arc::clone(&core.shutdown),
        rt_handle.clone(),
        core.observability.clone(),
        single_instance,
    );
    let specta_builder = build_specta_builder();
    let invoke_handler = specta_builder.invoke_handler();
    let setup_pending = pending_urls.clone();
    let window_pending = pending_urls.clone();
    let core_state = CoreState {
        app: Arc::clone(&core.app),
        diagnostics: Arc::clone(&core.diagnostics),
        engine: core.engine.clone(),
        ipc_state: Arc::clone(&core.ipc_state),
        data_dir: core.data_dir.clone(),
    };
    let webview_dir = WebViewDataDir(core.data_dir.join("webview2"));

    let Ok(tauri_app) = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(core_state)
        .manage(pending_urls)
        .manage(webview_dir)
        .invoke_handler(invoke_handler)
        .setup(move |tauri_app| {
            specta_builder.mount_events(tauri_app);
            setup_desktop_runtime(
                tauri_app.handle(),
                &core,
                setup_pending,
                &rt_handle,
                user_quit_requested,
                background_only,
            )?;
            Ok(())
        })
        .on_window_event(move |window, event| {
            handle_main_window_event(window, event, &window_pending);
        })
        .build(tauri::generate_context!())
    else {
        exit_cleanup.cleanup_before_process_exit();
        return ExitCode::from(1);
    };

    tauri_app.run(move |_app_handle, run_ev| match run_ev {
        RunEvent::ExitRequested { api, .. } if !quit_flag_run.load(Ordering::SeqCst) => {
            api.prevent_exit();
        }
        RunEvent::Exit => exit_cleanup.cleanup_before_process_exit(),
        _ => {}
    });
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let flags = parse_cli_flags_from(std::env::args().skip(1));
    let boot_trace = TraceId::new();

    // Fail closed if OS token SID query fails (zero synthetic fallback SID — `C4-002`).
    let Some(sid) = resolve_instance_sid(boot_trace) else {
        return ExitCode::from(1);
    };
    let single_instance = match SingleInstanceGuard::try_acquire(&sid, boot_trace) {
        Ok(SingleInstanceOutcome::Primary(guard)) => guard,
        Ok(SingleInstanceOutcome::SecondaryAlreadyRunning) => {
            forward_to_existing_instance_and_exit(&sid, flags.cli_open_url);
            return ExitCode::SUCCESS;
        }
        Err(_) => return ExitCode::from(1),
    };

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::from(1);
    };

    let data_dir = resolve_data_dir();
    let Ok(core) = rt.block_on(boot_vortex_core(&data_dir)) else {
        return ExitCode::from(1);
    };

    if flags.headless_core {
        return run_headless_core(&rt, core, single_instance);
    }
    run_tauri_shell(rt.handle().clone(), core, single_instance, &flags)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_flags_handles_background_headless_and_http_urls() {
        let flags = parse_cli_flags_from([
            "--background",
            "file:///C:/Windows/win.ini",
            "https://cdn.example/release.iso",
        ]);
        assert_eq!(
            flags,
            CliFlags {
                background_only: true,
                headless_core: false,
                cli_open_url: Some("https://cdn.example/release.iso".to_owned()),
            }
        );

        let headless = parse_cli_flags_from(["--headless-core"]);
        assert!(headless.headless_core);
        assert!(!headless.background_only);
        assert!(headless.cli_open_url.is_none());
    }

    #[test]
    fn w4_t02_exit_cleanup_guard_drains_shutdown_and_releases_single_instance_mutex_immediately() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let root_dir = std::env::temp_dir().join(format!("vortex-exit-guard-{}", TraceId::new()));
        let data_dir = root_dir.join("data");
        let unique_suffix = format!("EXITGUARD_{}", TraceId::new());

        let tid = TraceId::new();
        let guard = match SingleInstanceGuard::try_acquire(&unique_suffix, tid).unwrap() {
            SingleInstanceOutcome::Primary(g) => g,
            SingleInstanceOutcome::SecondaryAlreadyRunning => {
                panic!("fresh unique mutex suffix must acquire Primary")
            }
        };
        assert!(matches!(
            SingleInstanceGuard::try_acquire(&unique_suffix, tid).unwrap(),
            SingleInstanceOutcome::SecondaryAlreadyRunning
        ));

        let core = rt.block_on(boot_vortex_core(&data_dir)).unwrap();
        let exit_guard = ExitCleanupGuard::new(
            Arc::clone(&core.shutdown),
            rt.handle().clone(),
            core.observability.clone(),
            guard,
        );
        exit_guard.cleanup_before_process_exit();

        assert!(core.shutdown.is_completed());
        // Mutex MUST be released immediately so a subsequent primary launch succeeds!
        let reacquired = SingleInstanceGuard::try_acquire(&unique_suffix, tid).unwrap();
        assert!(matches!(reacquired, SingleInstanceOutcome::Primary(_)));
        drop(reacquired);
        let _ = std::fs::remove_dir_all(&root_dir);
    }
}

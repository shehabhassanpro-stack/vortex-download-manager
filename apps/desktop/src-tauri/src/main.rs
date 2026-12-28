//! Vortex Desktop Composition Root & Tauri 2 Shell (`vortex.exe` — `P1-T30`, `R4-T01`).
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
mod link_refresh_commands;
mod queue_commands;
mod runtime_adapters;
mod system_commands;
mod webview_policy;

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mimalloc::MiMalloc;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};
use vortex_application::ApplicationService;
use vortex_error::TraceId;
use vortex_ipc::{PROTOCOL_VERSION, SyncPipeClient, proto};
use vortex_observability::ObservabilityHandle;
use vortex_platform::{
    GracefulShutdownCoordinator, SingleInstanceGuard, SingleInstanceOutcome,
    query_current_user_validated_sid, user_named_pipe_path, verify_connected_pipe_owner_sid,
};

use crate::bootstrap::{BootstrappedCore, boot_vortex_core, resolve_data_dir, wired_layers};
use crate::command_helpers::PendingOpenUrlBuffer;
use crate::commands::{CoreState, build_specta_builder};
use crate::events::{
    TauriDesktopEventSink, TrayMenuHandles, native_chrome_strings, run_desktop_event_loop,
};
use crate::runtime_adapters::resolve_runtime_env_overrides;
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
        let _ = self
            .rt_handle
            .block_on(self.shutdown.execute(TraceId::new()));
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
        let _ = self
            .single_instance
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}

fn forward_to_existing_instance_and_exit(sid: &str, cli_url: Option<String>) {
    let tid = TraceId::new();
    let pipe = user_named_pipe_path(sid);
    let Ok(mut client) = SyncPipeClient::connect_verified_with_timeout(
        &pipe,
        Duration::from_millis(500),
        tid,
        |raw_pipe| verify_connected_pipe_owner_sid(raw_pipe, tid),
    ) else {
        return;
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    let hello = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: tid.to_string(),
        timestamp_ms: now_ms,
        body: Some(proto::envelope::Body::Hello(proto::HelloRequest {
            client_kind: "desktop".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            min_supported_v: PROTOCOL_VERSION,
            max_supported_v: PROTOCOL_VERSION,
            capabilities: vec!["bring-to-front".to_owned()],
        })),
    };
    if client.send_envelope(&hello).is_err()
        || !matches!(
            client.recv_envelope(),
            Ok(Some(proto::Envelope {
                body: Some(proto::envelope::Body::HelloAck(_)),
                ..
            }))
        )
    {
        return;
    }
    let env = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: tid.to_string(),
        timestamp_ms: now_ms,
        body: Some(proto::envelope::Body::BringToFront(proto::BringToFront {
            open_url: cli_url,
        })),
    };
    let _ = client.send_envelope(&env);
    let _ = client.recv_envelope();
}

struct CliFlags {
    background_only: bool,
    headless_core: bool,
    cli_open_url: Option<String>,
}

fn parse_cli_flags() -> CliFlags {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let background_only = args.iter().any(|a| a == "--background");
    let headless_core = args.iter().any(|a| a == "--headless-core");
    let cli_open_url = args
        .iter()
        .find(|a| a.starts_with("http://") || a.starts_with("https://"))
        .cloned();
    CliFlags {
        background_only,
        headless_core,
        cli_open_url,
    }
}

fn resolve_instance_sid(trace_id: TraceId) -> Option<String> {
    if let Some(override_sid) = resolve_runtime_env_overrides().pipe_sid_override {
        return Some(override_sid);
    }
    query_current_user_validated_sid(trace_id)
        .ok()
        .map(|s| s.as_str().to_owned())
}

fn build_system_tray(
    handle: &AppHandle,
    lang: &str,
    app_service: Arc<ApplicationService>,
    shutdown: Arc<GracefulShutdownCoordinator>,
    quit_flag: Arc<AtomicBool>,
) -> tauri::Result<(TrayIcon, TrayMenuHandles)> {
    let chrome = native_chrome_strings(lang);
    let open_item = MenuItem::with_id(handle, "open", chrome.tray_open, true, None::<&str>)?;
    let pause_item = MenuItem::with_id(
        handle,
        "pause_all",
        chrome.tray_pause_all,
        true,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(handle, "quit", chrome.tray_quit, true, None::<&str>)?;
    let tray_menu = Menu::with_items(handle, &[&open_item, &pause_item, &quit_item])?;

    let mut tray_builder = TrayIconBuilder::new()
        .menu(&tray_menu)
        .tooltip(chrome.tray_idle_tooltip)
        .on_menu_event(move |app_h, ev| match ev.id.as_ref() {
            "open" => open_or_focus_main_window(app_h),
            "pause_all" => {
                let svc = Arc::clone(&app_service);
                tauri::async_runtime::spawn(async move {
                    let _ = svc.pause_all(TraceId::new()).await;
                });
            }
            "quit" => {
                quit_flag.store(true, Ordering::SeqCst);
                let sc = Arc::clone(&shutdown);
                let h = app_h.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = sc.execute(TraceId::new()).await;
                    h.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                open_or_focus_main_window(tray.app_handle());
            }
        });

    if let Some(default_icon) = handle.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(default_icon);
    }
    let tray_icon = tray_builder.build(handle)?;
    Ok((
        tray_icon,
        TrayMenuHandles {
            open: open_item,
            pause_all: pause_item,
            quit: quit_item,
        },
    ))
}

fn wire_os_and_platform_exit_hooks(
    handle: &AppHandle,
    core: &BootstrappedCore,
    quit_flag: &Arc<AtomicBool>,
) {
    // Wire Stage-6 Post-WAL hook so OS `WM_ENDSESSION` / `Ctrl+C` cleanly exits the Tauri loop (`C4-004`).
    let exit_handle = handle.clone();
    let exit_flag = Arc::clone(quit_flag);
    core.shutdown.register_post_wal_hook(Arc::new(move || {
        exit_flag.store(true, Ordering::SeqCst);
        exit_handle.exit(0);
    }));

    // Wire `PlatformIntegration::request_app_exit` (`R3-T11` / `PostCompleteAction::ExitVortex`).
    let platform_exit_handle = handle.clone();
    let platform_exit_flag = Arc::clone(quit_flag);
    let platform_shutdown = Arc::clone(&core.shutdown);
    core.platform.register_app_exit_hook(Arc::new(move |tid| {
        platform_exit_flag.store(true, Ordering::SeqCst);
        let sc = Arc::clone(&platform_shutdown);
        let h = platform_exit_handle.clone();
        tauri::async_runtime::spawn(async move {
            let _ = sc.execute(tid).await;
            h.exit(0);
        });
        Ok(())
    }));
}

fn run_headless_core(
    rt: &tokio::runtime::Runtime,
    core: BootstrappedCore,
    single_instance: SingleInstanceGuard,
) -> ExitCode {
    rt.block_on(async {
        let _ = tokio::signal::ctrl_c().await;
        let _ = core.shutdown.execute(TraceId::new()).await;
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
                let _ = window.hide();
            }
        }
        WindowEvent::Destroyed if window.label() == "main" => {
            pending_urls.mark_not_ready();
        }
        _ => {}
    }
}

fn run_tauri_shell(
    rt_handle: tokio::runtime::Handle,
    core: BootstrappedCore,
    single_instance: SingleInstanceGuard,
    flags: &CliFlags,
) -> ExitCode {
    tauri::async_runtime::set(rt_handle.clone());
    let pending_urls = PendingOpenUrlBuffer::new();
    if let Some(url) = flags.cli_open_url.as_deref() {
        let _ = pending_urls.enqueue_url_if_valid(url);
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

fn main() -> ExitCode {
    let _ = wired_layers();
    let flags = parse_cli_flags();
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

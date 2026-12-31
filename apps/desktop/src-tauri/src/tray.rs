//! System Tray icon construction and OS/platform graceful exit wiring (`P1-T30`, `C4-004`, `C4-014`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tauri::AppHandle;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use vortex_application::ApplicationService;
use vortex_error::TraceId;
use vortex_platform::GracefulShutdownCoordinator;

use crate::bootstrap::BootstrappedCore;
use crate::events::{TrayMenuHandles, native_chrome_strings};
use crate::webview_policy::open_or_focus_main_window;

pub(crate) fn build_system_tray(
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
                    if let Err(err) = svc.pause_all(TraceId::new()).await {
                        tracing::warn!(error_code = %err.code(), "Tray Pause All command failed");
                    }
                });
            }
            "quit" => {
                quit_flag.store(true, Ordering::SeqCst);
                let sc = Arc::clone(&shutdown);
                let h = app_h.clone();
                tauri::async_runtime::spawn(async move {
                    if let Err(err) = sc.execute(TraceId::new()).await {
                        tracing::warn!(error_code = %err.code(), "Graceful shutdown reported errors on tray exit");
                    }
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

pub(crate) fn wire_os_and_platform_exit_hooks(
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
            if let Err(err) = sc.execute(tid).await {
                tracing::warn!(%tid, error_code = %err.code(), "Graceful shutdown reported errors on platform exit");
            }
            h.exit(0);
        });
        Ok(())
    }));
}

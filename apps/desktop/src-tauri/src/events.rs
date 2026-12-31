//! Lag-safe `DualPlaneEventBus` forwarder, window-targeted (`emit_to`) event router, and
//! bilingual native tray/toast delivery (`C4-003`, `C4-005`, `W4-T01`, `W4-R4-02`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tauri::menu::MenuItem;
use tauri::tray::TrayIcon;
use tauri::{AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppEvent, ApplicationService, MediaDetectedNoticeDto, PostActionCountdownDto,
    ProgressSnapshotDto,
};
use vortex_domain::{DomainEvent, DownloadId, PostCompleteAction};
use vortex_engine::{EventRecvOutcome, EventSubscription};
use vortex_error::{SafeJsUint, TraceId};
use vortex_observability::{RedactedUrl, sanitize_path_for_export};
use vortex_platform::GracefulShutdownCoordinator;

use crate::command_helpers::PendingOpenUrlBuffer;
pub use crate::event_types::{
    ClipboardUrlDetectedEvent, ConfigChangedEvent, ConnectivityChangedEvent, DesktopTypedEvent,
    DomainChangedEvent, EventTargetWindow, LowDiskSpaceEvent, MediaDetectedEvent,
    MeteredNetworkChangedEvent, OpenUrlEvent, PostActionCancelledEvent, PostActionCountdownEvent,
    ProgressBatchEvent, StagedChangedEvent, StagedChangedEventPayload, StateResyncRequiredEvent,
    format_completion_toast_body, format_tray_tooltip, native_chrome_strings,
};
use crate::webview_policy::{open_or_focus_confirm_window, open_or_focus_main_window};

fn domain_event_slug(event: &DomainEvent) -> &'static str {
    match event {
        DomainEvent::DownloadAdded { .. } => "pending",
        DomainEvent::ProbeStarted | DomainEvent::ProbeCompleted { .. } => "probing",
        DomainEvent::DownloadQueued { .. } => "queued",
        DomainEvent::SegmentStarted { .. }
        | DomainEvent::SegmentSplit { .. }
        | DomainEvent::ProgressTick { .. }
        | DomainEvent::DownloadResumed => "downloading",
        DomainEvent::DownloadPaused { .. } => "paused",
        DomainEvent::RetryScheduled { .. } => "retrying",
        DomainEvent::LinkExpired { .. } | DomainEvent::LinkRefreshed { .. } => "needs_attention",
        DomainEvent::PostProcessingStarted { .. } => "post_processing",
        DomainEvent::VerificationStarted
        | DomainEvent::VerificationPassed { .. }
        | DomainEvent::VerificationFailed { .. } => "verifying",
        DomainEvent::DownloadCompleted { .. } => "completed",
        DomainEvent::DownloadFailed { .. } => "failed",
    }
}

fn redact_media_notice(mut notice: MediaDetectedNoticeDto) -> MediaDetectedNoticeDto {
    notice.page_url = RedactedUrl::parse(&notice.page_url).to_string();
    notice.media_url = RedactedUrl::parse(&notice.media_url).to_string();
    notice
}

/// Abstract desktop event delivery sink allowing 100% headless deterministic unit testing of
/// `C4-003` (`W4-T01`) and `C4-005` (`W4-R4-02`) without a GUI display.
pub trait DesktopEventSink: Send + Sync {
    /// Returns `true` if the given window label is currently open.
    fn has_window(&self, target: EventTargetWindow) -> bool;
    /// Opens or focuses the `"main"` window.
    fn open_main_window(&self);
    /// Opens or focuses the `"confirm"` popup with localized `title`.
    fn open_confirm_window(&self, title: &str);
    /// Updates the System Tray tooltip text.
    fn set_tray_tooltip(&self, tooltip: String);
    /// Dynamically updates System Tray menu labels when `AppConfig.language` changes.
    fn update_tray_language(&self, lang: &str);
    /// Displays an OS completion notification Toast.
    fn show_toast(&self, title: String, body: String);
    /// Resolves the sanitized basename of `download_id` for Toasts (never exposing raw UUID).
    fn resolve_download_filename(
        &self,
        download_id: DownloadId,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>>;
    /// Emits a typed desktop event strictly to `target` via `emit_to`.
    fn emit_event(&self, target: EventTargetWindow, event: &DesktopTypedEvent);
    /// Triggers graceful shutdown + process exit (`PostCompleteAction::ExitVortex`).
    fn trigger_graceful_exit(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Live Tauri v2 tray menu items refreshed dynamically on `AppConfig.language` hot-reload (`C4-005`).
pub struct TrayMenuHandles {
    /// "Open Vortex" menu item.
    pub open: MenuItem<tauri::Wry>,
    /// "Pause All" menu item.
    pub pause_all: MenuItem<tauri::Wry>,
    /// "Exit Safely" menu item.
    pub quit: MenuItem<tauri::Wry>,
}

/// Production [`DesktopEventSink`] routing all events via strict `emit_to("main" | "confirm")`.
pub struct TauriDesktopEventSink {
    app_handle: AppHandle,
    tray_icon: TrayIcon,
    tray_items: TrayMenuHandles,
    app_service: Arc<ApplicationService>,
    shutdown: Arc<GracefulShutdownCoordinator>,
    user_quit_requested: Arc<AtomicBool>,
}

impl TauriDesktopEventSink {
    /// Creates a live [`TauriDesktopEventSink`].
    #[must_use]
    pub const fn new(
        app_handle: AppHandle,
        tray_icon: TrayIcon,
        tray_items: TrayMenuHandles,
        app_service: Arc<ApplicationService>,
        shutdown: Arc<GracefulShutdownCoordinator>,
        user_quit_requested: Arc<AtomicBool>,
    ) -> Self {
        Self {
            app_handle,
            tray_icon,
            tray_items,
            app_service,
            shutdown,
            user_quit_requested,
        }
    }
}

impl DesktopEventSink for TauriDesktopEventSink {
    fn has_window(&self, target: EventTargetWindow) -> bool {
        self.app_handle
            .get_webview_window(target.as_label())
            .is_some()
    }

    fn open_main_window(&self) {
        open_or_focus_main_window(&self.app_handle);
    }

    fn open_confirm_window(&self, title: &str) {
        open_or_focus_confirm_window(&self.app_handle, title);
    }

    fn set_tray_tooltip(&self, tooltip: String) {
        if let Err(err) = self.tray_icon.set_tooltip(Some(tooltip)) {
            tracing::debug!(error = %err, "Failed updating tray tooltip");
        }
    }

    fn update_tray_language(&self, lang: &str) {
        let c = native_chrome_strings(lang);
        if let Err(err) = self.tray_items.open.set_text(c.tray_open) {
            tracing::debug!(error = %err, "Failed updating tray open menu label");
        }
        if let Err(err) = self.tray_items.pause_all.set_text(c.tray_pause_all) {
            tracing::debug!(error = %err, "Failed updating tray pause_all menu label");
        }
        if let Err(err) = self.tray_items.quit.set_text(c.tray_quit) {
            tracing::debug!(error = %err, "Failed updating tray quit menu label");
        }
        if let Some(confirm_win) = self.app_handle.get_webview_window("confirm")
            && let Err(err) = confirm_win.set_title(c.confirm_window_title)
        {
            tracing::debug!(error = %err, "Failed updating confirm window title");
        }
    }

    fn show_toast(&self, title: String, body: String) {
        if let Err(err) = self
            .app_handle
            .notification()
            .builder()
            .title(title)
            .body(body)
            .show()
        {
            tracing::debug!(error = %err, "Failed presenting completion toast notification");
        }
    }

    fn resolve_download_filename(
        &self,
        download_id: DownloadId,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>> {
        Box::pin(async move {
            self.app_service
                .get_download_details(download_id, TraceId::new())
                .await
                .ok()
                .map(|d| d.summary.file_name)
        })
    }

    fn emit_event(&self, target: EventTargetWindow, event: &DesktopTypedEvent) {
        if self.has_window(target) {
            event.emit_to_tauri(&self.app_handle, target);
        }
    }

    fn trigger_graceful_exit(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.user_quit_requested.store(true, Ordering::SeqCst);
            if let Err(err) = self.shutdown.execute(TraceId::new()).await {
                tracing::warn!(error_code = %err.code(), "Graceful exit hook reported shutdown error");
            }
            self.app_handle.exit(0);
        })
    }
}

struct LoopState {
    lang: String,
    min_free_disk_bytes: u64,
    last_tray_update: Instant,
}

/// Runs the lag-safe, cancel-safe dual-plane desktop event forwarder (`C4-003`, `C4-005`).
pub async fn run_desktop_event_loop(
    mut rx: EventSubscription,
    sink: Arc<dyn DesktopEventSink>,
    pending_urls: PendingOpenUrlBuffer,
    initial_config: Arc<AppConfig>,
    cancel: CancellationToken,
) {
    let mut st = LoopState {
        lang: initial_config.language.clone(),
        min_free_disk_bytes: initial_config.min_free_disk_bytes.get(),
        last_tray_update: Instant::now()
            .checked_sub(Duration::from_secs(2))
            .unwrap_or_else(Instant::now),
    };

    loop {
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            ev = rx.recv() => ev,
        };
        match outcome {
            EventRecvOutcome::Event(ev) => {
                dispatch_app_event(&*sink, &pending_urls, &mut st, ev).await;
            }
            EventRecvOutcome::LaggedResyncRequired(skipped) => {
                let count = u32::try_from(skipped).unwrap_or(u32::MAX);
                tracing::warn!(
                    skipped,
                    "Desktop EventBus subscriber lagged; emitting state-resync-required (C4-003)"
                );
                let ev = DesktopTypedEvent::StateResyncRequired(StateResyncRequiredEvent {
                    skipped: count,
                });
                sink.emit_event(EventTargetWindow::Main, &ev);
            }
            EventRecvOutcome::Closed => break,
        }
    }
}

async fn dispatch_app_event(
    sink: &dyn DesktopEventSink,
    pending_urls: &PendingOpenUrlBuffer,
    st: &mut LoopState,
    ev: AppEvent,
) {
    match ev {
        AppEvent::ProgressBatch(batch) => handle_progress_batch(sink, st, &batch),
        AppEvent::Domain(env) => handle_domain_event(sink, &st.lang, *env).await,
        AppEvent::StagedDownloadsChanged {
            pending_count,
            latest_staged_id,
            burst_detected,
        } => {
            if pending_count > 0 {
                sink.open_confirm_window(native_chrome_strings(&st.lang).confirm_window_title);
            }
            let event =
                DesktopTypedEvent::StagedChanged(StagedChangedEvent(StagedChangedEventPayload {
                    pending_count: u32::try_from(pending_count).unwrap_or(u32::MAX),
                    latest_staged_id,
                    burst_detected,
                }));
            sink.emit_event(EventTargetWindow::Main, &event);
            sink.emit_event(EventTargetWindow::Confirm, &event);
        }
        AppEvent::BringToFront { open_url } => {
            handle_bring_to_front(sink, pending_urls, &st.lang, open_url);
        }
        AppEvent::PostActionCountdown {
            queue_id,
            action,
            seconds_remaining,
        } => {
            let event = DesktopTypedEvent::PostActionCountdown(PostActionCountdownEvent(
                PostActionCountdownDto {
                    queue_id,
                    action,
                    seconds_remaining,
                },
            ));
            sink.emit_event(EventTargetWindow::Main, &event);
            if seconds_remaining == 0 && action == PostCompleteAction::ExitVortex {
                sink.trigger_graceful_exit().await;
            }
        }
        AppEvent::PostActionCancelled { queue_id } => {
            let event = DesktopTypedEvent::PostActionCancelled(PostActionCancelledEvent {
                queue_id: queue_id.as_str().to_owned(),
            });
            sink.emit_event(EventTargetWindow::Main, &event);
        }
        other => dispatch_system_event(sink, pending_urls, st, other),
    }
}

fn dispatch_system_event(
    sink: &dyn DesktopEventSink,
    pending_urls: &PendingOpenUrlBuffer,
    st: &mut LoopState,
    ev: AppEvent,
) {
    match ev {
        AppEvent::MeteredNetworkChanged { metered } => {
            let event =
                DesktopTypedEvent::MeteredNetworkChanged(MeteredNetworkChangedEvent { metered });
            sink.emit_event(EventTargetWindow::Main, &event);
        }
        AppEvent::ClipboardUrlDetected(payload) => {
            if sink.has_window(EventTargetWindow::Main) {
                let event =
                    DesktopTypedEvent::ClipboardUrlDetected(ClipboardUrlDetectedEvent(*payload));
                sink.emit_event(EventTargetWindow::Main, &event);
            } else {
                pending_urls.store_pending_clipboard(*payload);
            }
        }
        AppEvent::LowDiskSpace {
            target_dir,
            free_bytes,
        } => {
            let volume = sanitize_path_for_export(&target_dir.display().to_string(), None);
            let event = DesktopTypedEvent::LowDiskSpace(LowDiskSpaceEvent {
                volume,
                free_bytes: SafeJsUint::saturating_new(free_bytes),
                required_bytes: SafeJsUint::saturating_new(st.min_free_disk_bytes),
            });
            sink.emit_event(EventTargetWindow::Main, &event);
        }
        AppEvent::ConnectivityChanged { online } => {
            let event = DesktopTypedEvent::ConnectivityChanged(ConnectivityChangedEvent { online });
            sink.emit_event(EventTargetWindow::Main, &event);
        }
        AppEvent::ConfigChanged(cfg) => {
            st.min_free_disk_bytes = cfg.min_free_disk_bytes.get();
            if st.lang != cfg.language {
                st.lang.clone_from(&cfg.language);
                sink.update_tray_language(&st.lang);
                sink.set_tray_tooltip(native_chrome_strings(&st.lang).tray_idle_tooltip.to_owned());
            }
            let event = DesktopTypedEvent::ConfigChanged(ConfigChangedEvent((*cfg).clone()));
            sink.emit_event(EventTargetWindow::Main, &event);
        }
        AppEvent::MediaDetected(notice) => {
            let event =
                DesktopTypedEvent::MediaDetected(MediaDetectedEvent(redact_media_notice(*notice)));
            sink.emit_event(EventTargetWindow::Main, &event);
        }
        AppEvent::LinkRefreshRequested(_)
        | AppEvent::ProgressBatch(_)
        | AppEvent::Domain(_)
        | AppEvent::StagedDownloadsChanged { .. }
        | AppEvent::BringToFront { .. }
        | AppEvent::PostActionCountdown { .. }
        | AppEvent::PostActionCancelled { .. } => {}
    }
}

fn handle_progress_batch(
    sink: &dyn DesktopEventSink,
    st: &mut LoopState,
    batch: &[ProgressSnapshotDto],
) {
    if st.last_tray_update.elapsed() >= Duration::from_secs(1) {
        st.last_tray_update = Instant::now();
        let active = batch
            .iter()
            .filter(|s| s.state_slug == "downloading")
            .count();
        let total_bps: f64 = batch
            .iter()
            .filter(|s| s.state_slug == "downloading")
            .map(|s| s.speed_fast_bps)
            .sum();
        sink.set_tray_tooltip(format_tray_tooltip(&st.lang, active, total_bps));
    }
    if sink.has_window(EventTargetWindow::Main) {
        let event = DesktopTypedEvent::ProgressBatch(ProgressBatchEvent(batch.to_owned()));
        sink.emit_event(EventTargetWindow::Main, &event);
    }
}

async fn handle_domain_event(
    sink: &dyn DesktopEventSink,
    lang: &str,
    env: vortex_domain::DomainEventEnvelope,
) {
    if let DomainEvent::DownloadCompleted { .. } = &env.event {
        let file_name = sink.resolve_download_filename(env.download_id).await;
        let chrome = native_chrome_strings(lang);
        let body = format_completion_toast_body(lang, file_name.as_deref());
        sink.show_toast(chrome.toast_completed_title.to_owned(), body);
    }
    if sink.has_window(EventTargetWindow::Main) {
        let event = DesktopTypedEvent::DomainChanged(DomainChangedEvent {
            download_id: env.download_id.to_string(),
            state_slug: domain_event_slug(&env.event).to_owned(),
        });
        sink.emit_event(EventTargetWindow::Main, &event);
    }
}

fn handle_bring_to_front(
    sink: &dyn DesktopEventSink,
    pending_urls: &PendingOpenUrlBuffer,
    lang: &str,
    open_url: Option<String>,
) {
    let is_staged_url = open_url
        .as_deref()
        .is_some_and(|u| u.starts_with("vortex://staged/"));
    if is_staged_url {
        sink.open_confirm_window(native_chrome_strings(lang).confirm_window_title);
        return;
    }
    let main_already_open = sink.has_window(EventTargetWindow::Main);
    sink.open_main_window();
    if let Some(raw_url) = open_url
        && let Some(ready_url) = pending_urls.route_or_buffer_open_url(&raw_url, main_already_open)
    {
        let event = DesktopTypedEvent::OpenUrl(OpenUrlEvent { url: ready_url });
        sink.emit_event(EventTargetWindow::Main, &event);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Mutex;

    use vortex_application::EventBus;
    use vortex_domain::DomainEventEnvelope;
    use vortex_engine::DualPlaneEventBus;

    use super::*;

    #[derive(Default)]
    struct MockSink {
        main_open: AtomicBool,
        confirm_open: AtomicBool,
        emitted: Mutex<Vec<(EventTargetWindow, String, serde_json::Value)>>,
        tooltips: Mutex<Vec<String>>,
        tray_langs: Mutex<Vec<String>>,
        toasts: Mutex<Vec<(String, String)>>,
        filename_override: Mutex<Option<String>>,
    }

    impl DesktopEventSink for MockSink {
        fn has_window(&self, target: EventTargetWindow) -> bool {
            match target {
                EventTargetWindow::Main => self.main_open.load(Ordering::SeqCst),
                EventTargetWindow::Confirm => self.confirm_open.load(Ordering::SeqCst),
            }
        }
        fn open_main_window(&self) {
            self.main_open.store(true, Ordering::SeqCst);
        }
        fn open_confirm_window(&self, _title: &str) {
            self.confirm_open.store(true, Ordering::SeqCst);
        }
        fn set_tray_tooltip(&self, tooltip: String) {
            self.tooltips.lock().unwrap().push(tooltip);
        }
        fn update_tray_language(&self, lang: &str) {
            self.tray_langs.lock().unwrap().push(lang.to_owned());
        }
        fn show_toast(&self, title: String, body: String) {
            self.toasts.lock().unwrap().push((title, body));
        }
        fn resolve_download_filename(
            &self,
            _download_id: DownloadId,
        ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>> {
            let out = self.filename_override.lock().unwrap().clone();
            Box::pin(async move { out })
        }
        fn emit_event(&self, target: EventTargetWindow, event: &DesktopTypedEvent) {
            if self.has_window(target) {
                self.emitted.lock().unwrap().push((
                    target,
                    event.channel_name().to_owned(),
                    event.legacy_json_payload(),
                ));
            }
        }
        fn trigger_graceful_exit(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn w4_t01_event_forwarder_recovers_from_lag_and_continues_delivering_events() {
        let bus = DualPlaneEventBus::with_lifecycle_capacity(16);
        let sub = bus.subscribe_dual_plane();

        for i in 0..58_usize {
            bus.publish(AppEvent::MeteredNetworkChanged {
                metered: i % 2 == 0,
            });
        }
        let dl_id = DownloadId::new();
        bus.publish(AppEvent::Domain(Box::new(DomainEventEnvelope::new(
            dl_id,
            TraceId::new(),
            10_000,
            DomainEvent::DownloadCompleted {
                final_size_bytes: 4096,
            },
        ))));
        bus.publish(AppEvent::BringToFront {
            open_url: Some("https://cdn.example/after-lag.iso".to_owned()),
        });

        let sink = Arc::new(MockSink::default());
        sink.main_open.store(true, Ordering::SeqCst);
        *sink.filename_override.lock().unwrap() = Some("ubuntu-26.04.iso".to_owned());
        let pending = PendingOpenUrlBuffer::new();
        let _ = pending.take_pending_urls_and_mark_ready();
        let cancel = CancellationToken::new();

        let loop_task = tokio::spawn(run_desktop_event_loop(
            sub,
            sink.clone(),
            pending,
            Arc::new(AppConfig::default()),
            cancel,
        ));
        drop(bus);
        tokio::time::timeout(Duration::from_secs(2), loop_task)
            .await
            .unwrap()
            .unwrap();

        let emitted = sink.emitted.lock().unwrap();
        assert!(emitted.iter().any(|(tgt, name, val)| {
            *tgt == EventTargetWindow::Main
                && name == "vortex://state-resync-required"
                && val.as_u64().unwrap_or(0) >= 42
        }));
        assert!(emitted.iter().any(|(tgt, name, val)| {
            *tgt == EventTargetWindow::Main
                && name == "vortex://open-url"
                && val.as_str() == Some("https://cdn.example/after-lag.iso")
        }));
        let toasts = sink.toasts.lock().unwrap();
        assert_eq!(toasts.len(), 1);
        assert!(toasts[0].1.contains("ubuntu-26.04.iso"));
        assert!(!toasts[0].1.contains(&dl_id.to_string()));
    }

    #[tokio::test]
    async fn connectivity_reaper_hot_reload_and_localized_chrome_work_live() {
        let bus = DualPlaneEventBus::default();
        let sub = bus.subscribe_dual_plane();
        let sink = Arc::new(MockSink::default());
        sink.main_open.store(true, Ordering::SeqCst);
        sink.confirm_open.store(true, Ordering::SeqCst);
        *sink.filename_override.lock().unwrap() = Some("archive.tar.zst".to_owned());
        let pending = PendingOpenUrlBuffer::new();
        let cancel = CancellationToken::new();

        let loop_task = tokio::spawn(run_desktop_event_loop(
            sub,
            sink.clone(),
            pending,
            Arc::new(AppConfig::default()),
            cancel,
        ));

        bus.publish(AppEvent::ConnectivityChanged { online: false });
        let ar_cfg = AppConfig {
            language: "ar".to_owned(),
            ..AppConfig::default()
        };
        bus.publish(AppEvent::ConfigChanged(Arc::new(ar_cfg)));
        bus.publish(AppEvent::ProgressBatch(vec![ProgressSnapshotDto {
            download_id: DownloadId::new().to_string(),
            state_slug: "downloading".to_owned(),
            downloaded_bytes: SafeJsUint::saturating_new(1024),
            total_size: Some(SafeJsUint::saturating_new(4096)),
            speed_fast_bps: 10.0 * 1024.0 * 1024.0,
            speed_slow_bps: 10.0 * 1024.0 * 1024.0,
            eta_secs: Some(SafeJsUint::saturating_new(1)),
            active_workers: 2,
            protocol: None,
            concurrency_mode: None,
            bins: Vec::new(),
        }]));
        let dl_id = DownloadId::new();
        bus.publish(AppEvent::Domain(Box::new(DomainEventEnvelope::new(
            dl_id,
            TraceId::new(),
            20_000,
            DomainEvent::DownloadCompleted {
                final_size_bytes: 4096,
            },
        ))));
        bus.publish(AppEvent::MediaDetected(Box::new(MediaDetectedNoticeDto {
            page_url: "https://watch.example/v?token=SECRET_PAGE".to_owned(),
            media_url: "https://cdn.example/m.m3u8?X-Amz-Signature=SECRET_SIG".to_owned(),
            title: "Clip".to_owned(),
            mime_type: "application/vnd.apple.mpegurl".to_owned(),
            media_kind: None,
            size_bytes: None,
            tab_id: Some(7),
        })));

        drop(bus);
        tokio::time::timeout(Duration::from_secs(2), loop_task)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(sink.tray_langs.lock().unwrap().as_slice(), &["ar"]);
        let tooltips = sink.tooltips.lock().unwrap();
        assert!(
            tooltips
                .iter()
                .any(|t| t.contains("10.00 MiB/s") && t.contains("نشط"))
        );
        let toasts = sink.toasts.lock().unwrap();
        assert_eq!(toasts.len(), 1);
        assert!(toasts[0].0.contains("اكتمل"));
        assert!(toasts[0].1.contains("archive.tar.zst"));
        assert!(!toasts[0].1.contains(&dl_id.to_string()));

        let emitted = sink.emitted.lock().unwrap();
        assert!(emitted.iter().any(|(t, n, v)| {
            *t == EventTargetWindow::Main
                && n == "vortex://connectivity-changed"
                && v == &serde_json::json!(false)
        }));
        assert!(
            emitted
                .iter()
                .filter(|(_, n, _)| n != "vortex://staged-changed")
                .all(|(t, _, _)| *t == EventTargetWindow::Main)
        );
        let media_ev = emitted
            .iter()
            .find(|(_, n, _)| n == "vortex://media-detected")
            .unwrap();
        let media_str = media_ev.2.to_string();
        assert!(!media_str.contains("SECRET_PAGE"));
        assert!(!media_str.contains("SECRET_SIG"));
    }
}

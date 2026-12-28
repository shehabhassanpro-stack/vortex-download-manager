//! Integration tests for `ClipboardMonitor`: baseline seeding, random-keyed BLAKE3 LRU + Clock TTL,
//! active/queued/staged duplicate skipping, `false -> true` hot-reload, and Zero-Leakage tracing (`P2-T15`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppConfig, AppEvent, AppResult, BrowserIntegrationStatusDto, CLIPBOARD_DEDUPE_CAPACITY,
    CLIPBOARD_DEDUPE_TTL_MS, ClipboardDetectedKind, ClipboardDuplicateChecker, ClipboardMonitor,
    ConfigPort, EventBus, PlatformIntegration, SleepInhibitorGuard,
    spawn_clipboard_monitor_with_interval,
};
use vortex_domain::{ClipboardMediaKind, FakeClock};
use vortex_error::TraceId;
use vortex_observability::SecretString;

struct DummySleepGuard;
impl SleepInhibitorGuard for DummySleepGuard {}

struct MockPlatform {
    seq: AtomicU32,
    text: Mutex<Option<String>>,
}

impl MockPlatform {
    fn new(initial_seq: u32, initial_text: Option<&str>) -> Self {
        Self {
            seq: AtomicU32::new(initial_seq),
            text: Mutex::new(initial_text.map(str::to_owned)),
        }
    }

    fn set_clipboard(&self, text: Option<&str>) {
        *self.text.lock().unwrap() = text.map(str::to_owned);
        self.seq.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl PlatformIntegration for MockPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }

    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummySleepGuard))
    }

    async fn apply_motw_and_av_scan(
        &self,
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    fn register_native_hosts(
        &self,
        _bridge_exe: &Path,
        _allowed_extension_ids: &[String],
        _trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(Vec::new())
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }

    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }

    fn request_system_sleep(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn request_system_shutdown(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn request_app_exit(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        None
    }

    fn pick_folder(
        &self,
        _initial_dir: Option<&Path>,
        _trace_id: TraceId,
    ) -> AppResult<Option<std::path::PathBuf>> {
        Ok(None)
    }

    fn reveal_in_file_manager(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn open_file_safely(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn open_url_in_browser(&self, _url: &str, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn enforce_owner_only_dir_acl(&self, _dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn verify_open_file_handle(
        &self,
        _file: &std::fs::File,
        anchor_dir: &Path,
        _trace_id: TraceId,
    ) -> AppResult<std::path::PathBuf> {
        Ok(anchor_dir.to_path_buf())
    }

    fn bind_pid_to_kill_on_close_job(
        &self,
        _pid: u32,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
        struct NoopJob;
        impl vortex_application::ChildJobGuard for NoopJob {}
        Ok(Box::new(NoopJob))
    }

    fn clipboard_sequence_number(&self) -> u32 {
        self.seq.load(Ordering::SeqCst)
    }

    fn read_clipboard_unprotected_text(&self, max_utf16_units: usize) -> Option<SecretString> {
        let guard = self.text.lock().unwrap();
        let raw = guard.as_deref()?;
        let truncated: String = raw.chars().take(max_utf16_units).collect();
        Some(SecretString::from(truncated))
    }
}

struct MockConfigPort {
    tx: watch::Sender<Arc<AppConfig>>,
}

impl MockConfigPort {
    fn new(cfg: AppConfig) -> Self {
        let (tx, _rx) = watch::channel(Arc::new(cfg));
        Self { tx }
    }

    fn push(&self, cfg: AppConfig) {
        let _ = self.tx.send(Arc::new(cfg));
    }
}

#[async_trait]
impl ConfigPort for MockConfigPort {
    fn current(&self) -> Arc<AppConfig> {
        self.tx.borrow().clone()
    }

    fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
        self.tx.subscribe()
    }

    async fn update(&self, new_config: AppConfig, _trace_id: TraceId) -> AppResult<Arc<AppConfig>> {
        let arc = Arc::new(new_config);
        let _ = self.tx.send(Arc::clone(&arc));
        Ok(arc)
    }
}

struct MockEventBus {
    tx: broadcast::Sender<AppEvent>,
}

impl MockEventBus {
    fn new() -> Self {
        let (tx, _rx) = broadcast::channel(64);
        Self { tx }
    }
}

impl EventBus for MockEventBus {
    fn publish(&self, event: AppEvent) {
        let _ = self.tx.send(event);
    }

    fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.tx.subscribe()
    }
}

struct MockDupChecker {
    blocked: Mutex<Vec<String>>,
}

impl MockDupChecker {
    fn new(urls: &[&str]) -> Self {
        Self {
            blocked: Mutex::new(urls.iter().map(|s| (*s).to_owned()).collect()),
        }
    }
}

#[async_trait]
impl ClipboardDuplicateChecker for MockDupChecker {
    async fn is_active_queued_or_staged(&self, url: &str, _trace_id: TraceId) -> bool {
        self.blocked
            .lock()
            .unwrap()
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(url))
    }
}

#[derive(Clone, Default)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

#[tokio::test]
async fn seeds_baseline_dedupes_with_clock_ttl_lru_and_skips_active_duplicates() {
    let platform = Arc::new(MockPlatform::new(
        10,
        Some("https://cdn.example.com/preexisting.iso"),
    ));
    let bus = Arc::new(MockEventBus::new());
    let mut rx = bus.subscribe();
    let clock = Arc::new(FakeClock::new(1_000_000));
    let dup = Arc::new(MockDupChecker::new(&[
        "https://cdn.example.com/already-active.zip",
    ]));

    let mut monitor = ClipboardMonitor::new(
        platform.clone(),
        Arc::new(AppConfig::default()),
        bus.clone(),
        clock.clone(),
        dup,
    );

    // 1. Pre-existing baseline URL emits 0 stale popups (even if seq bumps with same URL).
    assert!(monitor.poll_once().await.is_none());
    platform.set_clipboard(Some("https://cdn.example.com/preexisting.iso"));
    assert!(monitor.poll_once().await.is_none());

    // 2. Active/queued/staged duplicate is silently skipped.
    platform.set_clipboard(Some("https://cdn.example.com/already-active.zip"));
    assert!(monitor.poll_once().await.is_none());

    // 3. Fresh YouTube URL emits `ClipboardUrlDetected` with `auto_start == false`.
    platform.set_clipboard(Some("https://www.youtube.com/watch?v=dQw4w9WgXcQ"));
    let detected = monitor.poll_once().await.unwrap();
    assert!(!detected.auto_start());
    assert_eq!(detected.kind(), ClipboardDetectedKind::MediaUrl);
    assert_eq!(
        detected.media_kind(),
        Some(ClipboardMediaKind::YoutubeVideo)
    );
    assert!(matches!(
        rx.try_recv(),
        Ok(AppEvent::ClipboardUrlDetected(ev)) if !ev.auto_start()
    ));

    // 4. Re-copying same URL within 120s TTL is suppressed; after 120s TTL via Clock it fires again!
    platform.set_clipboard(Some("https://www.youtube.com/watch?v=dQw4w9WgXcQ"));
    assert!(monitor.poll_once().await.is_none());

    clock.advance_ms(u64::try_from(CLIPBOARD_DEDUPE_TTL_MS).unwrap());
    platform.set_clipboard(Some("https://www.youtube.com/watch?v=dQw4w9WgXcQ"));
    assert!(monitor.poll_once().await.is_some());

    // 5. Eviction beyond 64-entry LRU allows earlier entry to re-trigger before 120s.
    platform.set_clipboard(Some("https://cdn.example.com/evict-me.zip"));
    assert!(monitor.poll_once().await.is_some());
    for i in 0..CLIPBOARD_DEDUPE_CAPACITY {
        platform.set_clipboard(Some(&format!("https://cdn.example.com/fill-{i}.zip")));
        let _ = monitor.poll_once().await;
    }
    platform.set_clipboard(Some("https://cdn.example.com/evict-me.zip"));
    assert!(monitor.poll_once().await.is_some());
}

#[tokio::test]
async fn hot_reload_false_to_true_seeds_baseline_without_stale_popup() {
    let platform = Arc::new(MockPlatform::new(1, None));
    let disabled_cfg = AppConfig {
        clipboard_monitor_enabled: false,
        ..AppConfig::default()
    };
    let cfg_port = Arc::new(MockConfigPort::new(disabled_cfg));
    let bus = Arc::new(MockEventBus::new());
    let mut rx = bus.subscribe();
    let clock = Arc::new(FakeClock::new(2_000_000));
    let dup = Arc::new(MockDupChecker::new(&[]));
    let cancel = CancellationToken::new();

    let join = spawn_clipboard_monitor_with_interval(
        platform.clone(),
        cfg_port.clone(),
        bus,
        clock,
        dup,
        Duration::from_millis(15),
        cancel.clone(),
    );

    // Copy a URL while disabled -> must NOT emit anything.
    platform.set_clipboard(Some("https://cdn.example.com/copied-while-off.zip"));
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(rx.try_recv().is_err());

    // Hot-reload `false -> true`: baseline seeds silently -> still 0 stale popups!
    let enabled_cfg = AppConfig {
        clipboard_monitor_enabled: true,
        ..AppConfig::default()
    };
    cfg_port.push(enabled_cfg);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(rx.try_recv().is_err());

    // Newly copied URL AFTER re-enable DOES trigger cleanly!
    platform.set_clipboard(Some("https://cdn.example.com/fresh-after-enable.iso"));
    let ev = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        AppEvent::ClipboardUrlDetected(dto)
            if dto.display_url() == "https://cdn.example.com/fresh-after-enable.iso"
                && !dto.auto_start()
    ));

    cancel.cancel();
    join.await.unwrap();
}

#[tokio::test]
async fn zero_leakage_tracing_assertion_never_logs_clipboard_secrets_or_urls() {
    let log_buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(log_buf.clone())
        .finish();

    let secret_password = "MyUltraSecretVaultPassword_998877!";
    let signed_url =
        "https://downloads.secret-host.example/private-archive.zip?token=TOP_SECRET_TOKEN_42";

    let platform = Arc::new(MockPlatform::new(1, None));
    let bus = Arc::new(MockEventBus::new());
    let clock = Arc::new(FakeClock::new(3_000_000));
    let dup = Arc::new(MockDupChecker::new(&[]));
    let mut monitor = ClipboardMonitor::new(
        platform.clone(),
        Arc::new(AppConfig::default()),
        bus,
        clock,
        dup,
    );

    let guard = tracing::subscriber::set_default(subscriber);
    platform.set_clipboard(Some(secret_password));
    assert!(monitor.poll_once().await.is_none());

    platform.set_clipboard(Some(signed_url));
    let dto = monitor.poll_once().await.unwrap();
    assert!(!dto.display_url().contains("TOP_SECRET_TOKEN_42"));
    drop(guard);

    let captured = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
    assert!(
        captured.contains("Clipboard monitor emitted eligible URL candidate"),
        "tracing subscriber must actively capture clipboard monitor diagnostic events"
    );
    assert!(!captured.contains(secret_password));
    assert!(!captured.contains("TOP_SECRET_TOKEN_42"));
    assert!(!captured.contains("secret-host.example"));
    assert!(!captured.contains("private-archive.zip"));
}

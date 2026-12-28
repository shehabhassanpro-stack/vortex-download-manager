//! Secure background Clipboard Monitor service (`P2-T15`, `ADR-019`, `C1-091`, `C1-092`).
//!
//! Enforces:
//! - Offloaded OS clipboard reads via `tokio::task::spawn_blocking` (zero Tokio worker blocking)
//! - Post-read `last_seq` commit: transient Win32 `OpenClipboard` lock contention retries up to
//!   [`MAX_CLIPBOARD_LOCK_RETRIES`] times without dropping freshly copied URLs
//! - RFC 3986 §6.2.2.1 case-preserving URL normalization (`dedupe.rs`)
//! - Zero raw clipboard retention: ephemeral random-keyed `BLAKE3` (`Zeroize`-on-drop key) LRU
//!   (`64` entries, monotonic `120s` TTL immune to NTP wall-clock jumps) populated strictly AFTER
//!   duplicate checks so cancelled staged downloads re-trigger cleanly
//! - Indexed `DownloadRepository::exists_non_terminal_with_url` (zero full-table `list_all()` scans)
//! - Emits [`AppEvent::ClipboardUrlDetected`] with `auto_start: false` invariant and ZERO raw logs.

mod dedupe;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vortex_domain::{
    ClipboardClassifierPolicy, ClipboardUrlClassifier, ClipboardUrlMatch, Clock,
    MAX_CLIPBOARD_INPUT_BYTES,
};
use vortex_error::{SafeJsInt, TraceId};
use vortex_observability::{ExposeSecret, SecretString};

use crate::config::AppConfig;
use crate::dto::{ClipboardDetectedKind, ClipboardUrlDetectedDto};
use crate::ports::{AppEvent, ClipboardPollOutcome, ConfigPort, EventBus, PlatformIntegration};
use crate::use_cases::ApplicationService;

use self::dedupe::ClipboardDigestLru;
pub use self::dedupe::normalize_url_for_dedupe;

/// Default clipboard polling cadence (`750ms` — fast-path `GetClipboardSequenceNumber()` only).
pub const CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(750);

/// Maximum keyed-hash dedupe entries retained in RAM (`64` entries — zero raw strings stored).
pub const CLIPBOARD_DEDUPE_CAPACITY: usize = 64;

/// Deduplication TTL in milliseconds (`120s`).
pub const CLIPBOARD_DEDUPE_TTL_MS: i64 = 120_000;

/// Monotonic deduplication TTL in nanoseconds (`120s`, immune to backward wall-clock jumps — `C1-091`).
pub const CLIPBOARD_DEDUPE_TTL_NS: u64 = 120_000_000_000;

/// Maximum consecutive transient `OpenClipboard` lock retries before skipping a stuck sequence (`C1-091`).
pub const MAX_CLIPBOARD_LOCK_RETRIES: u8 = 3;

/// Bounded UTF-16 code unit read limit (`8 KiB + 1` so `> 8 KiB` inputs reject cleanly without huge copies).
pub const MAX_CLIPBOARD_UTF16_UNITS: usize = MAX_CLIPBOARD_INPUT_BYTES + 1;

/// Abstraction allowing the clipboard monitor to skip URLs already active, queued, or staged.
#[async_trait]
pub trait ClipboardDuplicateChecker: Send + Sync {
    /// Returns `true` if `url` already corresponds to an active, queued, pending, or staged download.
    async fn is_active_queued_or_staged(&self, url: &str, trace_id: TraceId) -> bool;
}

#[async_trait]
impl ClipboardDuplicateChecker for ApplicationService {
    async fn is_active_queued_or_staged(&self, url: &str, trace_id: TraceId) -> bool {
        let target_key = normalize_url_for_dedupe(url);
        if self.contains_staged_url(&target_key).await {
            return true;
        }
        // C1-091 / C1-092: Indexed repository query (zero full-table `list_all()` scan!).
        self.download_repo
            .exists_non_terminal_with_url(&target_key, trace_id)
            .await
            .unwrap_or(false)
    }
}

struct ClassifiedCandidate {
    matched: ClipboardUrlMatch,
    normalized_url: String,
    raw_digest: [u8; 32],
    url_digest: [u8; 32],
}

/// Stateful privacy-first clipboard URL monitor engine (`P2-T15`, `C1-091`).
pub struct ClipboardMonitor {
    platform: Arc<dyn PlatformIntegration>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<dyn Clock>,
    duplicate_checker: Arc<dyn ClipboardDuplicateChecker>,
    config: Arc<AppConfig>,
    enabled: bool,
    last_seq: Option<u32>,
    transient_busy: Option<(u32, u8)>,
    dedupe: ClipboardDigestLru,
}

impl std::fmt::Debug for ClipboardMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardMonitor")
            .field("enabled", &self.enabled)
            .field("dedupe_entries", &self.dedupe.len())
            .finish_non_exhaustive()
    }
}

impl ClipboardMonitor {
    /// Creates a new [`ClipboardMonitor`], seeding baseline sequence & digest if initially enabled.
    #[must_use]
    pub fn new(
        platform: Arc<dyn PlatformIntegration>,
        initial_config: Arc<AppConfig>,
        event_bus: Arc<dyn EventBus>,
        clock: Arc<dyn Clock>,
        duplicate_checker: Arc<dyn ClipboardDuplicateChecker>,
    ) -> Self {
        let mut monitor = Self::new_unseeded(
            platform,
            initial_config,
            event_bus,
            clock,
            duplicate_checker,
        );
        if monitor.enabled {
            monitor.seed_baseline();
        }
        monitor
    }

    fn new_unseeded(
        platform: Arc<dyn PlatformIntegration>,
        initial_config: Arc<AppConfig>,
        event_bus: Arc<dyn EventBus>,
        clock: Arc<dyn Clock>,
        duplicate_checker: Arc<dyn ClipboardDuplicateChecker>,
    ) -> Self {
        let enabled = initial_config.clipboard_monitor_enabled;
        Self {
            platform,
            event_bus,
            clock,
            duplicate_checker,
            config: initial_config,
            enabled,
            last_seq: None,
            transient_busy: None,
            dedupe: ClipboardDigestLru::new(CLIPBOARD_DEDUPE_CAPACITY, CLIPBOARD_DEDUPE_TTL_NS),
        }
    }

    /// Returns `true` when clipboard monitoring is currently active.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Synchronously captures the current clipboard sequence number and keyed digest without
    /// emitting any event so pre-existing contents never cause stale popups.
    pub fn seed_baseline(&mut self) {
        let outcome = self
            .platform
            .poll_clipboard_if_changed(None, MAX_CLIPBOARD_UTF16_UNITS);
        self.apply_baseline_outcome(outcome);
    }

    async fn seed_baseline_async(&mut self) {
        let outcome = poll_platform_blocking(Arc::clone(&self.platform), None).await;
        self.apply_baseline_outcome(outcome);
    }

    fn apply_baseline_outcome(&mut self, outcome: ClipboardPollOutcome) {
        match outcome {
            ClipboardPollOutcome::Unchanged => {}
            ClipboardPollOutcome::TransientLockBusy { current_seq } => {
                self.last_seq = Some(current_seq);
            }
            ClipboardPollOutcome::Read { seq, text } => {
                self.last_seq = Some(seq);
                self.transient_busy = None;
                if let Some(secret) = text {
                    self.record_baseline_digests(&secret);
                }
            }
        }
    }

    fn record_baseline_digests(&mut self, secret: &SecretString) {
        let now_mono_ns = self.clock.monotonic_ns();
        let raw = secret.expose_secret();
        let raw_digest = self.dedupe.digest(raw);
        self.dedupe.insert(raw_digest, now_mono_ns);

        let policy = ClipboardClassifierPolicy {
            capture_extensions: &self.config.capture_rules.extensions,
            excluded_hosts: &self.config.capture_rules.excluded_hosts,
        };
        match ClipboardUrlClassifier::classify(raw, policy) {
            ClipboardUrlMatch::DirectFile { url, .. } | ClipboardUrlMatch::MediaUrl { url, .. } => {
                let normalized = normalize_url_for_dedupe(&url);
                let url_digest = self.dedupe.digest(&normalized);
                if url_digest != raw_digest {
                    self.dedupe.insert(url_digest, now_mono_ns);
                }
            }
            ClipboardUrlMatch::Ignore => {}
        }
    }

    /// Applies a live [`AppConfig`] update from [`ConfigPort::subscribe`], re-seeding baseline on
    /// `false -> true` transitions.
    pub fn handle_config_update(&mut self, next: Arc<AppConfig>) {
        let was_enabled = self.enabled;
        let now_enabled = next.clipboard_monitor_enabled;
        self.config = next;
        self.enabled = now_enabled;

        if !was_enabled && now_enabled {
            self.seed_baseline();
        } else if !now_enabled {
            self.last_seq = None;
            self.transient_busy = None;
        }
    }

    async fn handle_config_update_async(&mut self, next: Arc<AppConfig>) {
        let was_enabled = self.enabled;
        let now_enabled = next.clipboard_monitor_enabled;
        self.config = next;
        self.enabled = now_enabled;

        if !was_enabled && now_enabled {
            self.seed_baseline_async().await;
        } else if !now_enabled {
            self.last_seq = None;
            self.transient_busy = None;
        }
    }

    /// Executes a single fast-path offloaded poll cycle (`C1-091`).
    ///
    /// Never blocks Tokio async workers and never logs raw clipboard contents, URLs, or filenames.
    pub async fn poll_once(&mut self) -> Option<ClipboardUrlDetectedDto> {
        if !self.enabled {
            return None;
        }

        let outcome = poll_platform_blocking(Arc::clone(&self.platform), self.last_seq).await;
        let secret = self.commit_poll_outcome(outcome)?;

        let now_unix_ms = self.clock.now_unix_ms();
        let now_mono_ns = self.clock.monotonic_ns();

        // Classify and check LRU synchronously so `SecretString` drops & zeroizes strictly BEFORE `.await`!
        let candidate = self.classify_without_lru_insert(&secret, now_mono_ns);
        drop(secret);
        let candidate = candidate?;

        let trace_id = self.clock.next_trace_id();
        let dto = build_detected_dto(candidate.matched, now_unix_ms, trace_id)?;

        // C1-091: Check active/queued/staged duplicates BEFORE inserting into LRU so cancelling
        // a staged download and re-copying the URL cleanly re-triggers detection!
        if self
            .duplicate_checker
            .is_active_queued_or_staged(&candidate.normalized_url, trace_id)
            .await
        {
            return None;
        }

        self.dedupe.insert(candidate.raw_digest, now_mono_ns);
        if candidate.url_digest != candidate.raw_digest {
            self.dedupe.insert(candidate.url_digest, now_mono_ns);
        }

        // ZERO raw clipboard/URL/filename logging — structural enum metadata only (`ADR-019`).
        tracing::debug!(
            kind = ?dto.kind(),
            auto_start = dto.auto_start(),
            "Clipboard monitor emitted eligible URL candidate"
        );
        self.event_bus
            .publish(AppEvent::ClipboardUrlDetected(dto.clone()));
        Some(dto)
    }

    fn commit_poll_outcome(&mut self, outcome: ClipboardPollOutcome) -> Option<SecretString> {
        match outcome {
            ClipboardPollOutcome::Unchanged => {
                self.transient_busy = None;
                None
            }
            ClipboardPollOutcome::TransientLockBusy { current_seq } => {
                let retries = match self.transient_busy {
                    Some((seq, count)) if seq == current_seq => count.saturating_add(1),
                    _ => 1,
                };
                if retries > MAX_CLIPBOARD_LOCK_RETRIES {
                    self.last_seq = Some(current_seq);
                    self.transient_busy = None;
                } else {
                    self.transient_busy = Some((current_seq, retries));
                }
                None
            }
            ClipboardPollOutcome::Read { seq, text } => {
                self.last_seq = Some(seq);
                self.transient_busy = None;
                text
            }
        }
    }

    fn classify_without_lru_insert(
        &mut self,
        secret: &SecretString,
        now_mono_ns: u64,
    ) -> Option<ClassifiedCandidate> {
        let raw = secret.expose_secret();
        let raw_digest = self.dedupe.digest(raw);
        if self.dedupe.contains_fresh(raw_digest, now_mono_ns) {
            return None;
        }
        let policy = ClipboardClassifierPolicy {
            capture_extensions: &self.config.capture_rules.extensions,
            excluded_hosts: &self.config.capture_rules.excluded_hosts,
        };
        let matched = ClipboardUrlClassifier::classify(raw, policy);
        let raw_url = match &matched {
            ClipboardUrlMatch::DirectFile { url, .. } | ClipboardUrlMatch::MediaUrl { url, .. } => {
                url.as_str()
            }
            ClipboardUrlMatch::Ignore => {
                self.dedupe.insert(raw_digest, now_mono_ns);
                return None;
            }
        };
        let normalized_url = normalize_url_for_dedupe(raw_url);
        let url_digest = self.dedupe.digest(&normalized_url);
        if url_digest != raw_digest && self.dedupe.contains_fresh(url_digest, now_mono_ns) {
            return None;
        }
        Some(ClassifiedCandidate {
            matched,
            normalized_url,
            raw_digest,
            url_digest,
        })
    }
}

async fn poll_platform_blocking(
    platform: Arc<dyn PlatformIntegration>,
    last_seq: Option<u32>,
) -> ClipboardPollOutcome {
    tokio::task::spawn_blocking(move || {
        platform.poll_clipboard_if_changed(last_seq, MAX_CLIPBOARD_UTF16_UNITS)
    })
    .await
    .unwrap_or(ClipboardPollOutcome::Unchanged)
}

fn build_detected_dto(
    matched: ClipboardUrlMatch,
    now_unix_ms: i64,
    trace_id: TraceId,
) -> Option<ClipboardUrlDetectedDto> {
    let detected_at_ms = SafeJsInt::saturating_new(now_unix_ms);
    match matched {
        ClipboardUrlMatch::DirectFile {
            url,
            suggested_filename,
            extension,
        } => ClipboardUrlDetectedDto::try_new(
            &url,
            ClipboardDetectedKind::DirectFile,
            Some(suggested_filename),
            extension,
            None,
            detected_at_ms,
            trace_id,
        )
        .ok(),
        ClipboardUrlMatch::MediaUrl { url, media_kind } => ClipboardUrlDetectedDto::try_new(
            &url,
            ClipboardDetectedKind::MediaUrl,
            None,
            None,
            Some(media_kind),
            detected_at_ms,
            trace_id,
        )
        .ok(),
        ClipboardUrlMatch::Ignore => None,
    }
}

/// Spawns the `750ms` background clipboard monitor task wired to `CancellationToken` & `ConfigPort`.
#[must_use]
pub fn spawn_clipboard_monitor(
    platform: Arc<dyn PlatformIntegration>,
    config_port: Arc<dyn ConfigPort>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<dyn Clock>,
    duplicate_checker: Arc<dyn ClipboardDuplicateChecker>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    spawn_clipboard_monitor_with_interval(
        platform,
        config_port,
        event_bus,
        clock,
        duplicate_checker,
        CLIPBOARD_POLL_INTERVAL,
        cancel,
    )
}

/// Spawns the background clipboard monitor task with a custom polling interval (used in tests).
#[must_use]
pub fn spawn_clipboard_monitor_with_interval(
    platform: Arc<dyn PlatformIntegration>,
    config_port: Arc<dyn ConfigPort>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<dyn Clock>,
    duplicate_checker: Arc<dyn ClipboardDuplicateChecker>,
    poll_interval: Duration,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut config_rx = config_port.subscribe();
        let mut monitor = ClipboardMonitor::new_unseeded(
            platform,
            config_port.current(),
            event_bus,
            clock,
            duplicate_checker,
        );
        if monitor.is_enabled() {
            monitor.seed_baseline_async().await;
        }
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let _ = ticker.tick().await;

        loop {
            if !monitor.is_enabled() {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    changed = config_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let next_cfg = config_rx.borrow_and_update().clone();
                        monitor.handle_config_update_async(next_cfg).await;
                        ticker.reset();
                    }
                }
                continue;
            }

            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                changed = config_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let next_cfg = config_rx.borrow_and_update().clone();
                    monitor.handle_config_update_async(next_cfg).await;
                    ticker.reset();
                }
                _ = ticker.tick() => {
                    let _ = monitor.poll_once().await;
                }
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use tokio::sync::broadcast;
    use vortex_domain::FakeClock;

    use super::*;
    use crate::AppResult;
    use crate::dto::BrowserIntegrationStatusDto;
    use crate::ports::SleepInhibitorGuard;

    struct DummyGuard;
    impl SleepInhibitorGuard for DummyGuard {}

    struct ScriptedClipboardPlatform {
        outcomes: Mutex<VecDeque<ClipboardPollOutcome>>,
        seen_last_seqs: Mutex<Vec<Option<u32>>>,
    }

    impl ScriptedClipboardPlatform {
        fn new(outcomes: Vec<ClipboardPollOutcome>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                seen_last_seqs: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl PlatformIntegration for ScriptedClipboardPlatform {
        fn current_user_sid(&self, _t: TraceId) -> AppResult<String> {
            Ok("S-1-5-21-UNIT".to_owned())
        }
        fn acquire_sleep_inhibitor(&self, _t: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
            Ok(Box::new(DummyGuard))
        }
        async fn apply_motw_and_av_scan(
            &self,
            _f: &Path,
            _u: &str,
            _r: Option<&str>,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        fn register_native_hosts(
            &self,
            _b: &Path,
            _e: &[String],
            _t: TraceId,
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
        fn request_system_sleep(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_system_shutdown(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn request_app_exit(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn free_disk_bytes(&self, _d: &Path, _t: TraceId) -> Option<u64> {
            None
        }
        fn pick_folder(&self, _d: Option<&Path>, _t: TraceId) -> AppResult<Option<PathBuf>> {
            Ok(None)
        }
        fn reveal_in_file_manager(&self, _p: &Path, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_file_safely(&self, _p: &Path, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn open_url_in_browser(&self, _u: &str, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn enforce_owner_only_dir_acl(&self, _d: &Path, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        fn verify_open_file_handle(
            &self,
            _f: &std::fs::File,
            anchor: &Path,
            _t: TraceId,
        ) -> AppResult<PathBuf> {
            Ok(anchor.to_path_buf())
        }
        fn bind_pid_to_kill_on_close_job(
            &self,
            _pid: u32,
            _t: TraceId,
        ) -> AppResult<Box<dyn crate::ChildJobGuard>> {
            struct NoopJob;
            impl crate::ChildJobGuard for NoopJob {}
            Ok(Box::new(NoopJob))
        }
        fn clipboard_sequence_number(&self) -> u32 {
            0
        }
        fn read_clipboard_unprotected_text(&self, _m: usize) -> Option<SecretString> {
            None
        }
        fn poll_clipboard_if_changed(
            &self,
            last_seq: Option<u32>,
            _max_utf16_units: usize,
        ) -> ClipboardPollOutcome {
            self.seen_last_seqs.lock().unwrap().push(last_seq);
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(ClipboardPollOutcome::Unchanged)
        }
    }

    struct NoopBus(broadcast::Sender<AppEvent>);
    impl EventBus for NoopBus {
        fn publish(&self, e: AppEvent) {
            let _ = self.0.send(e);
        }
        fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
            self.0.subscribe()
        }
    }

    struct ToggleDup(Mutex<bool>);
    #[async_trait]
    impl ClipboardDuplicateChecker for ToggleDup {
        async fn is_active_queued_or_staged(&self, _url: &str, _trace_id: TraceId) -> bool {
            *self.0.lock().unwrap()
        }
    }

    #[tokio::test]
    async fn w1_t16_transient_lock_busy_retries_without_committing_seq_and_caps_at_3() {
        let platform = Arc::new(ScriptedClipboardPlatform::new(vec![
            ClipboardPollOutcome::Read { seq: 1, text: None },
            ClipboardPollOutcome::TransientLockBusy { current_seq: 42 },
            ClipboardPollOutcome::Read {
                seq: 42,
                text: Some(SecretString::from("https://cdn.example.com/FileA.zip")),
            },
            ClipboardPollOutcome::Read {
                seq: 43,
                text: Some(SecretString::from("https://cdn.example.com/filea.zip")),
            },
            ClipboardPollOutcome::TransientLockBusy { current_seq: 99 },
            ClipboardPollOutcome::TransientLockBusy { current_seq: 99 },
            ClipboardPollOutcome::TransientLockBusy { current_seq: 99 },
            ClipboardPollOutcome::TransientLockBusy { current_seq: 99 },
            ClipboardPollOutcome::Unchanged,
        ]));
        let (tx, _rx) = broadcast::channel(16);
        let clock = Arc::new(FakeClock::new(1_000_000));
        let dup = Arc::new(ToggleDup(Mutex::new(false)));

        let mut monitor = ClipboardMonitor::new(
            Arc::clone(&platform) as Arc<dyn PlatformIntegration>,
            Arc::new(AppConfig::default()),
            Arc::new(NoopBus(tx)),
            clock,
            dup,
        );

        assert!(monitor.poll_once().await.is_none());
        let first = monitor
            .poll_once()
            .await
            .expect("poll 2 after transient lock busy must emit FileA.zip");
        assert_eq!(first.display_url(), "https://cdn.example.com/FileA.zip");

        let second = monitor
            .poll_once()
            .await
            .expect("poll 3 case-distinct filea.zip must emit");
        assert_eq!(second.display_url(), "https://cdn.example.com/filea.zip");

        for _ in 0..4 {
            assert!(monitor.poll_once().await.is_none());
        }
        assert!(monitor.poll_once().await.is_none());
        let seen = platform.seen_last_seqs.lock().unwrap().clone();
        assert_eq!(seen.get(1).copied(), Some(Some(1)));
        assert_eq!(
            seen.get(2).copied(),
            Some(Some(1)),
            "TransientLockBusy must NOT commit seq 42"
        );
        assert_eq!(seen.get(3).copied(), Some(Some(42)));
        assert_eq!(
            seen.get(8).copied(),
            Some(Some(99)),
            "4th busy poll advances past stuck seq 99"
        );
    }
}

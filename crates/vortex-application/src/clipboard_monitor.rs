//! Secure background Clipboard Monitor service (`P2-T15`, `ADR-019`, `SADD §15.6 / §17.2 / §30.2`).
//!
//! Enforces:
//! - Baseline sequence + keyed digest seeding on startup and `false -> true` hot-reload (0 stale popups)
//! - `750ms` polling loop via `tokio::select!` driven by root [`CancellationToken`] & [`ConfigPort::subscribe`]
//! - Zero raw clipboard text retention: in-memory random-keyed `blake3::keyed_hash` LRU (`64` entries,
//!   `120s` TTL driven by [`Clock`]) and immediate `SecretString` drop before any `.await`
//! - Skips active, queued, and staged duplicates
//! - Emits [`AppEvent::ClipboardUrlDetected`] with `auto_start: false` invariant and ZERO raw clipboard logging.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vortex_domain::{
    ClipboardClassifierPolicy, ClipboardUrlClassifier, ClipboardUrlMatch, Clock, DownloadState,
    MAX_CLIPBOARD_INPUT_BYTES,
};
use vortex_error::TraceId;
use vortex_observability::{ExposeSecret, RedactedUrl};

use crate::config::AppConfig;
use crate::dto::{ClipboardDetectedKind, ClipboardUrlDetectedDto};
use crate::ports::{AppEvent, ConfigPort, EventBus, PlatformIntegration};
use crate::use_cases::ApplicationService;

/// Default clipboard polling cadence (`750ms` — fast-path `GetClipboardSequenceNumber()` only).
pub const CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(750);

/// Maximum keyed-hash dedupe entries retained in RAM (`64` entries — zero raw strings stored).
pub const CLIPBOARD_DEDUPE_CAPACITY: usize = 64;

/// Deduplication TTL in milliseconds (`120s` driven by [`Clock`]).
pub const CLIPBOARD_DEDUPE_TTL_MS: i64 = 120_000;

/// Bounded UTF-16 code unit read limit (`8 KiB + 1` so `> 8 KiB` inputs reject cleanly without huge copies).
pub const MAX_CLIPBOARD_UTF16_UNITS: usize = MAX_CLIPBOARD_INPUT_BYTES + 1;

/// Abstraction allowing the clipboard monitor to skip URLs already active, queued, or staged.
#[async_trait]
pub trait ClipboardDuplicateChecker: Send + Sync {
    /// Returns `true` if `url` already corresponds to an active, queued, pending, or staged download.
    async fn is_active_queued_or_staged(&self, url: &str, trace_id: TraceId) -> bool;
}

fn normalize_compare_key(raw: &str) -> String {
    raw.split('#').next().unwrap_or(raw).trim().to_owned()
}

#[async_trait]
impl ClipboardDuplicateChecker for ApplicationService {
    async fn is_active_queued_or_staged(&self, url: &str, trace_id: TraceId) -> bool {
        let target_key = normalize_compare_key(url);
        if self.contains_staged_url(&target_key).await {
            return true;
        }
        let Ok(downloads) = self.download_repo.list_all(trace_id).await else {
            return false;
        };
        downloads.iter().any(|dl| {
            let is_live_or_queued = dl.state().is_active()
                || matches!(
                    dl.state(),
                    DownloadState::Pending | DownloadState::Queued { .. }
                );
            if !is_live_or_queued {
                return false;
            }
            normalize_compare_key(&dl.resource().url).eq_ignore_ascii_case(&target_key)
                || dl
                    .resource()
                    .final_url
                    .as_deref()
                    .is_some_and(|f| normalize_compare_key(f).eq_ignore_ascii_case(&target_key))
        })
    }
}

fn generate_ephemeral_hash_key() -> [u8; 32] {
    let mut key = [0_u8; 32];
    let rng = SystemRandom::new();
    if rng.fill(&mut key).is_err() {
        let t1 = TraceId::new().to_string();
        let t2 = TraceId::new().to_string();
        let mut hasher = blake3::Hasher::new();
        hasher.update(t1.as_bytes());
        hasher.update(t2.as_bytes());
        key.copy_from_slice(hasher.finalize().as_bytes());
    }
    key
}

/// Bounded in-memory LRU storing ONLY ephemeral random-keyed `BLAKE3` digests + `Clock` timestamps.
struct ClipboardDigestLru {
    key: [u8; 32],
    capacity: usize,
    ttl_ms: i64,
    entries: VecDeque<([u8; 32], i64)>,
}

impl ClipboardDigestLru {
    fn new(capacity: usize, ttl_ms: i64) -> Self {
        Self {
            key: generate_ephemeral_hash_key(),
            capacity: capacity.max(1),
            ttl_ms: ttl_ms.max(1),
            entries: VecDeque::with_capacity(capacity.min(128)),
        }
    }

    fn digest(&self, text: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.key, text.as_bytes()).as_bytes()
    }

    fn evict_expired(&mut self, now_ms: i64) {
        self.entries
            .retain(|&(_, seen_at_ms)| now_ms.saturating_sub(seen_at_ms) < self.ttl_ms);
    }

    fn contains_fresh(&mut self, digest: [u8; 32], now_ms: i64) -> bool {
        self.evict_expired(now_ms);
        if let Some(pos) = self.entries.iter().position(|&(d, _)| d == digest) {
            if let Some(entry) = self.entries.remove(pos) {
                self.entries.push_back(entry);
            }
            return true;
        }
        false
    }

    fn insert(&mut self, digest: [u8; 32], now_ms: i64) {
        self.evict_expired(now_ms);
        if let Some(pos) = self.entries.iter().position(|&(d, _)| d == digest) {
            let _ = self.entries.remove(pos);
        }
        while self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back((digest, now_ms));
    }
}

/// Stateful privacy-first clipboard URL monitor engine (`P2-T15`).
pub struct ClipboardMonitor {
    platform: Arc<dyn PlatformIntegration>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<dyn Clock>,
    duplicate_checker: Arc<dyn ClipboardDuplicateChecker>,
    config: Arc<AppConfig>,
    enabled: bool,
    last_seq: Option<u32>,
    dedupe: ClipboardDigestLru,
}

impl std::fmt::Debug for ClipboardMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardMonitor")
            .field("enabled", &self.enabled)
            .field("dedupe_entries", &self.dedupe.entries.len())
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
        let enabled = initial_config.clipboard_monitor_enabled;
        let mut monitor = Self {
            platform,
            event_bus,
            clock,
            duplicate_checker,
            config: initial_config,
            enabled,
            last_seq: None,
            dedupe: ClipboardDigestLru::new(CLIPBOARD_DEDUPE_CAPACITY, CLIPBOARD_DEDUPE_TTL_MS),
        };
        if enabled {
            monitor.seed_baseline();
        }
        monitor
    }

    /// Returns `true` when clipboard monitoring is currently active.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Captures the current clipboard sequence number and keyed digest without emitting any event
    /// so pre-existing clipboard contents NEVER cause stale popups on startup or `false -> true` reload.
    pub fn seed_baseline(&mut self) {
        let seq = self.platform.clipboard_sequence_number();
        self.last_seq = Some(seq);
        if let Some(secret) = self
            .platform
            .read_clipboard_unprotected_text(MAX_CLIPBOARD_UTF16_UNITS)
        {
            let now_ms = self.clock.now_unix_ms();
            let raw = secret.expose_secret();
            let raw_digest = self.dedupe.digest(raw);
            self.dedupe.insert(raw_digest, now_ms);

            let policy = ClipboardClassifierPolicy {
                capture_extensions: &self.config.capture_rules.extensions,
                excluded_hosts: &self.config.capture_rules.excluded_hosts,
            };
            match ClipboardUrlClassifier::classify(raw, policy) {
                ClipboardUrlMatch::DirectFile { url, .. }
                | ClipboardUrlMatch::MediaUrl { url, .. } => {
                    let url_digest = self.dedupe.digest(&url);
                    if url_digest != raw_digest {
                        self.dedupe.insert(url_digest, now_ms);
                    }
                }
                ClipboardUrlMatch::Ignore => {}
            }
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
        }
    }

    /// Executes a single fast-path poll cycle.
    ///
    /// Never logs raw clipboard contents, URLs, hostnames, or filenames.
    pub async fn poll_once(&mut self) -> Option<ClipboardUrlDetectedDto> {
        if !self.enabled {
            return None;
        }

        let seq = self.platform.clipboard_sequence_number();
        if self.last_seq == Some(seq) {
            return None;
        }
        self.last_seq = Some(seq);

        let secret = self
            .platform
            .read_clipboard_unprotected_text(MAX_CLIPBOARD_UTF16_UNITS)?;
        let now_ms = self.clock.now_unix_ms();

        // Classify and dedupe in a tight synchronous block so `SecretString` drops & zeroizes
        // strictly BEFORE crossing any `.await` suspension point!
        let classified = {
            let raw = secret.expose_secret();
            let raw_digest = self.dedupe.digest(raw);
            if self.dedupe.contains_fresh(raw_digest, now_ms) {
                None
            } else {
                self.dedupe.insert(raw_digest, now_ms);
                let policy = ClipboardClassifierPolicy {
                    capture_extensions: &self.config.capture_rules.extensions,
                    excluded_hosts: &self.config.capture_rules.excluded_hosts,
                };
                match ClipboardUrlClassifier::classify(raw, policy) {
                    ClipboardUrlMatch::Ignore => None,
                    matched => {
                        let matched_url = match &matched {
                            ClipboardUrlMatch::DirectFile { url, .. }
                            | ClipboardUrlMatch::MediaUrl { url, .. } => url.as_str(),
                            ClipboardUrlMatch::Ignore => "",
                        };
                        let url_digest = self.dedupe.digest(matched_url);
                        if url_digest == raw_digest {
                            Some(matched)
                        } else if self.dedupe.contains_fresh(url_digest, now_ms) {
                            None
                        } else {
                            self.dedupe.insert(url_digest, now_ms);
                            Some(matched)
                        }
                    }
                }
            }
        };
        drop(secret);

        let matched = classified?;
        let dto = match matched {
            ClipboardUrlMatch::DirectFile {
                url,
                suggested_filename,
                extension,
            } => {
                let display_url = RedactedUrl::parse(&url).to_string();
                ClipboardUrlDetectedDto {
                    url,
                    display_url,
                    kind: ClipboardDetectedKind::DirectFile,
                    suggested_filename: Some(suggested_filename),
                    extension,
                    media_kind: None,
                    auto_start: false,
                    detected_at_ms: now_ms,
                }
            }
            ClipboardUrlMatch::MediaUrl { url, media_kind } => {
                let display_url = RedactedUrl::parse(&url).to_string();
                ClipboardUrlDetectedDto {
                    url,
                    display_url,
                    kind: ClipboardDetectedKind::MediaUrl,
                    suggested_filename: None,
                    extension: None,
                    media_kind: Some(media_kind),
                    auto_start: false,
                    detected_at_ms: now_ms,
                }
            }
            ClipboardUrlMatch::Ignore => return None,
        };

        if self
            .duplicate_checker
            .is_active_queued_or_staged(&dto.url, TraceId::new())
            .await
        {
            return None;
        }

        // ZERO raw clipboard/URL/filename logging — structural enum metadata only (`ADR-019`).
        tracing::debug!(
            kind = ?dto.kind,
            auto_start = dto.auto_start,
            "Clipboard monitor emitted eligible URL candidate"
        );
        self.event_bus
            .publish(AppEvent::ClipboardUrlDetected(dto.clone()));
        Some(dto)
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
        let mut monitor = ClipboardMonitor::new(
            platform,
            config_port.current(),
            event_bus,
            clock,
            duplicate_checker,
        );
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
                        monitor.handle_config_update(next_cfg);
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
                    monitor.handle_config_update(next_cfg);
                    ticker.reset();
                }
                _ = ticker.tick() => {
                    let _ = monitor.poll_once().await;
                }
            }
        }
    })
}

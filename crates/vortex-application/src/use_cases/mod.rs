//! CQRS-lite Commands & Queries (`ApplicationService` — `P1-T21` / `R1-T09`).
//!
//! Decomposed into cohesive bounded-context submodules (`<= 450` Prod LOC each, `<= 80` Fn LOC):
//! - `filename_reservation`: race-free in-memory filename & logical disk-space reservation guards (`C1-081`)
//! - `staging`: warm pre-probed stream staging, `TH-28` origin pinning & TTL eviction (`C1-079`, `C1-081`)
//! - `handoff`: `< 1,350ms` cumulative browser handoff & canonical direct/staged `add_download` (`C1-079`, `C1-081`, `C1-083`)
//! - `deletion`: monotonic `6s` undo buffer, actor-termination barrier & DB-before-secrets purge (`C1-080`)
//! - `lifecycle`: transfer controls, `Completed`-only checksum/open, offloaded OS shell (`C1-082`, `C1-083`)
//! - `queries`: indexed repository reads, pooled `nucleo-matcher`, `O(1)` live snapshots (`C1-085`)

mod add;
mod deletion;
mod filename_reservation;
mod handoff;
mod lifecycle;
mod prepare;
mod queries;
mod staging;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex as SyncMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use nucleo_matcher::Matcher;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use vortex_domain::{CategoryId, Checksum, Clock, DownloadId, Priority, QueueId};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::SecretString;

use crate::AppResult;
use crate::media_port::MediaEnginePort;
use crate::ports::{
    ByteSource, ByteStream, CategoryRepository, ConfigPort, DiagnosticsPort, DownloadRepository,
    EngineControlPort, EventBus, EventLogRepository, FileSinkFactory, PlatformIntegration,
    QueueRepository, SecretStore, TransportMetrics,
};
use crate::queue_use_cases::InMemoryQueueRepository;

use self::deletion::PendingDeletionEntry;
use self::filename_reservation::{FilenameReservationGuard, FilenameReservationRegistry};
use self::staging::StagedProbeEntry;

/// Single cumulative handoff deadline (`probe_and_stream + peek_stream_header <= 1,350ms` — `C1-081`).
pub(crate) const HANDOFF_TOTAL_BUDGET: Duration = Duration::from_millis(1_350);

/// Monotonic undo trash retention window in nanoseconds (`6s` immune to NTP/wall-clock skew — `C1-080`).
pub(crate) const UNDO_DELETE_WINDOW_NS: u64 = 6_000_000_000;

/// Maximum concurrent unconfirmed staged warm streams held in RAM (`Anti-Ad-Burst` cap — `P1.5-T03`).
pub const MAX_STAGED_PROBES: usize = 8;

/// Monotonic burst detection window in nanoseconds (`4s` — immune to wall-clock jumps).
pub(crate) const BURST_WINDOW_NS: u64 = 4_000_000_000;

/// Anti-DoS upper bound on retained recent handoff burst timestamps (`C1-084`).
pub(crate) const MAX_RECENT_HANDOFF_TIMESTAMPS: usize = 64;

/// Default 90-day audit event log retention horizon (`C1-078`).
pub const EVENT_LOG_RETENTION_MS: i64 = 90_i64 * 24 * 60 * 60 * 1_000;

/// TTL for warm pre-probed streams staged while the user inspects the confirmation dialog (`120 seconds`).
pub(crate) const STAGED_PROBE_TTL_MS: i64 = 120_000;

/// Monotonic TTL for warm pre-probed streams in nanoseconds (`120s`).
pub(crate) const STAGED_PROBE_TTL_NS: u64 = 120_000_000_000;

/// Number of initial bytes inspected losslessly for Magic-Byte / HTML-trap / PE-masquerade verification (`P1.5-T02`).
pub(crate) const MAGIC_PEEK_BYTES: usize = 512;

/// Maximum time spent awaiting initial header bytes before proceeding with metadata-only assessment.
pub(crate) const MAGIC_PEEK_TIMEOUT: Duration = Duration::from_millis(120);

/// Maximum number of reusable `nucleo_matcher::Matcher` instances retained in the pool (`C1-085`).
pub(crate) const MAX_MATCHER_POOL: usize = 4;

/// Zero-loss prepend wrapper replaying peeked prefix chunks before forwarding inner [`ByteStream`].
pub(crate) struct PrependByteStream {
    prefix: VecDeque<Bytes>,
    inner: Box<dyn ByteStream>,
}

impl PrependByteStream {
    pub(crate) fn new(prefix: VecDeque<Bytes>, inner: Box<dyn ByteStream>) -> Self {
        Self { prefix, inner }
    }
}

impl ByteStream for PrependByteStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if let Some(chunk) = self.prefix.pop_front() {
            return Poll::Ready(Ok(Some(chunk)));
        }
        Pin::new(&mut *self.inner).poll_next_chunk(cx)
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.inner.transport_metrics()
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        self.inner.set_stop_offset(stop_offset);
    }
}

/// Peeks up to `max_bytes` from `stream` losslessly by re-prepending every read [`Bytes`] chunk.
///
/// Transport errors (e.g. `NetConnectionLost`, `NetMalformedResponse`) propagate immediately (`C1-081`);
/// only a timeout waiting for initial body bytes falls back cleanly to metadata-only inspection.
pub(crate) async fn peek_stream_header(
    mut stream: Box<dyn ByteStream>,
    max_bytes: usize,
    timeout: Duration,
) -> AppResult<(Vec<u8>, Box<dyn ByteStream>)> {
    let mut prefix = VecDeque::new();
    let mut header = Vec::with_capacity(max_bytes);
    let deadline = tokio::time::Instant::now() + timeout;

    while header.len() < max_bytes {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.next_chunk()).await {
            Ok(Ok(Some(chunk))) => {
                if !chunk.is_empty() {
                    let take = (max_bytes - header.len()).min(chunk.len());
                    if let Some(slice) = chunk.get(..take) {
                        header.extend_from_slice(slice);
                    }
                    prefix.push_back(chunk);
                }
            }
            Ok(Ok(None)) | Err(_) => break,
            Ok(Err(stream_err)) => return Err(stream_err),
        }
    }

    let wrapped: Box<dyn ByteStream> = if prefix.is_empty() {
        stream
    } else {
        Box::new(PrependByteStream::new(prefix, stream))
    };
    Ok((header, wrapped))
}

/// Executes a synchronous filesystem or OS shell operation exclusively on Tokio's blocking pool (`C1-082`).
pub(crate) async fn run_blocking_io<T, F>(trace_id: TraceId, op: F) -> AppResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> AppResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(op).await.map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "Blocking I/O worker task panicked",
        )
    })?
}

/// Strips URL `#fragment` and surrounding whitespace for canonical duplicate matching.
pub(crate) fn normalize_url_key(raw: &str) -> String {
    let without_frag = raw.split('#').next().unwrap_or(raw).trim();
    without_frag.to_owned()
}

/// Extracts a candidate basename from the final non-empty URL path segment.
pub(crate) fn basename_from_url(raw: &str) -> Option<String> {
    let without_q = raw.split(['?', '#']).next().unwrap_or(raw);
    let seg = without_q.rsplit('/').next()?;
    let trimmed = seg.trim();
    if trimmed.is_empty() || trimmed.contains(':') {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Input payload for `prepare_add_download` (`0ms` warm probe while Add Dialog opens).
#[derive(Debug, Clone, Default)]
pub struct PrepareAddInput {
    /// Target `http://`, `https://`, `ftp://`, or `ftps://` URL.
    pub url: String,
    /// Optional referrer URL.
    pub referrer: Option<String>,
    /// Optional user-agent override.
    pub user_agent: Option<String>,
    /// Optional cookies (`SecretString`).
    pub cookies: Option<SecretString>,
    /// Optional authorization header (`SecretString`).
    pub authorization: Option<SecretString>,
}

/// Input command for `add_download` (`P1-T21` & `P1-T33`).
#[derive(Debug, Clone)]
pub struct AddDownloadCommand {
    /// Optional `staged_id` returned by `prepare_add_download` / `handoff_from_browser` (`0ms` start!).
    pub staged_id: Option<DownloadId>,
    /// Target URL.
    pub url: String,
    /// Optional referrer URL.
    pub referrer: Option<String>,
    /// Optional user-agent string.
    pub user_agent: Option<String>,
    /// Optional custom headers.
    pub headers: BTreeMap<String, String>,
    /// Optional cookies (`SecretString`).
    pub cookies: Option<SecretString>,
    /// Optional `Authorization` header (`SecretString`).
    pub authorization: Option<SecretString>,
    /// Optional explicit filename chosen in dialog.
    pub file_name: Option<String>,
    /// Optional explicit save directory chosen in dialog.
    pub save_dir: Option<PathBuf>,
    /// Optional category override.
    pub category_id: Option<CategoryId>,
    /// Optional queue override (defaults to `main`).
    pub queue_id: Option<QueueId>,
    /// Priority (defaults to `Normal`).
    pub priority: Priority,
    /// Optional expected cryptographic hash (`sha256:...` / `blake3:...`).
    pub expected_hash: Option<Checksum>,
    /// Start transferring immediately (`true`) vs enqueue paused (`false`).
    pub auto_start: bool,
    /// Overwrite existing file instead of collision auto-numbering (`file (1).iso`).
    pub overwrite_existing: bool,
}

/// Input command for `handoff_from_browser` (`Protocol-Spec.md` §2.2 & §4).
#[derive(Debug, Clone)]
pub struct BrowserHandoffCommand {
    /// Original URL.
    pub url: String,
    /// Final URL observed by browser (if redirected).
    pub final_url: Option<String>,
    /// Referrer URL.
    pub referrer: Option<String>,
    /// Browser-suggested filename.
    pub suggested_name: Option<String>,
    /// MIME type reported by browser.
    pub mime_type: Option<String>,
    /// Content-Length reported by browser.
    pub size_bytes: Option<u64>,
    /// Exact browser `User-Agent`.
    pub user_agent: Option<String>,
    /// Merged `normal + CHIPS` cookies wrapped immediately in [`SecretString`].
    pub cookies: Option<SecretString>,
    /// Origin-pinned `Authorization` header wrapped immediately in [`SecretString`] (`C3-061`, `TH-28`).
    pub authorization: Option<SecretString>,
    /// Additional safe request headers (`<= 64`).
    pub headers: BTreeMap<String, String>,
    /// Whether triggered from an Incognito window.
    pub incognito: bool,
    /// Trigger source (`"determining-filename"`, `"context-menu"`, ...).
    pub source: String,
    /// Start immediately without dialog if `true` or `auto_start_handoff == true`.
    pub auto_start: bool,
    /// CHIPS partition `top_level_site`.
    pub top_level_site: Option<String>,
}

/// Optional list query filter (`P1-T21` & `P1-T32`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct DownloadFilterDto {
    /// Optional state slug (`"downloading"`, `"completed"`, `"paused"`, `"failed"`, ...).
    pub state_slug: Option<String>,
    /// Optional category ID string.
    pub category_id: Option<String>,
    /// Optional queue ID string.
    pub queue_id: Option<String>,
}

/// Required Hexagonal port dependencies used to construct [`ApplicationService`] (`C1-084`).
pub struct ApplicationDeps {
    /// Network protocol adapter (`HTTP/1.1-2`, `FTP`/`FTPS` router).
    pub byte_source: Arc<dyn ByteSource>,
    /// Engine lifecycle, bandwidth, queue scheduling, and disk inspection facade.
    pub engine: Arc<dyn EngineControlPort>,
    /// Persistent download repository.
    pub download_repo: Arc<dyn DownloadRepository>,
    /// Persistent category repository.
    pub category_repo: Arc<dyn CategoryRepository>,
    /// Persistent domain event log repository (`90-day` retention).
    pub event_repo: Arc<dyn EventLogRepository>,
    /// Encrypted origin-pinned credential store.
    pub secret_store: Arc<dyn SecretStore>,
    /// Atomic configuration port.
    pub config_port: Arc<dyn ConfigPort>,
    /// OS platform integration facade.
    pub platform: Arc<dyn PlatformIntegration>,
    /// System diagnostics and bundle export port.
    pub diagnostics: Arc<dyn DiagnosticsPort>,
    /// Application event bus.
    pub event_bus: Arc<dyn EventBus>,
    /// Deterministic monotonic & wall clock.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for ApplicationDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationDeps").finish_non_exhaustive()
    }
}

/// Primary CQRS-lite Application Service orchestrating Domain, Engine, Storage, and Diagnostics (`P1-T21`).
pub struct ApplicationService {
    pub(crate) byte_source: Arc<dyn ByteSource>,
    pub(crate) engine: Arc<dyn EngineControlPort>,
    pub(crate) download_repo: Arc<dyn DownloadRepository>,
    pub(crate) category_repo: Arc<dyn CategoryRepository>,
    pub(crate) queue_repo: Arc<dyn QueueRepository>,
    pub(crate) event_repo: Arc<dyn EventLogRepository>,
    pub(crate) secret_store: Arc<dyn SecretStore>,
    pub(crate) config_port: Arc<dyn ConfigPort>,
    pub(crate) platform: Arc<dyn PlatformIntegration>,
    pub(crate) diagnostics: Arc<dyn DiagnosticsPort>,
    pub(crate) event_bus: Arc<dyn EventBus>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) media_engine: Option<Arc<dyn MediaEnginePort>>,
    pub(crate) sink_factory: Option<Arc<dyn FileSinkFactory>>,
    pub(crate) link_refresh: crate::link_refresh_session::LinkRefreshCoordinator,
    pub(crate) staged_seq: AtomicU64,
    pub(crate) staged_probes: AsyncMutex<HashMap<DownloadId, StagedProbeEntry>>,
    pub(crate) recent_handoff_mono_ns: AsyncMutex<VecDeque<u64>>,
    pub(crate) undo_trash: AsyncMutex<HashMap<DownloadId, PendingDeletionEntry>>,
    pub(crate) in_flight_deletions: SyncMutex<HashSet<DownloadId>>,
    pub(crate) filename_registry: Arc<FilenameReservationRegistry>,
    pub(crate) active_reservations: SyncMutex<HashMap<DownloadId, FilenameReservationGuard>>,
    pub(crate) matcher_pool: SyncMutex<Vec<Matcher>>,
}

impl std::fmt::Debug for ApplicationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationService").finish_non_exhaustive()
    }
}

impl ApplicationService {
    /// Constructs a new [`ApplicationService`] from [`ApplicationDeps`] (`C1-084`).
    #[must_use]
    pub fn new(deps: ApplicationDeps) -> Self {
        Self {
            byte_source: deps.byte_source,
            engine: deps.engine,
            download_repo: deps.download_repo,
            category_repo: deps.category_repo,
            queue_repo: Arc::new(InMemoryQueueRepository::new_with_main()),
            event_repo: deps.event_repo,
            secret_store: deps.secret_store,
            config_port: deps.config_port,
            platform: deps.platform,
            diagnostics: deps.diagnostics,
            event_bus: deps.event_bus,
            clock: deps.clock,
            media_engine: None,
            sink_factory: None,
            link_refresh: crate::link_refresh_session::LinkRefreshCoordinator::new(),
            staged_seq: AtomicU64::new(1),
            staged_probes: AsyncMutex::new(HashMap::new()),
            recent_handoff_mono_ns: AsyncMutex::new(VecDeque::with_capacity(
                MAX_RECENT_HANDOFF_TIMESTAMPS,
            )),
            undo_trash: AsyncMutex::new(HashMap::new()),
            in_flight_deletions: SyncMutex::new(HashSet::new()),
            filename_registry: Arc::new(FilenameReservationRegistry::new()),
            active_reservations: SyncMutex::new(HashMap::new()),
            matcher_pool: SyncMutex::new(Vec::with_capacity(MAX_MATCHER_POOL)),
        }
    }

    /// Attaches an optional Level 3 [`MediaEnginePort`] adapter (`P2-T09`).
    #[must_use]
    pub fn with_media_engine(mut self, media_engine: Arc<dyn MediaEnginePort>) -> Self {
        self.media_engine = Some(media_engine);
        self
    }

    /// Attaches an optional [`FileSinkFactory`] for staged disk reservations & `64 KiB` Link Refresh checks.
    #[must_use]
    pub fn with_sink_factory(mut self, sink_factory: Arc<dyn FileSinkFactory>) -> Self {
        self.sink_factory = Some(sink_factory);
        self
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct ScriptedStream(VecDeque<AppResult<Option<Bytes>>>);

    impl ByteStream for ScriptedStream {
        fn poll_next_chunk(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<AppResult<Option<Bytes>>> {
            Poll::Ready(self.0.pop_front().unwrap_or(Ok(None)))
        }

        fn transport_metrics(&self) -> TransportMetrics {
            TransportMetrics::default()
        }

        fn set_stop_offset(&self, _stop_offset: u64) {}
    }

    #[tokio::test]
    async fn peek_stream_header_replays_chunks_and_propagates_errors() {
        let stream = Box::new(ScriptedStream(VecDeque::from([
            Ok(Some(Bytes::new())),
            Ok(Some(Bytes::from_static(b"PK\x03\x04"))),
            Ok(Some(Bytes::from_static(b"rest-body"))),
        ])));
        let (hdr, mut rewound) = peek_stream_header(stream, 4, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(hdr, b"PK\x03\x04");
        assert_eq!(
            rewound.next_chunk().await.unwrap(),
            Some(Bytes::from_static(b"PK\x03\x04"))
        );
        assert_eq!(
            rewound.next_chunk().await.unwrap(),
            Some(Bytes::from_static(b"rest-body"))
        );

        let err_stream = Box::new(ScriptedStream(VecDeque::from([Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            TraceId::new(),
            "reset",
        ))])));
        let err = peek_stream_header(err_stream, 16, Duration::from_secs(1))
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), ErrorCode::NetConnectionLost);
    }

    #[test]
    fn url_helpers_strip_fragments_and_extract_basenames() {
        assert_eq!(
            normalize_url_key("  https://cdn.example.com/a.zip#section  "),
            "https://cdn.example.com/a.zip"
        );
        assert_eq!(
            basename_from_url("https://cdn.example.com/files/app.exe?v=2#top").as_deref(),
            Some("app.exe")
        );
        assert_eq!(basename_from_url("https://cdn.example.com/"), None);
    }
}

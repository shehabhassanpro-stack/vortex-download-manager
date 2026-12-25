//! Bounded parallel `HLS`/`DASH` segment downloader, single-flight `AES-128` key cache, and contiguous track assembler (`P2-T08b`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{Mutex, OnceCell};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, FileSink, FileSinkFactory, ProbeOutcome, ResourceRequest,
};
use vortex_domain::{ByteRange, DownloadId, FilenameSanitizer};
use vortex_error::{ErrorCode, TraceId, VortexError};
use zeroize::Zeroizing;

use crate::hls::MAX_STREAM_MANIFEST_BYTES;
use crate::hls_crypto::{HLS_AES128_KEY_LEN, decrypt_aes128_cbc};
use crate::models::MediaAuthContext;
use crate::stream_catalog::{SegmentByteRange, SegmentEncryption, SegmentSpec, TrackSegmentPlan};
use crate::toolchain::ensure_no_reparse_components;
use crate::track_transfer::purge_paths;

/// Default concurrent segment workers per `HLS`/`DASH` track (`4`).
pub const DEFAULT_SEGMENT_CONCURRENCY: usize = 4;

/// Minimum allowed concurrent segment workers (`1`).
pub const MIN_SEGMENT_CONCURRENCY: usize = 1;

/// Maximum allowed concurrent segment workers (`8`).
pub const MAX_SEGMENT_CONCURRENCY: usize = 8;

/// Maximum accepted byte size for a single media segment (`64 MiB` — `TH-27` `DoS` guard).
pub const MAX_SINGLE_SEGMENT_BYTES: usize = 64 * 1024 * 1024;

type CachedAesKey = Arc<Zeroizing<[u8; HLS_AES128_KEY_LEN]>>;
type KeyCacheMap = BTreeMap<String, Arc<OnceCell<CachedAesKey>>>;

/// Single-flight in-memory cache of zeroized 16-byte `AES-128` decryption keys keyed by `URI`.
///
/// Plaintext keys live strictly inside [`Zeroizing`] buffers in RAM and are never written to disk.
#[derive(Default)]
pub struct AesKeyCache {
    entries: Mutex<KeyCacheMap>,
}

impl std::fmt::Debug for AesKeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AesKeyCache").finish_non_exhaustive()
    }
}

impl AesKeyCache {
    /// Creates an empty [`AesKeyCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fetches `key_uri` at most once across concurrent workers and returns the cached zeroized key.
    ///
    /// # Errors
    /// - `VTX-SEC-001`: non-`HTTP(S)` key `URI` or `TH-26` `SSRF` block.
    /// - `VTX-NET-005`: key response is not exactly `16` bytes.
    /// - `VTX-NET-002` / `VTX-RES-*`: transport error or cancellation.
    pub async fn get_or_fetch(
        &self,
        key_uri: &str,
        byte_source: &Arc<dyn ByteSource>,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<Arc<Zeroizing<[u8; HLS_AES128_KEY_LEN]>>> {
        let cell = {
            let mut guard = self.entries.lock().await;
            Arc::clone(
                guard
                    .entry(key_uri.to_owned())
                    .or_insert_with(|| Arc::new(OnceCell::new())),
            )
        };
        let key = cell
            .get_or_try_init(|| async {
                let raw = Zeroizing::new(
                    fetch_bounded_bytes(
                        byte_source,
                        key_uri,
                        None,
                        auth,
                        HLS_AES128_KEY_LEN + 1,
                        cancel,
                        trace_id,
                    )
                    .await?
                    .bytes,
                );
                if raw.len() != HLS_AES128_KEY_LEN {
                    return Err(VortexError::coded(
                        ErrorCode::NetMalformedResponse,
                        trace_id,
                        format!(
                            "HLS AES-128 key response must be exactly {HLS_AES128_KEY_LEN} bytes (got {})",
                            raw.len()
                        ),
                    ));
                }
                let mut arr = [0_u8; HLS_AES128_KEY_LEN];
                arr.copy_from_slice(&raw);
                Ok(Arc::new(Zeroizing::new(arr)))
            })
            .await?;
        Ok(Arc::clone(key))
    }
}

/// Bounded HTTP response payload returned by manifest or segment fetches.
pub(crate) struct FetchedPayload {
    pub(crate) bytes: Vec<u8>,
    pub(crate) final_url: String,
    pub(crate) mime_type: Option<String>,
}

/// Fetches a manifest (`.m3u8` / `.mpd`) strictly capped at `4 MiB` (`MAX_STREAM_MANIFEST_BYTES`).
pub(crate) async fn fetch_bounded_manifest(
    byte_source: &Arc<dyn ByteSource>,
    manifest_url: &str,
    auth: &MediaAuthContext,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<FetchedPayload> {
    fetch_bounded_bytes(
        byte_source,
        manifest_url,
        None,
        auth,
        MAX_STREAM_MANIFEST_BYTES,
        cancel,
        trace_id,
    )
    .await
}

/// Fetches a single `HTTP`/`HTTPS` resource (or sub-range) bounded strictly by `max_bytes`.
pub(crate) async fn fetch_bounded_bytes(
    byte_source: &Arc<dyn ByteSource>,
    raw_url: &str,
    byte_range: Option<SegmentByteRange>,
    auth: &MediaAuthContext,
    max_bytes: usize,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<FetchedPayload> {
    if cancel.is_cancelled() {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            "Cancelled stream resource fetch",
        ));
    }
    let req = build_stream_request(raw_url, auth, trace_id)?;
    if let Some(sub) = byte_range {
        return fetch_ranged_segment(byte_source, &req, sub, max_bytes, cancel, trace_id).await;
    }

    let probe = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled stream probe fetch",
            ));
        }
        res = byte_source.probe_and_stream(&req) => res?,
    };
    let (info, stream) = match probe {
        ProbeOutcome::Transferable {
            info,
            initial_stream,
        } => (info, initial_stream),
        ProbeOutcome::FallbackToBrowser {
            reason,
            status_code,
            detail,
        } => {
            return Err(VortexError::coded(
                ErrorCode::ResLinkExpired,
                trace_id,
                format!(
                    "Stream fetch fell back to browser ({}, HTTP {status_code}): {detail}",
                    reason.as_str()
                ),
            ));
        }
    };
    if let Some(sz) = info.total_size
        && sz > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Remote stream payload ({sz} bytes) exceeds {max_bytes}-byte cap (TH-27)"),
        ));
    }
    let bytes = read_bounded_stream(stream, max_bytes, info.total_size, cancel, trace_id).await?;
    Ok(FetchedPayload {
        bytes,
        final_url: info.final_url,
        mime_type: info.mime_type,
    })
}

async fn fetch_ranged_segment(
    byte_source: &Arc<dyn ByteSource>,
    req: &ResourceRequest,
    sub: SegmentByteRange,
    max_bytes: usize,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<FetchedPayload> {
    if usize::try_from(sub.length).unwrap_or(usize::MAX) > max_bytes {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Segment byte range ({} bytes) exceeds {max_bytes}-byte cap",
                sub.length
            ),
        ));
    }
    let end = sub.offset.checked_add(sub.length).ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Segment byte range overflow",
        )
    })?;
    let range = ByteRange::new(sub.offset, end, trace_id)?;
    let (stream, _) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled segment range fetch",
            ));
        }
        res = byte_source.open_range(req, range) => res?,
    };
    let bytes = read_bounded_stream(stream, max_bytes, Some(sub.length), cancel, trace_id).await?;
    Ok(FetchedPayload {
        bytes,
        final_url: req.url.clone(),
        mime_type: None,
    })
}

/// Parameters for downloading & assembling a [`TrackSegmentPlan`] into a contiguous staging file.
pub struct SegmentTrackJob {
    /// Network byte source (`TH-26` `SSRF` enforced automatically).
    pub byte_source: Arc<dyn ByteSource>,
    /// File sink factory backing contiguous staging writes.
    pub sink_factory: Arc<dyn FileSinkFactory>,
    /// Shared single-flight `AES-128` key cache.
    pub key_cache: Arc<AesKeyCache>,
    /// Ordered init + media segments to assemble.
    pub plan: TrackSegmentPlan,
    /// Staging destination path (checked against `TH-29` reparse points).
    pub dest_path: PathBuf,
    /// Optional browser authentication context.
    pub auth: MediaAuthContext,
    /// Bounded worker concurrency (clamped to `1..=8`).
    pub concurrency: usize,
    /// Cancellation token.
    pub cancel: CancellationToken,
    /// Distributed correlation trace identifier.
    pub trace_id: TraceId,
}

/// Downloads all segments in `job.plan` with bounded parallel workers, decrypts `AES-128-CBC`
/// segments in memory, and writes them contiguously in exact sequence order via [`FileSinkFactory`].
///
/// # Errors
/// Propagates `VTX-SEC-001`, `VTX-NET-*`, `VTX-INTG-001` (decrypt/unpad error), or `VTX-DISK-*`
/// while purging partial staging files on any failure or cancellation.
pub async fn download_segmented_track(job: SegmentTrackJob) -> AppResult<u64> {
    let trace_id = job.trace_id;
    ensure_no_reparse_components(&job.dest_path, trace_id)?;
    if job.plan.items.is_empty() {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Segment track plan contains zero segments",
        ));
    }

    let vortex_path = append_suffix(&job.dest_path, ".vortex");
    let meta_path = append_suffix(&job.dest_path, ".vortex.meta");
    let sink = job
        .sink_factory
        .open(&vortex_path, &meta_path, trace_id)
        .await?;

    let result = async {
        sink.prepare(None, trace_id).await?;
        assemble_segments_windowed(&job, &sink).await?;
        sink.finalize(&job.dest_path, trace_id).await
    }
    .await;

    if let Err(err) = result {
        drop(sink);
        purge_paths(&[vortex_path, meta_path, job.dest_path], trace_id).await;
        return Err(err);
    }
    result
}

async fn assemble_segments_windowed(
    job: &SegmentTrackJob,
    sink: &Arc<dyn FileSink>,
) -> AppResult<()> {
    let total = job.plan.items.len();
    let concurrency = job
        .concurrency
        .clamp(MIN_SEGMENT_CONCURRENCY, MAX_SEGMENT_CONCURRENCY);
    let max_window = concurrency.saturating_mul(2).max(2);
    let track_cancel = job.cancel.child_token();

    let mut next_spawn = 0_usize;
    let mut next_write = 0_usize;
    let mut write_offset = 0_u64;
    let mut ready: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut in_flight: JoinSet<AppResult<(usize, Vec<u8>)>> = JoinSet::new();
    let mut first_err: Option<VortexError> = None;

    while next_write < total && first_err.is_none() {
        while next_spawn < total
            && in_flight.len() < concurrency
            && next_spawn.saturating_sub(next_write) < max_window
        {
            let Some(spec) = job.plan.items.get(next_spawn).cloned() else {
                break;
            };
            let idx = next_spawn;
            next_spawn += 1;
            in_flight.spawn(fetch_and_decrypt_segment(SegmentWorkerArgs {
                idx,
                spec,
                byte_source: Arc::clone(&job.byte_source),
                key_cache: Arc::clone(&job.key_cache),
                auth: job.auth.clone(),
                cancel: track_cancel.clone(),
                trace_id: job.trace_id,
            }));
        }

        let joined = tokio::select! {
            biased;
            () = track_cancel.cancelled() => {
                first_err = Some(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    job.trace_id,
                    "Cancelled segmented stream download",
                ));
                break;
            }
            item = in_flight.join_next() => item,
        };

        match joined {
            Some(Ok(Ok((idx, bytes)))) => {
                ready.insert(idx, bytes);
                if let Err(err) = flush_ready_segments(
                    sink,
                    &mut ready,
                    &mut next_write,
                    &mut write_offset,
                    job.trace_id,
                )
                .await
                {
                    first_err = Some(err);
                }
            }
            Some(Ok(Err(err))) => first_err = Some(err),
            Some(Err(join_err)) => {
                first_err = Some(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    job.trace_id,
                    format!("Segment worker panicked: {join_err}"),
                ));
            }
            None => break,
        }
    }

    if let Some(err) = first_err {
        track_cancel.cancel();
        in_flight.abort_all();
        while in_flight.join_next().await.is_some() {}
        return Err(err);
    }
    Ok(())
}

async fn flush_ready_segments(
    sink: &Arc<dyn FileSink>,
    ready: &mut BTreeMap<usize, Vec<u8>>,
    next_write: &mut usize,
    write_offset: &mut u64,
    trace_id: TraceId,
) -> AppResult<()> {
    while let Some(buf) = ready.remove(next_write) {
        if !buf.is_empty() {
            let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
            sink.write_at(*write_offset, Bytes::from(buf), trace_id)
                .await?;
            *write_offset = write_offset.saturating_add(len);
        }
        *next_write += 1;
    }
    Ok(())
}

struct SegmentWorkerArgs {
    idx: usize,
    spec: SegmentSpec,
    byte_source: Arc<dyn ByteSource>,
    key_cache: Arc<AesKeyCache>,
    auth: MediaAuthContext,
    cancel: CancellationToken,
    trace_id: TraceId,
}

async fn fetch_and_decrypt_segment(args: SegmentWorkerArgs) -> AppResult<(usize, Vec<u8>)> {
    let fetched = fetch_bounded_bytes(
        &args.byte_source,
        &args.spec.url,
        args.spec.byte_range,
        &args.auth,
        MAX_SINGLE_SEGMENT_BYTES,
        &args.cancel,
        args.trace_id,
    )
    .await?;

    let plaintext = match &args.spec.encryption {
        SegmentEncryption::None => fetched.bytes,
        SegmentEncryption::Aes128Cbc { key_uri, iv } => {
            let key = args
                .key_cache
                .get_or_fetch(
                    key_uri,
                    &args.byte_source,
                    &args.auth,
                    &args.cancel,
                    args.trace_id,
                )
                .await?;
            decrypt_aes128_cbc(&fetched.bytes, &key, iv, args.trace_id)?
        }
    };
    Ok((args.idx, plaintext))
}

async fn read_bounded_stream(
    mut stream: Box<dyn ByteStream>,
    max_bytes: usize,
    expected_len: Option<u64>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let initial_cap = expected_len
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes).min(1024 * 1024));
    let mut out = Vec::with_capacity(initial_cap);

    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "Cancelled stream body read",
                ));
            }
            chunk = stream.next_chunk() => chunk?,
        };
        let Some(chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Stream response exceeded {max_bytes}-byte safety cap (TH-27)"),
            ));
        }
        out.extend_from_slice(&chunk);
    }

    if let Some(exp) = expected_len
        && u64::try_from(out.len()).unwrap_or(u64::MAX) < exp
    {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!(
                "Premature EOF on stream response: read {}/{exp} bytes",
                out.len()
            ),
        ));
    }
    Ok(out)
}

fn build_stream_request(
    raw_url: &str,
    auth: &MediaAuthContext,
    trace_id: TraceId,
) -> AppResult<ResourceRequest> {
    let valid_url = FilenameSanitizer::validate_http_url(raw_url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Rejected unsafe stream URL `{raw_url}`: {err}"),
        )
    })?;
    let mut req = ResourceRequest::new(DownloadId::new(), valid_url.to_string(), trace_id);
    req.allow_private_redirect = auth.allow_private_redirect;
    req.user_agent.clone_from(&auth.user_agent);
    req.referrer.clone_from(&auth.referrer);
    req.cookies.clone_from(&auth.cookies);
    for (k, v) in &auth.headers {
        req.headers.insert(k.clone(), v.clone());
    }
    Ok(req)
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

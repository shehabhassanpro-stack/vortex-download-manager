//! Bounded `32 MiB` parallel `HLS`/`DASH` segment downloader, single-flight `AES-128` key cache,
//! offloaded in-place decryption, `3`-attempt retry, and `.ckpt` bitset resume (`P2-T08b`, `C3-043`, `C3-044`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, OwnedSemaphorePermit};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, FileSink, FileSinkFactory, SidecarMetadata};
use vortex_domain::{ByteRange, DownloadId, RangeSet, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::hls_crypto::decrypt_aes128_cbc_in_place;
use crate::models::MediaAuthContext;
use crate::muxer_subtitles::normalize_segmented_webvtt_chunk;
use crate::orchestrator_space::SpaceReservationGuard;
use crate::segment_checkpoint::{
    SegmentCheckpoint, ckpt_path_for, compute_plan_fingerprint, load_verified_checkpoint,
    save_checkpoint_atomic,
};
pub(crate) use crate::segment_http::fetch_bounded_manifest;
use crate::segment_http::{RangedResourceCache, SegmentWindowBudget, fetch_segment_with_budget};
pub use crate::segment_key_cache::{
    AesKeyCache, DEFAULT_AES_KEY_CACHE_CAPACITY, MAX_AES_KEY_CACHE_CAPACITY, StreamFetchScope,
};
use crate::stream_catalog::{SegmentEncryption, SegmentSpec, TrackSegmentPlan};
use crate::toolchain::ensure_no_reparse_components;
use crate::track_transfer::purge_paths;

/// Default concurrent segment workers per `HLS`/`DASH` track (`4`).
pub const DEFAULT_SEGMENT_CONCURRENCY: usize = 4;

/// Minimum allowed concurrent segment workers (`1`).
pub const MIN_SEGMENT_CONCURRENCY: usize = 1;

/// Maximum allowed concurrent segment workers (`8`).
pub const MAX_SEGMENT_CONCURRENCY: usize = 8;

/// Hard RAM budget ceiling across concurrent segment fetch + out-of-order reorder buffer (`32 MiB` — `C3-044`).
pub const MEDIA_SEGMENT_WINDOW_BUDGET_BYTES: usize = 32 * 1024 * 1024;

/// Maximum accepted byte size for a single media segment (`64 MiB` — `TH-27` `DoS` guard).
pub const MAX_SINGLE_SEGMENT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum per-segment fetch attempts on retryable transient errors (`3` — `C3-044`).
pub const MAX_SEGMENT_FETCH_ATTEMPTS: usize = 3;

/// Reserved window headroom (`4 MiB`) kept available for the head segment before spawning lookahead.
const HEAD_LOOKAHEAD_RESERVE_BYTES: usize = 4 * 1024 * 1024;

/// Parameters for downloading & assembling a [`TrackSegmentPlan`] into a contiguous staging file.
pub struct SegmentTrackJob {
    /// Network byte source (`TH-26` `SSRF` enforced automatically).
    pub byte_source: Arc<dyn ByteSource>,
    /// File sink factory backing contiguous staging writes.
    pub sink_factory: Arc<dyn FileSinkFactory>,
    /// Shared single-flight `AES-128` key cache.
    pub key_cache: Arc<AesKeyCache>,
    /// Ordered init + media segments (or lazy `DASH` cursor) to assemble.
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

/// Optional orchestrator-internal hooks for dynamic `2x` space reservation and `WebVTT`
/// segment header normalization (`C3-051`, `C3-052`).
#[derive(Default)]
pub(crate) struct SegmentTransferHooks {
    pub(crate) space_guard: Option<Arc<SpaceReservationGuard>>,
    pub(crate) normalize_webvtt: bool,
}

/// Downloads all segments in `job.plan` under a strict `32 MiB` byte-semaphore window, decrypts
/// `AES-128-CBC` segments in-place on `spawn_blocking`, retries transient segment errors up to
/// `3` attempts, persists `.ckpt` bitset checkpoints for pause/resume, and writes contiguously
/// in exact sequence order via [`FileSinkFactory`] (`C3-043`, `C3-044`).
///
/// # Errors
/// Propagates `VTX-SEC-001`, `VTX-NET-*`, `VTX-INTG-001` (decrypt/unpad error), or `VTX-DISK-*`.
/// Purges partial files on permanent failure or pre-progress cancel; retains `.vortex` + `.ckpt`
/// on mid-track cancellation after durable flush so subsequent calls resume cleanly.
pub async fn download_segmented_track(job: SegmentTrackJob) -> AppResult<u64> {
    download_segmented_track_with_hooks(job, SegmentTransferHooks::default()).await
}

pub(crate) async fn download_segmented_track_with_hooks(
    job: SegmentTrackJob,
    hooks: SegmentTransferHooks,
) -> AppResult<u64> {
    let trace_id = job.trace_id;
    ensure_no_reparse_components(&job.dest_path, trace_id)?;
    let total = job.plan.total_item_count();
    if total == 0 {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Segment track plan contains zero segments",
        ));
    }

    let vortex_path = append_suffix(&job.dest_path, ".vortex");
    let meta_path = append_suffix(&job.dest_path, ".vortex.meta");
    let ckpt_path = ckpt_path_for(&job.dest_path);
    let fingerprint = compute_plan_fingerprint(&job.plan, trace_id)?;

    let resumed =
        load_verified_checkpoint(&job.dest_path, &vortex_path, total, &fingerprint, trace_id)
            .await?;
    let mut ckpt = resumed.unwrap_or_else(|| SegmentCheckpoint::new_empty(total, fingerprint));

    let sink = job
        .sink_factory
        .open(&vortex_path, &meta_path, trace_id)
        .await?;

    let assemble_res = async {
        sink.prepare(None, trace_id).await?;
        assemble_segments_windowed(&job, &sink, &mut ckpt, &hooks).await
    }
    .await;

    match assemble_res {
        Ok(()) => match sink.finalize(&job.dest_path, trace_id).await {
            Ok(final_len) => {
                purge_paths(&[ckpt_path], trace_id).await;
                Ok(final_len)
            }
            Err(err) => {
                drop(sink);
                purge_paths(
                    &[vortex_path, meta_path, ckpt_path, job.dest_path],
                    trace_id,
                )
                .await;
                Err(err)
            }
        },
        Err(err) => {
            if job.cancel.is_cancelled() && ckpt.next_write_index > 0 {
                // ADR-008 Flush-Before-Commit: flush `.vortex` durably BEFORE writing final `.ckpt`.
                let sidecar = build_track_sidecar(&job.dest_path, ckpt.write_offset, trace_id);
                let _ = sink.flush_durable(&sidecar, trace_id).await;
                let _ = save_checkpoint_atomic(&job.dest_path, ckpt, trace_id).await;
                drop(sink);
                return Err(err);
            }
            drop(sink);
            purge_paths(
                &[vortex_path, meta_path, ckpt_path, job.dest_path],
                trace_id,
            )
            .await;
            Err(err)
        }
    }
}

struct BufferedSegment {
    bytes: Bytes,
    _permits: Vec<OwnedSemaphorePermit>,
}

struct WindowCoordinator {
    total: usize,
    concurrency: usize,
    max_window: usize,
    next_spawn: usize,
    next_write: usize,
    write_offset: u64,
    head_idx: Arc<AtomicUsize>,
    head_pressure: Arc<Notify>,
    budget: Arc<SegmentWindowBudget>,
    ranged_cache: Arc<RangedResourceCache>,
    scope: Option<StreamFetchScope>,
    retry_queue: BinaryHeap<Reverse<usize>>,
    ready: BTreeMap<usize, BufferedSegment>,
    in_flight: JoinSet<AppResult<(usize, BufferedSegment)>>,
}

impl WindowCoordinator {
    fn new(job: &SegmentTrackJob, ckpt: &SegmentCheckpoint) -> Self {
        let concurrency = job
            .concurrency
            .clamp(MIN_SEGMENT_CONCURRENCY, MAX_SEGMENT_CONCURRENCY);
        let head_idx = Arc::new(AtomicUsize::new(ckpt.next_write_index));
        let head_pressure = Arc::new(Notify::new());
        let budget = Arc::new(SegmentWindowBudget::new(
            MEDIA_SEGMENT_WINDOW_BUDGET_BYTES,
            Arc::clone(&head_idx),
            Arc::clone(&head_pressure),
        ));
        let scope = job
            .plan
            .manifest_origin
            .clone()
            .map(|manifest_origin| StreamFetchScope {
                manifest_origin,
                manifest_is_https: job.plan.manifest_is_https,
            });
        Self {
            total: job.plan.total_item_count(),
            concurrency,
            max_window: concurrency.saturating_mul(2).max(2),
            next_spawn: ckpt.next_write_index,
            next_write: ckpt.next_write_index,
            write_offset: ckpt.write_offset,
            head_idx,
            head_pressure,
            budget,
            ranged_cache: Arc::new(RangedResourceCache::new()),
            scope,
            retry_queue: BinaryHeap::new(),
            ready: BTreeMap::new(),
            in_flight: JoinSet::new(),
        }
    }

    fn spawn_eligible_workers(
        &mut self,
        job: &SegmentTrackJob,
        track_cancel: &CancellationToken,
    ) -> AppResult<()> {
        while self.in_flight.len() < self.concurrency {
            let candidate = if let Some(&Reverse(evicted_idx)) = self.retry_queue.peek() {
                Some((evicted_idx, true))
            } else if self.next_spawn < self.total
                && self.next_spawn.saturating_sub(self.next_write) < self.max_window
            {
                Some((self.next_spawn, false))
            } else {
                None
            };
            let Some((idx, from_retry)) = candidate else {
                break;
            };
            // Reserve headroom for the head segment so lookahead never starves `next_write`!
            if idx > self.next_write
                && self.budget.available_permits() <= HEAD_LOOKAHEAD_RESERVE_BYTES
            {
                break;
            }
            if from_retry {
                let _ = self.retry_queue.pop();
            } else {
                self.next_spawn += 1;
            }
            let spec = job.plan.item_at(idx, job.trace_id)?;
            self.in_flight
                .spawn(fetch_and_decrypt_with_retry(SegmentWorkerArgs {
                    idx,
                    spec,
                    byte_source: Arc::clone(&job.byte_source),
                    key_cache: Arc::clone(&job.key_cache),
                    ranged_cache: Arc::clone(&self.ranged_cache),
                    budget: Arc::clone(&self.budget),
                    scope: self.scope.clone(),
                    auth: job.auth.clone(),
                    cancel: track_cancel.clone(),
                    trace_id: job.trace_id,
                }));
        }
        Ok(())
    }

    fn evict_furthest_ready_for_head(&mut self) {
        if let Some((evicted_idx, evicted_seg)) = self.ready.pop_last() {
            drop(evicted_seg); // Releases OwnedSemaphorePermits immediately!
            self.retry_queue.push(Reverse(evicted_idx));
        }
    }
}

async fn assemble_segments_windowed(
    job: &SegmentTrackJob,
    sink: &Arc<dyn FileSink>,
    ckpt: &mut SegmentCheckpoint,
    hooks: &SegmentTransferHooks,
) -> AppResult<()> {
    let track_cancel = job.cancel.child_token();
    let mut coord = WindowCoordinator::new(job, ckpt);
    let mut first_err: Option<VortexError> = None;

    while coord.next_write < coord.total && first_err.is_none() {
        if let Err(err) = coord.spawn_eligible_workers(job, &track_cancel) {
            first_err = Some(err);
            break;
        }
        let outcome = tokio::select! {
            biased;
            () = track_cancel.cancelled() => {
                first_err = Some(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    job.trace_id,
                    "Cancelled segmented stream download",
                ));
                break;
            }
            () = coord.head_pressure.notified() => {
                coord.evict_furthest_ready_for_head();
                continue;
            }
            item = coord.in_flight.join_next() => item,
        };
        let Some(joined) = outcome else {
            break;
        };
        first_err = handle_segment_join_outcome(joined, sink, &mut coord, ckpt, job, hooks).await;
    }

    if let Some(err) = first_err {
        track_cancel.cancel();
        coord.in_flight.abort_all();
        while coord.in_flight.join_next().await.is_some() {}
        return Err(err);
    }
    Ok(())
}

async fn handle_segment_join_outcome(
    joined: Result<AppResult<(usize, BufferedSegment)>, tokio::task::JoinError>,
    sink: &Arc<dyn FileSink>,
    coord: &mut WindowCoordinator,
    ckpt: &mut SegmentCheckpoint,
    job: &SegmentTrackJob,
    hooks: &SegmentTransferHooks,
) -> Option<VortexError> {
    match joined {
        Ok(Ok((idx, seg))) => {
            if idx > coord.next_write && coord.budget.is_head_waiting() {
                drop(seg);
                coord.retry_queue.push(Reverse(idx));
            } else {
                coord.ready.insert(idx, seg);
            }
            if let Err(err) =
                flush_ready_segments(sink, coord, ckpt, &job.dest_path, hooks, job.trace_id).await
            {
                return Some(err);
            }
            if coord.budget.is_head_waiting() && !coord.ready.contains_key(&coord.next_write) {
                coord.evict_furthest_ready_for_head();
            }
            None
        }
        Ok(Err(err)) => Some(err),
        Err(join_err) => Some(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            job.trace_id,
            format!("Segment worker panicked: {join_err}"),
        )),
    }
}

async fn flush_ready_segments(
    sink: &Arc<dyn FileSink>,
    coord: &mut WindowCoordinator,
    ckpt: &mut SegmentCheckpoint,
    dest_path: &Path,
    hooks: &SegmentTransferHooks,
    trace_id: TraceId,
) -> AppResult<()> {
    let mut flushed_any = false;
    while let Some(seg) = coord.ready.remove(&coord.next_write) {
        let seg_idx = coord.next_write;
        let payload = if hooks.normalize_webvtt {
            let mut normalized = Vec::with_capacity(seg.bytes.len().saturating_add(16));
            normalize_segmented_webvtt_chunk(seg_idx, &seg.bytes, &mut normalized);
            if seg_idx > 0 && !normalized.is_empty() && !normalized.starts_with(b"\n") {
                let mut separated = Vec::with_capacity(normalized.len() + 1);
                separated.push(b'\n');
                separated.extend_from_slice(&normalized);
                Bytes::from(separated)
            } else {
                Bytes::from(normalized)
            }
        } else {
            seg.bytes
        };
        if !payload.is_empty() {
            let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
            if let Some(space) = &hooks.space_guard {
                space.record_written_and_grow_async(len, trace_id).await?;
            }
            sink.write_at(coord.write_offset, payload, trace_id).await?;
            coord.write_offset = coord.write_offset.saturating_add(len);
        }
        // `seg._permits` drop right here, releasing budget for subsequent workers immediately!
        coord.next_write += 1;
        coord.head_idx.store(coord.next_write, Ordering::Release);
        flushed_any = true;
    }
    if flushed_any {
        ckpt.mark_prefix_completed(coord.next_write, coord.write_offset);
        if coord.next_write < coord.total {
            save_checkpoint_atomic(dest_path, ckpt.clone(), trace_id).await?;
        }
    }
    Ok(())
}

struct SegmentWorkerArgs {
    idx: usize,
    spec: SegmentSpec,
    byte_source: Arc<dyn ByteSource>,
    key_cache: Arc<AesKeyCache>,
    ranged_cache: Arc<RangedResourceCache>,
    budget: Arc<SegmentWindowBudget>,
    scope: Option<StreamFetchScope>,
    auth: MediaAuthContext,
    cancel: CancellationToken,
    trace_id: TraceId,
}

async fn fetch_and_decrypt_with_retry(
    args: SegmentWorkerArgs,
) -> AppResult<(usize, BufferedSegment)> {
    let mut attempt = 0_usize;
    loop {
        attempt += 1;
        match fetch_and_decrypt_once(&args).await {
            Ok(seg) => return Ok((args.idx, seg)),
            Err(err) => {
                let retryable = err.as_api_error().recoverability().is_retryable();
                if !retryable || attempt >= MAX_SEGMENT_FETCH_ATTEMPTS || args.cancel.is_cancelled()
                {
                    return Err(err);
                }
                let backoff_ms = err
                    .as_api_error()
                    .recoverability()
                    .retry_after_ms()
                    .map_or(20_u64.saturating_mul(attempt as u64), |ms| ms.min(250));
                tokio::select! {
                    biased;
                    () = args.cancel.cancelled() => {
                        return Err(VortexError::coded(
                            ErrorCode::NetConnectionLost,
                            args.trace_id,
                            "Cancelled during segment retry backoff",
                        ));
                    }
                    () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
            }
        }
    }
}

async fn fetch_and_decrypt_once(args: &SegmentWorkerArgs) -> AppResult<BufferedSegment> {
    let (raw_bytes, permits) = fetch_segment_with_budget(
        args.idx,
        &args.byte_source,
        &args.spec.url,
        args.spec.byte_range,
        &args.auth,
        args.scope.as_ref(),
        Some(args.ranged_cache.as_ref()),
        &args.budget,
        MAX_SINGLE_SEGMENT_BYTES,
        &args.cancel,
        args.trace_id,
    )
    .await?;

    let payload = Bytes::from(raw_bytes);
    let plaintext = match &args.spec.encryption {
        SegmentEncryption::None => payload,
        SegmentEncryption::Aes128Cbc { key_uri, iv } => {
            let key = args
                .key_cache
                .get_or_fetch_scoped(
                    key_uri,
                    args.scope.as_ref(),
                    &args.byte_source,
                    &args.auth,
                    &args.cancel,
                    args.trace_id,
                )
                .await?;
            decrypt_aes128_cbc_in_place(payload, (*key).clone(), *iv, args.trace_id).await?
        }
    };
    Ok(BufferedSegment {
        bytes: plaintext,
        _permits: permits,
    })
}

fn build_track_sidecar(dest_path: &Path, written_bytes: u64, trace_id: TraceId) -> SidecarMetadata {
    let mut completed = RangeSet::new();
    if written_bytes > 0
        && let Ok(range) = ByteRange::new(0, written_bytes, trace_id)
    {
        completed.insert(range);
    }
    SidecarMetadata {
        version: 1,
        download_id: DownloadId::new(),
        url: String::new(),
        final_url: None,
        file_name: dest_path
            .file_name()
            .map_or_default(|n| n.to_string_lossy().into_owned()),
        save_dir: dest_path.parent().map_or_default(Path::to_path_buf),
        total_size: None,
        supports_range: false,
        validators: ResumeValidators::default(),
        completed_ranges: completed,
        expected_hash: None,
        updated_at_ms: 0,
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

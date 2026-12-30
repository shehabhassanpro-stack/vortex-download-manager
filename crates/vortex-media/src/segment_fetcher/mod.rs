//! Bounded `32 MiB` parallel `HLS`/`DASH` segment downloader, single-flight `AES-128` key cache,
//! offloaded in-place decryption, `3`-attempt retry, and `.ckpt` bitset resume
//! (`P2-T08b`, `C3-043`, `C3-044`, `C3-054`, `C3-055`).

pub(crate) mod budget;
pub(crate) mod checkpoint;
pub(crate) mod http;
pub(crate) mod key_cache;
mod window;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, FileSinkFactory, SidecarMetadata};
use vortex_domain::{ByteRange, DownloadId, RangeSet, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::media_paths::{append_path_suffix, purge_temp_paths};
use crate::models::MediaAuthContext;
use crate::orchestrator::space::SpaceReservationGuard;
use crate::segment_fetcher::checkpoint::{
    SegmentCheckpoint, ckpt_path_for, compute_plan_fingerprint, load_verified_checkpoint,
    save_checkpoint_atomic,
};
pub(crate) use crate::segment_fetcher::http::fetch_bounded_manifest;
pub use crate::segment_fetcher::key_cache::AesKeyCache;
pub(crate) use crate::segment_fetcher::key_cache::StreamFetchScope;
use crate::segment_fetcher::window::assemble_segments_windowed;
use crate::stream_catalog::TrackSegmentPlan;
use crate::toolchain::ensure_no_reparse_components;

/// Default concurrent segment workers per `HLS`/`DASH` track (`4`).
pub(crate) const DEFAULT_SEGMENT_CONCURRENCY: usize = 4;

/// Minimum allowed concurrent segment workers (`1`).
pub(crate) const MIN_SEGMENT_CONCURRENCY: usize = 1;

/// Maximum allowed concurrent segment workers (`8`).
pub(crate) const MAX_SEGMENT_CONCURRENCY: usize = 8;

/// Hard RAM budget ceiling across concurrent segment fetch + out-of-order reorder buffer (`32 MiB` — `C3-044`).
pub(crate) const MEDIA_SEGMENT_WINDOW_BUDGET_BYTES: usize = 32 * 1024 * 1024;

/// Maximum accepted byte size for a single media segment (`64 MiB` — `TH-27` `DoS` guard).
pub(crate) const MAX_SINGLE_SEGMENT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum per-segment fetch attempts on retryable transient errors (`3` — `C3-044`).
pub(crate) const MAX_SEGMENT_FETCH_ATTEMPTS: usize = 3;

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
#[cfg(any(test, feature = "test-utils"))]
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

    let vortex_path = append_path_suffix(&job.dest_path, ".vortex");
    let meta_path = append_path_suffix(&job.dest_path, ".vortex.meta");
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
                purge_temp_paths(&[ckpt_path], trace_id).await;
                Ok(final_len)
            }
            Err(err) => {
                drop(sink);
                purge_temp_paths(
                    &[vortex_path, meta_path, ckpt_path, job.dest_path],
                    trace_id,
                )
                .await;
                Err(err)
            }
        },
        Err(err) => {
            if job.cancel.is_cancelled() && ckpt.next_write_index > 0 {
                let sidecar = build_track_sidecar(&job.dest_path, ckpt.write_offset, trace_id);
                let _ = sink.flush_durable(&sidecar, trace_id).await;
                let _ = save_checkpoint_atomic(&job.dest_path, ckpt, trace_id).await;
                drop(sink);
                return Err(err);
            }
            drop(sink);
            purge_temp_paths(
                &[vortex_path, meta_path, ckpt_path, job.dest_path],
                trace_id,
            )
            .await;
            Err(err)
        }
    }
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

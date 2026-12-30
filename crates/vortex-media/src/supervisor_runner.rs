//! Execution runner, `10 Hz` staging progress telemetry, and atomic commit/cleanup helpers
//! for [`crate::MediaJobSupervisor`] (`C3-036`).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use vortex_application::{AppResult, ProgressSnapshotDto};
use vortex_domain::{
    DomainEventEnvelope, Download, DownloadCommand, DownloadId, FilenameSanitizer,
    PostProcessStage, Priority, Resource,
};
use vortex_error::{ApiError, ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::orchestrator::MediaDownloadResult;
use crate::supervisor_bridge::{
    ActiveMediaHandle, INTENT_PAUSING, MEDIA_PROGRESS_TICK_MS, MediaJobProgressState,
    MediaJobSupervisor, SupervisedMediaJobSpec,
};
use crate::toolchain::{ensure_no_reparse_components, map_io_error};

pub(crate) struct TaskRunContext {
    pub(crate) id: DownloadId,
    pub(crate) download: Download,
    pub(crate) handle: Arc<ActiveMediaHandle>,
    pub(crate) immediate_permit: Option<OwnedSemaphorePermit>,
    pub(crate) staging_dir: PathBuf,
    pub(crate) dest_dir: PathBuf,
    pub(crate) cancel: CancellationToken,
    pub(crate) label: &'static str,
    pub(crate) trace_id: TraceId,
}

/// RAII unwind guard guaranteeing `running = false` and registry eviction even on task panic/abort.
struct ActiveJobCleanupGuard {
    supervisor: Arc<MediaJobSupervisor>,
    handle: Arc<ActiveMediaHandle>,
    id: DownloadId,
}

impl Drop for ActiveJobCleanupGuard {
    fn drop(&mut self) {
        self.handle.running.store(false, Ordering::Release);
        self.supervisor.remove_handle(self.id);
    }
}

impl MediaJobProgressState {
    pub(crate) fn snapshot(&self) -> ProgressSnapshotDto {
        let downloaded = self.downloaded_bytes.load(Ordering::Relaxed);
        let total = self
            .has_total
            .load(Ordering::Relaxed)
            .then(|| SafeJsUint::saturating_new(self.total_size.load(Ordering::Relaxed)));
        let speed = crate::media_paths::u64_to_f64(self.speed_bps.load(Ordering::Relaxed));
        let state_slug = if self.is_muxing.load(Ordering::Relaxed) {
            "post_processing"
        } else if self.is_queued.load(Ordering::Relaxed) {
            "queued"
        } else {
            "downloading"
        };
        let active_workers = u8::from(!self.is_queued.load(Ordering::Relaxed));
        ProgressSnapshotDto {
            download_id: self.download_id.clone(),
            state_slug: state_slug.to_owned(),
            downloaded_bytes: SafeJsUint::saturating_new(downloaded),
            total_size: total,
            speed_fast_bps: speed,
            speed_slow_bps: speed,
            eta_secs: None,
            active_workers,
            protocol: Some("MEDIA".to_owned()),
            concurrency_mode: Some("bounded".to_owned()),
            bins: Vec::new(),
        }
    }
}

impl MediaJobSupervisor {
    pub(crate) async fn run_supervised_task<F, Fut>(
        self: Arc<Self>,
        mut ctx: TaskRunContext,
        work_fn: F,
    ) where
        F: FnOnce(PathBuf, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = AppResult<MediaDownloadResult>> + Send + 'static,
    {
        let _cleanup = ActiveJobCleanupGuard {
            supervisor: Arc::clone(&self),
            handle: Arc::clone(&ctx.handle),
            id: ctx.id,
        };
        let Some(permit) = self.acquire_job_permit(&mut ctx).await else {
            self.finalize_aborted_job(&mut ctx, None).await;
            return;
        };

        ctx.handle.running.store(true, Ordering::Release);
        ctx.handle
            .progress
            .is_queued
            .store(false, Ordering::Release);
        self.publish_progress(&ctx.handle.progress);

        let result = self.execute_with_staging(&ctx, work_fn).await;
        match result {
            Ok(media_res) => self.finalize_completed_job(&mut ctx, media_res).await,
            Err(err) => self.finalize_aborted_job(&mut ctx, Some(err)).await,
        }
        drop(permit);
    }

    async fn acquire_job_permit(&self, ctx: &mut TaskRunContext) -> Option<OwnedSemaphorePermit> {
        if let Some(p) = ctx.immediate_permit.take() {
            return Some(p);
        }
        let permit = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => return None,
            res = Arc::clone(&self.concurrency_sem).acquire_owned() => res.ok()?,
        };
        if ctx.cancel.is_cancelled() {
            drop(permit);
            return None;
        }
        let now_ms = self.clock.now_unix_ms();
        if let Ok(evs) = ctx.download.apply(
            DownloadCommand::PromoteFromQueue {
                supports_range: false,
            },
            now_ms,
            ctx.trace_id,
        ) {
            let _ = self
                .persist_and_publish(&ctx.download, &evs, ctx.trace_id)
                .await;
        }
        Some(permit)
    }

    async fn execute_with_staging<F, Fut>(
        &self,
        ctx: &TaskRunContext,
        work_fn: F,
    ) -> AppResult<MediaDownloadResult>
    where
        F: FnOnce(PathBuf, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = AppResult<MediaDownloadResult>> + Send + 'static,
    {
        tokio::fs::create_dir_all(&ctx.staging_dir)
            .await
            .map_err(|e| map_io_error(&e, &ctx.staging_dir, ctx.trace_id))?;

        let mut work_fut = Box::pin(work_fn(ctx.staging_dir.clone(), ctx.cancel.clone()));
        let mut ticker = tokio::time::interval(Duration::from_millis(MEDIA_PROGRESS_TICK_MS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut last_bytes = 0_u64;
        loop {
            tokio::select! {
                biased;
                res = &mut work_fut => return res,
                _ = ticker.tick() => {
                    let current_bytes = measure_dir_bytes(&ctx.staging_dir).await;
                    let delta = current_bytes.saturating_sub(last_bytes);
                    last_bytes = current_bytes;
                    ctx.handle.progress.downloaded_bytes.store(current_bytes, Ordering::Relaxed);
                    ctx.handle.progress.speed_bps.store(delta.saturating_mul(10), Ordering::Relaxed);
                    self.publish_progress(&ctx.handle.progress);
                }
            }
        }
    }

    async fn finalize_completed_job(
        &self,
        ctx: &mut TaskRunContext,
        media_res: MediaDownloadResult,
    ) {
        let now_ms = self.clock.now_unix_ms();
        ctx.handle.progress.is_muxing.store(true, Ordering::Release);
        ctx.handle
            .progress
            .downloaded_bytes
            .store(media_res.final_size_bytes, Ordering::Relaxed);
        self.publish_progress(&ctx.handle.progress);

        if let Ok(mux_evs) = ctx.download.apply(
            DownloadCommand::BeginPostProcessing {
                stage: PostProcessStage::MediaMux,
            },
            now_ms,
            ctx.trace_id,
        ) {
            let _ = self
                .persist_and_publish(&ctx.download, &mux_evs, ctx.trace_id)
                .await;
        }

        match commit_staged_media_file(&media_res.final_path, &ctx.dest_dir, ctx.trace_id).await {
            Ok((committed_path, final_size)) => {
                remove_staging_dir(&ctx.staging_dir, ctx.trace_id).await;
                let done_ms = self.clock.now_unix_ms();
                if let Ok(done_evs) = ctx.download.apply(
                    DownloadCommand::AdvanceAfterPostProcessing {
                        final_size_bytes: final_size,
                    },
                    done_ms,
                    ctx.trace_id,
                ) {
                    let _ = self
                        .persist_and_publish(&ctx.download, &done_evs, ctx.trace_id)
                        .await;
                }
                info!(
                    trace_id = %ctx.trace_id,
                    download_id = %ctx.id,
                    profile_id = %media_res.profile_id,
                    muxed_with_ffmpeg = media_res.muxed_with_ffmpeg,
                    embedded_subtitles = media_res.embedded_subtitles,
                    embedded_chapters = media_res.embedded_chapters,
                    final_path = %committed_path.display(),
                    final_size,
                    "Completed supervised {} media job",
                    ctx.label
                );
            }
            Err(err) => self.finalize_aborted_job(ctx, Some(err)).await,
        }
    }

    async fn finalize_aborted_job(&self, ctx: &mut TaskRunContext, err: Option<VortexError>) {
        let intent = ctx.handle.intent.load(Ordering::Acquire);
        let now_ms = self.clock.now_unix_ms();
        if intent == INTENT_PAUSING {
            if let Ok(evs) = ctx
                .download
                .apply(DownloadCommand::Pause, now_ms, ctx.trace_id)
            {
                let _ = self
                    .persist_and_publish(&ctx.download, &evs, ctx.trace_id)
                    .await;
            }
            return;
        }

        remove_staging_dir(&ctx.staging_dir, ctx.trace_id).await;
        let api_err = match err {
            Some(e) => e.as_api_error().clone(),
            None => ApiError::new(ErrorCode::NetConnectionLost, ctx.trace_id)
                .with_technical_detail("Media download cancelled"),
        };
        warn!(
            trace_id = %ctx.trace_id,
            download_id = %ctx.id,
            error_code = %api_err.code(),
            "Supervised {} media job terminated",
            ctx.label
        );
        if let Ok(evs) = ctx.download.apply(
            DownloadCommand::Fail { error: api_err },
            now_ms,
            ctx.trace_id,
        ) {
            let _ = self
                .persist_and_publish(&ctx.download, &evs, ctx.trace_id)
                .await;
        }
    }
}

pub(crate) fn build_media_download(
    spec: &SupervisedMediaJobSpec,
    id: DownloadId,
    now_ms: i64,
    trace_id: TraceId,
) -> AppResult<(Download, Vec<DomainEventEnvelope>)> {
    let mut resource = Resource::new(spec.media_url.clone());
    resource.referrer.clone_from(&spec.referrer);
    resource.top_level_site.clone_from(&spec.top_level_site);
    resource.user_agent.clone_from(&spec.user_agent);
    resource.has_secret_credentials = spec.has_secrets;
    let redacted = RedactedUrl::parse(&spec.media_url).to_string();
    let safe_name = FilenameSanitizer::sanitize_untrusted(&spec.file_name);
    let (dl, added_ev) = Download::new_pending(vortex_domain::NewDownloadParams {
        id,
        resource,
        url_redacted: redacted,
        save_dir: spec.save_dir.clone(),
        file_name: safe_name,
        category_id: spec.category_id.clone(),
        queue_id: spec.queue_id.clone(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms,
        trace_id,
    })?;
    Ok((dl, vec![added_ev]))
}

pub(crate) async fn remove_staging_dir(dir: &Path, trace_id: TraceId) {
    if let Err(err) = tokio::fs::remove_dir_all(dir).await
        && err.kind() != std::io::ErrorKind::NotFound
    {
        warn!(
            trace_id = %trace_id,
            dir = %dir.display(),
            error = %err,
            "Failed removing isolated media staging directory"
        );
    }
}

async fn commit_staged_media_file(
    staged_file: &Path,
    dest_dir: &Path,
    trace_id: TraceId,
) -> AppResult<(PathBuf, u64)> {
    tokio::fs::create_dir_all(dest_dir)
        .await
        .map_err(|e| map_io_error(&e, dest_dir, trace_id))?;
    let base_name = staged_file
        .file_name()
        .and_then(|n| n.to_str())
        .map_or_else(
            || "media.mp4".to_owned(),
            FilenameSanitizer::sanitize_untrusted,
        );
    let dest_dir_owned = dest_dir.to_path_buf();
    let candidate = tokio::task::spawn_blocking(move || {
        FilenameSanitizer::resolve_collision(&base_name, |cand| dest_dir_owned.join(cand).exists())
    })
    .await
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "Filename collision check task panicked",
        )
    })?;
    let target = FilenameSanitizer::safe_join(dest_dir, &candidate)?;
    ensure_no_reparse_components(&target, trace_id)?;
    tokio::fs::rename(staged_file, &target)
        .await
        .map_err(|e| map_io_error(&e, &target, trace_id))?;
    let meta = tokio::fs::symlink_metadata(&target)
        .await
        .map_err(|e| map_io_error(&e, &target, trace_id))?;
    Ok((target, meta.len()))
}

async fn measure_dir_bytes(dir: &Path) -> u64 {
    let dir_owned = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let Ok(entries) = std::fs::read_dir(&dir_owned) else {
            return 0_u64;
        };
        entries
            .flatten()
            .filter_map(|e| e.metadata().ok())
            .filter(std::fs::Metadata::is_file)
            .fold(0_u64, |acc, m| acc.saturating_add(m.len()))
    })
    .await
    .unwrap_or(0)
}

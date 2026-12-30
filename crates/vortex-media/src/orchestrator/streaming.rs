//! Unified `HLS` & `DASH` streaming pipeline: inspect, dynamic `2x` space reserve, bounded
//! track assembly with `WebVTT` normalization, and sandboxed atomic `FFmpeg` mux
//! (`P2-T08b`, `C3-049`..`C3-052`, `C3-054`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{AppResult, ByteSource, FileSinkFactory};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::media_paths::{CollectedMediaTracks, MediaTrackOutcome, collect_media_track_outcomes};
use crate::models::AudioTranscodeTarget;
use crate::muxer::{FfmpegMuxer, LocalSubtitleInput, MuxRequest};
use crate::orchestrator::MediaDownloadResult;
use crate::orchestrator::space::SpaceReservationGuard;
use crate::orchestrator::staging::{
    StagingCleanupGuard, commit_staged_file_no_overwrite_async, resolve_base_media_filename,
    safe_ext,
};
use crate::orchestrator::streaming_plans::{
    ResolvedTrackPlans, estimate_stream_single_pass, resolve_all_plans,
};
use crate::segment_fetcher::{
    AesKeyCache, DEFAULT_SEGMENT_CONCURRENCY, MAX_SEGMENT_CONCURRENCY, SegmentTrackJob,
    SegmentTransferHooks, download_segmented_track_with_hooks,
};
use crate::stream_catalog::{StreamDownloadRequest, TrackSegmentPlan};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};

pub(crate) use crate::orchestrator::streaming_plans::inspect_stream_manifest_impl;

pub(crate) struct StreamPipelineContext<'a> {
    pub(crate) toolchain_manager: &'a Arc<MediaToolchainManager>,
    pub(crate) byte_source: &'a Arc<dyn ByteSource>,
    pub(crate) sink_factory: &'a Arc<dyn FileSinkFactory>,
    pub(crate) muxer: &'a FfmpegMuxer,
    pub(crate) safety_floor_bytes: u64,
}

pub(crate) async fn download_stream_profile_impl(
    ctx: &StreamPipelineContext<'_>,
    toolchains: &InstalledToolchains,
    request: StreamDownloadRequest,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<MediaDownloadResult> {
    let base_filename = resolve_base_media_filename(
        &request.title,
        &request.profile.container_ext,
        request.output_filename.as_deref(),
    )?;
    let (plans, space_guard, staging) =
        preflight_stream_download(ctx, toolchains, &request, cancel, trace_id).await?;

    let assembled = download_stream_tracks_concurrently(
        ctx,
        &space_guard,
        staging.path(),
        &request,
        plans,
        cancel,
        trace_id,
    )
    .await?;

    let mux_req = MuxRequest {
        video_path: assembled.video_path,
        audio_path: assembled.audio_path,
        subtitles: assembled.subtitles,
        chapters: request.chapters,
        audio_transcode: AudioTranscodeTarget::Copy,
        final_path: staging.path().join(&base_filename),
        cleanup_temp_inputs: true,
    };

    let commit_ctx = StreamMuxCommitCtx {
        muxer: ctx.muxer,
        toolchains,
        mux_req: &mux_req,
        staging_dir: staging.path(),
        save_dir: request.save_dir,
        base_filename,
        profile_id: request.profile.id,
        cancel,
        trace_id,
    };
    let result = mux_and_commit_stream(commit_ctx).await;

    staging.cleanup_now().await;
    result
}

async fn preflight_stream_download(
    ctx: &StreamPipelineContext<'_>,
    toolchains: &InstalledToolchains,
    request: &StreamDownloadRequest,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<(
    ResolvedTrackPlans,
    Arc<SpaceReservationGuard>,
    StagingCleanupGuard,
)> {
    let plans = resolve_all_plans(ctx.byte_source, request, cancel, trace_id).await?;
    if plans.video.is_none() && plans.audio.is_none() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Selected stream profile contains neither video nor audio track",
        ));
    }

    let known_single_pass = estimate_stream_single_pass(request, &plans);
    let space_guard = SpaceReservationGuard::reserve_initial_async(
        ctx.sink_factory.space_ledger(),
        request.save_dir.clone(),
        known_single_pass,
        ctx.safety_floor_bytes,
        true,
        trace_id,
    )
    .await?;
    ctx.toolchain_manager
        .verify_required_tool_async(toolchains, RequiredTool::FfmpegOnly, trace_id)
        .await?;
    let staging =
        StagingCleanupGuard::create_isolated_async(request.save_dir.clone(), trace_id).await?;

    info!(
        trace_id = %trace_id,
        profile_id = %request.profile.id,
        format = ?request.profile.format,
        reserved_bytes = space_guard.reserved_bytes(),
        concurrency = request.max_segment_concurrency,
        "Starting bounded parallel HLS/DASH segment assembly"
    );
    Ok((plans, space_guard, staging))
}

struct StreamMuxCommitCtx<'a> {
    muxer: &'a FfmpegMuxer,
    toolchains: &'a InstalledToolchains,
    mux_req: &'a MuxRequest,
    staging_dir: &'a Path,
    save_dir: PathBuf,
    base_filename: String,
    profile_id: String,
    cancel: &'a CancellationToken,
    trace_id: TraceId,
}

async fn mux_and_commit_stream(ctx: StreamMuxCommitCtx<'_>) -> AppResult<MediaDownloadResult> {
    let out = ctx
        .muxer
        .mux_in_staging(
            ctx.toolchains,
            ctx.mux_req,
            ctx.staging_dir,
            true,
            ctx.cancel,
            ctx.trace_id,
        )
        .await?;
    let (final_path, final_size_bytes) = commit_staged_file_no_overwrite_async(
        out.final_path,
        ctx.save_dir,
        ctx.base_filename,
        ctx.trace_id,
    )
    .await?;
    Ok(MediaDownloadResult {
        final_path,
        final_size_bytes,
        profile_id: ctx.profile_id,
        muxed_with_ffmpeg: true,
        embedded_subtitles: out.embedded_subtitles,
        embedded_chapters: out.embedded_chapters,
    })
}

enum StreamTrackRole {
    Video,
    Audio,
    Subtitle { order: usize, language: String },
}

struct TrackSpawnEnv<'a> {
    ctx: &'a StreamPipelineContext<'a>,
    space_guard: &'a Arc<SpaceReservationGuard>,
    key_cache: &'a Arc<AesKeyCache>,
    auth: &'a crate::models::MediaAuthContext,
    parent_cancel: &'a CancellationToken,
    job_cancel: &'a CancellationToken,
    root_error: &'a Arc<OnceLock<VortexError>>,
    trace_id: TraceId,
}

async fn download_stream_tracks_concurrently(
    ctx: &StreamPipelineContext<'_>,
    space_guard: &Arc<SpaceReservationGuard>,
    staging_dir: &Path,
    request: &StreamDownloadRequest,
    plans: ResolvedTrackPlans,
    parent_cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<CollectedMediaTracks> {
    let expect_video = plans.video.is_some();
    let expect_audio = plans.audio.is_some();
    let per_media_conc = compute_per_track_concurrency(
        request.max_segment_concurrency,
        expect_video,
        expect_audio,
        !plans.subtitles.is_empty(),
    );
    let job_cancel = parent_cancel.child_token();
    let root_error: Arc<OnceLock<VortexError>> = Arc::new(OnceLock::new());
    let key_cache = Arc::new(AesKeyCache::new());
    let env = TrackSpawnEnv {
        ctx,
        space_guard,
        key_cache: &key_cache,
        auth: &request.auth,
        parent_cancel,
        job_cancel: &job_cancel,
        root_error: &root_error,
        trace_id,
    };

    let mut join_set = spawn_all_stream_tracks(&env, staging_dir, plans, per_media_conc);
    let out = collect_media_track_outcomes(
        &mut join_set,
        &job_cancel,
        &root_error,
        "Stream track assembler",
        trace_id,
    )
    .await?;

    if (expect_video && out.video_path.is_none()) || (expect_audio && out.audio_path.is_none()) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Assembled stream tracks are incomplete for the requested profile",
        ));
    }
    Ok(out)
}

fn compute_per_track_concurrency(
    requested: usize,
    expect_video: bool,
    expect_audio: bool,
    has_subtitles: bool,
) -> usize {
    let total_budget = if requested == 0 {
        DEFAULT_SEGMENT_CONCURRENCY
    } else {
        requested.min(MAX_SEGMENT_CONCURRENCY)
    };
    let track_count =
        usize::from(expect_video) + usize::from(expect_audio) + usize::from(has_subtitles);
    (total_budget / track_count.max(1)).max(1)
}

fn spawn_all_stream_tracks(
    env: &TrackSpawnEnv<'_>,
    staging_dir: &Path,
    plans: ResolvedTrackPlans,
    per_media_conc: usize,
) -> JoinSet<AppResult<MediaTrackOutcome>> {
    let mut join_set: JoinSet<AppResult<MediaTrackOutcome>> = JoinSet::new();
    if let Some(plan) = plans.video {
        let dest = staging_dir.join(format!("video.{}", safe_ext(&plan.ext)));
        spawn_segmented_track(
            &mut join_set,
            env,
            plan,
            dest,
            per_media_conc,
            false,
            StreamTrackRole::Video,
        );
    }
    if let Some(plan) = plans.audio {
        let dest = staging_dir.join(format!("audio.{}", safe_ext(&plan.ext)));
        spawn_segmented_track(
            &mut join_set,
            env,
            plan,
            dest,
            per_media_conc,
            false,
            StreamTrackRole::Audio,
        );
    }
    for (order, (language, plan)) in plans.subtitles.into_iter().enumerate() {
        let ext = safe_ext(&plan.ext);
        let is_vtt = matches!(ext.as_str(), "vtt" | "webvtt");
        let dest = staging_dir.join(format!("sub-{order}.{ext}"));
        spawn_segmented_track(
            &mut join_set,
            env,
            plan,
            dest,
            1,
            is_vtt,
            StreamTrackRole::Subtitle { order, language },
        );
    }
    join_set
}

fn spawn_segmented_track(
    join_set: &mut JoinSet<AppResult<MediaTrackOutcome>>,
    env: &TrackSpawnEnv<'_>,
    plan: TrackSegmentPlan,
    dest: PathBuf,
    concurrency: usize,
    normalize_webvtt: bool,
    role: StreamTrackRole,
) {
    let parent_cancel = env.parent_cancel.clone();
    let job_cancel = env.job_cancel.clone();
    let root_error = Arc::clone(env.root_error);
    let hooks = SegmentTransferHooks {
        space_guard: Some(Arc::clone(env.space_guard)),
        normalize_webvtt,
    };
    let job = SegmentTrackJob {
        byte_source: Arc::clone(env.ctx.byte_source),
        sink_factory: Arc::clone(env.ctx.sink_factory),
        key_cache: Arc::clone(env.key_cache),
        plan,
        dest_path: dest.clone(),
        auth: env.auth.clone(),
        concurrency,
        cancel: job_cancel.child_token(),
        trace_id: env.trace_id,
    };
    join_set.spawn(async move {
        if let Err(err) = download_segmented_track_with_hooks(job, hooks).await {
            if !parent_cancel.is_cancelled() && !job_cancel.is_cancelled() {
                let _ = root_error.set(err.clone());
                job_cancel.cancel();
            } else if !parent_cancel.is_cancelled() {
                let _ = root_error.set(err.clone());
            }
            return Err(err);
        }
        Ok(match role {
            StreamTrackRole::Video => MediaTrackOutcome::Video(dest),
            StreamTrackRole::Audio => MediaTrackOutcome::Audio(dest),
            StreamTrackRole::Subtitle { order, language } => MediaTrackOutcome::Subtitle {
                order,
                input: LocalSubtitleInput {
                    language,
                    path: dest,
                },
            },
        })
    });
}

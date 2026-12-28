//! Unified `HLS` & `DASH` streaming pipeline: inspect, dynamic `2x` space reserve, bounded
//! track assembly with `WebVTT` normalization, and sandboxed atomic `FFmpeg` mux (`P2-T08b`, `C3-049`..`C3-052`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{AppResult, ByteSource, FileSinkFactory};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::dash::parse_dash_mpd;
use crate::hls::{HlsPlaylist, parse_hls_playlist};
use crate::models::{AudioTranscodeTarget, MediaAuthContext};
use crate::muxer::{FfmpegMuxer, LocalSubtitleInput, MuxRequest};
use crate::orchestrator::MediaDownloadResult;
use crate::orchestrator_space::SpaceReservationGuard;
use crate::orchestrator_staging::{
    StagingCleanupGuard, commit_staged_file_no_overwrite_async, resolve_base_media_filename,
    safe_ext,
};
use crate::segment_fetcher::{
    AesKeyCache, DEFAULT_SEGMENT_CONCURRENCY, MAX_SEGMENT_CONCURRENCY, SegmentTrackJob,
    SegmentTransferHooks, StreamFetchScope, download_segmented_track_with_hooks,
    fetch_bounded_manifest,
};
use crate::stream_catalog::{
    ResolvedStreamManifest, StreamDownloadRequest, StreamManifestFormat, StreamTrackSource,
    TrackSegmentPlan, build_resolved_dash, build_resolved_hls, derive_manifest_title,
    detect_manifest_format,
};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};

pub(crate) struct StreamPipelineContext<'a> {
    pub(crate) toolchain_manager: &'a Arc<MediaToolchainManager>,
    pub(crate) byte_source: &'a Arc<dyn ByteSource>,
    pub(crate) sink_factory: &'a Arc<dyn FileSinkFactory>,
    pub(crate) muxer: &'a FfmpegMuxer,
    pub(crate) safety_floor_bytes: u64,
}

pub(crate) async fn inspect_stream_manifest_impl(
    byte_source: &Arc<dyn ByteSource>,
    manifest_url: &str,
    auth: &MediaAuthContext,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<ResolvedStreamManifest> {
    let initial_scope = StreamFetchScope::from_url(manifest_url, trace_id)?;
    let fetched = fetch_bounded_manifest(
        byte_source,
        manifest_url,
        auth,
        Some(&initial_scope),
        cancel,
        trace_id,
    )
    .await?;
    let format = detect_manifest_format(
        &fetched.bytes,
        fetched.mime_type.as_deref(),
        &fetched.final_url,
        trace_id,
    )?;
    let title = derive_manifest_title(&fetched.final_url);
    let pinned_https = initial_scope.manifest_is_https || fetched.final_url.starts_with("https://");

    match format {
        StreamManifestFormat::Hls => {
            let parsed = parse_hls_playlist(&fetched.bytes, &fetched.final_url, trace_id)?;
            Ok(build_resolved_hls(
                parsed,
                fetched.final_url,
                title,
                Some(initial_scope.manifest_origin),
                pinned_https,
            ))
        }
        StreamManifestFormat::Dash => {
            let parsed = parse_dash_mpd(&fetched.bytes, &fetched.final_url, trace_id)?;
            Ok(build_resolved_dash(
                &parsed,
                fetched.final_url,
                title,
                Some(initial_scope.manifest_origin),
                pinned_https,
            ))
        }
    }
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

    let result = mux_and_commit_stream(
        ctx.muxer,
        toolchains,
        &mux_req,
        staging.path(),
        request.save_dir,
        base_filename,
        request.profile.id,
        cancel,
        trace_id,
    )
    .await;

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

#[allow(clippy::too_many_arguments)]
async fn mux_and_commit_stream(
    muxer: &FfmpegMuxer,
    toolchains: &InstalledToolchains,
    mux_req: &MuxRequest,
    staging_dir: &Path,
    save_dir: PathBuf,
    base_filename: String,
    profile_id: String,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<MediaDownloadResult> {
    let out = muxer
        .mux_in_staging(toolchains, mux_req, staging_dir, true, cancel, trace_id)
        .await?;
    let (final_path, final_size_bytes) =
        commit_staged_file_no_overwrite_async(out.final_path, save_dir, base_filename, trace_id)
            .await?;
    Ok(MediaDownloadResult {
        final_path,
        final_size_bytes,
        profile_id,
        muxed_with_ffmpeg: true,
        embedded_subtitles: out.embedded_subtitles,
        embedded_chapters: out.embedded_chapters,
    })
}

struct ResolvedTrackPlans {
    video: Option<TrackSegmentPlan>,
    audio: Option<TrackSegmentPlan>,
    subtitles: Vec<(String, TrackSegmentPlan)>,
}

fn estimate_stream_single_pass(request: &StreamDownloadRequest, plans: &ResolvedTrackPlans) -> u64 {
    let plan_est = plans
        .video
        .as_ref()
        .and_then(|p| p.estimated_total_bytes)
        .unwrap_or(0)
        .saturating_add(
            plans
                .audio
                .as_ref()
                .and_then(|p| p.estimated_total_bytes)
                .unwrap_or(0),
        );
    if plan_est > 0 {
        plan_est
    } else {
        request.profile.estimated_size_bytes.unwrap_or(0)
    }
}

async fn resolve_all_plans(
    byte_source: &Arc<dyn ByteSource>,
    request: &StreamDownloadRequest,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<ResolvedTrackPlans> {
    let profile_scope = request
        .profile
        .manifest_origin
        .clone()
        .map(|manifest_origin| StreamFetchScope {
            manifest_origin,
            manifest_is_https: request.profile.manifest_is_https,
        });
    let video = match &request.profile.video {
        Some(src) => Some(
            resolve_track_source(
                byte_source,
                src,
                &request.auth,
                profile_scope.as_ref(),
                cancel,
                trace_id,
            )
            .await?,
        ),
        None => None,
    };
    let audio = match &request.profile.audio {
        Some(src) => Some(
            resolve_track_source(
                byte_source,
                src,
                &request.auth,
                profile_scope.as_ref(),
                cancel,
                trace_id,
            )
            .await?,
        ),
        None => None,
    };
    let mut subtitles = Vec::with_capacity(request.selected_subtitles.len());
    for sub in &request.selected_subtitles {
        let plan = resolve_track_source(
            byte_source,
            &sub.source,
            &request.auth,
            profile_scope.as_ref(),
            cancel,
            trace_id,
        )
        .await?;
        subtitles.push((
            sub.language.clone().unwrap_or_else(|| "und".to_owned()),
            plan,
        ));
    }
    Ok(ResolvedTrackPlans {
        video,
        audio,
        subtitles,
    })
}

async fn resolve_track_source(
    byte_source: &Arc<dyn ByteSource>,
    source: &StreamTrackSource,
    auth: &MediaAuthContext,
    scope: Option<&StreamFetchScope>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<TrackSegmentPlan> {
    match source {
        StreamTrackSource::Resolved(plan) => Ok(plan.clone()),
        StreamTrackSource::MultiPeriod(multi) => multi.flatten(trace_id),
        StreamTrackSource::HlsPlaylistUrl { url, bandwidth_bps } => {
            let fetched =
                fetch_bounded_manifest(byte_source, url, auth, scope, cancel, trace_id).await?;
            match parse_hls_playlist(&fetched.bytes, &fetched.final_url, trace_id)? {
                HlsPlaylist::Media(media) => {
                    let plan = TrackSegmentPlan::from_hls_media(&media, *bandwidth_bps);
                    Ok(match scope {
                        Some(s) => plan.with_manifest_scope(
                            Some(s.manifest_origin.clone()),
                            s.manifest_is_https,
                        ),
                        None => plan,
                    })
                }
                HlsPlaylist::Master(_) => Err(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    trace_id,
                    "Expected HLS media playlist for variant, received nested master playlist",
                )),
            }
        }
    }
}

#[derive(Default)]
struct AssembledTracks {
    video_path: Option<PathBuf>,
    audio_path: Option<PathBuf>,
    subtitles: Vec<LocalSubtitleInput>,
}

enum AssembledOutcome {
    Video(PathBuf),
    Audio(PathBuf),
    Subtitle(usize, LocalSubtitleInput),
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
    auth: &'a MediaAuthContext,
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
) -> AppResult<AssembledTracks> {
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
    collect_assembled_tracks(
        &mut join_set,
        expect_video,
        expect_audio,
        &job_cancel,
        &root_error,
        trace_id,
    )
    .await
}

fn compute_per_track_concurrency(
    requested: usize,
    expect_video: bool,
    expect_audio: bool,
    has_subtitles: bool,
) -> usize {
    // Cap aggregate concurrency across video + audio + subtitle tracks (`C3-052`).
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
) -> JoinSet<AppResult<AssembledOutcome>> {
    let mut join_set: JoinSet<AppResult<AssembledOutcome>> = JoinSet::new();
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
    join_set: &mut JoinSet<AppResult<AssembledOutcome>>,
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
            StreamTrackRole::Video => AssembledOutcome::Video(dest),
            StreamTrackRole::Audio => AssembledOutcome::Audio(dest),
            StreamTrackRole::Subtitle { order, language } => AssembledOutcome::Subtitle(
                order,
                LocalSubtitleInput {
                    language,
                    path: dest,
                },
            ),
        })
    });
}

async fn collect_assembled_tracks(
    join_set: &mut JoinSet<AppResult<AssembledOutcome>>,
    expect_video: bool,
    expect_audio: bool,
    job_cancel: &CancellationToken,
    root_error: &OnceLock<VortexError>,
    trace_id: TraceId,
) -> AppResult<AssembledTracks> {
    let mut out = AssembledTracks::default();
    let mut ordered_subs = Vec::new();
    let mut fallback_err: Option<VortexError> = None;

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(AssembledOutcome::Video(p))) => out.video_path = Some(p),
            Ok(Ok(AssembledOutcome::Audio(p))) => out.audio_path = Some(p),
            Ok(Ok(AssembledOutcome::Subtitle(idx, s))) => ordered_subs.push((idx, s)),
            Ok(Err(err)) => {
                if fallback_err.is_none() {
                    fallback_err = Some(err);
                    job_cancel.cancel();
                }
            }
            Err(join_err) => {
                let panic_err = VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("Stream track assembler panicked: {join_err}"),
                );
                let _ = root_error.set(panic_err.clone());
                if fallback_err.is_none() {
                    fallback_err = Some(panic_err);
                    job_cancel.cancel();
                }
            }
        }
    }

    if let Some(root) = root_error.get() {
        return Err(root.clone());
    }
    if let Some(err) = fallback_err {
        return Err(err);
    }

    ordered_subs.sort_by_key(|(idx, _)| *idx);
    out.subtitles = ordered_subs.into_iter().map(|(_, s)| s).collect();

    if (expect_video && out.video_path.is_none()) || (expect_audio && out.audio_path.is_none()) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Assembled stream tracks are incomplete for the requested profile",
        ));
    }
    Ok(out)
}

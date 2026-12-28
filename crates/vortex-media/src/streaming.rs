//! Unified `HLS` & `DASH` streaming pipeline: inspect, reserve disk, fetch tracks, and atomic `FFmpeg` mux (`P2-T08b`).

use std::path::PathBuf;
use std::sync::Arc;

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{AppResult, ByteSource, FileSinkFactory, VolumeSpaceLedger};
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::dash::parse_dash_mpd;
use crate::hls::{HlsPlaylist, parse_hls_playlist};
use crate::models::{AudioTranscodeTarget, MediaAuthContext};
use crate::muxer::{FfmpegMuxer, LocalSubtitleInput, MuxRequest};
use crate::orchestrator::{MediaDownloadResult, SpaceReservationGuard, safe_ext};
use crate::segment_checkpoint::ckpt_path_for;
use crate::segment_fetcher::{
    AesKeyCache, DEFAULT_SEGMENT_CONCURRENCY, SegmentTrackJob, StreamFetchScope,
    download_segmented_track, fetch_bounded_manifest,
};
use crate::stream_catalog::{
    ResolvedStreamManifest, StreamDownloadRequest, StreamManifestFormat, StreamTrackSource,
    TrackSegmentPlan, build_resolved_dash, build_resolved_hls, derive_manifest_title,
    detect_manifest_format,
};
use crate::toolchain::{
    InstalledToolchains, MediaToolchainManager, ensure_no_reparse_components, ensure_safe_directory,
};
use crate::track_transfer::purge_paths;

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
    ensure_safe_directory(&request.save_dir, &[], trace_id)?;
    let final_filename = resolve_stream_filename(&request)?;
    let final_path = FilenameSanitizer::safe_join(&request.save_dir, &final_filename)?;
    ensure_no_reparse_components(&final_path, trace_id)?;

    // Resolve lazy HLS media playlists upfront so DRM (`VTX-SEC-002`), live streams, or unsafe
    // segment/key URLs fail before any segment download begins.
    let plans = resolve_all_plans(ctx.byte_source, &request, cancel, trace_id).await?;
    if plans.video.is_none() && plans.audio.is_none() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Selected stream profile contains neither video nor audio track",
        ));
    }

    let _space_guard = reserve_stream_disk_space(
        ctx.sink_factory.space_ledger(),
        &request,
        plans.video.as_ref(),
        plans.audio.as_ref(),
        ctx.safety_floor_bytes,
        trace_id,
    )?;
    ctx.toolchain_manager
        .verify_installed(toolchains, trace_id)?;

    info!(
        trace_id = %trace_id,
        profile_id = %request.profile.id,
        format = ?request.profile.format,
        concurrency = request.max_segment_concurrency,
        "Starting bounded parallel HLS/DASH segment assembly"
    );

    let assembled =
        download_stream_tracks_concurrently(ctx, &request, plans, cancel, trace_id).await?;
    let mux_req = MuxRequest {
        video_path: assembled.video_path,
        audio_path: assembled.audio_path,
        subtitles: assembled.subtitles,
        chapters: request.chapters.clone(),
        audio_transcode: AudioTranscodeTarget::Copy,
        final_path,
        cleanup_temp_inputs: true,
    };

    match ctx.muxer.mux(toolchains, &mux_req, cancel, trace_id).await {
        Ok(out) => Ok(MediaDownloadResult {
            final_path: out.final_path,
            final_size_bytes: out.final_size_bytes,
            profile_id: request.profile.id,
            muxed_with_ffmpeg: true,
            embedded_subtitles: mux_req.subtitles.len(),
            embedded_chapters: request.chapters.len(),
        }),
        Err(err) => {
            purge_mux_inputs(&mux_req, trace_id).await;
            Err(err)
        }
    }
}

struct ResolvedTrackPlans {
    video: Option<TrackSegmentPlan>,
    audio: Option<TrackSegmentPlan>,
    subtitles: Vec<(String, TrackSegmentPlan)>,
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

fn reserve_stream_disk_space(
    ledger: Arc<dyn VolumeSpaceLedger>,
    request: &StreamDownloadRequest,
    video_plan: Option<&TrackSegmentPlan>,
    audio_plan: Option<&TrackSegmentPlan>,
    safety_floor_bytes: u64,
    trace_id: TraceId,
) -> AppResult<SpaceReservationGuard> {
    let plan_est = video_plan
        .and_then(|p| p.estimated_total_bytes)
        .unwrap_or(0)
        .saturating_add(
            audio_plan
                .and_then(|p| p.estimated_total_bytes)
                .unwrap_or(0),
        );
    let single_pass = if plan_est > 0 {
        plan_est
    } else {
        request.profile.estimated_size_bytes.unwrap_or(0)
    };
    if single_pass > 0 {
        ledger.check_file_size_supported(&request.save_dir, single_pass, trace_id)?;
    }
    let reservation_id = ledger.reserve(
        &request.save_dir,
        single_pass.saturating_mul(2),
        safety_floor_bytes,
        trace_id,
    )?;
    Ok(SpaceReservationGuard {
        ledger,
        reservation_id,
    })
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
    key_cache: &'a Arc<AesKeyCache>,
    auth: &'a MediaAuthContext,
    cancel: &'a CancellationToken,
    trace_id: TraceId,
}

async fn download_stream_tracks_concurrently(
    ctx: &StreamPipelineContext<'_>,
    request: &StreamDownloadRequest,
    plans: ResolvedTrackPlans,
    parent_cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<AssembledTracks> {
    let job_cancel = parent_cancel.child_token();
    let key_cache = Arc::new(AesKeyCache::new());
    let concurrency = if request.max_segment_concurrency == 0 {
        DEFAULT_SEGMENT_CONCURRENCY
    } else {
        request.max_segment_concurrency
    };
    let env = TrackSpawnEnv {
        ctx,
        key_cache: &key_cache,
        auth: &request.auth,
        cancel: &job_cancel,
        trace_id,
    };
    let mut temp_paths = Vec::new();
    let mut join_set: JoinSet<AppResult<AssembledOutcome>> = JoinSet::new();

    if let Some(plan) = plans.video {
        let dest = request.save_dir.join(format!(
            ".vortex-stream-{trace_id}-video.{}",
            safe_ext(&plan.ext)
        ));
        temp_paths.push(dest.clone());
        spawn_segmented_track(
            &mut join_set,
            &env,
            plan,
            dest,
            concurrency,
            StreamTrackRole::Video,
        );
    }
    if let Some(plan) = plans.audio {
        let dest = request.save_dir.join(format!(
            ".vortex-stream-{trace_id}-audio.{}",
            safe_ext(&plan.ext)
        ));
        temp_paths.push(dest.clone());
        spawn_segmented_track(
            &mut join_set,
            &env,
            plan,
            dest,
            concurrency,
            StreamTrackRole::Audio,
        );
    }
    for (order, (language, plan)) in plans.subtitles.into_iter().enumerate() {
        let dest = request.save_dir.join(format!(
            ".vortex-stream-{trace_id}-sub-{order}.{}",
            safe_ext(&plan.ext)
        ));
        temp_paths.push(dest.clone());
        spawn_segmented_track(
            &mut join_set,
            &env,
            plan,
            dest,
            2,
            StreamTrackRole::Subtitle { order, language },
        );
    }

    collect_assembled_tracks(&mut join_set, &temp_paths, &job_cancel, trace_id).await
}

fn spawn_segmented_track(
    join_set: &mut JoinSet<AppResult<AssembledOutcome>>,
    env: &TrackSpawnEnv<'_>,
    plan: TrackSegmentPlan,
    dest: PathBuf,
    concurrency: usize,
    role: StreamTrackRole,
) {
    let job = SegmentTrackJob {
        byte_source: Arc::clone(env.ctx.byte_source),
        sink_factory: Arc::clone(env.ctx.sink_factory),
        key_cache: Arc::clone(env.key_cache),
        plan,
        dest_path: dest.clone(),
        auth: env.auth.clone(),
        concurrency,
        cancel: env.cancel.clone(),
        trace_id: env.trace_id,
    };
    join_set.spawn(async move {
        download_segmented_track(job).await?;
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
    temp_paths: &[PathBuf],
    job_cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<AssembledTracks> {
    let mut out = AssembledTracks::default();
    let mut ordered_subs = Vec::new();
    let mut first_err: Option<VortexError> = None;

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(AssembledOutcome::Video(p))) => out.video_path = Some(p),
            Ok(Ok(AssembledOutcome::Audio(p))) => out.audio_path = Some(p),
            Ok(Ok(AssembledOutcome::Subtitle(idx, s))) => ordered_subs.push((idx, s)),
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                    job_cancel.cancel();
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("Stream track assembler panicked: {join_err}"),
                    ));
                    job_cancel.cancel();
                }
            }
        }
    }

    if let Some(err) = first_err {
        let mut all_temp = Vec::with_capacity(temp_paths.len().saturating_mul(2));
        for p in temp_paths {
            all_temp.push(p.clone());
            all_temp.push(ckpt_path_for(p));
        }
        purge_paths(&all_temp, trace_id).await;
        return Err(err);
    }
    ordered_subs.sort_by_key(|(idx, _)| *idx);
    out.subtitles = ordered_subs.into_iter().map(|(_, s)| s).collect();
    Ok(out)
}

fn resolve_stream_filename(request: &StreamDownloadRequest) -> AppResult<String> {
    if let Some(explicit) = &request.output_filename {
        return FilenameSanitizer::validate_strict_filename(explicit);
    }
    let clean_stem = FilenameSanitizer::sanitize_untrusted(&request.title);
    let ext = safe_ext(&request.profile.container_ext);
    Ok(FilenameSanitizer::sanitize_untrusted(&format!(
        "{clean_stem}.{ext}"
    )))
}

async fn purge_mux_inputs(req: &MuxRequest, trace_id: TraceId) {
    let mut paths = Vec::new();
    if let Some(v) = &req.video_path {
        paths.push(v.clone());
    }
    if let Some(a) = &req.audio_path {
        paths.push(a.clone());
    }
    for s in &req.subtitles {
        paths.push(s.path.clone());
    }
    purge_paths(&paths, trace_id).await;
}

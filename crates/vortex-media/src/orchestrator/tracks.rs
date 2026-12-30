//! Parallel track coordinator with upfront pre-spawn URL validation, isolated per-track child
//! cancellation tokens, and deterministic `OnceLock` root-cause error preservation (`C3-050`, `C3-052`, `C3-054`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, FileSinkFactory, ResourceRequest};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::media_paths::{CollectedMediaTracks, MediaTrackOutcome, collect_media_track_outcomes};
use crate::models::QualityProfileKind;
use crate::muxer::LocalSubtitleInput;
use crate::orchestrator::MediaDownloadRequest;
use crate::orchestrator::space::SpaceReservationGuard;
use crate::orchestrator::staging::safe_ext;
use crate::track_transfer::{TrackDownloadJob, build_track_request, download_single_track_capped};

pub(crate) struct ProfileTrackRunCtx<'a> {
    pub(crate) byte_source: &'a Arc<dyn ByteSource>,
    pub(crate) sink_factory: &'a Arc<dyn FileSinkFactory>,
    pub(crate) space_guard: &'a Arc<SpaceReservationGuard>,
    pub(crate) staging_dir: &'a Path,
    pub(crate) request: &'a MediaDownloadRequest,
    pub(crate) max_workers_per_track: usize,
    pub(crate) parent_cancel: &'a CancellationToken,
    pub(crate) trace_id: TraceId,
}

enum TrackKind {
    Video,
    Audio,
    Subtitle { order: usize, language: String },
}

struct PreparedTrackSpec {
    req: ResourceRequest,
    dest_path: PathBuf,
    max_workers: usize,
    kind: TrackKind,
}

struct SpawnTrackEnv<'a> {
    byte_source: &'a Arc<dyn ByteSource>,
    sink_factory: &'a Arc<dyn FileSinkFactory>,
    space_guard: &'a Arc<SpaceReservationGuard>,
    parent_cancel: &'a CancellationToken,
    job_cancel: &'a CancellationToken,
    root_error: &'a Arc<OnceLock<VortexError>>,
    trace_id: TraceId,
}

/// Validates ALL track & subtitle URLs strictly BEFORE spawning any concurrent download tasks,
/// executes every track under an isolated child `CancellationToken`, and preserves the exact
/// first root-cause [`VortexError`] via `OnceLock` (`C3-050`, `C3-052`, `C3-054`).
pub(crate) async fn download_profile_tracks_concurrently(
    ctx: &ProfileTrackRunCtx<'_>,
) -> AppResult<CollectedMediaTracks> {
    let specs = prepare_all_track_specs(
        ctx.staging_dir,
        ctx.request,
        ctx.max_workers_per_track,
        ctx.trace_id,
    )?;
    let job_cancel = ctx.parent_cancel.child_token();
    let root_error: Arc<OnceLock<VortexError>> = Arc::new(OnceLock::new());
    let mut join_set: JoinSet<AppResult<MediaTrackOutcome>> = JoinSet::new();

    let spawn_env = SpawnTrackEnv {
        byte_source: ctx.byte_source,
        sink_factory: ctx.sink_factory,
        space_guard: ctx.space_guard,
        parent_cancel: ctx.parent_cancel,
        job_cancel: &job_cancel,
        root_error: &root_error,
        trace_id: ctx.trace_id,
    };
    for spec in specs {
        spawn_prepared_track(&mut join_set, &spawn_env, spec);
    }

    let out = collect_media_track_outcomes(
        &mut join_set,
        &job_cancel,
        &root_error,
        "Media track worker task",
        ctx.trace_id,
    )
    .await?;

    if matches!(
        ctx.request.profile.kind,
        QualityProfileKind::SplitVideoAudio
    ) && (out.video_path.is_none() || out.audio_path.is_none())
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            ctx.trace_id,
            "Split video+audio profile is missing either video or audio track",
        ));
    }

    Ok(out)
}

fn prepare_all_track_specs(
    staging_dir: &Path,
    request: &MediaDownloadRequest,
    max_workers_per_track: usize,
    trace_id: TraceId,
) -> AppResult<Vec<PreparedTrackSpec>> {
    let workers = max_workers_per_track.max(1);
    let mut specs = Vec::new();

    if let Some(src) = &request.profile.video {
        let req = build_track_request(&src.url, &src.http_headers, &request.auth, trace_id)?;
        specs.push(PreparedTrackSpec {
            req,
            dest_path: staging_dir.join(format!("video.{}", safe_ext(&src.ext))),
            max_workers: workers,
            kind: TrackKind::Video,
        });
    }

    if let Some(src) = &request.profile.audio {
        let req = build_track_request(&src.url, &src.http_headers, &request.auth, trace_id)?;
        specs.push(PreparedTrackSpec {
            req,
            dest_path: staging_dir.join(format!("audio.{}", safe_ext(&src.ext))),
            max_workers: workers,
            kind: TrackKind::Audio,
        });
    }

    for (order, sub) in request.selected_subtitles.iter().enumerate() {
        let req = build_track_request(&sub.url, &BTreeMap::new(), &request.auth, trace_id)?;
        specs.push(PreparedTrackSpec {
            req,
            dest_path: staging_dir.join(format!("sub-{order}.{}", safe_ext(&sub.ext))),
            max_workers: 1,
            kind: TrackKind::Subtitle {
                order,
                language: sub.language.clone(),
            },
        });
    }

    Ok(specs)
}

fn spawn_prepared_track(
    join_set: &mut JoinSet<AppResult<MediaTrackOutcome>>,
    env: &SpawnTrackEnv<'_>,
    spec: PreparedTrackSpec,
) {
    let parent_cancel = env.parent_cancel.clone();
    let job_cancel = env.job_cancel.clone();
    let root_error = Arc::clone(env.root_error);
    let dest_path = spec.dest_path;
    let kind = spec.kind;
    let job = TrackDownloadJob {
        byte_source: Arc::clone(env.byte_source),
        sink_factory: Arc::clone(env.sink_factory),
        space_guard: Some(Arc::clone(env.space_guard)),
        req: spec.req,
        dest_path: dest_path.clone(),
        max_workers: spec.max_workers,
        cancel: job_cancel.child_token(),
        trace_id: env.trace_id,
    };

    join_set.spawn(async move {
        if let Err(err) = download_single_track_capped(job).await {
            if !parent_cancel.is_cancelled() && !job_cancel.is_cancelled() {
                let _ = root_error.set(err.clone());
                job_cancel.cancel();
            } else if !parent_cancel.is_cancelled() {
                let _ = root_error.set(err.clone());
            }
            return Err(err);
        }
        Ok(match kind {
            TrackKind::Video => MediaTrackOutcome::Video(dest_path),
            TrackKind::Audio => MediaTrackOutcome::Audio(dest_path),
            TrackKind::Subtitle { order, language } => MediaTrackOutcome::Subtitle {
                order,
                input: LocalSubtitleInput {
                    language,
                    path: dest_path,
                },
            },
        })
    });
}

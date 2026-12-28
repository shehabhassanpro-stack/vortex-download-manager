//! Parallel track coordinator with upfront pre-spawn URL validation, isolated per-track child
//! cancellation tokens, and deterministic `OnceLock` root-cause error preservation (`C3-050`, `C3-052`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, FileSinkFactory, ResourceRequest};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::QualityProfileKind;
use crate::muxer::LocalSubtitleInput;
use crate::orchestrator::MediaDownloadRequest;
use crate::orchestrator_space::SpaceReservationGuard;
use crate::orchestrator_staging::safe_ext;
use crate::track_transfer::{TrackDownloadJob, build_track_request, download_single_track_capped};

#[derive(Default)]
pub(crate) struct DownloadedTracks {
    pub(crate) video_path: Option<PathBuf>,
    pub(crate) audio_path: Option<PathBuf>,
    pub(crate) subtitles: Vec<LocalSubtitleInput>,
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

enum TrackOutcome {
    Video(PathBuf),
    Audio(PathBuf),
    Subtitle {
        order: usize,
        input: LocalSubtitleInput,
    },
}

/// Validates ALL track & subtitle URLs strictly BEFORE spawning any concurrent download tasks,
/// executes every track under an isolated child `CancellationToken`, and preserves the exact
/// first root-cause [`VortexError`] via `OnceLock` before cancelling sibling tracks (`C3-050`, `C3-052`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn download_profile_tracks_concurrently(
    byte_source: &Arc<dyn ByteSource>,
    sink_factory: &Arc<dyn FileSinkFactory>,
    space_guard: &Arc<SpaceReservationGuard>,
    staging_dir: &Path,
    request: &MediaDownloadRequest,
    max_workers_per_track: usize,
    parent_cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<DownloadedTracks> {
    let specs = prepare_all_track_specs(staging_dir, request, max_workers_per_track, trace_id)?;
    let job_cancel = parent_cancel.child_token();
    let root_error: Arc<OnceLock<VortexError>> = Arc::new(OnceLock::new());
    let mut join_set: JoinSet<AppResult<TrackOutcome>> = JoinSet::new();

    for spec in specs {
        spawn_prepared_track(
            &mut join_set,
            Arc::clone(byte_source),
            Arc::clone(sink_factory),
            Arc::clone(space_guard),
            spec,
            parent_cancel.clone(),
            job_cancel.clone(),
            Arc::clone(&root_error),
            trace_id,
        );
    }

    collect_track_outcomes(
        &mut join_set,
        request.profile.kind,
        &job_cancel,
        &root_error,
        trace_id,
    )
    .await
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

#[allow(clippy::too_many_arguments)]
fn spawn_prepared_track(
    join_set: &mut JoinSet<AppResult<TrackOutcome>>,
    byte_source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
    space_guard: Arc<SpaceReservationGuard>,
    spec: PreparedTrackSpec,
    parent_cancel: CancellationToken,
    job_cancel: CancellationToken,
    root_error: Arc<OnceLock<VortexError>>,
    trace_id: TraceId,
) {
    let track_cancel = job_cancel.child_token();
    let dest_path = spec.dest_path;
    let kind = spec.kind;
    let job = TrackDownloadJob {
        byte_source,
        sink_factory,
        space_guard: Some(space_guard),
        req: spec.req,
        dest_path: dest_path.clone(),
        max_workers: spec.max_workers,
        cancel: track_cancel,
        trace_id,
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
            TrackKind::Video => TrackOutcome::Video(dest_path),
            TrackKind::Audio => TrackOutcome::Audio(dest_path),
            TrackKind::Subtitle { order, language } => TrackOutcome::Subtitle {
                order,
                input: LocalSubtitleInput {
                    language,
                    path: dest_path,
                },
            },
        })
    });
}

async fn collect_track_outcomes(
    join_set: &mut JoinSet<AppResult<TrackOutcome>>,
    kind: QualityProfileKind,
    job_cancel: &CancellationToken,
    root_error: &OnceLock<VortexError>,
    trace_id: TraceId,
) -> AppResult<DownloadedTracks> {
    let mut out = DownloadedTracks::default();
    let mut ordered_subs: Vec<(usize, LocalSubtitleInput)> = Vec::new();
    let mut fallback_err: Option<VortexError> = None;

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(TrackOutcome::Video(p))) => out.video_path = Some(p),
            Ok(Ok(TrackOutcome::Audio(p))) => out.audio_path = Some(p),
            Ok(Ok(TrackOutcome::Subtitle { order, input })) => ordered_subs.push((order, input)),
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
                    format!("Media track worker task panicked: {join_err}"),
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

    if matches!(kind, QualityProfileKind::SplitVideoAudio)
        && (out.video_path.is_none() || out.audio_path.is_none())
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Split video+audio profile is missing either video or audio track",
        ));
    }

    Ok(out)
}

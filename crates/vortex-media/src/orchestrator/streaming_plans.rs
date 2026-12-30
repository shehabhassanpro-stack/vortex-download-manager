//! Manifest inspection and per-track `HLS`/`DASH` plan resolution for [`crate::orchestrator`]
//! (`P2-T08b`, `C3-043`, `C3-054`).

use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::dash::parse_dash_mpd;
use crate::hls::{HlsPlaylist, parse_hls_playlist};
use crate::models::MediaAuthContext;
use crate::segment_fetcher::{StreamFetchScope, fetch_bounded_manifest};
use crate::stream_catalog::{
    ResolvedStreamManifest, StreamDownloadRequest, StreamManifestFormat, StreamTrackSource,
    TrackSegmentPlan, build_resolved_dash, build_resolved_hls, derive_manifest_title,
    detect_manifest_format,
};

pub(crate) struct ResolvedTrackPlans {
    pub(crate) video: Option<TrackSegmentPlan>,
    pub(crate) audio: Option<TrackSegmentPlan>,
    pub(crate) subtitles: Vec<(String, TrackSegmentPlan)>,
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

pub(crate) fn estimate_stream_single_pass(
    request: &StreamDownloadRequest,
    plans: &ResolvedTrackPlans,
) -> u64 {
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

pub(crate) async fn resolve_all_plans(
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

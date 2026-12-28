//! Multi-`<Period>` `MPEG-DASH` catalog aggregation and continuity pairing (`C3-040`).

use vortex_domain::OriginKey;

use crate::dash::{DashManifest, DashMediaKind, DashPeriod, DashRepresentation};
use crate::stream_catalog::{
    ResolvedStreamManifest, StreamManifestFormat, StreamProfile, StreamSubtitleOption,
    StreamTrackSource, format_quality_label,
};
use crate::stream_plan::{
    MultiPeriodTrackPlan, TrackSegmentPlan, estimate_bytes_from_bitrate, origin_and_https_from_url,
    sniff_container_ext,
};

pub(crate) fn build_resolved_dash(
    manifest: &DashManifest,
    source_url: String,
    sanitized_title: String,
    pinned_origin: Option<OriginKey>,
    pinned_https: bool,
) -> ResolvedStreamManifest {
    let (derived_origin, derived_https) = origin_and_https_from_url(&source_url);
    let manifest_origin = pinned_origin.or(derived_origin);
    let manifest_is_https = pinned_https || derived_https;

    let Some(first_period) = manifest.periods.first() else {
        return ResolvedStreamManifest {
            format: StreamManifestFormat::Dash,
            source_url,
            sanitized_title,
            duration_secs: manifest.duration_secs,
            profiles: Vec::new(),
            subtitles: Vec::new(),
        };
    };

    let (total_dur_ms, total_dur_secs) = compute_manifest_total_duration(manifest);
    let (mut videos, mut audios, texts) = partition_dash_reps(first_period);
    videos.sort_by(|a, b| {
        b.height
            .cmp(&a.height)
            .then_with(|| b.bandwidth.cmp(&a.bandwidth))
    });
    audios.sort_by_key(|a| std::cmp::Reverse(a.bandwidth));
    let best_audio = audios.first().copied();

    let scope = DashScope {
        manifest,
        total_dur_ms,
        total_dur_secs,
        origin: manifest_origin.as_ref(),
        is_https: manifest_is_https,
    };

    let mut profiles: Vec<StreamProfile> = videos
        .iter()
        .map(|v| build_dash_video_profile(v, best_audio, &scope))
        .collect();
    if let Some(a) = best_audio {
        profiles.push(build_dash_audio_profile(a, &scope));
    }

    let subtitles = build_dash_subtitles(&texts, &scope);

    ResolvedStreamManifest {
        format: StreamManifestFormat::Dash,
        source_url,
        sanitized_title,
        duration_secs: total_dur_secs,
        profiles,
        subtitles,
    }
}

struct DashScope<'a> {
    manifest: &'a DashManifest,
    total_dur_ms: Option<u128>,
    total_dur_secs: Option<f64>,
    origin: Option<&'a OriginKey>,
    is_https: bool,
}

fn compute_manifest_total_duration(manifest: &DashManifest) -> (Option<u128>, Option<f64>) {
    if manifest.periods.len() <= 1 {
        let ms = manifest
            .periods
            .first()
            .and_then(|p| p.duration_ms)
            .or(manifest.duration_ms);
        return (ms, ms_to_secs(ms).or(manifest.duration_secs));
    }

    let all_have_ms = manifest.periods.iter().all(|p| p.duration_ms.is_some());
    let all_inherited_mpd = manifest.duration_ms.is_some()
        && manifest
            .periods
            .iter()
            .all(|p| p.duration_ms == manifest.duration_ms);

    let total_ms = if all_inherited_mpd {
        manifest.duration_ms
    } else if all_have_ms {
        manifest
            .periods
            .iter()
            .filter_map(|p| p.duration_ms)
            .try_fold(0_u128, u128::checked_add)
            .or(manifest.duration_ms)
    } else {
        manifest.duration_ms
    };
    (total_ms, ms_to_secs(total_ms).or(manifest.duration_secs))
}

#[allow(clippy::cast_precision_loss)]
fn ms_to_secs(ms: Option<u128>) -> Option<f64> {
    ms.filter(|&v| v > 0).map(|v| (v as f64) / 1_000.0)
}

fn build_dash_video_profile(
    v: &DashRepresentation,
    best_audio: Option<&DashRepresentation>,
    scope: &DashScope<'_>,
) -> StreamProfile {
    let v_src = aggregate_rep_across_periods(v, DashMediaKind::Video, scope);
    let a_src = best_audio.map(|a| aggregate_rep_across_periods(a, DashMediaKind::Audio, scope));

    let total_bw = v
        .bandwidth
        .saturating_add(best_audio.map_or(0, |a| a.bandwidth));
    let v_ext = track_source_ext(&v_src);
    let a_ext = a_src.as_ref().map(track_source_ext);
    let container_ext = if v_ext == "webm" && a_ext.is_none_or(|e| e == "webm") {
        "webm".to_owned()
    } else if v_ext == "webm" || a_ext == Some("webm") {
        "mkv".to_owned()
    } else {
        sniff_container_ext(v.codecs.as_deref(), v.mime_type.as_deref(), None, false).to_owned()
    };
    let id = match best_audio {
        Some(a) => format!("dash-{}+{}", v.id, a.id),
        None => format!("dash-{}", v.id),
    };
    StreamProfile {
        id,
        label: format_quality_label(v.height, v.frame_rate, Some(v.bandwidth)),
        format: StreamManifestFormat::Dash,
        container_ext,
        width: v.width,
        height: v.height,
        frame_rate: v.frame_rate,
        bandwidth: Some(total_bw),
        codecs: v.codecs.clone(),
        estimated_size_bytes: estimate_bytes_from_bitrate(Some(total_bw), scope.total_dur_secs),
        video: Some(v_src),
        audio: a_src,
        has_muxed_audio: false,
        manifest_origin: scope.origin.cloned(),
        manifest_is_https: scope.is_https,
    }
}

fn build_dash_audio_profile(a: &DashRepresentation, scope: &DashScope<'_>) -> StreamProfile {
    let a_src = aggregate_rep_across_periods(a, DashMediaKind::Audio, scope);
    let container_ext =
        sniff_container_ext(a.codecs.as_deref(), a.mime_type.as_deref(), None, true).to_owned();
    StreamProfile {
        id: format!("dash-audio-{}", a.id),
        label: "Audio".to_owned(),
        format: StreamManifestFormat::Dash,
        container_ext,
        width: None,
        height: None,
        frame_rate: None,
        bandwidth: Some(a.bandwidth),
        codecs: a.codecs.clone(),
        estimated_size_bytes: a_src.estimated_bytes(),
        video: None,
        audio: Some(a_src),
        has_muxed_audio: false,
        manifest_origin: scope.origin.cloned(),
        manifest_is_https: scope.is_https,
    }
}

fn build_dash_subtitles(
    first_period_texts: &[&DashRepresentation],
    scope: &DashScope<'_>,
) -> Vec<StreamSubtitleOption> {
    first_period_texts
        .iter()
        .map(|t| StreamSubtitleOption {
            id: format!("dash-sub-{}", t.id),
            language: t.language.clone(),
            name: t.language.clone().unwrap_or_else(|| t.id.clone()),
            source: aggregate_rep_across_periods(t, DashMediaKind::Text, scope),
        })
        .collect()
}

fn aggregate_rep_across_periods(
    anchor: &DashRepresentation,
    kind: DashMediaKind,
    scope: &DashScope<'_>,
) -> StreamTrackSource {
    if scope.manifest.periods.len() <= 1 {
        let p_dur = scope
            .manifest
            .periods
            .first()
            .and_then(|p| p.duration_secs)
            .or(scope.total_dur_secs);
        let plan = TrackSegmentPlan::from_dash_representation_scoped(
            anchor,
            p_dur,
            scope.origin.cloned(),
            scope.is_https,
        );
        return StreamTrackSource::Resolved(plan);
    }

    let mut period_plans = Vec::with_capacity(scope.manifest.periods.len());
    for (idx, period) in scope.manifest.periods.iter().enumerate() {
        let matched = if idx == 0 {
            Some(anchor)
        } else {
            find_matching_rep_in_period(period, anchor, kind)
        };
        if let Some(rep) = matched {
            let p_dur = period.duration_secs.or(scope.total_dur_secs);
            period_plans.push(TrackSegmentPlan::from_dash_representation_scoped(
                rep,
                p_dur,
                scope.origin.cloned(),
                scope.is_https,
            ));
        }
    }

    if period_plans.len() == 1
        && let Some(single) = period_plans.pop()
    {
        return StreamTrackSource::Resolved(single);
    }

    let ext = period_plans
        .first()
        .map_or_else(|| "mp4".to_owned(), |p| p.ext.clone());
    let est_sum = period_plans.iter().try_fold(0_u64, |acc, p| {
        p.estimated_total_bytes.map(|b| acc.saturating_add(b))
    });
    StreamTrackSource::MultiPeriod(MultiPeriodTrackPlan {
        periods: period_plans,
        total_duration_ms: scope.total_dur_ms,
        ext,
        estimated_total_bytes: est_sum
            .or_else(|| estimate_bytes_from_bitrate(Some(anchor.bandwidth), scope.total_dur_secs)),
        manifest_origin: scope.origin.cloned(),
        manifest_is_https: scope.is_https,
    })
}

fn find_matching_rep_in_period<'a>(
    period: &'a DashPeriod,
    anchor: &DashRepresentation,
    kind: DashMediaKind,
) -> Option<&'a DashRepresentation> {
    let candidates: Vec<&DashRepresentation> = period
        .adaptation_sets
        .iter()
        .flat_map(|a| a.representations.iter())
        .filter(|r| r.kind == kind)
        .collect();
    if candidates.is_empty() {
        return None;
    }

    // 1. Strict continuity match: `(mime_type, codecs_prefix, width, height, lang)`.
    let anchor_key = continuity_key(anchor);
    if let Some(exact) = candidates
        .iter()
        .copied()
        .filter(|r| continuity_key(r) == anchor_key)
        .max_by_key(|r| r.bandwidth)
    {
        return Some(exact);
    }

    // 2. Fallback: exact `(width, height)` for video, matching `lang` for audio/text, else best bandwidth.
    if kind == DashMediaKind::Video
        && let Some(same_dim) = candidates
            .iter()
            .copied()
            .filter(|r| r.width == anchor.width && r.height == anchor.height)
            .max_by_key(|r| r.bandwidth)
    {
        return Some(same_dim);
    }
    if matches!(kind, DashMediaKind::Audio | DashMediaKind::Text)
        && anchor.language.is_some()
        && let Some(same_lang) = candidates
            .iter()
            .copied()
            .filter(|r| norm_opt(r.language.as_deref()) == norm_opt(anchor.language.as_deref()))
            .max_by_key(|r| r.bandwidth)
    {
        return Some(same_lang);
    }
    candidates.into_iter().max_by_key(|r| r.bandwidth)
}

#[derive(PartialEq, Eq)]
struct ContinuityKey {
    mime_type: Option<String>,
    codec_prefix: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    language: Option<String>,
}

fn continuity_key(rep: &DashRepresentation) -> ContinuityKey {
    let codec_prefix = rep
        .codecs
        .as_deref()
        .map(|c| c.split('.').next().unwrap_or(c).trim().to_ascii_lowercase());
    ContinuityKey {
        mime_type: norm_opt(rep.mime_type.as_deref()),
        codec_prefix,
        width: rep.width,
        height: rep.height,
        language: norm_opt(rep.language.as_deref()),
    }
}

fn norm_opt(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn partition_dash_reps(
    period: &DashPeriod,
) -> (
    Vec<&DashRepresentation>,
    Vec<&DashRepresentation>,
    Vec<&DashRepresentation>,
) {
    let (mut videos, mut audios, mut texts) = (Vec::new(), Vec::new(), Vec::new());
    for aset in &period.adaptation_sets {
        for rep in &aset.representations {
            match rep.kind {
                DashMediaKind::Video => videos.push(rep),
                DashMediaKind::Audio => audios.push(rep),
                DashMediaKind::Text => texts.push(rep),
            }
        }
    }
    (videos, audios, texts)
}

fn track_source_ext(src: &StreamTrackSource) -> &str {
    match src {
        StreamTrackSource::Resolved(p) => p.ext.as_str(),
        StreamTrackSource::MultiPeriod(mp) => mp.ext.as_str(),
        StreamTrackSource::HlsPlaylistUrl { .. } => "mp4",
    }
}

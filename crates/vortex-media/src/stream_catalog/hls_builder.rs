//! `HLS` master & media playlist to [`ResolvedStreamManifest`] builder (`C3-040`, `C3-041`).

use vortex_domain::OriginKey;

use crate::hls::{HlsMasterPlaylist, HlsPlaylist, HlsRendition, HlsRenditionKind, HlsVariant};
use crate::stream_catalog::plan::TrackSegmentPlan;
use crate::stream_catalog::sniff::{origin_and_https_from_url, sniff_container_ext};
use crate::stream_catalog::{
    ResolvedStreamManifest, StreamManifestFormat, StreamProfile, StreamSubtitleOption,
    StreamTrackSource, format_quality_label,
};

pub(crate) fn build_resolved_hls(
    parsed: HlsPlaylist,
    source_url: String,
    sanitized_title: String,
    pinned_origin: Option<OriginKey>,
    pinned_https: bool,
) -> ResolvedStreamManifest {
    let (derived_origin, derived_https) = origin_and_https_from_url(&source_url);
    let manifest_origin = pinned_origin.or(derived_origin);
    let manifest_is_https = pinned_https || derived_https;

    match parsed {
        HlsPlaylist::Media(media) => {
            let duration = (media.total_duration_secs > 0.0).then_some(media.total_duration_secs);
            let plan = TrackSegmentPlan::from_hls_media(&media, None)
                .with_manifest_scope(manifest_origin.clone(), manifest_is_https);
            let container_ext = if plan.ext == "m4a" { "m4a" } else { "mp4" }.to_owned();
            let profile = StreamProfile {
                id: "hls-media-direct".to_owned(),
                label: "HLS Stream".to_owned(),
                format: StreamManifestFormat::Hls,
                container_ext,
                width: None,
                height: None,
                frame_rate: None,
                bandwidth: None,
                codecs: None,
                estimated_size_bytes: plan.estimated_total_bytes,
                video: Some(StreamTrackSource::Resolved(plan)),
                audio: None,
                has_muxed_audio: true,
                manifest_origin,
                manifest_is_https,
            };
            ResolvedStreamManifest {
                format: StreamManifestFormat::Hls,
                source_url,
                sanitized_title,
                duration_secs: duration,
                profiles: vec![profile],
                subtitles: Vec::new(),
            }
        }
        HlsPlaylist::Master(master) => build_resolved_hls_master(
            master,
            source_url,
            sanitized_title,
            manifest_origin.as_ref(),
            manifest_is_https,
        ),
    }
}

fn build_resolved_hls_master(
    master: HlsMasterPlaylist,
    source_url: String,
    sanitized_title: String,
    manifest_origin: Option<&OriginKey>,
    manifest_is_https: bool,
) -> ResolvedStreamManifest {
    let mut variants = master.variants;
    variants.sort_by(|a, b| {
        b.height
            .cmp(&a.height)
            .then_with(|| b.bandwidth.cmp(&a.bandwidth))
    });

    let profiles = variants
        .into_iter()
        .enumerate()
        .map(|(idx, var)| {
            hls_variant_to_profile(
                idx,
                var,
                &master.renditions,
                manifest_origin,
                manifest_is_https,
            )
        })
        .collect();

    let subtitles = master
        .renditions
        .into_iter()
        .enumerate()
        .filter(|(_, r)| matches!(r.kind, HlsRenditionKind::Subtitles))
        .filter_map(|(idx, r)| {
            let url = r.uri?;
            Some(StreamSubtitleOption {
                id: format!("hls-sub-{idx}"),
                language: r.language,
                name: r.name,
                source: StreamTrackSource::HlsPlaylistUrl {
                    url,
                    bandwidth_bps: None,
                },
            })
        })
        .collect();

    ResolvedStreamManifest {
        format: StreamManifestFormat::Hls,
        source_url,
        sanitized_title,
        duration_secs: None,
        profiles,
        subtitles,
    }
}

fn hls_variant_to_profile(
    idx: usize,
    var: HlsVariant,
    renditions: &[HlsRendition],
    manifest_origin: Option<&OriginKey>,
    manifest_is_https: bool,
) -> StreamProfile {
    let (audio_uri, muxed_from_group) = var.audio_group.as_deref().map_or((None, false), |grp| {
        select_hls_audio_rendition(renditions, grp)
    });
    let is_audio_only =
        var.height.is_none() && var.width.is_none() && codecs_is_audio_only(var.codecs.as_deref());
    let has_muxed_audio = audio_uri.is_none()
        && (muxed_from_group
            || codecs_includes_audio(var.codecs.as_deref())
            || (var.audio_group.is_none() && var.codecs.is_none()));
    let container_ext =
        sniff_container_ext(var.codecs.as_deref(), None, None, is_audio_only).to_owned();
    let track_src = StreamTrackSource::HlsPlaylistUrl {
        url: var.uri,
        bandwidth_bps: Some(var.bandwidth),
    };
    StreamProfile {
        id: format!("hls-v{idx}"),
        label: format_quality_label(var.height, var.frame_rate, Some(var.bandwidth)),
        format: StreamManifestFormat::Hls,
        container_ext,
        width: var.width,
        height: var.height,
        frame_rate: var.frame_rate,
        bandwidth: Some(var.bandwidth),
        codecs: var.codecs,
        estimated_size_bytes: None,
        video: (!is_audio_only).then(|| track_src.clone()),
        audio: if is_audio_only {
            Some(track_src)
        } else {
            audio_uri.map(|url| StreamTrackSource::HlsPlaylistUrl {
                url,
                bandwidth_bps: None,
            })
        },
        has_muxed_audio,
        manifest_origin: manifest_origin.cloned(),
        manifest_is_https,
    }
}

fn select_hls_audio_rendition(
    renditions: &[HlsRendition],
    group_id: &str,
) -> (Option<String>, bool) {
    let matching = || {
        renditions
            .iter()
            .filter(|r| matches!(r.kind, HlsRenditionKind::Audio) && r.group_id == group_id)
    };
    let winner = matching()
        .find(|r| r.is_default)
        .or_else(|| matching().find(|r| r.autoselect))
        .or_else(|| matching().next());
    match winner {
        Some(r) => match &r.uri {
            Some(uri) => (Some(uri.clone()), false),
            None => (None, true),
        },
        None => (None, false),
    }
}

fn codecs_includes_audio(codecs: Option<&str>) -> bool {
    let Some(raw) = codecs else {
        return false;
    };
    raw.split(',').any(|part| {
        let c = part.trim().to_ascii_lowercase();
        c.starts_with("mp4a")
            || c.starts_with("ac-3")
            || c.starts_with("ec-3")
            || c.starts_with("opus")
            || c.starts_with("vorbis")
            || c.starts_with("flac")
            || c.starts_with("alac")
            || c == "mp3"
    })
}

fn codecs_is_audio_only(codecs: Option<&str>) -> bool {
    let Some(raw) = codecs else {
        return false;
    };
    let has_video = raw.split(',').any(|part| {
        let c = part.trim().to_ascii_lowercase();
        c.starts_with("avc")
            || c.starts_with("hvc")
            || c.starts_with("hev")
            || c.starts_with("av01")
            || c.starts_with("vp09")
            || c.starts_with("vp9")
            || c.starts_with("vp8")
    });
    !has_video && codecs_includes_audio(Some(raw))
}

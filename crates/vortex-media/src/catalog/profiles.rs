//! Ranked quality profile builder for `yt-dlp` direct elementary & progressive streams (`P2-T08a`, `C3-039`).

use std::collections::BTreeMap;

use crate::models::{AudioTranscodeTarget, QualityProfile, QualityProfileKind, StreamSource};

pub(crate) fn build_ranked_video_profiles(
    video_only: &[StreamSource],
    audio_only: &[StreamSource],
    progressive: &[StreamSource],
) -> Vec<QualityProfile> {
    let mut by_tier: BTreeMap<(u32, bool), QualityProfile> = BTreeMap::new();
    for v in video_only {
        let Some(audio) = best_audio_for_video(v, audio_only) else {
            continue;
        };
        let height = v.height.unwrap_or(0);
        let tier = (height, v.fps.is_some_and(|f| f >= 48.0));
        let (total_size_bytes, is_estimated_size) = combine_sizes(v, audio);
        let candidate = QualityProfile {
            id: format!("split-{}+{}", v.format_id, audio.format_id),
            label: format_video_label(height, v.fps),
            container_ext: pick_mux_container(v, audio).to_owned(),
            kind: QualityProfileKind::SplitVideoAudio,
            height: v.height,
            fps: v.fps,
            video: Some(v.clone()),
            audio: Some(audio.clone()),
            audio_transcode: AudioTranscodeTarget::Copy,
            total_size_bytes,
            is_estimated_size,
        };
        if by_tier
            .get(&tier)
            .is_none_or(|c| video_tbr(&candidate).unwrap_or(0.0) > video_tbr(c).unwrap_or(0.0))
        {
            by_tier.insert(tier, candidate);
        }
    }
    for p in progressive {
        let height = p.height.unwrap_or(0);
        let tier = (height, p.fps.is_some_and(|f| f >= 48.0));
        by_tier.entry(tier).or_insert_with(|| QualityProfile {
            id: format!("prog-{}", p.format_id),
            label: format_video_label(height, p.fps),
            container_ext: p.ext.clone(),
            kind: QualityProfileKind::Progressive,
            height: p.height,
            fps: p.fps,
            video: Some(p.clone()),
            audio: None,
            audio_transcode: AudioTranscodeTarget::Copy,
            total_size_bytes: p.filesize_bytes,
            is_estimated_size: p.is_estimated_size,
        });
    }
    let mut ranked: Vec<QualityProfile> = by_tier.into_values().collect();
    ranked.sort_by(|a, b| {
        b.height
            .unwrap_or(0)
            .cmp(&a.height.unwrap_or(0))
            .then_with(|| b.fps.unwrap_or(0.0).total_cmp(&a.fps.unwrap_or(0.0)))
            .then_with(|| {
                video_tbr(b)
                    .unwrap_or(0.0)
                    .total_cmp(&video_tbr(a).unwrap_or(0.0))
            })
    });
    ranked
}

pub(crate) fn append_audio_profiles(
    audio_only: &[StreamSource],
    progressive: &[StreamSource],
    profiles: &mut Vec<QualityProfile>,
) {
    let best_m4a = best_audio_matching(audio_only, is_aac_stream);
    let best_opus = best_audio_matching(audio_only, is_opus_stream);
    let mp3_src = best_opus
        .or(best_m4a)
        .or_else(|| best_audio_matching(audio_only, |_| true))
        .or_else(|| best_audio_matching(progressive, |_| true));
    let copy = AudioTranscodeTarget::Copy;
    let audio_candidates = [
        (best_m4a, "audio-m4a", "Audio M4A", "m4a", copy),
        (best_opus, "audio-opus", "Audio Opus", "opus", copy),
        (
            mp3_src,
            "audio-mp3",
            "Audio MP3",
            "mp3",
            AudioTranscodeTarget::Mp3Best,
        ),
    ];
    for (src_opt, prefix, label, ext, transcode) in audio_candidates {
        if let Some(src) = src_opt {
            let est = matches!(transcode, AudioTranscodeTarget::Mp3Best) || src.is_estimated_size;
            profiles.push(QualityProfile {
                id: format!("{prefix}-{}", src.format_id),
                label: label.to_owned(),
                container_ext: ext.to_owned(),
                kind: QualityProfileKind::AudioOnly,
                height: None,
                fps: None,
                video: None,
                audio: Some(src.clone()),
                audio_transcode: transcode,
                total_size_bytes: src.filesize_bytes,
                is_estimated_size: est,
            });
        }
    }
}

fn best_audio_for_video<'a>(
    v: &StreamSource,
    audios: &'a [StreamSource],
) -> Option<&'a StreamSource> {
    let wants_mp4 = v.ext == "mp4"
        || v.vcodec
            .as_deref()
            .is_some_and(|c| c.starts_with("avc") || c.starts_with("av01") || c.starts_with("hvc"));
    let pref = if wants_mp4 {
        is_aac_stream
    } else {
        is_opus_stream
    };
    best_audio_matching(audios, pref).or_else(|| best_audio_matching(audios, |_| true))
}

fn is_aac_stream(a: &StreamSource) -> bool {
    a.ext == "m4a"
        || a.acodec
            .as_deref()
            .is_some_and(|c| c.starts_with("mp4a") || c.contains("aac"))
}

fn is_opus_stream(a: &StreamSource) -> bool {
    matches!(a.ext.as_str(), "opus" | "webm")
        || a.acodec.as_deref().is_some_and(|c| c.contains("opus"))
}

fn best_audio_matching<F: Fn(&StreamSource) -> bool>(
    audios: &[StreamSource],
    pred: F,
) -> Option<&StreamSource> {
    audios.iter().filter(|a| pred(a)).max_by(|a, b| {
        a.tbr_kbps
            .unwrap_or(0.0)
            .total_cmp(&b.tbr_kbps.unwrap_or(0.0))
            .then_with(|| a.filesize_bytes.cmp(&b.filesize_bytes))
    })
}

fn pick_mux_container(v: &StreamSource, a: &StreamSource) -> &'static str {
    match (v.ext.as_str(), is_aac_stream(a), is_opus_stream(a)) {
        ("mp4", true, _) => "mp4",
        ("webm", _, true) => "webm",
        _ => "mkv",
    }
}

fn combine_sizes(v: &StreamSource, a: &StreamSource) -> (Option<u64>, bool) {
    let total = match (v.filesize_bytes, a.filesize_bytes) {
        (Some(vb), Some(ab)) => Some(vb.saturating_add(ab)),
        (left, right) => left.or(right),
    };
    (total, v.is_estimated_size || a.is_estimated_size)
}

fn video_tbr(profile: &QualityProfile) -> Option<f64> {
    profile.video.as_ref().and_then(|v| v.tbr_kbps)
}

fn format_video_label(height: u32, fps: Option<f64>) -> String {
    let tag = if fps.is_some_and(|f| f >= 48.0) {
        "60"
    } else {
        ""
    };
    match height {
        2160.. => format!("{height}p{tag} 4K"),
        1440..=2159 => format!("{height}p{tag} 2K"),
        1..=1439 => format!("{height}p{tag}"),
        0 => "Video".to_owned(),
    }
}

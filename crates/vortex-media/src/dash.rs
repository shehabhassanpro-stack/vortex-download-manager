//! Native `MPEG-DASH` (`.mpd`) manifest parser & `ADR-011` `DRM` guard (`P2-T08b`).

use url::Url;
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::catalog::drm_unsupported_err;
use crate::dash_segments::{
    RawSegmentTemplate, merge_templates, resolve_segment_list, resolve_segment_template,
};
pub use crate::dash_xml::{MAX_DASH_XML_DEPTH, MAX_DASH_XML_NODES, parse_iso8601_duration_secs};
use crate::dash_xml::{
    XmlNode, has_drm_protection, local_name, parse_bounded_xml, parse_frame_rate,
};
use crate::hls::MAX_STREAM_MANIFEST_BYTES;
use crate::hls_crypto::{
    malformed_err, resolve_and_validate_stream_url, sec_err, validate_base_url,
};

/// Maximum `Representation` entries accepted across a `DASH` manifest.
pub const MAX_DASH_REPRESENTATIONS: usize = 512;

/// Media track classification for a `DASH` `AdaptationSet` or `Representation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashMediaKind {
    /// Video elementary track.
    Video,
    /// Audio elementary track.
    Audio,
    /// Subtitle or caption text track.
    Text,
}

/// Inclusive-offset byte range for a `DASH` `Initialization` or `SegmentURL` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashByteRange {
    /// Starting byte offset.
    pub offset: u64,
    /// Byte length (`>= 1`).
    pub length: u64,
}

/// Single resolved `DASH` initialization or media segment.
#[derive(Debug, Clone, PartialEq)]
pub struct DashSegment {
    /// Validated `http`/`https` segment `URL`.
    pub url: String,
    /// Optional byte range within the resource.
    pub byte_range: Option<DashByteRange>,
    /// Optional segment duration in seconds.
    pub duration_secs: Option<f64>,
}

/// Resolved unencrypted `DASH` `Representation` with materialized segment list.
#[derive(Debug, Clone, PartialEq)]
pub struct DashRepresentation {
    /// `Representation@id`.
    pub id: String,
    /// Track media kind (`Video`, `Audio`, or `Text`).
    pub kind: DashMediaKind,
    /// Declared peak bitrate in bits per second (`bandwidth`).
    pub bandwidth: u64,
    /// Video frame width in pixels, if video.
    pub width: Option<u32>,
    /// Video frame height in pixels, if video.
    pub height: Option<u32>,
    /// Parsed frame rate in frames per second, if video.
    pub frame_rate: Option<f64>,
    /// Codec string (`codecs`), if present.
    pub codecs: Option<String>,
    /// `MIME` type (`mimeType`), if present.
    pub mime_type: Option<String>,
    /// Language tag from enclosing `AdaptationSet`, if present.
    pub language: Option<String>,
    /// Optional `fMP4` initialization segment.
    pub init_segment: Option<DashSegment>,
    /// Ordered media segments (`1..=20,000`).
    pub segments: Vec<DashSegment>,
}

/// Unencrypted `DASH` `AdaptationSet` containing one or more representations.
#[derive(Debug, Clone, PartialEq)]
pub struct DashAdaptationSet {
    /// Optional `AdaptationSet@id`.
    pub id: Option<String>,
    /// Track media kind (`Video`, `Audio`, or `Text`).
    pub kind: DashMediaKind,
    /// Optional `BCP-47` / `ISO` language tag.
    pub language: Option<String>,
    /// Optional `MIME` type.
    pub mime_type: Option<String>,
    /// Optional codec string.
    pub codecs: Option<String>,
    /// Resolved unencrypted representations.
    pub representations: Vec<DashRepresentation>,
}

/// Parsed `DASH` `<Period>`.
#[derive(Debug, Clone, PartialEq)]
pub struct DashPeriod {
    /// Optional `Period@id`.
    pub id: Option<String>,
    /// Effective period duration in seconds, if known.
    pub duration_secs: Option<f64>,
    /// Unencrypted adaptation sets inside this period.
    pub adaptation_sets: Vec<DashAdaptationSet>,
}

/// Top-level parsed static `DASH` `.mpd` manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct DashManifest {
    /// Validated `URL` of the `.mpd` manifest.
    pub url: String,
    /// Declared `MPD@mediaPresentationDuration` in seconds, if present.
    pub duration_secs: Option<f64>,
    /// Parsed periods (`>= 1`).
    pub periods: Vec<DashPeriod>,
}

/// Parses and validates a static `MPEG-DASH` (`.mpd`) manifest.
///
/// # Errors
/// - `VTX-SEC-001`: oversized manifest (`> 4 MiB`), excessive `XML` depth/nodes, `> 20,000` segments,
///   non-`HTTP(S)` resolved `URL`, or unsupported dynamic/live manifest (`type="dynamic"`).
/// - `VTX-SEC-002`: `DRM` `<ContentProtection>` (`cenc`/`cbcs`, `cenc:default_KID`, `Widevine`,
///   `PlayReady`, `FairPlay`) with no unencrypted `AdaptationSet` alternative.
/// - `VTX-NET-005`: malformed `XML`, missing `<MPD>`/`<Period>`, invalid template/range syntax, or
///   zero playable representations.
pub fn parse_dash_mpd(
    raw_bytes: &[u8],
    base_url: &str,
    trace_id: TraceId,
) -> AppResult<DashManifest> {
    if raw_bytes.len() > MAX_STREAM_MANIFEST_BYTES {
        return Err(sec_err(
            trace_id,
            format!(
                "DASH manifest size {} exceeds {MAX_STREAM_MANIFEST_BYTES}-byte cap (TH-27)",
                raw_bytes.len()
            ),
        ));
    }
    let root_base = validate_base_url(base_url, trace_id)?;
    let root = parse_bounded_xml(raw_bytes, trace_id)?;
    if local_name(&root.name) != "MPD" {
        return Err(malformed_err(
            trace_id,
            format!("Expected <MPD> root element, found <{}>", root.name),
        ));
    }
    if root
        .attr("type")
        .is_some_and(|t| t.eq_ignore_ascii_case("dynamic"))
    {
        return Err(sec_err(
            trace_id,
            "Dynamic/live DASH manifest (type=\"dynamic\") is unsupported",
        ));
    }

    let mpd_duration = root
        .attr("mediaPresentationDuration")
        .and_then(parse_iso8601_duration_secs);
    let mpd_base = apply_base_urls(&root_base, &root, trace_id)?;
    let mut periods = Vec::new();
    let mut total_reps = 0_usize;

    for child in root.children_named("Period") {
        periods.push(parse_period(
            child,
            &mpd_base,
            mpd_duration,
            &mut total_reps,
            trace_id,
        )?);
    }

    if periods.is_empty() {
        return Err(malformed_err(
            trace_id,
            "DASH MPD contains zero <Period> elements",
        ));
    }
    Ok(DashManifest {
        url: root_base.to_string(),
        duration_secs: mpd_duration,
        periods,
    })
}

fn parse_period(
    period_node: &XmlNode,
    mpd_base: &Url,
    mpd_duration: Option<f64>,
    total_reps: &mut usize,
    trace_id: TraceId,
) -> AppResult<DashPeriod> {
    let period_base = apply_base_urls(mpd_base, period_node, trace_id)?;
    let duration_secs = period_node
        .attr("duration")
        .and_then(parse_iso8601_duration_secs)
        .or(mpd_duration);
    let period_tpl = period_node
        .first_child("SegmentTemplate")
        .map(RawSegmentTemplate::from_node);
    let period_list = period_node.first_child("SegmentList");

    let mut adaptation_sets = Vec::new();
    let mut drm_seen = [false; 3];
    let mut clear_seen = [false; 3];

    for aset_node in period_node.children_named("AdaptationSet") {
        let kind = classify_media_kind(aset_node, aset_node.first_child("Representation"));
        let kind_idx = media_kind_index(kind);
        let aset_drm = has_drm_protection(aset_node);
        let aset_base = apply_base_urls(&period_base, aset_node, trace_id)?;
        let aset_tpl = merge_templates(
            period_tpl.as_ref(),
            aset_node
                .first_child("SegmentTemplate")
                .map(RawSegmentTemplate::from_node)
                .as_ref(),
        );
        let aset_list = aset_node.first_child("SegmentList").or(period_list);
        let mut reps = Vec::new();
        let mut set_had_drm = aset_drm;

        for rep_node in aset_node.children_named("Representation") {
            if aset_drm || has_drm_protection(rep_node) {
                set_had_drm = true;
                continue;
            }
            if *total_reps >= MAX_DASH_REPRESENTATIONS {
                return Err(sec_err(
                    trace_id,
                    format!("DASH manifest exceeds {MAX_DASH_REPRESENTATIONS} representations"),
                ));
            }
            *total_reps += 1;
            let ctx = RepBuildCtx {
                aset_node,
                aset_base: &aset_base,
                kind,
                duration_secs,
                inherited_tpl: aset_tpl.as_ref(),
                inherited_list: aset_list,
                trace_id,
            };
            reps.push(parse_representation(rep_node, &ctx)?);
        }

        if set_had_drm {
            mark_flag(&mut drm_seen, kind_idx);
        }
        if !reps.is_empty() {
            mark_flag(&mut clear_seen, kind_idx);
            adaptation_sets.push(DashAdaptationSet {
                id: aset_node.attr("id").map(str::to_owned),
                kind,
                language: aset_node.attr("lang").map(str::to_owned),
                mime_type: aset_node.attr("mimeType").map(str::to_owned),
                codecs: aset_node.attr("codecs").map(str::to_owned),
                representations: reps,
            });
        }
    }

    enforce_dash_drm_policy(drm_seen, clear_seen, trace_id)?;
    if adaptation_sets.is_empty() {
        return Err(malformed_err(
            trace_id,
            "DASH Period contains zero playable unencrypted representations",
        ));
    }
    Ok(DashPeriod {
        id: period_node.attr("id").map(str::to_owned),
        duration_secs,
        adaptation_sets,
    })
}

fn enforce_dash_drm_policy(
    drm_seen: [bool; 3],
    clear_seen: [bool; 3],
    trace_id: TraceId,
) -> AppResult<()> {
    let any_drm = drm_seen.into_iter().any(|v| v);
    let any_clear = clear_seen.into_iter().any(|v| v);
    let blocked_kind = drm_seen
        .into_iter()
        .zip(clear_seen)
        .any(|(drm, clear)| drm && !clear);
    if (any_drm && !any_clear) || blocked_kind {
        return Err(drm_unsupported_err(
            trace_id,
            "DRM-protected DASH ContentProtection detected without an unencrypted AdaptationSet alternative",
        ));
    }
    Ok(())
}

struct RepBuildCtx<'a> {
    aset_node: &'a XmlNode,
    aset_base: &'a Url,
    kind: DashMediaKind,
    duration_secs: Option<f64>,
    inherited_tpl: Option<&'a RawSegmentTemplate>,
    inherited_list: Option<&'a XmlNode>,
    trace_id: TraceId,
}

fn parse_representation(
    rep_node: &XmlNode,
    ctx: &RepBuildCtx<'_>,
) -> AppResult<DashRepresentation> {
    let trace_id = ctx.trace_id;
    let id = rep_node
        .attr("id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| malformed_err(trace_id, "DASH <Representation> is missing required id"))?
        .to_owned();
    let bandwidth = rep_node
        .attr("bandwidth")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| {
            malformed_err(
                trace_id,
                format!("DASH <Representation id=\"{id}\"> missing valid bandwidth"),
            )
        })?;
    let rep_base = apply_base_urls(ctx.aset_base, rep_node, trace_id)?;
    let rep_tpl = merge_templates(
        ctx.inherited_tpl,
        rep_node
            .first_child("SegmentTemplate")
            .map(RawSegmentTemplate::from_node)
            .as_ref(),
    );
    let rep_list = rep_node.first_child("SegmentList").or(ctx.inherited_list);

    let (init_segment, segments) = if let Some(tpl) = rep_tpl {
        resolve_segment_template(&tpl, &id, bandwidth, &rep_base, ctx.duration_secs, trace_id)?
    } else if let Some(list_node) = rep_list {
        resolve_segment_list(list_node, &rep_base, trace_id)?
    } else if rep_node.first_child("BaseURL").is_some()
        || ctx.aset_node.first_child("BaseURL").is_some()
    {
        (
            None,
            vec![DashSegment {
                url: rep_base.to_string(),
                byte_range: None,
                duration_secs: ctx.duration_secs,
            }],
        )
    } else {
        return Err(malformed_err(
            trace_id,
            format!(
                "DASH <Representation id=\"{id}\"> lacks SegmentTemplate, SegmentList, or BaseURL"
            ),
        ));
    };

    Ok(DashRepresentation {
        id,
        kind: ctx.kind,
        bandwidth,
        width: rep_node
            .attr("width")
            .or_else(|| ctx.aset_node.attr("width"))
            .and_then(|s| s.parse::<u32>().ok()),
        height: rep_node
            .attr("height")
            .or_else(|| ctx.aset_node.attr("height"))
            .and_then(|s| s.parse::<u32>().ok()),
        frame_rate: rep_node
            .attr("frameRate")
            .or_else(|| ctx.aset_node.attr("frameRate"))
            .and_then(parse_frame_rate),
        codecs: rep_node
            .attr("codecs")
            .or_else(|| ctx.aset_node.attr("codecs"))
            .map(str::to_owned),
        mime_type: rep_node
            .attr("mimeType")
            .or_else(|| ctx.aset_node.attr("mimeType"))
            .map(str::to_owned),
        language: ctx.aset_node.attr("lang").map(str::to_owned),
        init_segment,
        segments,
    })
}

fn apply_base_urls(parent_base: &Url, node: &XmlNode, trace_id: TraceId) -> AppResult<Url> {
    let Some(base_node) = node.first_child("BaseURL") else {
        return Ok(parent_base.clone());
    };
    let resolved = resolve_and_validate_stream_url(parent_base, base_node.text.trim(), trace_id)?;
    validate_base_url(&resolved, trace_id)
}

fn classify_media_kind(aset: &XmlNode, first_rep: Option<&XmlNode>) -> DashMediaKind {
    let ct = aset
        .attr("contentType")
        .map_or_default(str::to_ascii_lowercase);
    if ct == "video" {
        return DashMediaKind::Video;
    }
    if ct == "audio" {
        return DashMediaKind::Audio;
    }
    if matches!(ct.as_str(), "text" | "subtitle" | "subtitles") {
        return DashMediaKind::Text;
    }
    let mime = aset
        .attr("mimeType")
        .or_else(|| first_rep.and_then(|r| r.attr("mimeType")))
        .map_or_default(str::to_ascii_lowercase);
    if mime.starts_with("video/") {
        DashMediaKind::Video
    } else if mime.starts_with("audio/") {
        DashMediaKind::Audio
    } else if mime.starts_with("text/") || mime.contains("ttml") || mime.contains("vtt") {
        DashMediaKind::Text
    } else if first_rep.and_then(|r| r.attr("height")).is_some() || aset.attr("height").is_some() {
        DashMediaKind::Video
    } else {
        DashMediaKind::Audio
    }
}

const fn media_kind_index(kind: DashMediaKind) -> usize {
    match kind {
        DashMediaKind::Video => 0,
        DashMediaKind::Audio => 1,
        DashMediaKind::Text => 2,
    }
}

fn mark_flag(flags: &mut [bool; 3], idx: usize) {
    if let Some(slot) = flags.get_mut(idx) {
        *slot = true;
    }
}

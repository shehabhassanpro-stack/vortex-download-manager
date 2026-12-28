//! Native `MPEG-DASH` (`.mpd`) manifest parser with lazy `u128` addressing and fail-closed
//! `ADR-011` `DRM` guard (`P2-T08b`, `C3-046`..`C3-048`).

use url::Url;
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::catalog::drm_unsupported_err;
use crate::dash_resolve::{
    RawSegmentBase, RawSegmentTemplate, merge_segment_bases, merge_templates, resolve_segment_base,
    resolve_segment_list, resolve_segment_template_lazy,
};
pub use crate::dash_segments::{
    DashAddressingPlan, DashLazyTemplateCursor, DashSegmentIter, DashTimelineRun,
    MAX_DASH_SEGMENTS_PER_REPRESENTATION, MAX_DASH_TOTAL_JOB_SEGMENTS,
};
pub use crate::dash_xml::{
    MAX_DASH_PRINTF_WIDTH, MAX_DASH_XML_DEPTH, MAX_DASH_XML_NODES, parse_iso8601_duration_ms,
    parse_iso8601_duration_secs,
};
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

/// Inclusive-offset byte range for a `DASH` `Initialization`, `SegmentBase`, or `SegmentURL` entry.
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

/// Resolved unencrypted `DASH` `Representation` with `O(1)`-RAM lazy or explicit addressing plan.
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
    /// Lazy or explicit media segment addressing plan (`C3-046`, `C3-047`).
    pub addressing: DashAddressingPlan,
}

impl DashRepresentation {
    /// Total number of media segments addressed by this representation (`1..=25,000`).
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.addressing.segment_count()
    }

    /// Resolves segment `index` lazily without materializing the full segment list.
    ///
    /// # Errors
    /// Returns `VTX-NET-005` on out-of-bounds index or `VTX-SEC-001` on URL policy failure.
    pub fn segment_at(&self, index: usize, trace_id: TraceId) -> AppResult<DashSegment> {
        self.addressing.segment_at(index, trace_id)
    }

    /// Estimated total duration in seconds across all addressed segments, if known.
    #[must_use]
    pub fn total_duration_secs(&self) -> Option<f64> {
        match &self.addressing {
            DashAddressingPlan::SingleBase { duration_secs, .. } => *duration_secs,
            DashAddressingPlan::ExplicitList { segments } => {
                let sum: f64 = segments.iter().filter_map(|s| s.duration_secs).sum();
                (sum > 0.0).then_some(sum)
            }
            DashAddressingPlan::LazyTemplate(cursor) => cursor.total_duration_secs(),
        }
    }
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
    /// Exact period duration in milliseconds, if known (`C3-046`).
    pub duration_ms: Option<u128>,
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
    /// Exact `MPD@mediaPresentationDuration` in milliseconds, if present (`C3-046`).
    pub duration_ms: Option<u128>,
    /// Declared `MPD@mediaPresentationDuration` in seconds, if present.
    pub duration_secs: Option<f64>,
    /// Parsed periods (`>= 1`).
    pub periods: Vec<DashPeriod>,
}

/// Parses and validates a static `MPEG-DASH` (`.mpd`) manifest in `O(1)` segment memory.
///
/// # Errors
/// - `VTX-SEC-001`: oversized manifest (`> 4 MiB`), `DOCTYPE`/`ENTITY` bomb, excessive `XML`
///   depth/nodes, `> 25,000` per-rep or `> 50,000` job segments, non-`HTTP(S)` or `https -> http`
///   downgraded `URL`, or unsupported dynamic/live manifest (`type="dynamic"`).
/// - `VTX-SEC-002`: any non-clear `<ContentProtection>` without an unencrypted `AdaptationSet`
///   alternative (fail-closed `ADR-011` allowlist).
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
    if has_drm_protection(&root) {
        return Err(drm_unsupported_err(
            trace_id,
            "DRM-protected MPD-level ContentProtection detected (ADR-011)",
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

    let mpd_duration_ms = root
        .attr("mediaPresentationDuration")
        .and_then(parse_iso8601_duration_ms);
    #[allow(clippy::cast_precision_loss)]
    let mpd_duration = mpd_duration_ms.map(|ms| (ms as f64) / 1_000.0);
    let mpd_base = apply_base_urls(&root_base, &root, trace_id)?;
    let periods = parse_all_periods(&root, &mpd_base, mpd_duration_ms, trace_id)?;

    Ok(DashManifest {
        url: root_base.to_string(),
        duration_ms: mpd_duration_ms,
        duration_secs: mpd_duration,
        periods,
    })
}

fn parse_all_periods(
    root: &XmlNode,
    mpd_base: &Url,
    mpd_duration_ms: Option<u128>,
    trace_id: TraceId,
) -> AppResult<Vec<DashPeriod>> {
    let mut periods = Vec::new();
    let mut total_reps = 0_usize;
    let mut total_job_segments: u128 = 0;

    for child in root.children_named("Period") {
        let period = parse_period(child, mpd_base, mpd_duration_ms, &mut total_reps, trace_id)?;
        let period_worst_tracks = worst_case_period_track_segments(&period);
        total_job_segments = total_job_segments
            .checked_add(period_worst_tracks)
            .ok_or_else(|| sec_err(trace_id, "DASH total job segment count overflow"))?;
        if total_job_segments > MAX_DASH_TOTAL_JOB_SEGMENTS {
            return Err(sec_err(
                trace_id,
                format!(
                    "DASH manifest worst-case track segment count ({total_job_segments}) exceeds {MAX_DASH_TOTAL_JOB_SEGMENTS} cap"
                ),
            ));
        }
        periods.push(period);
    }

    if periods.is_empty() {
        return Err(malformed_err(
            trace_id,
            "DASH MPD contains zero <Period> elements",
        ));
    }
    Ok(periods)
}

fn worst_case_period_track_segments(period: &DashPeriod) -> u128 {
    let mut max_per_kind = [0_u128; 3];
    for aset in &period.adaptation_sets {
        let idx = media_kind_index(aset.kind);
        for rep in &aset.representations {
            let cnt = u128::try_from(rep.segment_count()).unwrap_or(u128::MAX);
            if let Some(slot) = max_per_kind.get_mut(idx)
                && cnt > *slot
            {
                *slot = cnt;
            }
        }
    }
    max_per_kind.into_iter().fold(0_u128, u128::saturating_add)
}

fn parse_period(
    period_node: &XmlNode,
    mpd_base: &Url,
    mpd_duration_ms: Option<u128>,
    total_reps: &mut usize,
    trace_id: TraceId,
) -> AppResult<DashPeriod> {
    if has_drm_protection(period_node) {
        return Err(drm_unsupported_err(
            trace_id,
            "DRM-protected Period-level ContentProtection detected (ADR-011)",
        ));
    }
    let period_base = apply_base_urls(mpd_base, period_node, trace_id)?;
    let duration_ms = period_node
        .attr("duration")
        .and_then(parse_iso8601_duration_ms)
        .or(mpd_duration_ms);
    #[allow(clippy::cast_precision_loss)]
    let duration_secs = duration_ms.map(|ms| (ms as f64) / 1_000.0);
    let period_tpl = period_node
        .first_child("SegmentTemplate")
        .map(|n| RawSegmentTemplate::from_node(n, trace_id))
        .transpose()?;
    let period_seg_base = period_node
        .first_child("SegmentBase")
        .map(|n| RawSegmentBase::from_node(n, trace_id))
        .transpose()?;
    let period_list = period_node.first_child("SegmentList");

    let mut adaptation_sets = Vec::new();
    let mut drm_seen = [false; 3];
    let mut clear_seen = [false; 3];

    let aset_ctx = AsetParseCtx {
        period_base: &period_base,
        duration_ms,
        duration_secs,
        period_tpl: period_tpl.as_ref(),
        period_seg_base: period_seg_base.as_ref(),
        period_list,
        trace_id,
    };
    for aset_node in period_node.children_named("AdaptationSet") {
        parse_adaptation_set(
            aset_node,
            &aset_ctx,
            total_reps,
            &mut drm_seen,
            &mut clear_seen,
            &mut adaptation_sets,
        )?;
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
        duration_ms,
        duration_secs,
        adaptation_sets,
    })
}

struct AsetParseCtx<'a> {
    period_base: &'a Url,
    duration_ms: Option<u128>,
    duration_secs: Option<f64>,
    period_tpl: Option<&'a RawSegmentTemplate>,
    period_seg_base: Option<&'a RawSegmentBase>,
    period_list: Option<&'a XmlNode>,
    trace_id: TraceId,
}

fn parse_adaptation_set(
    aset_node: &XmlNode,
    pctx: &AsetParseCtx<'_>,
    total_reps: &mut usize,
    drm_seen: &mut [bool; 3],
    clear_seen: &mut [bool; 3],
    adaptation_sets: &mut Vec<DashAdaptationSet>,
) -> AppResult<()> {
    let trace_id = pctx.trace_id;
    let kind = classify_media_kind(aset_node, aset_node.first_child("Representation"));
    let kind_idx = media_kind_index(kind);
    let aset_drm = has_drm_protection(aset_node);
    let aset_base = apply_base_urls(pctx.period_base, aset_node, trace_id)?;
    let aset_tpl_own = aset_node
        .first_child("SegmentTemplate")
        .map(|n| RawSegmentTemplate::from_node(n, trace_id))
        .transpose()?;
    let aset_tpl = merge_templates(pctx.period_tpl, aset_tpl_own.as_ref());
    let aset_sb_own = aset_node
        .first_child("SegmentBase")
        .map(|n| RawSegmentBase::from_node(n, trace_id))
        .transpose()?;
    let aset_seg_base = merge_segment_bases(pctx.period_seg_base, aset_sb_own.as_ref());
    let aset_list = aset_node.first_child("SegmentList").or(pctx.period_list);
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
            duration_ms: pctx.duration_ms,
            duration_secs: pctx.duration_secs,
            inherited_tpl: aset_tpl.as_ref(),
            inherited_seg_base: aset_seg_base.as_ref(),
            inherited_list: aset_list,
            trace_id,
        };
        reps.push(parse_representation(rep_node, &ctx)?);
    }

    if set_had_drm {
        mark_flag(drm_seen, kind_idx);
    }
    if !reps.is_empty() {
        mark_flag(clear_seen, kind_idx);
        adaptation_sets.push(DashAdaptationSet {
            id: aset_node.attr("id").map(str::to_owned),
            kind,
            language: aset_node.attr("lang").map(str::to_owned),
            mime_type: aset_node.attr("mimeType").map(str::to_owned),
            codecs: aset_node.attr("codecs").map(str::to_owned),
            representations: reps,
        });
    }
    Ok(())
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
    duration_ms: Option<u128>,
    duration_secs: Option<f64>,
    inherited_tpl: Option<&'a RawSegmentTemplate>,
    inherited_seg_base: Option<&'a RawSegmentBase>,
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
    let (init_segment, addressing) = resolve_rep_addressing(rep_node, ctx, &id, bandwidth)?;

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
        addressing,
    })
}

fn resolve_rep_addressing(
    rep_node: &XmlNode,
    ctx: &RepBuildCtx<'_>,
    id: &str,
    bandwidth: u64,
) -> AppResult<(Option<DashSegment>, DashAddressingPlan)> {
    let trace_id = ctx.trace_id;
    let rep_base = apply_base_urls(ctx.aset_base, rep_node, trace_id)?;
    let rep_tpl_own = rep_node
        .first_child("SegmentTemplate")
        .map(|n| RawSegmentTemplate::from_node(n, trace_id))
        .transpose()?;
    let rep_tpl = merge_templates(ctx.inherited_tpl, rep_tpl_own.as_ref());
    let rep_sb_own = rep_node
        .first_child("SegmentBase")
        .map(|n| RawSegmentBase::from_node(n, trace_id))
        .transpose()?;
    let rep_seg_base = merge_segment_bases(ctx.inherited_seg_base, rep_sb_own.as_ref());
    let rep_list = rep_node.first_child("SegmentList").or(ctx.inherited_list);

    if let Some(tpl) = rep_tpl {
        resolve_segment_template_lazy(&tpl, id, bandwidth, &rep_base, ctx.duration_ms, trace_id)
    } else if let Some(list_node) = rep_list {
        resolve_segment_list(list_node, &rep_base, trace_id)
    } else if let Some(seg_base) = rep_seg_base {
        resolve_segment_base(&seg_base, &rep_base, ctx.duration_secs, trace_id)
    } else if rep_node.first_child("BaseURL").is_some()
        || ctx.aset_node.first_child("BaseURL").is_some()
    {
        Ok((
            None,
            DashAddressingPlan::SingleBase {
                media_url: rep_base.to_string(),
                init_url: None,
                init_range: None,
                index_range: None,
                duration_secs: ctx.duration_secs,
            },
        ))
    } else {
        Err(malformed_err(
            trace_id,
            format!(
                "DASH <Representation id=\"{id}\"> lacks SegmentTemplate, SegmentList, SegmentBase, or BaseURL"
            ),
        ))
    }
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

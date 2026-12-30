//! `MPEG-DASH` `<SegmentTemplate>`, `<SegmentBase>`, and `<SegmentList>` XML resolvers
//! (`C3-046`, `C3-047`, `C3-054`).

use url::Url;
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::dash::segments::{
    DashAddressingPlan, DashLazyTemplateCursor, MAX_DASH_SEGMENTS_PER_REPRESENTATION,
};
use crate::dash::template::{
    escape_dash_rep_id_rfc3986, expand_dash_template_escaped, validate_dash_template_syntax,
};
use crate::dash::timeline::{TimelineEntry, build_fixed_mode, build_timeline_mode};
use crate::dash::types::{DashByteRange, DashSegment};
use crate::dash::xml::XmlNode;
use crate::hls::crypto::{malformed_err, resolve_and_validate_stream_url, sec_err};

#[derive(Debug, Clone, Default)]
pub(crate) struct RawSegmentBase {
    pub(crate) index_range: Option<DashByteRange>,
    pub(crate) init_source_url: Option<String>,
    pub(crate) init_range: Option<DashByteRange>,
}

impl RawSegmentBase {
    pub(crate) fn from_node(node: &XmlNode, trace_id: TraceId) -> AppResult<Self> {
        let index_range = node
            .attr("indexRange")
            .map(|r| parse_dash_byte_range(r, trace_id))
            .transpose()?;
        let (init_source_url, init_range) = match node.first_child("Initialization") {
            Some(init) => (
                init.attr("sourceURL").map(str::to_owned),
                init.attr("range")
                    .map(|r| parse_dash_byte_range(r, trace_id))
                    .transpose()?,
            ),
            None => (None, None),
        };
        Ok(Self {
            index_range,
            init_source_url,
            init_range,
        })
    }
}

pub(crate) fn merge_segment_bases(
    parent: Option<&RawSegmentBase>,
    child: Option<&RawSegmentBase>,
) -> Option<RawSegmentBase> {
    match (parent, child) {
        (None, None) => None,
        (Some(p), None) => Some(p.clone()),
        (None, Some(c)) => Some(c.clone()),
        (Some(p), Some(c)) => Some(RawSegmentBase {
            index_range: c.index_range.or(p.index_range),
            init_source_url: c
                .init_source_url
                .clone()
                .or_else(|| p.init_source_url.clone()),
            init_range: c.init_range.or(p.init_range),
        }),
    }
}

pub(crate) fn resolve_segment_base(
    base_spec: &RawSegmentBase,
    rep_base: &Url,
    duration_secs: Option<f64>,
    trace_id: TraceId,
) -> AppResult<(Option<DashSegment>, DashAddressingPlan)> {
    let init_url = match &base_spec.init_source_url {
        Some(raw) => Some(resolve_and_validate_stream_url(rep_base, raw, trace_id)?),
        None => None,
    };
    let init_segment = if init_url.is_some() || base_spec.init_range.is_some() {
        Some(DashSegment {
            url: init_url.clone().unwrap_or_else(|| rep_base.to_string()),
            byte_range: base_spec.init_range,
            duration_secs: None,
        })
    } else {
        None
    };
    let plan = DashAddressingPlan::SingleBase {
        media_url: rep_base.to_string(),
        init_url,
        init_range: base_spec.init_range,
        index_range: base_spec.index_range,
        duration_secs,
    };
    Ok((init_segment, plan))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RawSegmentTemplate {
    pub(crate) initialization: Option<String>,
    pub(crate) media: Option<String>,
    pub(crate) timescale: Option<u64>,
    pub(crate) duration: Option<u64>,
    pub(crate) start_number: Option<u64>,
    pub(crate) presentation_time_offset: Option<u128>,
    pub(crate) timeline: Vec<TimelineEntry>,
}

impl RawSegmentTemplate {
    pub(crate) fn from_node(node: &XmlNode, trace_id: TraceId) -> AppResult<Self> {
        let mut timeline = Vec::new();
        if let Some(tl) = node.first_child("SegmentTimeline") {
            for s in tl.children_named("S") {
                let d_raw = s.attr("d").ok_or_else(|| {
                    malformed_err(trace_id, "DASH SegmentTimeline <S> missing duration `d`")
                })?;
                let d = d_raw
                    .parse::<u128>()
                    .map_err(|_| malformed_err(trace_id, format!("Invalid <S d=\"{d_raw}\">")))?;
                let t = s
                    .attr("t")
                    .map(|v| {
                        v.parse::<u128>()
                            .map_err(|_| malformed_err(trace_id, format!("Invalid <S t=\"{v}\">")))
                    })
                    .transpose()?;
                let r = s
                    .attr("r")
                    .map(|v| {
                        v.parse::<i64>()
                            .map_err(|_| malformed_err(trace_id, format!("Invalid <S r=\"{v}\">")))
                    })
                    .transpose()?
                    .unwrap_or(0);
                timeline.push(TimelineEntry { t, d, r });
            }
        }
        Ok(Self {
            initialization: node.attr("initialization").map(str::to_owned),
            media: node.attr("media").map(str::to_owned),
            timescale: parse_opt_u64(node.attr("timescale"), "timescale", trace_id)?,
            duration: parse_opt_u64(node.attr("duration"), "duration", trace_id)?,
            start_number: parse_opt_u64(node.attr("startNumber"), "startNumber", trace_id)?,
            presentation_time_offset: parse_opt_u128(
                node.attr("presentationTimeOffset"),
                "presentationTimeOffset",
                trace_id,
            )?,
            timeline,
        })
    }
}

pub(crate) fn merge_templates(
    parent: Option<&RawSegmentTemplate>,
    child: Option<&RawSegmentTemplate>,
) -> Option<RawSegmentTemplate> {
    match (parent, child) {
        (None, None) => None,
        (Some(p), None) => Some(p.clone()),
        (None, Some(c)) => Some(c.clone()),
        (Some(p), Some(c)) => Some(RawSegmentTemplate {
            initialization: c
                .initialization
                .clone()
                .or_else(|| p.initialization.clone()),
            media: c.media.clone().or_else(|| p.media.clone()),
            timescale: c.timescale.or(p.timescale),
            duration: c.duration.or(p.duration),
            start_number: c.start_number.or(p.start_number),
            presentation_time_offset: c.presentation_time_offset.or(p.presentation_time_offset),
            timeline: if c.timeline.is_empty() {
                p.timeline.clone()
            } else {
                c.timeline.clone()
            },
        }),
    }
}

/// Resolves a `DASH` `<SegmentTemplate>` into an `O(1)`-RAM [`DashLazyTemplateCursor`] (`C3-046`, `C3-047`).
pub(crate) fn resolve_segment_template_lazy(
    tpl: &RawSegmentTemplate,
    rep_id: &str,
    bandwidth: u64,
    rep_base: &Url,
    period_duration_ms: Option<u128>,
    trace_id: TraceId,
) -> AppResult<(Option<DashSegment>, DashAddressingPlan)> {
    let timescale = tpl.timescale.unwrap_or(1);
    if timescale == 0 {
        return Err(malformed_err(
            trace_id,
            "DASH SegmentTemplate timescale cannot be 0",
        ));
    }
    let start_number = tpl.start_number.unwrap_or(1);
    let pto = tpl.presentation_time_offset.unwrap_or(0);
    let escaped_rep_id = escape_dash_rep_id_rfc3986(rep_id);

    let init_segment = match &tpl.initialization {
        Some(raw) => {
            let expanded = expand_dash_template_escaped(
                raw,
                &escaped_rep_id,
                u128::from(start_number),
                pto,
                u128::from(bandwidth),
                trace_id,
            )?;
            Some(DashSegment {
                url: resolve_and_validate_stream_url(rep_base, &expanded, trace_id)?,
                byte_range: None,
                duration_secs: None,
            })
        }
        None => None,
    };

    let media_tpl = tpl.media.as_deref().ok_or_else(|| {
        malformed_err(trace_id, "DASH SegmentTemplate is missing media attribute")
    })?;
    validate_dash_template_syntax(media_tpl, trace_id)?;

    let (total_count, mode) = if tpl.timeline.is_empty() {
        build_fixed_mode(tpl.duration, timescale, period_duration_ms, trace_id)?
    } else {
        build_timeline_mode(&tpl.timeline, timescale, pto, period_duration_ms, trace_id)?
    };
    if total_count == 0 {
        return Err(malformed_err(
            trace_id,
            format!("DASH Representation `{rep_id}` produced zero media segments"),
        ));
    }

    let cursor = DashLazyTemplateCursor {
        base_url: rep_base.to_string(),
        media_template: media_tpl.to_owned(),
        escaped_rep_id,
        bandwidth,
        timescale,
        start_number,
        presentation_time_offset: pto,
        verified_total_segments: total_count,
        mode,
    };
    let _ = cursor.segment_at(0, trace_id)?;
    if total_count > 1 {
        let _ = cursor.segment_at((total_count as usize) - 1, trace_id)?;
    }
    Ok((init_segment, DashAddressingPlan::LazyTemplate(cursor)))
}

pub(crate) fn resolve_segment_list(
    list_node: &XmlNode,
    rep_base: &Url,
    trace_id: TraceId,
) -> AppResult<(Option<DashSegment>, DashAddressingPlan)> {
    let init_segment = match list_node.first_child("Initialization") {
        Some(init_node) => Some(DashSegment {
            url: match init_node.attr("sourceURL") {
                Some(raw) => resolve_and_validate_stream_url(rep_base, raw, trace_id)?,
                None => rep_base.to_string(),
            },
            byte_range: init_node
                .attr("range")
                .map(|r| parse_dash_byte_range(r, trace_id))
                .transpose()?,
            duration_secs: None,
        }),
        None => None,
    };

    let mut segments = Vec::new();
    let max_list = usize::try_from(MAX_DASH_SEGMENTS_PER_REPRESENTATION).unwrap_or(25_000);
    for seg_node in list_node.children_named("SegmentURL") {
        if segments.len() >= max_list {
            return Err(sec_err(
                trace_id,
                format!(
                    "DASH SegmentList exceeds maximum {MAX_DASH_SEGMENTS_PER_REPRESENTATION} segments"
                ),
            ));
        }
        segments.push(DashSegment {
            url: match seg_node.attr("media") {
                Some(raw) => resolve_and_validate_stream_url(rep_base, raw, trace_id)?,
                None => rep_base.to_string(),
            },
            byte_range: seg_node
                .attr("mediaRange")
                .map(|r| parse_dash_byte_range(r, trace_id))
                .transpose()?,
            duration_secs: None,
        });
    }
    if segments.is_empty() {
        return Err(malformed_err(
            trace_id,
            "DASH <SegmentList> contains zero <SegmentURL> entries",
        ));
    }
    Ok((init_segment, DashAddressingPlan::ExplicitList { segments }))
}

pub(crate) fn parse_dash_byte_range(raw: &str, trace_id: TraceId) -> AppResult<DashByteRange> {
    let (start_s, end_s) = raw
        .trim()
        .split_once('-')
        .ok_or_else(|| malformed_err(trace_id, format!("Invalid DASH byte range `{raw}`")))?;
    let start = start_s
        .trim()
        .parse::<u64>()
        .map_err(|_| malformed_err(trace_id, format!("Invalid DASH range start `{start_s}`")))?;
    let end = end_s
        .trim()
        .parse::<u64>()
        .map_err(|_| malformed_err(trace_id, format!("Invalid DASH range end `{end_s}`")))?;
    if end < start {
        return Err(malformed_err(
            trace_id,
            format!("DASH byte range end {end} < start {start}"),
        ));
    }
    let length = end
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| malformed_err(trace_id, "DASH byte range overflow"))?;
    Ok(DashByteRange {
        offset: start,
        length,
    })
}

fn parse_opt_u64(raw: Option<&str>, attr: &str, trace_id: TraceId) -> AppResult<Option<u64>> {
    raw.map(|s| {
        s.parse::<u64>()
            .map_err(|_| malformed_err(trace_id, format!("Invalid DASH `{attr}` attribute `{s}`")))
    })
    .transpose()
}

fn parse_opt_u128(raw: Option<&str>, attr: &str, trace_id: TraceId) -> AppResult<Option<u128>> {
    raw.map(|s| {
        s.parse::<u128>()
            .map_err(|_| malformed_err(trace_id, format!("Invalid DASH `{attr}` attribute `{s}`")))
    })
    .transpose()
}

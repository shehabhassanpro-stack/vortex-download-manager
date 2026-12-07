//! `DASH` `SegmentTemplate` (`SegmentTimeline` & fixed duration) and `SegmentList` resolver (`P2-T08b`).

use url::Url;
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::dash::{DashByteRange, DashSegment};
use crate::dash_xml::{XmlNode, expand_dash_template};
use crate::hls::MAX_STREAM_SEGMENTS;
use crate::hls_crypto::{malformed_err, resolve_and_validate_stream_url, sec_err};

#[derive(Debug, Clone, Default)]
pub(crate) struct RawSegmentTemplate {
    pub(crate) initialization: Option<String>,
    pub(crate) media: Option<String>,
    pub(crate) timescale: Option<u64>,
    pub(crate) duration: Option<u64>,
    pub(crate) start_number: Option<u64>,
    pub(crate) timeline: Vec<TimelineEntry>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TimelineEntry {
    pub(crate) t: Option<u64>,
    pub(crate) d: u64,
    pub(crate) r: i64,
}

impl RawSegmentTemplate {
    pub(crate) fn from_node(node: &XmlNode) -> Self {
        let mut timeline = Vec::new();
        if let Some(tl) = node.first_child("SegmentTimeline") {
            for s in tl.children_named("S") {
                if let Some(d) = s.attr("d").and_then(|v| v.parse::<u64>().ok()) {
                    timeline.push(TimelineEntry {
                        t: s.attr("t").and_then(|v| v.parse::<u64>().ok()),
                        d,
                        r: s.attr("r").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                    });
                }
            }
        }
        Self {
            initialization: node.attr("initialization").map(str::to_owned),
            media: node.attr("media").map(str::to_owned),
            timescale: node.attr("timescale").and_then(|v| v.parse::<u64>().ok()),
            duration: node.attr("duration").and_then(|v| v.parse::<u64>().ok()),
            start_number: node.attr("startNumber").and_then(|v| v.parse::<u64>().ok()),
            timeline,
        }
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
            timeline: if c.timeline.is_empty() {
                p.timeline.clone()
            } else {
                c.timeline.clone()
            },
        }),
    }
}

pub(crate) fn resolve_segment_template(
    tpl: &RawSegmentTemplate,
    rep_id: &str,
    bandwidth: u64,
    rep_base: &Url,
    period_duration: Option<f64>,
    trace_id: TraceId,
) -> AppResult<(Option<DashSegment>, Vec<DashSegment>)> {
    let timescale = tpl.timescale.unwrap_or(1);
    if timescale == 0 {
        return Err(malformed_err(
            trace_id,
            "DASH SegmentTemplate timescale cannot be 0",
        ));
    }
    let start_number = tpl.start_number.unwrap_or(1);
    let init_segment = match &tpl.initialization {
        Some(raw) => {
            let expanded = expand_dash_template(raw, rep_id, start_number, 0, bandwidth, trace_id)?;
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

    let ctx = TemplateExpandCtx {
        media_tpl,
        rep_id,
        bandwidth,
        rep_base,
        timescale,
        start_number,
        period_duration,
        trace_id,
    };
    let mut segments = Vec::new();
    if tpl.timeline.is_empty() {
        expand_fixed_duration_segments(tpl.duration, &ctx, &mut segments)?;
    } else {
        expand_timeline_segments(&tpl.timeline, &ctx, &mut segments)?;
    }

    if segments.is_empty() {
        return Err(malformed_err(
            trace_id,
            format!("DASH Representation `{rep_id}` produced zero media segments"),
        ));
    }
    Ok((init_segment, segments))
}

struct TemplateExpandCtx<'a> {
    media_tpl: &'a str,
    rep_id: &'a str,
    bandwidth: u64,
    rep_base: &'a Url,
    timescale: u64,
    start_number: u64,
    period_duration: Option<f64>,
    trace_id: TraceId,
}

fn expand_fixed_duration_segments(
    duration_opt: Option<u64>,
    ctx: &TemplateExpandCtx<'_>,
    segments: &mut Vec<DashSegment>,
) -> AppResult<()> {
    let dur_ticks = duration_opt.filter(|&d| d > 0).ok_or_else(|| {
        malformed_err(
            ctx.trace_id,
            "DASH SegmentTemplate without SegmentTimeline requires positive duration",
        )
    })?;
    let total_secs = ctx.period_duration.filter(|&d| d > 0.0).ok_or_else(|| {
        malformed_err(
            ctx.trace_id,
            "DASH fixed-duration SegmentTemplate requires Period or MPD duration",
        )
    })?;
    #[allow(clippy::cast_precision_loss)]
    let seg_secs = (dur_ticks as f64) / (ctx.timescale as f64);
    let count_f = (total_secs / seg_secs).ceil();
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let count = if !count_f.is_finite() || count_f <= 0.0 {
        0_usize
    } else if count_f > (MAX_STREAM_SEGMENTS as f64) {
        return Err(sec_err(
            ctx.trace_id,
            format!("DASH SegmentTemplate exceeds maximum {MAX_STREAM_SEGMENTS} segments"),
        ));
    } else {
        count_f as usize
    };
    for idx in 0..count {
        let idx_u64 = u64::try_from(idx).unwrap_or(u64::MAX);
        let expanded = expand_dash_template(
            ctx.media_tpl,
            ctx.rep_id,
            ctx.start_number.saturating_add(idx_u64),
            idx_u64.saturating_mul(dur_ticks),
            ctx.bandwidth,
            ctx.trace_id,
        )?;
        segments.push(DashSegment {
            url: resolve_and_validate_stream_url(ctx.rep_base, &expanded, ctx.trace_id)?,
            byte_range: None,
            duration_secs: Some(seg_secs),
        });
    }
    Ok(())
}

fn expand_timeline_segments(
    timeline: &[TimelineEntry],
    ctx: &TemplateExpandCtx<'_>,
    segments: &mut Vec<DashSegment>,
) -> AppResult<()> {
    let mut cur_time = 0_u64;
    let mut cur_num = ctx.start_number;
    for entry in timeline {
        if entry.d == 0 {
            return Err(malformed_err(
                ctx.trace_id,
                "DASH SegmentTimeline <S> duration d cannot be 0",
            ));
        }
        if let Some(t) = entry.t {
            cur_time = t;
        }
        let repeat_count = compute_timeline_repeat(
            entry,
            cur_time,
            ctx.timescale,
            ctx.period_duration,
            ctx.trace_id,
        )?;
        if segments.len().saturating_add(repeat_count) > MAX_STREAM_SEGMENTS {
            return Err(sec_err(
                ctx.trace_id,
                format!("DASH SegmentTimeline exceeds maximum {MAX_STREAM_SEGMENTS} segments"),
            ));
        }
        #[allow(clippy::cast_precision_loss)]
        let seg_secs = (entry.d as f64) / (ctx.timescale as f64);
        for _ in 0..repeat_count {
            let expanded = expand_dash_template(
                ctx.media_tpl,
                ctx.rep_id,
                cur_num,
                cur_time,
                ctx.bandwidth,
                ctx.trace_id,
            )?;
            segments.push(DashSegment {
                url: resolve_and_validate_stream_url(ctx.rep_base, &expanded, ctx.trace_id)?,
                byte_range: None,
                duration_secs: Some(seg_secs),
            });
            cur_time = cur_time.saturating_add(entry.d);
            cur_num = cur_num.saturating_add(1);
        }
    }
    Ok(())
}

fn compute_timeline_repeat(
    entry: &TimelineEntry,
    cur_time: u64,
    timescale: u64,
    period_duration: Option<f64>,
    trace_id: TraceId,
) -> AppResult<usize> {
    if entry.r >= 0 {
        let total = u64::try_from(entry.r).unwrap_or(u64::MAX).saturating_add(1);
        if total > (MAX_STREAM_SEGMENTS as u64) {
            return Err(sec_err(
                trace_id,
                format!("DASH SegmentTimeline repeat count exceeds {MAX_STREAM_SEGMENTS}"),
            ));
        }
        return Ok(usize::try_from(total).unwrap_or(MAX_STREAM_SEGMENTS));
    }
    let Some(dur_secs) = period_duration.filter(|&d| d > 0.0) else {
        return Err(sec_err(
            trace_id,
            "DASH SegmentTimeline negative repeat r requires bounded static Period duration",
        ));
    };
    #[allow(clippy::cast_precision_loss)]
    let rem_ticks = (dur_secs * (timescale as f64) - (cur_time as f64)).max(0.0);
    #[allow(clippy::cast_precision_loss)]
    let count_f = (rem_ticks / (entry.d as f64)).ceil();
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    if !count_f.is_finite() || count_f > (MAX_STREAM_SEGMENTS as f64) {
        Err(sec_err(
            trace_id,
            format!("DASH SegmentTimeline repeat count exceeds {MAX_STREAM_SEGMENTS}"),
        ))
    } else {
        Ok((count_f as usize).max(1))
    }
}

pub(crate) fn resolve_segment_list(
    list_node: &XmlNode,
    rep_base: &Url,
    trace_id: TraceId,
) -> AppResult<(Option<DashSegment>, Vec<DashSegment>)> {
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
    for seg_node in list_node.children_named("SegmentURL") {
        if segments.len() >= MAX_STREAM_SEGMENTS {
            return Err(sec_err(
                trace_id,
                format!("DASH SegmentList exceeds maximum {MAX_STREAM_SEGMENTS} segments"),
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
    Ok((init_segment, segments))
}

fn parse_dash_byte_range(raw: &str, trace_id: TraceId) -> AppResult<DashByteRange> {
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

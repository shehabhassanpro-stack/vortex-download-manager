//! Closed-form `u128` rational segment counting for `DASH` `<SegmentTemplate>` and
//! `<SegmentTimeline>` (`C3-046`, `C3-047`, `C3-054`).

use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::dash::segments::{
    DashTemplateTickMode, DashTimelineRun, MAX_DASH_SEGMENTS_PER_REPRESENTATION,
};
use crate::hls::crypto::{malformed_err, sec_err};

#[derive(Debug, Clone, Copy)]
pub(crate) struct TimelineEntry {
    pub(crate) t: Option<u128>,
    pub(crate) d: u128,
    pub(crate) r: i64,
}

struct TimelineRepeatCtx {
    cur_time: u128,
    next_t: Option<u128>,
    is_last: bool,
    timescale: u64,
    pto: u128,
    period_duration_ms: Option<u128>,
}

pub(crate) fn build_fixed_mode(
    duration_opt: Option<u64>,
    timescale: u64,
    period_duration_ms: Option<u128>,
    trace_id: TraceId,
) -> AppResult<(u32, DashTemplateTickMode)> {
    let dur_ticks = u128::from(duration_opt.filter(|&d| d > 0).ok_or_else(|| {
        malformed_err(
            trace_id,
            "DASH SegmentTemplate without SegmentTimeline requires positive duration",
        )
    })?);
    let dur_ms = period_duration_ms.filter(|&ms| ms > 0).ok_or_else(|| {
        malformed_err(
            trace_id,
            "DASH fixed-duration SegmentTemplate requires Period or MPD duration",
        )
    })?;
    let total_ticks = duration_ms_to_ticks_ceil(dur_ms, timescale, trace_id)?;
    let count = total_ticks
        .checked_add(dur_ticks - 1)
        .map(|n| n / dur_ticks)
        .ok_or_else(|| sec_err(trace_id, "DASH SegmentTemplate count overflow"))?;
    if count > MAX_DASH_SEGMENTS_PER_REPRESENTATION {
        return Err(sec_err(
            trace_id,
            format!(
                "DASH SegmentTemplate count ({count}) exceeds maximum {MAX_DASH_SEGMENTS_PER_REPRESENTATION} segments"
            ),
        ));
    }
    let count_u32 = u32::try_from(count)
        .map_err(|_| sec_err(trace_id, "DASH SegmentTemplate segment count exceeds u32"))?;
    Ok((
        count_u32,
        DashTemplateTickMode::Fixed {
            duration: dur_ticks,
        },
    ))
}

pub(crate) fn build_timeline_mode(
    timeline: &[TimelineEntry],
    timescale: u64,
    pto: u128,
    period_duration_ms: Option<u128>,
    trace_id: TraceId,
) -> AppResult<(u32, DashTemplateTickMode)> {
    let mut runs = Vec::with_capacity(timeline.len());
    let mut cur_time = pto;
    let mut total_count: u128 = 0;

    for (idx, entry) in timeline.iter().enumerate() {
        if entry.d == 0 {
            return Err(malformed_err(
                trace_id,
                "DASH SegmentTimeline <S> duration d cannot be 0",
            ));
        }
        if let Some(t) = entry.t {
            cur_time = t;
        }
        let repeat_ctx = TimelineRepeatCtx {
            cur_time,
            next_t: timeline.get(idx + 1).and_then(|n| n.t),
            is_last: idx + 1 == timeline.len(),
            timescale,
            pto,
            period_duration_ms,
        };
        let count = compute_timeline_repeat_u128(entry, &repeat_ctx, trace_id)?;
        let next_total = total_count
            .checked_add(count)
            .ok_or_else(|| sec_err(trace_id, "DASH SegmentTimeline count overflow"))?;
        if next_total > MAX_DASH_SEGMENTS_PER_REPRESENTATION {
            return Err(sec_err(
                trace_id,
                format!(
                    "DASH SegmentTimeline exceeds maximum {MAX_DASH_SEGMENTS_PER_REPRESENTATION} segments"
                ),
            ));
        }
        runs.push(DashTimelineRun {
            first_seg_index: u32::try_from(total_count).unwrap_or(u32::MAX),
            count: u32::try_from(count).unwrap_or(u32::MAX),
            start_time: cur_time,
            duration: entry.d,
        });
        let span = count
            .checked_mul(entry.d)
            .ok_or_else(|| malformed_err(trace_id, "DASH SegmentTimeline tick span overflow"))?;
        cur_time = cur_time
            .checked_add(span)
            .ok_or_else(|| malformed_err(trace_id, "DASH SegmentTimeline timestamp overflow"))?;
        total_count = next_total;
    }

    let total_u32 = u32::try_from(total_count)
        .map_err(|_| sec_err(trace_id, "DASH SegmentTimeline count exceeds u32"))?;
    Ok((total_u32, DashTemplateTickMode::Timeline(runs)))
}

fn compute_timeline_repeat_u128(
    entry: &TimelineEntry,
    ctx: &TimelineRepeatCtx,
    trace_id: TraceId,
) -> AppResult<u128> {
    if entry.r >= 0 {
        return u128::try_from(entry.r)
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| sec_err(trace_id, "DASH SegmentTimeline repeat overflow"));
    }
    if entry.r < -1 {
        return Err(malformed_err(
            trace_id,
            format!("Invalid negative DASH SegmentTimeline repeat r={}", entry.r),
        ));
    }
    let (tau_bound, use_ceil) = if let Some(nt) = ctx.next_t {
        (nt, false)
    } else if ctx.is_last
        && let Some(dur_ms) = ctx.period_duration_ms.filter(|&ms| ms > 0)
    {
        let d_ticks = duration_ms_to_ticks_ceil(dur_ms, ctx.timescale, trace_id)?;
        let bound = ctx
            .pto
            .checked_add(d_ticks)
            .ok_or_else(|| malformed_err(trace_id, "DASH Period end tick overflow"))?;
        (bound, true)
    } else {
        return Err(malformed_err(
            trace_id,
            "DASH SegmentTimeline r=-1 requires following @t or bounded static Period duration",
        ));
    };
    if tau_bound <= ctx.cur_time {
        return Err(malformed_err(
            trace_id,
            "DASH SegmentTimeline r=-1 bound does not advance past current time",
        ));
    }
    let delta = tau_bound - ctx.cur_time;
    let count = if use_ceil {
        delta
            .checked_add(entry.d - 1)
            .map(|n| n / entry.d)
            .ok_or_else(|| sec_err(trace_id, "DASH SegmentTimeline repeat overflow"))?
    } else {
        delta / entry.d
    };
    if count == 0 {
        return Err(malformed_err(
            trace_id,
            "DASH SegmentTimeline r=-1 next @t delta is smaller than segment duration d",
        ));
    }
    Ok(count)
}

fn duration_ms_to_ticks_ceil(dur_ms: u128, timescale: u64, trace_id: TraceId) -> AppResult<u128> {
    dur_ms
        .checked_mul(u128::from(timescale))
        .and_then(|p| p.checked_add(999))
        .map(|n| n / 1_000)
        .ok_or_else(|| sec_err(trace_id, "DASH duration tick conversion overflow"))
}

//! Lazy `O(1)`-RAM `MPEG-DASH` addressing types ([`DashAddressingPlan`], [`DashLazyTemplateCursor`],
//! [`DashSegmentIter`], [`DashTimelineRun`]) (`C3-046`, `C3-047`).

use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::dash::{DashByteRange, DashSegment};
use crate::dash_xml::expand_dash_template_escaped;
use crate::hls_crypto::{malformed_err, resolve_and_validate_stream_url, validate_base_url};

/// Maximum segments permitted in a single `DASH` `Representation` (`25,000` — `C3-046`).
pub const MAX_DASH_SEGMENTS_PER_REPRESENTATION: u128 = 25_000;

/// Maximum combined segments permitted across all tracks of a `DASH` download job (`50,000` — `C3-046`).
pub const MAX_DASH_TOTAL_JOB_SEGMENTS: u128 = 50_000;

/// Compact run-length segment group produced from a `DASH` `<SegmentTimeline>` `<S>` element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashTimelineRun {
    /// Zero-based index of the first segment produced by this run.
    pub first_seg_index: u32,
    /// Number of segments produced by this run (`>= 1`).
    pub count: u32,
    /// Starting presentation timestamp in timescale ticks (`u128`).
    pub start_time: u128,
    /// Duration of each segment in timescale ticks (`>= 1`).
    pub duration: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DashTemplateTickMode {
    Fixed { duration: u128 },
    Timeline(Vec<DashTimelineRun>),
}

/// Lazy `O(1)`-RAM `MPEG-DASH` `<SegmentTemplate>` cursor (`sizeof <= 256 B`, zero upfront
/// `Vec<DashSegment>` allocation — `C3-046`, `C3-047`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashLazyTemplateCursor {
    pub(crate) base_url: String,
    pub(crate) media_template: String,
    pub(crate) escaped_rep_id: String,
    pub(crate) bandwidth: u64,
    pub(crate) timescale: u64,
    pub(crate) start_number: u64,
    pub(crate) presentation_time_offset: u128,
    pub(crate) verified_total_segments: u32,
    pub(crate) mode: DashTemplateTickMode,
}

const _: () = assert!(std::mem::size_of::<DashLazyTemplateCursor>() <= 256);

impl DashLazyTemplateCursor {
    /// Pre-verified segment count (`1..=25,000`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.verified_total_segments as usize
    }

    /// Returns `true` if this cursor yields zero segments.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.verified_total_segments == 0
    }

    /// Configured `SegmentTemplate@presentationTimeOffset` in timescale ticks.
    #[must_use]
    pub const fn presentation_time_offset(&self) -> u128 {
        self.presentation_time_offset
    }

    /// `RFC 3986`-escaped `$RepresentationID$` token value.
    #[must_use]
    pub fn escaped_rep_id(&self) -> &str {
        &self.escaped_rep_id
    }

    /// Exact total duration across all segments in seconds, computed in `O(|runs|)`.
    #[must_use]
    pub fn total_duration_secs(&self) -> Option<f64> {
        let total_ticks: u128 = match &self.mode {
            DashTemplateTickMode::Fixed { duration } => {
                u128::from(self.verified_total_segments).checked_mul(*duration)?
            }
            DashTemplateTickMode::Timeline(runs) => {
                let mut acc = 0_u128;
                for run in runs {
                    let span = u128::from(run.count).checked_mul(run.duration)?;
                    acc = acc.checked_add(span)?;
                }
                acc
            }
        };
        #[allow(clippy::cast_precision_loss)]
        Some((total_ticks as f64) / (self.timescale as f64))
    }

    /// Resolves the segment at zero-based `index` lazily in `O(1)` (`Fixed`) or `O(log |runs|)`
    /// (`Timeline`) without allocating a full segment list (`C3-046`).
    ///
    /// # Errors
    /// Returns `VTX-NET-005` if `index >= self.len()` or `VTX-SEC-001` if URL validation fails.
    pub fn segment_at(&self, index: usize, trace_id: TraceId) -> AppResult<DashSegment> {
        let total = self.len();
        if index >= total {
            return Err(malformed_err(
                trace_id,
                format!("DASH segment index {index} out of bounds (len={total})"),
            ));
        }
        let idx_u128 = u128::try_from(index).unwrap_or(u128::MAX);
        let seg_num = u128::from(self.start_number)
            .checked_add(idx_u128)
            .ok_or_else(|| malformed_err(trace_id, "DASH $Number$ arithmetic overflow"))?;
        let (seg_time, seg_dur_ticks) = self.resolve_ticks_at(index, trace_id)?;
        let expanded = expand_dash_template_escaped(
            &self.media_template,
            &self.escaped_rep_id,
            seg_num,
            seg_time,
            u128::from(self.bandwidth),
            trace_id,
        )?;
        let base = validate_base_url(&self.base_url, trace_id)?;
        let url = resolve_and_validate_stream_url(&base, &expanded, trace_id)?;
        #[allow(clippy::cast_precision_loss)]
        let duration_secs = Some((seg_dur_ticks as f64) / (self.timescale as f64));
        Ok(DashSegment {
            url,
            byte_range: None,
            duration_secs,
        })
    }

    /// Returns a lazy `O(1)`-RAM iterator over every segment described by this template cursor.
    #[must_use]
    pub const fn iter(&self, trace_id: TraceId) -> DashSegmentIter<'_> {
        DashSegmentIter {
            cursor: self,
            next_index: 0,
            trace_id,
        }
    }

    fn resolve_ticks_at(&self, index: usize, trace_id: TraceId) -> AppResult<(u128, u128)> {
        match &self.mode {
            DashTemplateTickMode::Fixed { duration } => {
                let offset = u128::try_from(index)
                    .unwrap_or(u128::MAX)
                    .checked_mul(*duration)
                    .and_then(|d| self.presentation_time_offset.checked_add(d))
                    .ok_or_else(|| malformed_err(trace_id, "DASH $Time$ overflow"))?;
                Ok((offset, *duration))
            }
            DashTemplateTickMode::Timeline(runs) => {
                let idx_u32 = u32::try_from(index).unwrap_or(u32::MAX);
                let pos = runs.partition_point(|r| r.first_seg_index <= idx_u32);
                let run = pos
                    .checked_sub(1)
                    .and_then(|i| runs.get(i))
                    .ok_or_else(|| malformed_err(trace_id, "DASH timeline cursor lookup failed"))?;
                let delta = u128::from(idx_u32.saturating_sub(run.first_seg_index));
                let seg_time = delta
                    .checked_mul(run.duration)
                    .and_then(|d| run.start_time.checked_add(d))
                    .ok_or_else(|| malformed_err(trace_id, "DASH timeline $Time$ overflow"))?;
                Ok((seg_time, run.duration))
            }
        }
    }
}

/// Lazy `Iterator` over [`DashLazyTemplateCursor`] yielding [`AppResult<DashSegment>`].
#[derive(Debug)]
pub struct DashSegmentIter<'a> {
    cursor: &'a DashLazyTemplateCursor,
    next_index: usize,
    trace_id: TraceId,
}

impl Iterator for DashSegmentIter<'_> {
    type Item = AppResult<DashSegment>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next_index >= self.cursor.len() {
            return None;
        }
        let idx = self.next_index;
        self.next_index += 1;
        Some(self.cursor.segment_at(idx, self.trace_id))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.cursor.len().saturating_sub(self.next_index);
        (rem, Some(rem))
    }
}

/// Unified `MPEG-DASH` representation addressing plan (`C3-046`, `C3-047`).
#[derive(Debug, Clone, PartialEq)]
pub enum DashAddressingPlan {
    /// `<SegmentBase>` or single `<BaseURL>` On-Demand representation (`C3-047`).
    SingleBase {
        /// Validated `http`/`https` media resource `URL`.
        media_url: String,
        /// Optional validated `Initialization@sourceURL` (when distinct from `media_url`).
        init_url: Option<String>,
        /// Optional `<Initialization range="..."/>` byte sub-range.
        init_range: Option<DashByteRange>,
        /// Optional `<SegmentBase indexRange="..."/>` byte sub-range.
        index_range: Option<DashByteRange>,
        /// Optional presentation duration in seconds.
        duration_secs: Option<f64>,
    },
    /// Explicit `<SegmentList>` (`len <= 25,000`).
    ExplicitList {
        /// Ordered media segments (`1..=25,000`).
        segments: Vec<DashSegment>,
    },
    /// Lazy `O(1)`-memory `<SegmentTemplate>` (`sizeof <= 256 B`, zero upfront segment `Vec`!).
    LazyTemplate(DashLazyTemplateCursor),
}

impl DashAddressingPlan {
    /// Returns the total number of media segments addressed by this plan in `O(1)`.
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        match self {
            Self::SingleBase { .. } => 1,
            Self::ExplicitList { segments } => segments.len(),
            Self::LazyTemplate(cursor) => cursor.len(),
        }
    }

    /// Resolves segment `index` lazily (`O(1)` or `O(log |runs|)`).
    ///
    /// # Errors
    /// Returns `VTX-NET-005` if `index` is out of bounds or template expansion fails.
    pub fn segment_at(&self, index: usize, trace_id: TraceId) -> AppResult<DashSegment> {
        match self {
            Self::SingleBase {
                media_url,
                duration_secs,
                ..
            } => {
                if index == 0 {
                    Ok(DashSegment {
                        url: media_url.clone(),
                        byte_range: None,
                        duration_secs: *duration_secs,
                    })
                } else {
                    Err(malformed_err(
                        trace_id,
                        "SingleBase DASH index out of bounds",
                    ))
                }
            }
            Self::ExplicitList { segments } => segments
                .get(index)
                .cloned()
                .ok_or_else(|| malformed_err(trace_id, "ExplicitList DASH index out of bounds")),
            Self::LazyTemplate(cursor) => cursor.segment_at(index, trace_id),
        }
    }
}

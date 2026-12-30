//! Domain model structs for parsed `MPEG-DASH` (`.mpd`) manifests (`P2-T08b`, `C3-046`).

use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::dash::segments::DashAddressingPlan;

/// Maximum `Representation` entries accepted across a `DASH` manifest.
pub(crate) const MAX_DASH_REPRESENTATIONS: usize = 512;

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

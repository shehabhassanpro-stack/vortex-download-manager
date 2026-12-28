//! Unified `HLS`/`DASH` segment plans supporting both explicit segment lists and `O(1)`-RAM
//! lazy `MPEG-DASH` template cursors (`P2-T08b`, `C3-043`, `C3-045`, `C3-046`).

use vortex_application::AppResult;
use vortex_domain::{CanonicalUrl, OriginKey};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::dash::{DashAddressingPlan, DashLazyTemplateCursor, DashRepresentation, DashSegment};
use crate::hls::{HlsEncryption, HlsInitSegment, HlsMediaPlaylist};
use crate::hls_crypto::{HLS_AES128_IV_LEN, resolve_hls_iv};

/// Inclusive-offset byte sub-range for a segment fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentByteRange {
    /// Starting byte offset.
    pub offset: u64,
    /// Number of bytes to fetch (`>= 1`).
    pub length: u64,
}

/// Segment decryption instruction applied strictly in memory before writing to staging.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SegmentEncryption {
    /// Unencrypted segment bytes.
    #[default]
    None,
    /// `AES-128-CBC` (`PKCS#7`) decryption using cached 16-byte key from `key_uri` and `iv`.
    Aes128Cbc {
        /// Validated `http`/`https` key endpoint `URL`.
        key_uri: String,
        /// Resolved 16-byte big-endian `IV` (explicit or implicit media sequence).
        iv: [u8; HLS_AES128_IV_LEN],
    },
}

/// Single fetchable initialization or media segment within a [`TrackSegmentPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentSpec {
    /// Validated `http`/`https` segment `URL`.
    pub url: String,
    /// Optional sub-range within `url`.
    pub byte_range: Option<SegmentByteRange>,
    /// In-memory decryption mode.
    pub encryption: SegmentEncryption,
    /// Discontinuity epoch index (`0` for normal tracks, incremented on `#EXT-X-DISCONTINUITY` — `C3-045`).
    pub discontinuity_epoch: u32,
}

/// Ordered sequence of initialization and media segments composing one elementary or muxed track.
///
/// For `DASH` `<SegmentTemplate>` tracks, media segments are addressed lazily via `lazy_dash`
/// (`O(1)` memory) while `items` holds only any explicit initialization segment (`C3-046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackSegmentPlan {
    /// Explicit fetch items (HLS init+media segments, DASH explicit list, or DASH init header).
    pub items: Vec<SegmentSpec>,
    /// Optional `O(1)`-RAM lazy `DASH` `<SegmentTemplate>` cursor trailing `items` (`C3-046`).
    pub lazy_dash: Option<Box<DashLazyTemplateCursor>>,
    /// Number of media segments excluding initialization headers.
    pub media_segment_count: usize,
    /// Suggested staging track extension (e.g., `"mp4"`, `"m4a"`, `"ts"`, `"vtt"`).
    pub ext: String,
    /// Estimated total byte size for upfront disk reservation, if known.
    pub estimated_total_bytes: Option<u64>,
    /// Originating manifest canonical [`OriginKey`] used for `TH-28` credential pinning (`C3-043`).
    pub manifest_origin: Option<OriginKey>,
    /// `true` when the originating manifest used `https://` (blocks `https -> http` downgrades — `C3-043`).
    pub manifest_is_https: bool,
}

impl TrackSegmentPlan {
    /// Total fetchable items (explicit `items` plus any trailing lazy `DASH` template segments).
    #[must_use]
    pub fn total_item_count(&self) -> usize {
        self.items.len().saturating_add(
            self.lazy_dash
                .as_deref()
                .map_or(0, DashLazyTemplateCursor::len),
        )
    }

    /// Returns `true` when this plan contains zero fetchable items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total_item_count() == 0
    }

    /// Resolves fetch item `index` lazily in `O(1)` (`Fixed`) or `O(log |runs|)` (`Timeline`).
    ///
    /// # Errors
    /// Returns `VTX-NET-005` on out-of-bounds index or `VTX-SEC-001` on URL policy failure.
    pub fn item_at(&self, index: usize, trace_id: TraceId) -> AppResult<SegmentSpec> {
        if let Some(spec) = self.items.get(index) {
            return Ok(spec.clone());
        }
        let lazy_idx = index.saturating_sub(self.items.len());
        let cursor = self.lazy_dash.as_ref().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Track segment index {index} out of bounds"),
            )
        })?;
        let seg = cursor.segment_at(lazy_idx, trace_id)?;
        Ok(dash_segment_to_spec(&seg))
    }

    /// Overrides the `TH-28` manifest origin/scheme scope (used when a master playlist pins
    /// credentials across child variant playlists — `C3-043`).
    #[must_use]
    pub fn with_manifest_scope(
        mut self,
        manifest_origin: Option<OriginKey>,
        manifest_is_https: bool,
    ) -> Self {
        if manifest_origin.is_some() {
            self.manifest_origin = manifest_origin;
        }
        self.manifest_is_https |= manifest_is_https;
        self
    }

    /// Converts a validated `VOD` [`HlsMediaPlaylist`] into an ordered [`TrackSegmentPlan`].
    #[must_use]
    pub fn from_hls_media(playlist: &HlsMediaPlaylist, bandwidth_bps: Option<u64>) -> Self {
        let mut items = Vec::with_capacity(playlist.segments.len() + 1);
        let mut last_init: Option<(u32, HlsInitSegment)> = None;

        let mut push_hls = |url: &str,
                            br: Option<crate::hls::HlsByteRange>,
                            enc: &HlsEncryption,
                            seq: u64,
                            epoch: u32| {
            items.push(SegmentSpec {
                url: url.to_owned(),
                byte_range: br.map(|r| SegmentByteRange {
                    offset: r.offset,
                    length: r.length,
                }),
                encryption: to_segment_encryption(enc, seq),
                discontinuity_epoch: epoch,
            });
        };
        for seg in &playlist.segments {
            if let Some(init) = &seg.init {
                let key = (seg.discontinuity_epoch, init.clone());
                if last_init.as_ref() != Some(&key) {
                    push_hls(
                        &init.uri,
                        init.byte_range,
                        &init.encryption,
                        seg.sequence,
                        seg.discontinuity_epoch,
                    );
                    last_init = Some(key);
                }
            }
            push_hls(
                &seg.uri,
                seg.byte_range,
                &seg.encryption,
                seg.sequence,
                seg.discontinuity_epoch,
            );
        }

        let (manifest_origin, manifest_is_https) = origin_and_https_from_url(&playlist.url);
        Self {
            items,
            lazy_dash: None,
            media_segment_count: playlist.segments.len(),
            ext: infer_hls_staging_ext(playlist),
            estimated_total_bytes: estimate_bytes_from_bitrate(
                bandwidth_bps,
                Some(playlist.total_duration_secs),
            ),
            manifest_origin,
            manifest_is_https,
        }
    }

    /// Converts a validated unencrypted [`DashRepresentation`] into a lazy or explicit
    /// [`TrackSegmentPlan`] with `O(1)` memory for `<SegmentTemplate>` tracks (`C3-046`).
    #[must_use]
    pub fn from_dash_representation(
        rep: &DashRepresentation,
        period_duration_secs: Option<f64>,
    ) -> Self {
        Self::from_dash_representation_scoped(rep, period_duration_secs, None, false)
    }

    /// Like [`Self::from_dash_representation`] with explicit manifest origin/HTTPS scope (`C3-043`).
    #[must_use]
    pub(crate) fn from_dash_representation_scoped(
        rep: &DashRepresentation,
        period_duration_secs: Option<f64>,
        manifest_origin: Option<OriginKey>,
        manifest_is_https: bool,
    ) -> Self {
        let mut items = Vec::new();
        let mut lazy_dash = None;
        match &rep.addressing {
            DashAddressingPlan::SingleBase {
                media_url,
                init_url,
                init_range,
                ..
            } => {
                // Separate init URL is fetched before media; same-URL On-Demand `<SegmentBase>`
                // already starts at byte 0 with the init header inside `media_url`.
                if let Some(init) = &rep.init_segment
                    && (init_url.is_some() || init_range.is_none())
                {
                    items.push(dash_segment_to_spec(init));
                }
                items.push(SegmentSpec {
                    url: media_url.clone(),
                    byte_range: None,
                    encryption: SegmentEncryption::None,
                    discontinuity_epoch: 0,
                });
            }
            DashAddressingPlan::ExplicitList { segments } => {
                items.reserve(segments.len() + usize::from(rep.init_segment.is_some()));
                if let Some(init) = &rep.init_segment {
                    items.push(dash_segment_to_spec(init));
                }
                for seg in segments {
                    items.push(dash_segment_to_spec(seg));
                }
            }
            DashAddressingPlan::LazyTemplate(cursor) => {
                if let Some(init) = &rep.init_segment {
                    items.push(dash_segment_to_spec(init));
                }
                lazy_dash = Some(Box::new(cursor.clone()));
            }
        }

        let dur = period_duration_secs.or_else(|| rep.total_duration_secs());
        let (origin, is_https) = if manifest_origin.is_some() {
            (manifest_origin, manifest_is_https)
        } else {
            items.first().map_or((None, manifest_is_https), |first| {
                origin_and_https_from_url(&first.url)
            })
        };

        Self {
            items,
            lazy_dash,
            media_segment_count: rep.segment_count(),
            ext: infer_dash_staging_ext(rep),
            estimated_total_bytes: estimate_bytes_from_bitrate(Some(rep.bandwidth), dur),
            manifest_origin: origin,
            manifest_is_https: is_https || manifest_is_https,
        }
    }
}

pub(crate) fn origin_and_https_from_url(raw_url: &str) -> (Option<OriginKey>, bool) {
    CanonicalUrl::parse_http(raw_url).map_or((None, false), |c| {
        let is_https = c.url().scheme() == "https";
        (Some(c.into_origin_key()), is_https)
    })
}

fn dash_segment_to_spec(seg: &DashSegment) -> SegmentSpec {
    SegmentSpec {
        url: seg.url.clone(),
        byte_range: seg.byte_range.map(|r| SegmentByteRange {
            offset: r.offset,
            length: r.length,
        }),
        encryption: SegmentEncryption::None,
        discontinuity_epoch: 0,
    }
}

fn to_segment_encryption(enc: &HlsEncryption, sequence: u64) -> SegmentEncryption {
    match enc {
        HlsEncryption::None => SegmentEncryption::None,
        HlsEncryption::Aes128 { key_uri, iv } => SegmentEncryption::Aes128Cbc {
            key_uri: key_uri.clone(),
            iv: resolve_hls_iv(*iv, sequence),
        },
    }
}

fn infer_hls_staging_ext(playlist: &HlsMediaPlaylist) -> String {
    if playlist.segments.iter().any(|s| s.init.is_some()) {
        return "mp4".to_owned();
    }
    let ext = playlist
        .segments
        .first()
        .and_then(|first| first.uri.split('?').next())
        .and_then(|p| std::path::Path::new(p).extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("m4s" | "mp4") => "mp4",
        Some("m4a" | "aac") => "m4a",
        Some("vtt" | "webvtt") => "vtt",
        _ => "ts",
    }
    .to_owned()
}

fn infer_dash_staging_ext(rep: &DashRepresentation) -> String {
    let mime = rep
        .mime_type
        .as_deref()
        .map_or_default(str::to_ascii_lowercase);
    if mime.contains("webm") {
        "webm".to_owned()
    } else if mime.starts_with("audio/mp4") {
        "m4a".to_owned()
    } else if mime.starts_with("text/vtt") {
        "vtt".to_owned()
    } else if mime.contains("ttml") {
        "ttml".to_owned()
    } else {
        "mp4".to_owned()
    }
}

pub(crate) fn estimate_bytes_from_bitrate(
    bandwidth_bps: Option<u64>,
    duration_secs: Option<f64>,
) -> Option<u64> {
    let bps = bandwidth_bps.filter(|&b| b > 0)?;
    let secs = duration_secs.filter(|&d| d.is_finite() && d > 0.0)?;
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    {
        let est = (bps as f64) * secs / 8.0;
        (est.is_finite() && est > 0.0 && est <= (u64::MAX as f64)).then_some(est.ceil() as u64)
    }
}

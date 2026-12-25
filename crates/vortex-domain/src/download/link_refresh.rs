//! Link Refresh widest-window prefix selector and zero-leakage cross-origin metadata transition
//! (`SADD §8.7`, `P2-T14`, `C1-047`).

use std::cmp::Reverse;
use std::collections::BTreeMap;

use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::download::Download;
use crate::download::state::DownloadState;
use crate::events::{DomainEvent, DomainEventEnvelope};
use crate::range_set::RangeSet;
use crate::sanitization::OriginKey;
use crate::value_objects::{ByteRange, ResumeValidators};

/// Mandatory byte-prefix sanity-check window size (`64 KiB`) enforced before applying a refreshed
/// link (`SADD §8.7` / `P2-T14`).
pub const LINK_REFRESH_PREFIX_BYTES: u64 = 64 * 1024;

/// Verified metadata update applied to a [`Download`] after `64 KiB` byte-prefix verification passes (`P2-T14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRefreshUpdate {
    /// Fresh candidate URL.
    pub new_url: String,
    /// Redacted fresh URL for audit logs and [`DomainEvent::LinkRefreshed`].
    pub new_url_redacted: String,
    /// Optional pinned final URL resolved after safe redirects.
    pub final_url: Option<String>,
    /// Optional replacement HTTP `Referer` URL (preserved on same-origin if `None`; purged on cross-origin).
    pub referrer: Option<String>,
    /// Optional replacement CHIPS `top_level_site` origin (preserved on same-origin if `None`; purged on cross-origin).
    pub top_level_site: Option<String>,
    /// Optional replacement browser `User-Agent` (preserved on same-origin if `None`; purged on cross-origin).
    pub user_agent: Option<String>,
    /// Optional replacement non-secret custom headers (preserved on same-origin if `None`; purged on cross-origin).
    pub headers: Option<BTreeMap<String, String>>,
    /// Optional updated `SecretStore` credential flag after `TH-28` origin-pinned rotation.
    pub has_secret_credentials: Option<bool>,
    /// Refreshed RFC 9110 validators (`ETag`, `Last-Modified`, `Content-Length`) from the verified candidate.
    pub validators: ResumeValidators,
    /// Confirmed `206 Partial Content` range support on the refreshed candidate.
    pub supports_range: bool,
    /// Total byte length reported by the refreshed candidate.
    pub total_size: Option<u64>,
}

/// Computes the deterministic widest on-disk byte window (`<= 64 KiB`) that MUST match byte-for-byte
/// against a Link Refresh candidate before replacing URL/validators (`SADD §8.7`, `C1-047`).
///
/// Selects `completed.iter().max_by_key(|r| (r.len().min(64 KiB), Reverse(r.start())))` so a tiny
/// partial `[0, 4)` prefix cannot downgrade verification when a full `64 KiB` contiguous interval
/// exists elsewhere on disk, while ties break cleanly toward the earliest offset.
#[must_use]
pub fn link_refresh_prefix_window(completed: &RangeSet) -> Option<ByteRange> {
    let best = completed
        .iter()
        .max_by_key(|r| (r.len().min(LINK_REFRESH_PREFIX_BYTES), Reverse(r.start())))?;
    let check_len = best.len().min(LINK_REFRESH_PREFIX_BYTES);
    ByteRange::try_new(best.start(), best.start().saturating_add(check_len))
}

impl Download {
    /// Returns `true` when this download is in a state eligible for Link Refresh
    /// (`NeedsAttention`, `Paused`, or `Failed` — `SADD §8.7` / `P2-T14`).
    #[must_use]
    pub const fn can_refresh_link(&self) -> bool {
        matches!(
            self.state,
            DownloadState::NeedsAttention { .. }
                | DownloadState::Paused { .. }
                | DownloadState::Failed { .. }
        )
    }

    /// Computes the required widest on-disk byte slice (`<= 64 KiB`) to compare against a Link Refresh candidate.
    #[must_use]
    pub fn link_refresh_prefix_window(&self) -> Option<ByteRange> {
        link_refresh_prefix_window(self.segments.completed())
    }

    /// Alias for [`Self::link_refresh_prefix_window`] matching `BP01 §4.1` terminology.
    #[must_use]
    pub fn link_refresh_verification_window(&self) -> Option<ByteRange> {
        self.link_refresh_prefix_window()
    }

    /// Applies a `64 KiB`-verified Link Refresh update (`SADD §8.7`, `P2-T14`, `C1-047`), mutating
    /// resource metadata and [`ResumeValidators`] while preserving `segments.completed` 100% intact.
    ///
    /// - Rejects `total_size < segments.completed().max_end()` even when prior `total_size` was `None`.
    /// - Permits replacing `total_size` freely when `downloaded_bytes() == 0`.
    /// - Purges prior origin's `referrer`, `top_level_site`, `user_agent`, `headers`,
    ///   `max_chunk_lease_bytes`, and unrotated `has_secret_credentials` whenever [`OriginKey`] changes.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` from `Completed`, `VTX-BUG-001` from non-refreshable states,
    /// `VTX-RES-004` if partial bytes exist without Range support, or `VTX-RES-003` on size mismatch.
    pub fn apply_link_refresh(
        &mut self,
        update: LinkRefreshUpdate,
        now_ms: i64,
        trace_id: TraceId,
    ) -> DomainResult<Vec<DomainEventEnvelope>> {
        if matches!(self.state, DownloadState::Completed { .. }) {
            return Err(Self::completed_immutable_err("RefreshLink", trace_id));
        }
        if !self.can_refresh_link() {
            return Err(Self::illegal_transition(
                "RefreshLink",
                &self.state,
                trace_id,
            ));
        }

        self.validate_link_refresh_bounds(&update, trace_id)?;
        let origin_changed = self.link_refresh_origin_changed(&update);
        self.apply_link_refresh_resource(update.clone(), origin_changed);
        self.apply_link_refresh_segments(&update, trace_id)?;

        self.state = DownloadState::Probing {
            started_at_ms: now_ms,
        };
        self.times.touch_updated(now_ms);

        Ok(vec![DomainEventEnvelope::new(
            self.id,
            trace_id,
            now_ms,
            DomainEvent::LinkRefreshed {
                new_url_redacted: update.new_url_redacted,
            },
        )])
    }

    fn validate_link_refresh_bounds(
        &self,
        update: &LinkRefreshUpdate,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        if self.downloaded_bytes() == 0 {
            return Ok(());
        }
        if !update.supports_range {
            return Err(VortexError::coded(
                ErrorCode::ResRangeUnsupported,
                trace_id,
                "Link Refresh candidate does not support HTTP Range (206 Partial Content)",
            ));
        }
        match self.total_size() {
            Some(expected_total) if update.total_size != Some(expected_total) => {
                Err(VortexError::coded(
                    ErrorCode::ResResourceChanged,
                    trace_id,
                    format!(
                        "Link Refresh candidate total_size mismatch: expected {expected_total}, got {:?}",
                        update.total_size
                    ),
                ))
            }
            None if update
                .total_size
                .is_some_and(|t| t < self.segments.completed().max_end()) =>
            {
                Err(VortexError::coded(
                    ErrorCode::ResResourceChanged,
                    trace_id,
                    format!(
                        "Link Refresh candidate total_size ({:?}) is smaller than on-disk byte end ({})",
                        update.total_size,
                        self.segments.completed().max_end()
                    ),
                ))
            }
            _ => Ok(()),
        }
    }

    fn link_refresh_origin_changed(&self, update: &LinkRefreshUpdate) -> bool {
        let old_origin = OriginKey::from_url(self.resource.effective_url());
        let new_raw_origin = OriginKey::from_url(&update.new_url);
        let new_eff_origin =
            OriginKey::from_url(update.final_url.as_deref().unwrap_or(&update.new_url));
        match (old_origin, new_raw_origin, new_eff_origin) {
            (Some(old), Some(new_raw), Some(new_eff)) => old != new_raw || old != new_eff,
            _ => true, // Fail closed on unparseable URL
        }
    }

    fn apply_link_refresh_resource(&mut self, update: LinkRefreshUpdate, origin_changed: bool) {
        self.resource.url = update.new_url;
        self.resource.final_url = update.final_url;
        self.resource.validators = update.validators;

        if origin_changed {
            self.resource.referrer = update.referrer;
            self.resource.top_level_site = update.top_level_site;
            self.resource.user_agent = update.user_agent;
            self.resource.headers = update.headers.unwrap_or_default();
            self.resource.max_chunk_lease_bytes = None;
            self.resource.has_secret_credentials = update.has_secret_credentials.unwrap_or(false);
        } else {
            if let Some(referrer) = update.referrer {
                self.resource.referrer = Some(referrer);
            }
            if let Some(top_level_site) = update.top_level_site {
                self.resource.top_level_site = Some(top_level_site);
            }
            if let Some(user_agent) = update.user_agent {
                self.resource.user_agent = Some(user_agent);
            }
            if let Some(headers) = update.headers {
                self.resource.headers = headers;
            }
            if let Some(has_secrets) = update.has_secret_credentials {
                self.resource.has_secret_credentials = has_secrets;
            }
        }
    }

    fn apply_link_refresh_segments(
        &mut self,
        update: &LinkRefreshUpdate,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        self.segments.clear_active_workers();
        self.segments.set_supports_range(update.supports_range);
        if self.downloaded_bytes() == 0
            || (self.total_size().is_none() && update.total_size.is_some())
        {
            self.segments.set_total_size(update.total_size, trace_id)?;
        }
        Ok(())
    }
}

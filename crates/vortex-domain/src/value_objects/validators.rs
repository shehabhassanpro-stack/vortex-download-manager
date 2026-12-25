//! RFC 9110 HTTP `ETag`, IMF-fixdate `Last-Modified`, and strong resume validators
//! (`C1-035`, `C1-036`).

use serde::{Deserialize, Deserializer, Serialize, de};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::clock::domain_validation_trace_id;

/// Minimum age (`Date - Last-Modified`) in seconds required by RFC 9110 §8.8.2.2 to treat
/// `Last-Modified` as a strong validator when no `ETag` is present (`C1-035`).
pub const RFC9110_STRONG_LM_MIN_AGE_SECS: i64 = 60;

/// Strict RFC 9110 §5.6.7 29-byte ASCII IMF-fixdate HTTP-date value (`C1-036`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct HttpDateValidator(String);

impl HttpDateValidator {
    /// Parses a strict 29-byte ASCII IMF-fixdate string, rejecting CTLs/CRLF and invalid dates.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        is_valid_imf_fixdate(raw).then(|| Self(raw.to_owned()))
    }

    /// Borrows the validated canonical 29-byte IMF-fixdate string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for HttpDateValidator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| de::Error::custom("Invalid RFC 9110 IMF-fixdate HTTP-date"))
    }
}

#[derive(Deserialize)]
enum EtagValidatorWire {
    Strong(String),
    Weak(String),
}

/// HTTP `ETag` validator explicitly distinguishing Strong (`"..."`) from Weak (`W/"..."`)
/// per RFC 9110 §8.8.3 & §13.1.5 (`C1-035`, `C1-036`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub enum EtagValidator {
    /// Strong entity-tag safe for `If-Range` and range resume (`"xyz"`).
    Strong(String),
    /// Weak entity-tag (`W/"xyz"`) — MUST NEVER satisfy `If-Range` or range resume!
    Weak(String),
}

impl EtagValidator {
    /// Strictly parses RFC 9110 §8.8.3 `[ "W/" ] DQUOTE 1*etagc DQUOTE` (`C1-036`), rejecting
    /// CTLs/CRLF, quote fabrication, empty `""`, inner quotes/spaces, lowercase `w/`, and `W/ "..."`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return None;
        }
        let trimmed = raw.trim_matches([' ', '\t']);
        match trimmed.strip_prefix("W/") {
            Some(opaque) => is_valid_quoted_etag(opaque).then(|| Self::Weak(trimmed.to_owned())),
            None => is_valid_quoted_etag(trimmed).then(|| Self::Strong(trimmed.to_owned())),
        }
    }
    /// Raw wire representation (`"..."` or `W/"..."`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Strong(s) | Self::Weak(s) => s,
        }
    }
    /// Returns `true` only if this `ETag` is Strong (allowed in `If-Range` and range resume).
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        matches!(self, Self::Strong(_))
    }
    fn is_valid_strong(&self) -> bool {
        matches!(self, Self::Strong(raw) if Self::parse(raw).is_some_and(|e| e.is_strong()))
    }
}

impl<'de> Deserialize<'de> for EtagValidator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match EtagValidatorWire::deserialize(deserializer)? {
            EtagValidatorWire::Strong(raw) => match Self::parse(&raw) {
                Some(valid @ Self::Strong(_)) => Ok(valid),
                _ => Err(de::Error::custom("Invalid RFC 9110 Strong ETag")),
            },
            EtagValidatorWire::Weak(raw) => match Self::parse(&raw) {
                Some(valid @ Self::Weak(_)) => Ok(valid),
                _ => Err(de::Error::custom("Invalid RFC 9110 Weak ETag")),
            },
        }
    }
}

/// HTTP `Last-Modified` validator paired with optional origin `Date` for RFC 9110 §8.8.2.2
/// strong-validator verification (`Date - Last-Modified >= 60s`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct LastModifiedValidator {
    /// Exact HTTP-date string from `Last-Modified` header.
    pub raw_http_date: String,
    /// Parsed `Last-Modified` Unix timestamp in seconds, if parseable.
    pub last_modified_epoch_secs: Option<i64>,
    /// Parsed origin `Date` header Unix timestamp in seconds from the same response.
    pub response_date_epoch_secs: Option<i64>,
}

impl LastModifiedValidator {
    /// Returns `true` iff `raw_http_date` is a valid IMF-fixdate and `Date - LM >= 60s`.
    #[must_use]
    pub fn is_strong_per_rfc9110(&self) -> bool {
        self.is_strong_at(None)
    }

    /// Evaluates strong-validator age using `response_date_epoch_secs` (or `fallback_now_unix_s`).
    #[must_use]
    pub fn is_strong_at(&self, fallback_now_unix_s: Option<i64>) -> bool {
        if !is_valid_imf_fixdate(&self.raw_http_date) {
            return false;
        }
        matches!(
            (self.response_date_epoch_secs.or(fallback_now_unix_s), self.last_modified_epoch_secs),
            (Some(d), Some(lm)) if d.saturating_sub(lm) >= RFC9110_STRONG_LM_MIN_AGE_SECS
        )
    }
}

/// Action instructed by RFC 9110 §13.1.5 when building a resume `Range` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfRangeDirective {
    /// Send `If-Range: <value>` using a verified Strong `ETag` or Strong `Last-Modified`.
    SendHeader(String),
    /// Only weak/absent validators exist: omit `If-Range` (`VTX-Architecture` §8.6.3).
    ManualValidate206,
}

/// Resource validators persisted across checkpoints to prevent mixed-version file corruption (`TH-10`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct ResumeValidators {
    /// Parsed Strong or Weak `ETag`.
    pub etag: Option<EtagValidator>,
    /// Parsed `Last-Modified` + origin `Date` strength metadata.
    pub last_modified: Option<LastModifiedValidator>,
    /// Expected total resource length in bytes.
    pub content_length: Option<u64>,
}

impl ResumeValidators {
    /// RFC 9110 §13.1.5 `If-Range` selector (`C1-035`, `C1-036`): emits a validated Strong `ETag`,
    /// or (when `etag` is absent) a strict IMF-fixdate `Last-Modified` aged `>= 60s`.
    #[must_use]
    pub fn select_if_range_at(&self, now_unix_s: Option<i64>) -> Option<&str> {
        match &self.etag {
            Some(etag) if etag.is_valid_strong() => return Some(etag.as_str()),
            Some(_) => return None,
            None => {}
        }
        self.last_modified
            .as_ref()
            .filter(|lm| lm.is_strong_at(now_unix_s))
            .map(|lm| lm.raw_http_date.as_str())
    }

    /// Selects the [`IfRangeDirective`] using recorded origin `Date` metadata.
    #[must_use]
    pub fn select_if_range(&self) -> IfRangeDirective {
        self.select_if_range_at(None)
            .map_or(IfRangeDirective::ManualValidate206, |h| {
                IfRangeDirective::SendHeader(h.to_owned())
            })
    }

    /// Fail-closed RFC 9110 §13.1.2 / §13.1.5 resume continuity verification (`C1-035`).
    ///
    /// # Errors
    /// Returns `VTX-RES-003` (`ErrorCode::ResResourceChanged`) with `trace_id`.
    pub fn verify_resume_continuity(
        &self,
        incoming: &Self,
        now_unix_s: i64,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        self.verify_resume_inner(incoming, Some(now_unix_s), trace_id)
    }

    /// Verifies `fresh` response headers against stored validators without a clock fallback.
    ///
    /// # Errors
    /// Returns `VTX-RES-003` (`ErrorCode::ResResourceChanged`) on weak, missing, or mutated validators.
    pub fn validate_on_resume(&self, fresh: &Self) -> DomainResult<()> {
        self.verify_resume_inner(fresh, None, domain_validation_trace_id())
    }

    fn verify_resume_inner(
        &self,
        incoming: &Self,
        fallback_now_unix_s: Option<i64>,
        trace_id: TraceId,
    ) -> DomainResult<()> {
        if let (Some(exp), Some(act)) = (self.content_length, incoming.content_length)
            && exp != act
        {
            return Err(res_changed(
                trace_id,
                format!("Content-Length changed {exp} -> {act}"),
            ));
        }
        match &self.etag {
            Some(expected) if expected.is_valid_strong() => {
                match &incoming.etag {
                    Some(actual) if actual.is_valid_strong() && actual == expected => {}
                    Some(EtagValidator::Weak(_)) => {
                        return Err(res_changed(trace_id, "Strong ETag downgraded to weak"));
                    }
                    Some(actual) => {
                        return Err(res_changed(
                            trace_id,
                            format!("ETag changed {} -> {}", expected.as_str(), actual.as_str()),
                        ));
                    }
                    None => return Err(res_changed(trace_id, "Strong ETag disappeared on resume")),
                }
                if let (Some(a), Some(b)) = (&self.last_modified, &incoming.last_modified)
                    && a.raw_http_date != b.raw_http_date
                {
                    return Err(res_changed(
                        trace_id,
                        "Last-Modified changed alongside ETag",
                    ));
                }
                Ok(())
            }
            Some(_) => Err(res_changed(
                trace_id,
                "Weak ETag cannot satisfy RFC 9110 range resume",
            )),
            None => self.verify_last_modified_only(incoming, fallback_now_unix_s, trace_id),
        }
    }

    fn verify_last_modified_only(
        &self,
        incoming: &Self,
        fallback_now_s: Option<i64>,
        tid: TraceId,
    ) -> DomainResult<()> {
        let Some(exp) = &self.last_modified else {
            return Err(res_changed(tid, "Missing strong validator for resume"));
        };
        if !exp.is_strong_at(fallback_now_s) {
            return Err(res_changed(tid, "Last-Modified < 60s or invalid date"));
        }
        if matches!(incoming.etag, Some(EtagValidator::Weak(_))) {
            return Err(res_changed(tid, "Resume introduced weak ETag"));
        }
        let Some(act) = &incoming.last_modified else {
            return Err(res_changed(tid, "Last-Modified disappeared on resume"));
        };
        if exp.raw_http_date != act.raw_http_date || !is_valid_imf_fixdate(&act.raw_http_date) {
            return Err(res_changed(tid, "Last-Modified changed on resume"));
        }
        Ok(())
    }
}

fn res_changed(trace_id: TraceId, detail: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::ResResourceChanged, trace_id, detail)
}

fn is_valid_quoted_etag(opaque: &str) -> bool {
    let bytes = opaque.as_bytes();
    let Some((&b'"', rest)) = bytes.split_first() else {
        return false;
    };
    let Some((&b'"', inner)) = rest.split_last() else {
        return false;
    };
    !inner.is_empty()
        && inner
            .iter()
            .all(|&b| b == 0x21 || (0x23..=0x7E).contains(&b) || b >= 0x80)
}

fn is_valid_imf_fixdate(raw: &str) -> bool {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let b = raw.as_bytes();
    if b.len() != 29 || !raw.is_ascii() {
        return false;
    }
    let ok_lit = raw.get(0..3).is_some_and(|d| DAYS.contains(&d))
        && raw.get(3..5) == Some(", ")
        && [b.get(7), b.get(11), b.get(16)] == [Some(&b' '), Some(&b' '), Some(&b' ')]
        && [b.get(19), b.get(22)] == [Some(&b':'), Some(&b':')]
        && raw.get(25..29) == Some(" GMT");
    let Some(m) = raw
        .get(8..11)
        .and_then(|s| MONTHS.iter().position(|&x| x == s))
    else {
        return false;
    };
    let (Some(day), Some(yr), Some(hr), Some(min), Some(sec)) = (
        parse_digits(raw.get(5..7)),
        parse_digits(raw.get(12..16)),
        parse_digits(raw.get(17..19)),
        parse_digits(raw.get(20..22)),
        parse_digits(raw.get(23..25)),
    ) else {
        return false;
    };
    let leap = (yr.is_multiple_of(4) && !yr.is_multiple_of(100)) || yr.is_multiple_of(400);
    let max_d = match m {
        3 | 5 | 8 | 10 => 30,
        1 if leap => 29,
        1 => 28,
        _ => 31,
    };
    ok_lit && (1..=max_d).contains(&day) && yr >= 1970 && hr <= 23 && min <= 59 && sec <= 60
}

fn parse_digits(slice: Option<&str>) -> Option<u16> {
    let s = slice?;
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())
        .flatten()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::clock::{Clock, FakeClock};

    #[test]
    fn rfc9110_validators_enforce_strong_etag_60s_lm_and_strict_grammar() {
        let clock = FakeClock::new(1_764_094_000_000);
        let trace = clock.next_trace_id();
        assert!(HttpDateValidator::parse("Wed, 25 Nov 2026 22:00:00 GMT").is_some());
        assert!(HttpDateValidator::parse("Sun, 29 Feb 2024 00:00:00 GMT").is_some());
        assert!(HttpDateValidator::parse("Thu, 29 Feb 2025 00:00:00 GMT").is_none());
        assert!(HttpDateValidator::parse("invalid\r\nHeader: 1").is_none());

        let strong_lm = ResumeValidators {
            etag: None,
            last_modified: Some(LastModifiedValidator {
                raw_http_date: "Wed, 25 Nov 2026 22:00:00 GMT".to_owned(),
                last_modified_epoch_secs: Some(1_000),
                response_date_epoch_secs: Some(1_060),
            }),
            content_length: Some(4096),
        };
        assert_eq!(
            strong_lm.select_if_range(),
            IfRangeDirective::SendHeader("Wed, 25 Nov 2026 22:00:00 GMT".to_owned())
        );
        assert!(
            strong_lm
                .verify_resume_continuity(&strong_lm, 1_060, trace)
                .is_ok()
        );
    }
}

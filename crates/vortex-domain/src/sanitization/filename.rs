//! Filename sanitization, path-traversal containment, Windows reserved device neutralization,
//! invisible Unicode spoofing shields, and bounded collision resolution (`TH-01`..`TH-03`, `C1-066`).

use std::path::{Component, Path, PathBuf};

use url::Url;
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::sanitization::naming::{
    assemble_bounded_collision_name, percent_decode_utf8_lossy, split_stem_and_extension,
    truncate_preserving_extension, utf16_len,
};
use crate::sanitization::url_guard::{CanonicalUrl, OriginKey};

/// Maximum UTF-8 byte length of a sanitized filename so `<save_dir>/<name>.vortex.meta` stays clean.
pub const MAX_FILENAME_BYTES: usize = 200;

/// Maximum UTF-16 code units of a sanitized filename (leaving headroom under NTFS's 255-unit cap).
pub const MAX_FILENAME_UTF16_UNITS: usize = 180;

/// Maximum collision existence probes before falling back to a bounded `UUIDv7` suffix.
pub const MAX_COLLISION_PROBES: u32 = 64;

/// Fallback filename when untrusted input reduces to an empty string or traversal segment.
pub const DEFAULT_FALLBACK_FILENAME: &str = "download.bin";

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "CLOCK$",
    "COM0",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{00B9}",
    "COM\u{00B2}",
    "COM\u{00B3}",
    "LPT0",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{00B9}",
    "LPT\u{00B2}",
    "LPT\u{00B3}",
];

/// Security sanitizer for URLs, untrusted `Content-Disposition` filenames, and target paths.
#[derive(Debug, Clone, Copy, Default)]
pub struct FilenameSanitizer;

impl FilenameSanitizer {
    /// Extracts a normalized lowercase `scheme://host:port` origin key for an HTTP(S)/FTP(S) URL (`TH-28`).
    #[must_use]
    pub fn origin_key_from_url(raw_url: &str) -> Option<String> {
        OriginKey::from_url(raw_url).map(Into::into)
    }

    /// Validates that `raw_url` uses an allowed download protocol (`http`, `https`, `ftp`, or `ftps`)
    /// with canonical `ftps://` normalization, rejecting UNC paths, raw CTLs, backslash confusion,
    /// port `0`, and HTTP(S) embedded userinfo (`TH-03`, `C1-065`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `raw_url` violates any download URL security invariant.
    pub fn validate_download_url(raw_url: &str) -> DomainResult<Url> {
        Self::validate_download_url_with_trace(raw_url, crate::clock::domain_validation_trace_id())
    }

    /// Validates `raw_url` propagating caller `trace_id` and distinct security i18n keys (`C1-070`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `raw_url` violates any download URL security invariant.
    pub fn validate_download_url_with_trace(raw_url: &str, trace_id: TraceId) -> DomainResult<Url> {
        let canonical = CanonicalUrl::parse_download_with_trace(raw_url, true, trace_id)?;
        let url = canonical.into_url();
        if matches!(url.scheme(), "http" | "https")
            && (!url.username().is_empty() || url.password().is_some())
        {
            return Err(Self::sec_err(
                "errors.security.forbidden_url",
                trace_id,
                "Embedded HTTP(S) URL userinfo credentials are prohibited (TH-03)",
            ));
        }
        Ok(url)
    }

    /// Strictly validates an external web browser URL (`http://` or `https://` only, zero userinfo).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `raw_url` is malformed, non-HTTP(S), or carries userinfo.
    pub fn validate_http_url(raw_url: &str) -> DomainResult<Url> {
        Self::validate_http_url_with_trace(raw_url, crate::clock::domain_validation_trace_id())
    }

    /// Strictly validates an external web browser URL propagating caller `trace_id` (`C1-070`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `raw_url` is malformed, non-HTTP(S), or carries userinfo.
    pub fn validate_http_url_with_trace(raw_url: &str, trace_id: TraceId) -> DomainResult<Url> {
        CanonicalUrl::parse_http_with_trace(raw_url, trace_id).map(CanonicalUrl::into_url)
    }

    /// Strictly validates a user- or IPC-supplied filename, failing closed (`VTX-SEC-001`) without
    /// silent mutation on any traversal, separator, ADS `:`, forbidden/spoofing character,
    /// trailing dot/space, length overflow, or Windows reserved device name (`TH-01`, `C1-066`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on any disallowed filename property.
    pub fn validate_strict_filename(name: &str) -> DomainResult<String> {
        Self::validate_strict_filename_with_trace(name, crate::clock::domain_validation_trace_id())
    }

    /// Strictly validates a filename propagating caller `trace_id` and `errors.security.path_traversal`
    /// (`C1-070`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on any disallowed filename property.
    pub fn validate_strict_filename_with_trace(
        name: &str,
        trace_id: TraceId,
    ) -> DomainResult<String> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.chars().all(|c| c == '.')
            || name.len() > MAX_FILENAME_BYTES
            || utf16_len(name) > MAX_FILENAME_UTF16_UNITS
            || name.starts_with(char::is_whitespace)
            || name.ends_with(|c: char| c == '.' || c.is_whitespace())
            || name.chars().any(is_forbidden_char)
        {
            return Err(Self::sec_err(
                "errors.security.path_traversal",
                trace_id,
                "Filename violates strict basename containment or character policy (TH-01)",
            ));
        }

        let stem_before_dot = name.split('.').next().unwrap_or(name).trim();
        if is_windows_reserved_device(stem_before_dot) {
            return Err(Self::sec_err(
                "errors.security.path_traversal",
                trace_id,
                "Filename uses a reserved Windows device name (TH-01)",
            ));
        }

        Ok(name.to_owned())
    }

    /// Sanitizes an untrusted filename from `Content-Disposition` or URL path into a safe single
    /// basename (stripping directory prefixes, returning [`DEFAULT_FALLBACK_FILENAME`] on trailing
    /// `.` / `..` / separators, stripping Bidi/invisible spoofing codepoints, neutralizing reserved
    /// Windows devices including `CONIN$`/`CONOUT$`/`CLOCK$`, and enforcing byte + UTF-16 caps).
    #[must_use]
    pub fn sanitize_untrusted(raw: &str) -> String {
        let last = raw.rsplit(['/', '\\']).next().unwrap_or("");
        if last.is_empty() || last == "." || last == ".." {
            return DEFAULT_FALLBACK_FILENAME.to_owned();
        }
        Self::sanitize_basename(last)
    }

    /// Derives a safe filename from a validated [`Url`] when `Content-Disposition` is absent,
    /// re-splitting percent-decoded `/` and `\` traversal segments (`C1-066`).
    #[must_use]
    pub fn filename_from_url(url: &Url) -> String {
        let candidate = url
            .path_segments()
            .and_then(|mut segs| segs.rfind(|s| !s.is_empty()))
            .unwrap_or("");
        let decoded = percent_decode_utf8_lossy(candidate);
        Self::sanitize_untrusted(&decoded)
    }

    /// Joins `save_dir` and `file_name` after verifying `file_name` resolves to a single normal
    /// child entry with zero parent/root escapes (`TH-01`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `file_name` fails strict validation or is not a single `Normal` child.
    pub fn safe_join(save_dir: &Path, file_name: &str) -> DomainResult<PathBuf> {
        Self::safe_join_with_trace(
            save_dir,
            file_name,
            crate::clock::domain_validation_trace_id(),
        )
    }

    /// Joins `save_dir` and `file_name` propagating caller `trace_id` (`C1-070`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `file_name` fails strict validation or is not a single `Normal` child.
    pub fn safe_join_with_trace(
        save_dir: &Path,
        file_name: &str,
        trace_id: TraceId,
    ) -> DomainResult<PathBuf> {
        let clean = Self::validate_strict_filename_with_trace(file_name, trace_id)?;
        let candidate_rel = Path::new(&clean);
        let mut comps = candidate_rel.components();
        let first = comps.next();
        let second = comps.next();
        if !matches!(first, Some(Component::Normal(_))) || second.is_some() {
            return Err(Self::sec_err(
                "errors.security.path_traversal",
                trace_id,
                "Resolved filename must be a single child path component",
            ));
        }
        Ok(save_dir.join(clean))
    }

    /// Resolves filename collisions purely via `exists` predicate (`<= 64` probes), preserving
    /// extensions (including compound `.tar.gz`) and strict byte/UTF-16 bounds on `UUIDv7` fallback.
    #[must_use]
    pub fn resolve_collision<F>(sanitized_name: &str, exists: F) -> String
    where
        F: FnMut(&str) -> bool,
    {
        Self::resolve_collision_bounded(sanitized_name, MAX_COLLISION_PROBES, exists)
    }

    /// Resolves filename collisions with an explicit probe cap (`1..=MAX_COLLISION_PROBES`) before
    /// emitting a bounded, extension-preserving `UUIDv7` fallback (`C1-066`).
    #[must_use]
    pub fn resolve_collision_bounded<F>(
        sanitized_name: &str,
        max_probes: u32,
        mut exists: F,
    ) -> String
    where
        F: FnMut(&str) -> bool,
    {
        let probe_limit = max_probes.clamp(1, MAX_COLLISION_PROBES);
        let base = truncate_preserving_extension(
            sanitized_name,
            MAX_FILENAME_BYTES,
            MAX_FILENAME_UTF16_UNITS,
        );
        if !exists(&base) {
            return base;
        }

        let (stem, ext) = split_stem_and_extension(&base);
        for counter in 1..probe_limit {
            let candidate = assemble_bounded_collision_name(stem, &format!(" ({counter})"), ext);
            if !exists(&candidate) {
                return candidate;
            }
        }

        let uuid = crate::clock::system_uuid_v7();
        assemble_bounded_collision_name(stem, &format!(" ({uuid})"), ext)
    }

    /// Detects Unicode Bidi overrides/isolates, zero-width joiners, invisible format characters,
    /// variation selectors, and Unicode Tag characters in an untrusted filename (`TH-30`, `C1-066`).
    #[must_use]
    pub fn contains_bidi_or_spoofing_chars(raw: &str) -> bool {
        raw.chars().any(is_bidi_or_zero_width_spoof)
    }

    fn sanitize_basename(input: &str) -> String {
        let mut cleaned = String::with_capacity(input.len());
        for ch in input.chars() {
            if is_bidi_or_zero_width_spoof(ch) {
                continue;
            }
            if is_win32_punct_or_control(ch) {
                cleaned.push('_');
            } else {
                cleaned.push(ch);
            }
        }

        let trimmed = cleaned
            .trim_start()
            .trim_end_matches(|c: char| c == '.' || c.is_whitespace());

        let non_empty = if trimmed.is_empty() || trimmed.chars().all(|c| c == '.') {
            DEFAULT_FALLBACK_FILENAME.to_owned()
        } else {
            trimmed.to_owned()
        };

        let neutralized = neutralize_reserved_device(&non_empty);
        truncate_preserving_extension(&neutralized, MAX_FILENAME_BYTES, MAX_FILENAME_UTF16_UNITS)
    }

    fn sec_err(key: &'static str, trace_id: TraceId, detail: impl AsRef<str>) -> VortexError {
        VortexError::from(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_user_message_key(key)
                .with_technical_detail(detail),
        )
    }
}

/// Returns `true` for Unicode Bidi, zero-width, invisible format, variation-selector, or Tag chars.
#[must_use]
pub(crate) fn is_bidi_or_zero_width_spoof(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_win32_punct_or_control(ch: char) -> bool {
    matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || ch.is_control()
}

fn is_forbidden_char(ch: char) -> bool {
    is_win32_punct_or_control(ch) || is_bidi_or_zero_width_spoof(ch)
}

fn is_windows_reserved_device(stem: &str) -> bool {
    WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|&dev| stem.eq_ignore_ascii_case(dev) || stem.to_uppercase() == dev)
}

pub(crate) fn neutralize_reserved_device(name: &str) -> String {
    let stem_before_dot = name.split('.').next().unwrap_or(name).trim();
    if is_windows_reserved_device(stem_before_dot) {
        format!("_{name}")
    } else {
        name.to_owned()
    }
}

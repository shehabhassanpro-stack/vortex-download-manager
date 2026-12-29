//! Level 0 zero-dependency secret/URL/path scrubber and UTF-8 byte-cap utilities (`C1-003`).
//!
//! Enforces Zero-Leakage at the `vortex-error` boundary without adding any upward workspace
//! dependency (`ADR-015`). All operations are `O(N)`, `#![forbid(unsafe_code)]`, panic-free,
//! and preserve valid UTF-8 char boundaries.

mod patterns;

use crate::api_error::MAX_API_ERROR_PARAM_KEY_BYTES;
use patterns::{
    URL_SCHEMES, find_len, is_boundary_before, scrub_single_url, starts_with_ignore_ascii_case,
    try_scrub_auth_scheme, try_scrub_header, try_scrub_kv_secret, try_scrub_unix_home,
    try_scrub_windows_path,
};

/// Truncates `s` to at most `max_bytes` UTF-8 bytes without splitting a multi-byte code point.
#[must_use]
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// Sanitizes an `ApiError.message_params` key: strips control characters, trims whitespace, and
/// caps length to [`MAX_API_ERROR_PARAM_KEY_BYTES`] UTF-8 bytes.
#[must_use]
pub(crate) fn sanitize_param_key(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    truncate_utf8(cleaned.trim(), MAX_API_ERROR_PARAM_KEY_BYTES).to_owned()
}

/// Sanitizes an `ApiError.user_message_key` by removing control characters and trimming whitespace.
#[must_use]
pub(crate) fn sanitize_message_key(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    truncate_utf8(cleaned.trim(), 128).to_owned()
}

/// Scrubs credentials, URL secrets/fragments, auth headers, and user/UNC paths at Level 0, then
/// truncates the result to `<= max_bytes` UTF-8 bytes on a valid character boundary.
#[must_use]
pub(crate) fn scrub_and_truncate_l0(raw: &str, max_bytes: usize) -> String {
    if raw.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let scan_cap = max_bytes.saturating_mul(4).max(8_192);
    let no_ctl = strip_control_chars(truncate_utf8(raw, scan_cap));
    let urls = rewrite_scan(&no_ctl, |full, idx, out| {
        let rest = full.get(idx..).unwrap_or("");
        let scheme = URL_SCHEMES
            .iter()
            .copied()
            .find(|s| starts_with_ignore_ascii_case(rest, s))?;
        let url_len = find_len(rest, |ch| {
            ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',')
        });
        scrub_single_url(rest.get(..url_len).unwrap_or(""), scheme.len(), out);
        Some(url_len)
    });
    let auth = rewrite_scan(&urls, |full, idx, out| {
        if !is_boundary_before(full, idx) {
            return None;
        }
        let rest = full.get(idx..).unwrap_or("");
        try_scrub_header(rest, out)
            .or_else(|| try_scrub_auth_scheme(rest, out))
            .or_else(|| try_scrub_kv_secret(rest, out))
    });
    let paths = rewrite_scan(&auth, |full, idx, out| {
        let rest = full.get(idx..).unwrap_or("");
        try_scrub_windows_path(rest, out).or_else(|| {
            is_boundary_before(full, idx)
                .then(|| try_scrub_unix_home(rest, out))
                .flatten()
        })
    });
    truncate_utf8(&paths, max_bytes).to_owned()
}

fn rewrite_scan(
    input: &str,
    mut rewriter: impl FnMut(&str, usize, &mut String) -> Option<usize>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        if let Some(consumed) = rewriter(input, idx, &mut out)
            && consumed > 0
        {
            idx += consumed;
            continue;
        }
        if let Some(ch) = input.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn strip_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\0' => {}
            '\r' | '\n' => out.push(' '),
            c if c.is_control() && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_urls_headers_kv_and_paths_without_splitting_utf8() {
        let raw = r"Authorization: Bearer SECRET_JWT Cookie: cf_clearance=SEC_CF; session=SEC_SESS Authorization: AWS4-HMAC-SHA256 Credential=AKIA_99, Signature=SIG_HEX https://u:pw@ex.test/f?%74oken=SEC_1;code=OAUTH_9#FRAG_KEY D:\Users\John Doe\Downloads\a.zip \\CORP-SRV\Finance\q4.xlsx \\?\C:\Users\Alice\b.zip";
        let scrubbed = scrub_and_truncate_l0(raw, 2_048);
        for forbidden in [
            "SECRET_JWT",
            "SEC_CF",
            "SEC_SESS",
            "AKIA_99",
            "SIG_HEX",
            "u:pw",
            "SEC_1",
            "OAUTH_9",
            "FRAG_KEY",
            "John Doe",
            "CORP-SRV",
            "Finance",
            "Alice",
        ] {
            assert!(
                !scrubbed.contains(forbidden),
                "leaked `{forbidden}` in `{scrubbed}`"
            );
        }
        assert!(
            scrubbed.contains("<USERPROFILE>\\Downloads\\a.zip"),
            "got: {scrubbed}"
        );
        assert!(scrubbed.contains("<USERPROFILE>\\b.zip"), "got: {scrubbed}");
        assert!(
            scrubbed.contains(r"\\<REDACTED_HOST>\<REDACTED_SHARE>\q4.xlsx"),
            "got: {scrubbed}"
        );

        let utf8 = format!("a{}", "é".repeat(1_200));
        let capped = scrub_and_truncate_l0(&utf8, 2_048);
        assert!(capped.len() <= 2_048);
        assert!(std::str::from_utf8(capped.as_bytes()).is_ok());
    }
}

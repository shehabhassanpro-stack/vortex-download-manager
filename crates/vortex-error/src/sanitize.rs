//! Level 0 zero-dependency secret/URL/path scrubber and UTF-8 byte-cap utilities (`C1-003`).
//!
//! Enforces Zero-Leakage at the `vortex-error` boundary without adding any upward workspace
//! dependency (`ADR-015`). All operations are `O(N)`, `#![forbid(unsafe_code)]`, panic-free,
//! and preserve valid UTF-8 char boundaries.

use crate::api_error::MAX_API_ERROR_PARAM_KEY_BYTES;

const REDACTED: &str = "[REDACTED]";
const USER_PROFILE_PLACEHOLDER: &str = "<USERPROFILE>";
const UNC_PLACEHOLDER: &str = "\\\\<REDACTED_HOST>\\<REDACTED_SHARE>";

const URL_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "ftps://",
    "ftp://",
    "sftp://",
    "socks5h://",
    "socks5://",
    "socks4://",
    "wss://",
    "ws://",
    "rtsps://",
    "rtsp://",
];

const AUTH_HEADERS: &[&str] = &[
    "proxy-authorization:",
    "authorization:",
    "x-amz-security-token:",
    "x-amz-credential:",
    "x-amz-signature:",
    "x-auth-token:",
    "x-api-key:",
    "set-cookie:",
    "cookie:",
];

const AUTH_SCHEMES: &[&str] = &["aws4-hmac-sha256", "negotiate", "bearer", "digest", "basic"];

const SENSITIVE_KEYS_GENERAL: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "client_secret",
    "api_key",
    "api-key",
    "apikey",
    "authorization",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "session_id",
    "session",
    "cookie",
    "jwt",
    "pwd",
    "pass",
    "hdnts",
    "x-amz-security-token",
    "x-amz-credential",
    "x-amz-signature",
    "signature",
];

const SENSITIVE_KEYS_URL_EXTRA: &[&str] =
    &["key", "sig", "auth", "sid", "code", "policy", "expires"];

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

fn starts_with_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    haystack
        .get(..needle_lower.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle_lower))
}

fn find_len(s: &str, mut stop: impl FnMut(char) -> bool) -> usize {
    s.char_indices()
        .find(|&(_, ch)| stop(ch))
        .map_or(s.len(), |(pos, _)| pos)
}

fn skip_hspace(s: &str) -> usize {
    find_len(s, |c| c != ' ' && c != '\t')
}

fn consume_token_len(s: &str) -> usize {
    find_len(s, |c| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
    })
}

fn is_boundary_before(input: &str, idx: usize) -> bool {
    idx == 0
        || input
            .get(..idx)
            .and_then(|s| s.chars().next_back())
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
}

fn scrub_single_url(url: &str, scheme_len: usize, out: &mut String) {
    out.push_str(url.get(..scheme_len).unwrap_or(""));
    let after_scheme = url.get(scheme_len..).unwrap_or("");
    let (before_frag, has_frag) = match after_scheme.find('#') {
        Some(pos) => (after_scheme.get(..pos).unwrap_or(""), true),
        None => (after_scheme, false),
    };
    let (before_query, query_opt) = match before_frag.find('?') {
        Some(pos) => (
            before_frag.get(..pos).unwrap_or(""),
            before_frag.get(pos + 1..),
        ),
        None => (before_frag, None),
    };
    let auth_end = before_query.find('/').unwrap_or(before_query.len());
    let authority = before_query.get(..auth_end).unwrap_or("");
    if let Some(at_pos) = authority.rfind('@') {
        out.push_str(REDACTED);
        out.push_str(authority.get(at_pos..).unwrap_or(""));
    } else {
        out.push_str(authority);
    }
    out.push_str(before_query.get(auth_end..).unwrap_or(""));
    if let Some(query) = query_opt {
        out.push('?');
        scrub_url_query(query, out);
    }
    if has_frag {
        out.push('#');
        out.push_str(REDACTED);
    }
}

fn scrub_url_query(query: &str, out: &mut String) {
    let mut start = 0;
    for (pos, ch) in query.char_indices() {
        if ch == '&' || ch == ';' {
            scrub_query_pair(query.get(start..pos).unwrap_or(""), out);
            out.push(ch);
            start = pos + 1;
        }
    }
    scrub_query_pair(query.get(start..).unwrap_or(""), out);
}

fn scrub_query_pair(pair: &str, out: &mut String) {
    let Some(eq_pos) = pair.find('=') else {
        out.push_str(pair);
        return;
    };
    let raw_key = pair.get(..eq_pos).unwrap_or("");
    let raw_val = pair.get(eq_pos + 1..).unwrap_or("");
    let decoded_key = percent_decode_ascii(raw_key);
    out.push_str(raw_key);
    out.push('=');
    let lower_val = raw_val.to_ascii_lowercase();
    if is_sensitive_key(&decoded_key, true)
        || lower_val.contains("://")
        || lower_val.contains("%3a%2f%2f")
    {
        out.push_str(REDACTED);
    } else {
        out.push_str(raw_val);
    }
}

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%')
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex_val(hi), hex_val(lo))
        {
            let decoded = (h << 4) | l;
            if decoded.is_ascii() {
                out.push(char::from(decoded));
                i += 3;
                continue;
            }
        }
        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_sensitive_key(key: &str, url_scope: bool) -> bool {
    let normalized = key
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    SENSITIVE_KEYS_GENERAL
        .iter()
        .any(|k| normalized == *k || (k.len() >= 4 && normalized.contains(k)))
        || (url_scope && SENSITIVE_KEYS_URL_EXTRA.iter().any(|k| normalized == *k))
}

fn try_scrub_header(rest: &str, out: &mut String) -> Option<usize> {
    let header = AUTH_HEADERS
        .iter()
        .copied()
        .find(|h| starts_with_ignore_ascii_case(rest, h))?;
    let after_colon = rest.get(header.len()..).unwrap_or("");
    let ws_len = skip_hspace(after_colon);
    let val_start = after_colon.get(ws_len..).unwrap_or("");
    out.push_str(rest.get(..header.len()).unwrap_or(""));
    out.push_str(after_colon.get(..ws_len).unwrap_or(""));

    if (header == "authorization:" || header == "proxy-authorization:")
        && let Some(scheme_consumed) = try_scrub_auth_scheme(val_start, out)
    {
        return Some(header.len() + ws_len + scheme_consumed);
    }
    let val_len = if header == "cookie:" || header == "set-cookie:" {
        consume_cookie_list_len(val_start)
    } else {
        consume_token_len(val_start)
    };
    out.push_str(REDACTED);
    Some(header.len() + ws_len + val_len)
}

fn consume_cookie_list_len(s: &str) -> usize {
    let mut pos = 0;
    while pos < s.len() {
        let tok_len = consume_token_len(s.get(pos..).unwrap_or(""));
        if tok_len == 0 {
            break;
        }
        pos += tok_len;
        if s.get(pos..).is_some_and(|a| a.starts_with(';')) {
            let next = pos + 1 + skip_hspace(s.get(pos + 1..).unwrap_or(""));
            let tail = s.get(next..).unwrap_or("");
            let next_tok = consume_token_len(tail);
            if tail.get(..next_tok).is_some_and(|t| t.contains('=')) {
                pos = next;
                continue;
            }
        }
        break;
    }
    pos
}

fn try_scrub_auth_scheme(rest: &str, out: &mut String) -> Option<usize> {
    let scheme = AUTH_SCHEMES
        .iter()
        .copied()
        .find(|s| starts_with_ignore_ascii_case(rest, s))?;
    let after = rest.get(scheme.len()..).unwrap_or("");
    let ws_len = skip_hspace(after);
    if ws_len == 0 {
        return None;
    }
    let tok_len = consume_token_len(after.get(ws_len..).unwrap_or(""));
    if tok_len == 0 {
        return None;
    }
    out.push_str(rest.get(..scheme.len()).unwrap_or(""));
    out.push_str(after.get(..ws_len).unwrap_or(""));
    out.push_str(REDACTED);
    Some(scheme.len() + ws_len + tok_len)
}

fn try_scrub_kv_secret(rest: &str, out: &mut String) -> Option<usize> {
    let key_len = find_len(rest, |c| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
    if key_len == 0 || key_len > 32 {
        return None;
    }
    let key = rest.get(..key_len).unwrap_or("");
    if !is_sensitive_key(key, false) {
        return None;
    }
    let after_key = rest.get(key_len..).unwrap_or("");
    let sep_len = match after_key.chars().next()? {
        '=' => 1,
        ':' => 1 + skip_hspace(after_key.get(1..).unwrap_or("")),
        _ => return None,
    };
    let val_rest = after_key.get(sep_len..).unwrap_or("");
    let (quote, inner) = match val_rest.chars().next() {
        Some(q @ ('"' | '\'')) => (Some(q), val_rest.get(1..).unwrap_or("")),
        _ => (None, val_rest),
    };
    let val_len = match quote {
        Some(q) => inner.find(q).unwrap_or(inner.len()),
        None => consume_token_len(inner),
    };
    if val_len == 0 {
        return None;
    }
    out.push_str(key);
    out.push_str(after_key.get(..sep_len).unwrap_or(""));
    if let Some(q) = quote {
        out.push(q);
    }
    out.push_str(REDACTED);
    let mut consumed = key_len + sep_len + val_len;
    if let Some(q) = quote {
        consumed += 1;
        if inner.get(val_len..).is_some_and(|s| s.starts_with(q)) {
            out.push(q);
            consumed += 1;
        }
    }
    Some(consumed)
}

fn try_scrub_windows_path(rest: &str, out: &mut String) -> Option<usize> {
    let ext_unc = if starts_with_ignore_ascii_case(rest, r"\\\\?\\unc\\") {
        Some(12)
    } else if starts_with_ignore_ascii_case(rest, r"\\?\unc\") {
        Some(8)
    } else {
        None
    };
    if let Some(plen) = ext_unc {
        let (h, sep, s) = parse_two_path_segments(rest.get(plen..).unwrap_or(""))?;
        out.push_str(UNC_PLACEHOLDER);
        return Some(plen + h + sep + s);
    }
    let ext_drive = if rest.starts_with(r"\\\\?\\") {
        Some(7)
    } else if rest.starts_with(r"\\?\") {
        Some(4)
    } else {
        None
    };
    if let Some(plen) = ext_drive
        && let Some(consumed) = try_scrub_drive_users(rest.get(plen..).unwrap_or(""), out)
    {
        return Some(plen + consumed);
    }
    if let Some(consumed) = try_scrub_drive_users(rest, out) {
        return Some(consumed);
    }
    if let Some(after) = rest.strip_prefix(r"\\")
        && !after.starts_with(['?', '.', '\\', '/'])
        && let Some((h, sep, s)) = parse_two_path_segments(after)
    {
        out.push_str(UNC_PLACEHOLDER);
        return Some(2 + h + sep + s);
    }
    None
}

fn try_scrub_drive_users(rest: &str, out: &mut String) -> Option<usize> {
    let bytes = rest.as_bytes();
    if !bytes.first()?.is_ascii_alphabetic() || bytes.get(1) != Some(&b':') {
        return None;
    }
    let after_colon = rest.get(2..).unwrap_or("");
    let sep1 = count_sep_run(after_colon);
    if sep1 == 0 {
        return None;
    }
    let after_sep1 = after_colon.get(sep1..).unwrap_or("");
    if !starts_with_ignore_ascii_case(after_sep1, "users") {
        return None;
    }
    let after_users = after_sep1.get(5..).unwrap_or("");
    let sep2 = count_sep_run(after_users);
    if sep2 == 0 {
        return None;
    }
    let user_len = consume_user_segment(after_users.get(sep2..).unwrap_or(""));
    if user_len == 0 {
        return None;
    }
    out.push_str(USER_PROFILE_PLACEHOLDER);
    Some(2 + sep1 + 5 + sep2 + user_len)
}

fn try_scrub_unix_home(rest: &str, out: &mut String) -> Option<usize> {
    let plen = if starts_with_ignore_ascii_case(rest, "/home/") {
        6
    } else if starts_with_ignore_ascii_case(rest, "/users/") {
        7
    } else {
        return None;
    };
    let user_len = consume_user_segment(rest.get(plen..).unwrap_or(""));
    if user_len == 0 {
        return None;
    }
    out.push_str(USER_PROFILE_PLACEHOLDER);
    Some(plen + user_len)
}

fn count_sep_run(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b'\\' || b == b'/').count()
}

fn consume_user_segment(s: &str) -> usize {
    let mut first_ws = None;
    for (pos, ch) in s.char_indices() {
        if ch == '\\' || ch == '/' {
            return pos;
        }
        if matches!(ch, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '=' | ':') || ch.is_control() {
            return first_ws.unwrap_or(pos);
        }
        if ch.is_whitespace() && first_ws.is_none() {
            first_ws = Some(pos);
        }
    }
    first_ws.unwrap_or(s.len())
}

fn parse_two_path_segments(after: &str) -> Option<(usize, usize, usize)> {
    let host_len = find_len(after, |c| {
        c == '\\' || c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | ':' | ',')
    });
    if host_len == 0 {
        return None;
    }
    let after_host = after.get(host_len..).unwrap_or("");
    let sep_len = count_sep_run(after_host);
    if sep_len == 0 {
        return None;
    }
    let share_len = find_len(after_host.get(sep_len..).unwrap_or(""), |c| {
        c == '\\' || c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')
    });
    (share_len > 0).then_some((host_len, sep_len, share_len))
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

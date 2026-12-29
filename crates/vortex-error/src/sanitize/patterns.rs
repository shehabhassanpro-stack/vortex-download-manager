//! Level 0 URL, header, key-value, and OS path redaction matchers (`C1-003`).

const REDACTED: &str = "[REDACTED]";
const USER_PROFILE_PLACEHOLDER: &str = "<USERPROFILE>";
const UNC_PLACEHOLDER: &str = "\\\\<REDACTED_HOST>\\<REDACTED_SHARE>";

pub(super) const URL_SCHEMES: &[&str] = &[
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

pub(super) fn starts_with_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    haystack
        .get(..needle_lower.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle_lower))
}

pub(super) fn find_len(s: &str, mut stop: impl FnMut(char) -> bool) -> usize {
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

pub(super) fn is_boundary_before(input: &str, idx: usize) -> bool {
    idx == 0
        || input
            .get(..idx)
            .and_then(|s| s.chars().next_back())
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
}

pub(super) fn scrub_single_url(url: &str, scheme_len: usize, out: &mut String) {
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

pub(super) fn try_scrub_header(rest: &str, out: &mut String) -> Option<usize> {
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

pub(super) fn try_scrub_auth_scheme(rest: &str, out: &mut String) -> Option<usize> {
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

pub(super) fn try_scrub_kv_secret(rest: &str, out: &mut String) -> Option<usize> {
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

pub(super) fn try_scrub_windows_path(rest: &str, out: &mut String) -> Option<usize> {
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

pub(super) fn try_scrub_unix_home(rest: &str, out: &mut String) -> Option<usize> {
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

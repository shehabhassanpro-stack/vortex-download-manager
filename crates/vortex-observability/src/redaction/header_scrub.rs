//! Whitespace-preserving header, auth-scheme, quoted assignment, and chained `k=v` scrubber (`C1-025`).

use super::scanner::{
    SensitiveKeyScope, eq_ascii_ci, is_sensitive_key_in_scope, starts_with_ascii_ci,
};

const SENSITIVE_HEADERS: &[&[u8]] = &[
    b"cookie:",
    b"set-cookie:",
    b"authorization:",
    b"proxy-authorization:",
    b"x-api-key:",
    b"x-auth-token:",
    b"x-amz-security-token:",
];

const AUTH_SCHEMES: &[&[u8]] = &[
    b"bearer",
    b"basic",
    b"digest",
    b"negotiate",
    b"apikey",
    b"aws4-hmac-sha256",
];

const MULTI_PARAM_AUTH_SCHEMES: &[&[u8]] = &[b"digest", b"aws4-hmac-sha256"];

fn split_line_ending(segment: &str) -> (&str, &str) {
    if let Some(body) = segment.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = segment.strip_suffix('\n') {
        (body, "\n")
    } else {
        (segment, "")
    }
}

fn match_sensitive_header_prefix(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    SENSITIVE_HEADERS
        .iter()
        .find(|h| starts_with_ascii_ci(bytes, h))
        .map(|h| h.len())
}

fn is_auth_scheme(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    AUTH_SCHEMES.iter().any(|s| eq_ascii_ci(bytes, s))
}

fn is_multi_param_auth_scheme(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    MULTI_PARAM_AUTH_SCHEMES
        .iter()
        .any(|s| eq_ascii_ci(bytes, s))
}

fn trailing_punct_start(tok: &str) -> usize {
    tok.rfind(|c: char| !matches!(c, '"' | '\'' | ')' | ']' | ',' | ';' | '}'))
        .map_or(0, |idx| {
            idx + tok
                .get(idx..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8)
        })
}

fn scan_horiz_ws(s: &str, mut pos: usize) -> usize {
    while let Some(b) = s.as_bytes().get(pos) {
        if *b == b' ' || *b == b'\t' {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

fn scan_non_ws(s: &str, mut pos: usize) -> usize {
    while let Some(ch) = s.get(pos..).and_then(|r| r.chars().next()) {
        if ch == ' ' || ch == '\t' {
            break;
        }
        pos += ch.len_utf8();
    }
    pos
}

fn find_closing_quote(s: &str, start_after_open: usize, quote: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut pos = start_after_open;
    let mut escaped = false;
    while let Some(&b) = bytes.get(pos) {
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == quote {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

fn try_scrub_inline_json_kv(line: &str, pos: usize, out: &mut String) -> Option<usize> {
    if line.as_bytes().get(pos) != Some(&b'"') {
        return None;
    }
    let key_end = find_closing_quote(line, pos + 1, b'"')?;
    let key = line.get(pos + 1..key_end)?;
    if !is_sensitive_key_in_scope(key, SensitiveKeyScope::StructuredJsonKey) {
        return None;
    }
    let colon_pos = scan_horiz_ws(line, key_end + 1);
    if line.as_bytes().get(colon_pos) != Some(&b':') {
        return None;
    }
    let val_start = scan_horiz_ws(line, colon_pos + 1);
    if line.as_bytes().get(val_start) != Some(&b'"') {
        return None;
    }
    let val_end = find_closing_quote(line, val_start + 1, b'"')?;
    out.push_str(line.get(pos..=val_start).unwrap_or_default());
    out.push_str("[REDACTED]\"");
    Some(val_end + 1)
}

fn consume_auth_payload(line: &str, mut pos: usize, multi_param: bool) -> usize {
    let first_end = scan_non_ws(line, pos);
    pos = first_end;
    if !multi_param {
        return pos;
    }
    loop {
        let tok_ended_comma = line
            .get(..pos)
            .and_then(|s| s.as_bytes().last())
            .is_some_and(|&b| b == b',');
        let next_start = scan_horiz_ws(line, pos);
        if next_start >= line.len() {
            break;
        }
        let next_end = scan_non_ws(line, next_start);
        let next_tok = line.get(next_start..next_end).unwrap_or_default();
        if tok_ended_comma && next_tok.contains('=') {
            pos = next_end;
        } else {
            break;
        }
    }
    pos
}

fn try_scrub_midline_header(line: &str, pos: usize, out: &mut String) -> Option<usize> {
    let rest = line.get(pos..)?;
    let hdr_len = match_sensitive_header_prefix(rest)?;
    let hdr_name = rest.get(..hdr_len)?;
    let ws_end = scan_horiz_ws(line, pos + hdr_len);
    if ws_end >= line.len() {
        return None;
    }
    let val_start = ws_end;
    let first_end = scan_non_ws(line, val_start);
    let first_tok = line.get(val_start..first_end)?;
    let mut val_end = first_end;

    if starts_with_ascii_ci(hdr_name.as_bytes(), b"authorization:")
        || starts_with_ascii_ci(hdr_name.as_bytes(), b"proxy-authorization:")
    {
        if is_auth_scheme(first_tok) {
            let arg_start = scan_horiz_ws(line, first_end);
            if arg_start < line.len() {
                val_end =
                    consume_auth_payload(line, arg_start, is_multi_param_auth_scheme(first_tok));
            }
        }
    } else if starts_with_ascii_ci(hdr_name.as_bytes(), b"cookie:")
        || starts_with_ascii_ci(hdr_name.as_bytes(), b"set-cookie:")
    {
        loop {
            let ends_semi = line
                .get(..val_end)
                .and_then(|s| s.as_bytes().last())
                .is_some_and(|&b| b == b';');
            if !ends_semi {
                break;
            }
            let next_start = scan_horiz_ws(line, val_end);
            let next_end = scan_non_ws(line, next_start);
            let next_tok = line.get(next_start..next_end).unwrap_or_default();
            if next_tok.contains('=') && match_sensitive_header_prefix(next_tok).is_none() {
                val_end = next_end;
            } else {
                break;
            }
        }
    }

    let raw_val = line.get(val_start..val_end).unwrap_or_default();
    out.push_str(hdr_name);
    out.push_str(line.get(pos + hdr_len..val_start).unwrap_or_default());
    if raw_val.starts_with("[REDACTED]") {
        out.push_str(raw_val);
    } else {
        let suffix_start = trailing_punct_start(raw_val);
        out.push_str("[REDACTED]");
        out.push_str(raw_val.get(suffix_start..).unwrap_or_default());
    }
    Some(val_end)
}

fn try_scrub_standalone_auth(line: &str, pos: usize, out: &mut String) -> Option<usize> {
    let tok_end = scan_non_ws(line, pos);
    let tok = line.get(pos..tok_end)?;
    let clean = tok.trim_start_matches(['"', '\'', '(', '[']);
    if !is_auth_scheme(clean) {
        return None;
    }
    let ws_end = scan_horiz_ws(line, tok_end);
    if ws_end == tok_end || ws_end >= line.len() {
        return None;
    }
    let val_end = consume_auth_payload(line, ws_end, is_multi_param_auth_scheme(clean));
    let secret_slice = line.get(ws_end..val_end)?;
    out.push_str(tok);
    out.push_str(line.get(tok_end..ws_end).unwrap_or_default());
    if secret_slice.starts_with("[REDACTED]") {
        out.push_str(secret_slice);
    } else {
        out.push_str("[REDACTED]");
        let suffix_start = trailing_punct_start(secret_slice);
        out.push_str(secret_slice.get(suffix_start..).unwrap_or_default());
    }
    Some(val_end)
}

fn try_scrub_quoted_assignment(line: &str, pos: usize, out: &mut String) -> Option<usize> {
    let tok_end = scan_non_ws(line, pos);
    let first_tok = line.get(pos..tok_end)?;
    let eq_rel = first_tok.find('=')?;
    if first_tok.contains("://") {
        return None;
    }
    let quote_pos = pos + eq_rel + 1;
    let quote = *line.as_bytes().get(quote_pos)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let close_pos = find_closing_quote(line, quote_pos + 1, quote)?;
    let raw_key = line.get(pos..pos + eq_rel)?;
    let clean_key = raw_key.trim_start_matches(['(', '[', '"', '\'']);
    out.push_str(raw_key);
    out.push('=');
    out.push(char::from(quote));
    if is_sensitive_key_in_scope(clean_key, SensitiveKeyScope::StructuredJsonKey) {
        out.push_str("[REDACTED]");
    } else {
        let inner = line.get(quote_pos + 1..close_pos).unwrap_or_default();
        out.push_str(&scrub_line_body(inner));
    }
    out.push(char::from(quote));
    Some(close_pos + 1)
}

fn scrub_kv_chain_token(tok: &str, out: &mut String) {
    if tok.contains("://") || !tok.contains('=') {
        out.push_str(tok);
        return;
    }
    let mut start = 0;
    for (idx, ch) in tok.char_indices() {
        if ch == '&' || ch == ';' {
            scrub_single_kv(tok.get(start..idx).unwrap_or_default(), out);
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    scrub_single_kv(tok.get(start..).unwrap_or_default(), out);
}

fn scrub_single_kv(part: &str, out: &mut String) {
    let Some((k, v)) = part.split_once('=') else {
        out.push_str(part);
        return;
    };
    let clean_key = k.trim_start_matches(['(', '[', '"', '\'']);
    if is_sensitive_key_in_scope(clean_key, SensitiveKeyScope::StructuredJsonKey)
        && !v.starts_with("[REDACTED]")
    {
        out.push_str(k);
        out.push_str("=[REDACTED]");
        let suffix_start = trailing_punct_start(v);
        out.push_str(v.get(suffix_start..).unwrap_or_default());
    } else {
        out.push_str(part);
    }
}

fn scrub_line_body(line: &str) -> String {
    let trimmed = line.trim_start();
    if let Some(hdr_len) = match_sensitive_header_prefix(trimmed) {
        let leading_len = line.len().saturating_sub(trimmed.len());
        let mut out = String::with_capacity(leading_len + hdr_len + 12);
        out.push_str(line.get(..leading_len + hdr_len).unwrap_or_default());
        out.push_str(" [REDACTED]");
        return out;
    }

    let mut out = String::with_capacity(line.len());
    let mut pos = 0;
    while pos < line.len() {
        let ws_end = scan_horiz_ws(line, pos);
        if ws_end > pos {
            out.push_str(line.get(pos..ws_end).unwrap_or_default());
            pos = ws_end;
            continue;
        }
        if let Some(next) = try_scrub_inline_json_kv(line, pos, &mut out)
            .or_else(|| try_scrub_midline_header(line, pos, &mut out))
            .or_else(|| try_scrub_standalone_auth(line, pos, &mut out))
            .or_else(|| try_scrub_quoted_assignment(line, pos, &mut out))
        {
            pos = next;
            continue;
        }
        let tok_end = scan_non_ws(line, pos);
        scrub_kv_chain_token(line.get(pos..tok_end).unwrap_or_default(), &mut out);
        pos = tok_end;
    }
    out
}

/// Scrubs HTTP auth/cookie headers, auth-scheme tokens, quoted assignments, and `&`/`;` chains
/// while preserving exact original whitespace and line endings (`C1-025`).
#[must_use]
pub(crate) fn redact_headers_and_tokens(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len());
    for segment in input.split_inclusive('\n') {
        let (body, ending) = split_line_ending(segment);
        out.push_str(&scrub_line_body(body));
        out.push_str(ending);
    }
    out
}

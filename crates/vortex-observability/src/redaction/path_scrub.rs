//! Separator-run-aware, Unicode case-folding OS user-profile and UNC path scrubber (`C1-022`, `C1-026`).

use super::scanner::{eq_ascii_ci, starts_with_ascii_ci};

const USER_PLACEHOLDER: &str = "<USERPROFILE>";
const UNC_HOST_PLACEHOLDER: &str = "<REDACTED_HOST>";
const UNC_SHARE_PLACEHOLDER: &str = "<REDACTED_SHARE>";
const MAX_USERNAME_BYTES: usize = 128;

/// Replaces personal OS user profile paths (plain, JSON-escaped `C:\\Users\\...`, extended
/// `\\?\C:\...`, forward-slash `D:/Users/...`, spaced usernames, Unicode-cased profiles) and
/// UNC network shares (`\\HOST\Share`, `\\?\UNC\HOST\Share`) with export-safe placeholders.
#[must_use]
pub fn sanitize_path_for_export(input: &str, explicit_user_profile: Option<&str>) -> String {
    let mut profiles: Vec<String> = Vec::with_capacity(3);
    if let Some(p) = explicit_user_profile
        && !p.is_empty()
    {
        profiles.push(p.to_owned());
    }
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(val) = std::env::var(var)
            && !val.is_empty()
            && !profiles.iter().any(|existing| existing == &val)
        {
            profiles.push(val);
        }
    }
    profiles.sort_by_key(|p| std::cmp::Reverse(p.len()));

    let mut out = input.to_owned();
    for profile in &profiles {
        out = replace_profile_unicode_ci(&out, profile);
    }
    scrub_generic_paths(&out)
}

fn parse_profile_segments(profile: &str) -> (bool, Vec<&str>) {
    let trimmed = profile
        .strip_prefix(r"\\?\")
        .or_else(|| profile.strip_prefix(r"\\.\"))
        .unwrap_or(profile);
    let leading_sep = trimmed.starts_with('/') || trimmed.starts_with('\\');
    let segs: Vec<&str> = trimmed
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    (leading_sep, segs)
}

fn match_sep_run(s: &str) -> Option<usize> {
    if s.starts_with(r"\\") {
        Some(2)
    } else if s.starts_with('\\') || s.starts_with('/') {
        Some(1)
    } else {
        None
    }
}

fn match_segment_unicode_ci(hay: &str, seg: &str) -> Option<usize> {
    let mut hay_chars = hay.char_indices();
    let mut seg_lower = seg.chars().flat_map(char::to_lowercase);
    let mut pending_hay_lower: Option<std::char::ToLowercase> = None;
    let mut consumed = 0;

    for target_ch in &mut seg_lower {
        let next_hay = loop {
            if let Some(hc) = pending_hay_lower.as_mut().and_then(Iterator::next) {
                break hc;
            }
            let (idx, ch) = hay_chars.next()?;
            consumed = idx + ch.len_utf8();
            pending_hay_lower = Some(ch.to_lowercase());
        };
        if next_hay != target_ch {
            return None;
        }
    }
    if let Some(ref mut active) = pending_hay_lower
        && active.next().is_some()
    {
        return None;
    }
    Some(consumed)
}

fn is_path_trailing_boundary(rest: &str) -> bool {
    match rest.chars().next() {
        None => true,
        Some(c) => {
            c == '\\'
                || c == '/'
                || c.is_whitespace()
                || c.is_control()
                || matches!(c, '"' | '\'' | ')' | ']' | '}' | ',' | ';' | '>')
        }
    }
}

fn match_profile_at(hay: &str, leading_sep: bool, segs: &[&str]) -> Option<usize> {
    let mut pos = 0;
    if !leading_sep {
        if hay.starts_with(r"\\\\?\\") {
            pos += 6;
        } else if hay.starts_with(r"\\?\") {
            pos += 4;
        }
    }
    if leading_sep {
        pos += match_sep_run(hay.get(pos..)?)?;
    }
    for (idx, seg) in segs.iter().enumerate() {
        if idx > 0 {
            pos += match_sep_run(hay.get(pos..)?)?;
        }
        pos += match_segment_unicode_ci(hay.get(pos..)?, seg)?;
    }
    if !is_path_trailing_boundary(hay.get(pos..).unwrap_or_default()) {
        return None;
    }
    Some(pos)
}

fn replace_profile_unicode_ci(input: &str, profile: &str) -> String {
    let (leading_sep, segs) = parse_profile_segments(profile);
    if segs.is_empty() {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or_default();
        if let Some(matched_len) = match_profile_at(rest, leading_sep, &segs) {
            out.push_str(USER_PLACEHOLDER);
            pos += matched_len;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_token_start_boundary(input: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    input
        .get(..pos)
        .and_then(|s| s.as_bytes().last())
        .is_some_and(|&b| {
            b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'"' | b'\'' | b'(' | b'[' | b'=' | b',' | b';' | b'{' | b'<'
                )
        })
}

fn is_hard_path_stop(c: char) -> bool {
    c.is_control() || matches!(c, '"' | '\'' | '>' | ')' | ']' | '}' | ';' | ',' | '\t')
}

fn extract_username_len(rest: &str) -> usize {
    let mut first_ws: Option<usize> = None;
    for (idx, ch) in rest.char_indices() {
        if ch == '\\' || ch == '/' {
            return idx;
        }
        if is_hard_path_stop(ch) || idx >= MAX_USERNAME_BYTES {
            return first_ws.unwrap_or(idx);
        }
        if ch == ' ' && first_ws.is_none() {
            first_ws = Some(idx);
        }
    }
    first_ws.unwrap_or(rest.len())
}

fn extract_unc_component_len(rest: &str) -> usize {
    for (idx, ch) in rest.char_indices() {
        if ch == '\\' || ch == '/' || ch.is_whitespace() || is_hard_path_stop(ch) {
            return idx;
        }
    }
    rest.len()
}

fn try_scrub_unc_body(rest: &str, json_escaped: bool, out: &mut String) -> Option<usize> {
    let sep = if json_escaped { r"\\" } else { r"\" };
    let host_len = extract_unc_component_len(rest);
    let host = rest.get(..host_len)?;
    if host.is_empty() || host == "." || host == "?" {
        return None;
    }
    let after_host = rest.get(host_len..)?;
    if !after_host.starts_with(sep) {
        return None;
    }
    if !json_escaped && after_host.starts_with(r"\\") {
        return None;
    }
    let share_start = host_len + sep.len();
    let share_rest = rest.get(share_start..)?;
    let share_len = extract_unc_component_len(share_rest);
    let share = share_rest.get(..share_len)?;
    if share.is_empty() {
        return None;
    }

    let mut total_consumed = share_start + share_len;
    let mut scrubbed_user = false;
    if eq_ascii_ci(share.as_bytes(), b"users")
        && let Some(after_share) = rest.get(total_consumed..)
        && after_share.starts_with(sep)
    {
        let user_rest = after_share.get(sep.len()..).unwrap_or_default();
        let user_len = extract_username_len(user_rest);
        let user = user_rest.get(..user_len).unwrap_or_default();
        if !user.is_empty() && user != USER_PLACEHOLDER {
            total_consumed += sep.len() + user_len;
            scrubbed_user = true;
        }
    }

    if json_escaped {
        out.push_str(r"\\\\");
    } else {
        out.push_str(r"\\");
    }
    out.push_str(UNC_HOST_PLACEHOLDER);
    out.push_str(sep);
    out.push_str(UNC_SHARE_PLACEHOLDER);
    if scrubbed_user {
        out.push_str(sep);
        out.push_str(USER_PLACEHOLDER);
    }
    Some(total_consumed)
}

fn try_scrub_users_after_sep(rest: &str, marker: &[u8]) -> Option<usize> {
    let sep1 = match_sep_run(rest)?;
    let after_sep1 = rest.get(sep1..)?;
    if !starts_with_ascii_ci(after_sep1.as_bytes(), marker) {
        return None;
    }
    let after_marker = after_sep1.get(marker.len()..)?;
    let sep2 = match_sep_run(after_marker)?;
    let user_rest = after_marker.get(sep2..)?;
    let user_len = extract_username_len(user_rest);
    let user = user_rest.get(..user_len)?;
    if user.is_empty() || user == USER_PLACEHOLDER {
        return None;
    }
    Some(sep1 + marker.len() + sep2 + user_len)
}

fn has_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':')
}

fn try_scrub_verbatim_or_unc(input: &str, pos: usize, out: &mut String) -> Option<usize> {
    let rest = input.get(pos..)?;
    if starts_with_ascii_ci(rest.as_bytes(), br"\\\\?\\unc\\")
        && let Some(body) = try_scrub_unc_body(rest.get(11..)?, true, out)
    {
        return Some(11 + body);
    }
    if starts_with_ascii_ci(rest.as_bytes(), br"\\?\unc\")
        && let Some(body) = try_scrub_unc_body(rest.get(8..)?, false, out)
    {
        return Some(8 + body);
    }
    if rest.starts_with(r"\\\\?\\")
        && let Some(after) = rest.get(6..)
        && has_drive_prefix(after)
        && let Some(u_len) = try_scrub_users_after_sep(after.get(2..)?, b"users")
    {
        out.push_str(USER_PLACEHOLDER);
        return Some(8 + u_len);
    }
    if rest.starts_with(r"\\?\")
        && let Some(after) = rest.get(4..)
        && has_drive_prefix(after)
        && let Some(u_len) = try_scrub_users_after_sep(after.get(2..)?, b"users")
    {
        out.push_str(USER_PLACEHOLDER);
        return Some(6 + u_len);
    }
    if is_token_start_boundary(input, pos) {
        if rest.starts_with(r"\\\\")
            && let Some(body) = try_scrub_unc_body(rest.get(4..)?, true, out)
        {
            return Some(4 + body);
        }
        if rest.starts_with(r"\\")
            && !rest.starts_with(r"\\\")
            && let Some(body) = try_scrub_unc_body(rest.get(2..)?, false, out)
        {
            return Some(2 + body);
        }
    }
    None
}

fn scrub_generic_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or_default();
        if let Some(consumed) = try_scrub_verbatim_or_unc(input, pos, &mut out) {
            pos += consumed;
            continue;
        }
        if has_drive_prefix(rest)
            && let Some(u_len) =
                try_scrub_users_after_sep(rest.get(2..).unwrap_or_default(), b"users")
        {
            out.push_str(USER_PLACEHOLDER);
            pos += 2 + u_len;
            continue;
        }
        if let Some(u_len) = try_scrub_users_after_sep(rest, b"users") {
            out.push_str(USER_PLACEHOLDER);
            pos += u_len;
            continue;
        }
        if rest.starts_with('/')
            && let Some(u_len) = try_scrub_users_after_sep(rest, b"home")
        {
            out.push_str(USER_PLACEHOLDER);
            pos += u_len;
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

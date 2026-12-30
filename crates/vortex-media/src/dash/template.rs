//! `RFC 3986` `$RepresentationID$` escaping and bounded `$Token%width$` template expansion
//! for `MPEG-DASH` `<SegmentTemplate>` (`C3-046`, `C3-047`).

use std::fmt::Write as _;

use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::hls::crypto::{malformed_err, sec_err};

/// Maximum `printf`-style format width accepted in `DASH` `SegmentTemplate` tokens (`C3-047`).
const MAX_DASH_PRINTF_WIDTH: usize = 32;

/// Percent-encodes `$RepresentationID$` path-unsafe bytes per `RFC 3986` unreserved set (`C3-047`).
#[must_use]
pub(crate) fn escape_dash_rep_id_rfc3986(rep_id: &str) -> String {
    let mut out = String::with_capacity(rep_id.len());
    for byte in rep_id.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Validates every `$Token$` and `%width` format specifier in a `DASH` template in `O(|template|)`.
pub(crate) fn validate_dash_template_syntax(template: &str, trace_id: TraceId) -> AppResult<()> {
    let _ = expand_dash_template_escaped(template, "rep", 1, 0, 1, trace_id)?;
    Ok(())
}

/// Expands a `DASH` `SegmentTemplate` using an already `RFC 3986`-escaped `escaped_rep_id` and
/// exact `u128` numeric values (`C3-046`, `C3-047`).
pub(crate) fn expand_dash_template_escaped(
    template: &str,
    escaped_rep_id: &str,
    number: u128,
    time: u128,
    bandwidth: u128,
    trace_id: TraceId,
) -> AppResult<String> {
    let mut out = String::with_capacity(template.len() + 16);
    let mut chars = template.chars();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            out.push(ch);
            continue;
        }
        let mut token = String::new();
        let mut closed = false;
        for next in chars.by_ref() {
            if next == '$' {
                closed = true;
                break;
            }
            token.push(next);
        }
        if !closed {
            return Err(malformed_err(
                trace_id,
                "Unterminated `$` token in DASH SegmentTemplate",
            ));
        }
        if token.is_empty() {
            out.push('$');
            continue;
        }
        let (ident, fmt_spec) = match token.split_once('%') {
            Some((id, spec)) => (id, Some(spec)),
            None => (token.as_str(), None),
        };
        match ident {
            "RepresentationID" => {
                if fmt_spec.is_some() {
                    return Err(malformed_err(
                        trace_id,
                        "DASH $RepresentationID$ does not accept format specifiers",
                    ));
                }
                out.push_str(escaped_rep_id);
            }
            "Number" => out.push_str(&format_dash_u128(number, fmt_spec, trace_id)?),
            "Time" => out.push_str(&format_dash_u128(time, fmt_spec, trace_id)?),
            "Bandwidth" => out.push_str(&format_dash_u128(bandwidth, fmt_spec, trace_id)?),
            other => {
                return Err(malformed_err(
                    trace_id,
                    format!("Unsupported DASH SegmentTemplate token `${other}$`"),
                ));
            }
        }
    }
    Ok(out)
}

fn format_dash_u128(val: u128, fmt_spec: Option<&str>, trace_id: TraceId) -> AppResult<String> {
    let Some(spec) = fmt_spec else {
        return Ok(val.to_string());
    };
    let Some(conv) = spec.chars().last() else {
        return Err(malformed_err(trace_id, "Empty DASH format specifier `%`"));
    };
    if !matches!(conv, 'd' | 'u' | 'x' | 'X') {
        return Err(malformed_err(
            trace_id,
            format!("Unsupported DASH format specifier `%{spec}` (only d/u/x/X supported)"),
        ));
    }
    let width_part = spec.get(..spec.len().saturating_sub(1)).unwrap_or("");
    let (zero_pad, width) = parse_printf_width(width_part, spec, trace_id)?;
    let formatted = match (conv, zero_pad, width) {
        ('d' | 'u', _, 0) => format!("{val}"),
        ('x', _, 0) => format!("{val:x}"),
        ('X', _, 0) => format!("{val:X}"),
        ('d' | 'u', true, w) => format!("{val:0w$}"),
        ('d' | 'u', false, w) => format!("{val:>w$}"),
        ('x', true, w) => format!("{val:0w$x}"),
        ('x', false, w) => format!("{val:>w$x}"),
        ('X', true, w) => format!("{val:0w$X}"),
        ('X', false, w) => format!("{val:>w$X}"),
        _ => format!("{val}"),
    };
    Ok(formatted)
}

fn parse_printf_width(width_part: &str, spec: &str, trace_id: TraceId) -> AppResult<(bool, usize)> {
    if width_part.is_empty() {
        return Ok((false, 0));
    }
    if width_part.len() > 8 {
        return Err(sec_err(
            trace_id,
            format!(
                "DASH format width `%{spec}` exceeds {MAX_DASH_PRINTF_WIDTH}-char safety bound"
            ),
        ));
    }
    if !width_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed_err(
            trace_id,
            format!("Invalid DASH format width `%{spec}`"),
        ));
    }
    let zero_pad = width_part.starts_with('0');
    let width = width_part
        .parse::<usize>()
        .map_err(|_| sec_err(trace_id, format!("DASH format width overflow `%{spec}`")))?;
    if width == 0 {
        return Err(malformed_err(
            trace_id,
            format!("DASH format width cannot be 0 (`%{spec}`)"),
        ));
    }
    if width > MAX_DASH_PRINTF_WIDTH {
        return Err(sec_err(
            trace_id,
            format!(
                "DASH format width `%{spec}` exceeds {MAX_DASH_PRINTF_WIDTH}-char safety bound"
            ),
        ));
    }
    Ok((zero_pad, width))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn escapes_rep_id_and_enforces_printf_width_bound() {
        let trace = TraceId::new();
        let esc = escape_dash_rep_id_rfc3986("v1/../../evil");
        assert!(!esc.contains('/'));
        let expanded = expand_dash_template_escaped(
            "chunk_$RepresentationID$_$Number%05d$_$$.m4s",
            &esc,
            42,
            0,
            1000,
            trace,
        )
        .unwrap();
        assert!(expanded.ends_with("_00042_$.m4s"));

        let err = expand_dash_template_escaped("seg_$Number%099d$.m4s", "v1", 1, 0, 1, trace)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }
}

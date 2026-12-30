//! Bounded `XML` DOM reader (with `DOCTYPE`/`ENTITY` rejection), exact `u128` `ISO-8601`
//! duration parser, and fail-closed `ADR-011` `DRM` guard (`C3-046`, `C3-048`, `C3-055`).

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::hls::crypto::{malformed_err, sec_err};

/// Maximum `XML` nesting depth accepted in a `DASH` `.mpd` manifest (`TH-27`).
pub(crate) const MAX_DASH_XML_DEPTH: usize = 32;

/// Maximum `XML` elements accepted in a `DASH` `.mpd` manifest (`TH-27`).
pub(crate) const MAX_DASH_XML_NODES: usize = 65_536;

/// Maximum accepted `ISO-8601` duration in milliseconds (~100 years).
const MAX_ISO8601_DURATION_MS: u128 = 3_160_000_000_000;

#[derive(Debug, Default)]
pub(crate) struct XmlNode {
    pub(crate) name: String,
    pub(crate) attrs: Vec<(String, String)>,
    pub(crate) text: String,
    pub(crate) children: Vec<XmlNode>,
}

impl XmlNode {
    pub(crate) fn attr(&self, target: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| local_name(k) == target)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn children_named<'a>(&'a self, target: &'a str) -> impl Iterator<Item = &'a Self> {
        self.children
            .iter()
            .filter(move |c| local_name(&c.name) == target)
    }

    pub(crate) fn first_child(&self, target: &str) -> Option<&Self> {
        self.children.iter().find(|c| local_name(&c.name) == target)
    }
}

pub(crate) fn local_name(raw: &str) -> &str {
    raw.rsplit_once(':').map_or(raw, |(_, local)| local)
}

pub(crate) fn parse_bounded_xml(raw_bytes: &[u8], trace_id: TraceId) -> AppResult<XmlNode> {
    let mut reader = Reader::from_reader(raw_bytes);
    let mut buf = Vec::new();
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;
    let mut total_nodes = 0_usize;

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(sec_err(
                    trace_id,
                    "XML DOCTYPE/ENTITY declarations are prohibited in DASH MPD (TH-27)",
                ));
            }
            Ok(Event::Start(ref e)) => {
                total_nodes += 1;
                check_xml_limits(stack.len() + 1, total_nodes, trace_id)?;
                stack.push(build_xml_node(e, trace_id)?);
            }
            Ok(Event::Empty(ref e)) => {
                total_nodes += 1;
                check_xml_limits(stack.len() + 1, total_nodes, trace_id)?;
                attach_finished_node(&mut stack, &mut root, build_xml_node(e, trace_id)?);
            }
            Ok(Event::Text(e)) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if let Some(top) = stack.last_mut() {
                    push_entity_ref(&mut top.text, &e, trace_id)?;
                }
            }
            Ok(Event::CData(e)) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(e.as_ref());
                }
            }
            Ok(Event::End(_)) => {
                let Some(finished) = stack.pop() else {
                    return Err(malformed_err(
                        trace_id,
                        "Unexpected closing XML tag in DASH MPD",
                    ));
                };
                attach_finished_node(&mut stack, &mut root, finished);
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(malformed_err(
                    trace_id,
                    format!("Malformed DASH MPD XML: {err}"),
                ));
            }
        }
    }

    if !stack.is_empty() {
        return Err(malformed_err(trace_id, "Unclosed XML elements in DASH MPD"));
    }
    root.ok_or_else(|| malformed_err(trace_id, "Empty DASH MPD XML document"))
}

fn check_xml_limits(depth: usize, nodes: usize, trace_id: TraceId) -> AppResult<()> {
    if depth > MAX_DASH_XML_DEPTH {
        return Err(sec_err(
            trace_id,
            format!("DASH XML nesting depth exceeds {MAX_DASH_XML_DEPTH}"),
        ));
    }
    if nodes > MAX_DASH_XML_NODES {
        return Err(sec_err(
            trace_id,
            format!("DASH XML element count exceeds {MAX_DASH_XML_NODES}"),
        ));
    }
    Ok(())
}

fn attach_finished_node(stack: &mut [XmlNode], root: &mut Option<XmlNode>, node: XmlNode) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
    } else if root.is_none() {
        *root = Some(node);
    }
}

fn build_xml_node(e: &BytesStart<'_>, trace_id: TraceId) -> AppResult<XmlNode> {
    let name = e.name().as_ref().to_owned();
    let mut attrs = Vec::new();
    for raw_attr in e.attributes() {
        let attr = raw_attr.map_err(|err| {
            malformed_err(
                trace_id,
                format!("Malformed XML attribute in <{name}>: {err}"),
            )
        })?;
        let k = attr.key.as_ref().to_owned();
        let v = attr
            .normalized_value(XmlVersion::default())
            .map_err(|err| {
                malformed_err(
                    trace_id,
                    format!("Invalid XML attribute value for `{k}`: {err}"),
                )
            })?
            .into_owned();
        attrs.push((k, v));
    }
    Ok(XmlNode {
        name,
        attrs,
        text: String::new(),
        children: Vec::new(),
    })
}

fn push_entity_ref(
    dst: &mut String,
    e: &quick_xml::events::BytesRef<'_>,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(ch) = e.resolve_char_ref().map_err(|err| {
        malformed_err(trace_id, format!("Invalid XML char ref in DASH MPD: {err}"))
    })? {
        dst.push(ch);
        return Ok(());
    }
    match e.as_ref() {
        "amp" => dst.push('&'),
        "lt" => dst.push('<'),
        "gt" => dst.push('>'),
        "quot" => dst.push('"'),
        "apos" => dst.push('\''),
        _ => {
            return Err(sec_err(
                trace_id,
                "Rejected custom XML entity reference in DASH MPD (XXE/entity defense)",
            ));
        }
    }
    Ok(())
}

/// Parses an `ISO-8601` `DASH` duration into exact `u128` milliseconds with zero `f64` drift (`C3-046`).
#[must_use]
pub(crate) fn parse_iso8601_duration_ms(raw: &str) -> Option<u128> {
    let body = raw.trim().strip_prefix('P')?;
    let mut in_time = false;
    let mut num_buf = String::new();
    let mut total_ms: u128 = 0;
    let mut matched_any = false;

    for ch in body.chars() {
        if ch == 'T' {
            if !num_buf.is_empty() || in_time {
                return None;
            }
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() || ch == '.' {
            num_buf.push(ch);
            continue;
        }
        let unit_ms: u128 = match (in_time, ch) {
            (false, 'Y') => 365 * 86_400_000,
            (false, 'M') => 30 * 86_400_000,
            (false, 'W') => 7 * 86_400_000,
            (false, 'D') => 86_400_000,
            (true, 'H') => 3_600_000,
            (true, 'M') => 60_000,
            (true, 'S') => 1_000,
            _ => return None,
        };
        let component_ms = parse_decimal_scaled_ms(&num_buf, unit_ms)?;
        num_buf.clear();
        matched_any = true;
        total_ms = total_ms.checked_add(component_ms)?;
        if total_ms > MAX_ISO8601_DURATION_MS {
            return None;
        }
    }

    (matched_any && num_buf.is_empty()).then_some(total_ms)
}

fn parse_decimal_scaled_ms(raw: &str, unit_ms: u128) -> Option<u128> {
    if raw.is_empty() {
        return None;
    }
    let (int_s, frac_s) = match raw.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') || (i.is_empty() && f.is_empty()) {
                return None;
            }
            (i, Some(f))
        }
        None => (raw, None),
    };
    let int_val: u128 = if int_s.is_empty() {
        0
    } else {
        int_s.parse::<u128>().ok()?
    };
    let base_ms = int_val.checked_mul(unit_ms)?;
    let Some(frac) = frac_s else {
        return Some(base_ms);
    };
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut frac_val: u128 = 0;
    let mut scale: u128 = 1;
    let mut has_tail_nonzero = false;
    for (idx, b) in frac.bytes().enumerate() {
        let d = u128::from(b - b'0');
        if idx < 9 {
            frac_val = frac_val.checked_mul(10)?.checked_add(d)?;
            scale = scale.checked_mul(10)?;
        } else if d != 0 {
            has_tail_nonzero = true;
        }
    }
    let prod = frac_val.checked_mul(unit_ms)?;
    let mut extra_ms = prod / scale;
    if prod % scale != 0 || has_tail_nonzero {
        extra_ms = extra_ms.checked_add(1)?;
    }
    base_ms.checked_add(extra_ms)
}

/// Fail-closed `ADR-011` `DRM` detector (`C3-048`).
pub(crate) fn has_drm_protection(node: &XmlNode) -> bool {
    node.children_named("ContentProtection")
        .any(is_drm_content_protection)
        || node.children_named("SubRepresentation").any(|sub| {
            sub.children_named("ContentProtection")
                .any(is_drm_content_protection)
        })
}

pub(crate) fn is_drm_content_protection(cp: &XmlNode) -> bool {
    let has_kid_or_child = cp
        .attrs
        .iter()
        .any(|(k, _)| local_name(k).eq_ignore_ascii_case("default_kid"))
        || cp.children.iter().any(|c| !c.name.trim().is_empty());
    if has_kid_or_child {
        return true;
    }
    let scheme = cp
        .attr("schemeIdUri")
        .map_or_default(|s| s.trim().to_ascii_lowercase());
    let val = cp
        .attr("value")
        .map_or_default(|s| s.trim().to_ascii_lowercase());
    let is_explicit_clear =
        scheme == "urn:mpeg:dash:mp4protection:2011" && matches!(val.as_str(), "none" | "clear");
    let is_audio_channel_descriptor =
        scheme == "urn:mpeg:dash:23003:3:audio_channel_configuration:2011";
    !(is_explicit_clear || is_audio_channel_descriptor)
}

pub(crate) fn parse_frame_rate(raw: &str) -> Option<f64> {
    if let Some((num_s, den_s)) = raw.split_once('/') {
        let num = num_s.trim().parse::<f64>().ok()?;
        let den = den_s.trim().parse::<f64>().ok()?;
        let fps = num / den;
        (den > 0.0 && fps.is_finite() && fps > 0.0).then_some(fps)
    } else {
        let fps = raw.trim().parse::<f64>().ok()?;
        (fps.is_finite() && fps > 0.0).then_some(fps)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn iso8601_duration_ms_and_xxe_doctype_guard_work() {
        assert_eq!(parse_iso8601_duration_ms("PT1H2M3.5S"), Some(3_723_500));
        assert_eq!(parse_iso8601_duration_ms("P0DT0H0M16S"), Some(16_000));
        assert_eq!(parse_iso8601_duration_ms("INVALID"), None);

        let trace = TraceId::new();
        let xxe = b"<!DOCTYPE mpd [<!ENTITY xxe \"boom\">]><MPD/>";
        assert_eq!(
            parse_bounded_xml(xxe, trace).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
    }
}

//! Bounded `XML` DOM reader, `ISO-8601` duration parser, template expansion, and `DRM` detectors for `DASH` (`P2-T08b`).

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::hls_crypto::{malformed_err, sec_err};

/// Maximum `XML` nesting depth accepted in a `DASH` `.mpd` manifest (`TH-27`).
pub const MAX_DASH_XML_DEPTH: usize = 32;

/// Maximum `XML` elements accepted in a `DASH` `.mpd` manifest (`TH-27`).
pub const MAX_DASH_XML_NODES: usize = 65_536;

const DASH_DRM_SCHEMES: &[&str] = &[
    "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed",
    "9a04f079-9840-4286-ab92-e65be0885f95",
    "94ce86fb-07ff-4f43-adb8-93d2fa968ca2",
    "1077efec-c0b2-4d02-ace3-3c1e52e2fb4b",
    "com.apple.streamingkeydelivery",
    "widevine",
    "playready",
    "fairplay",
    "marlin",
    "primetime",
    "verimatrix",
    "nagra",
    "irdeto",
];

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
    let decoded = e.as_ref();
    match decoded {
        "amp" => dst.push('&'),
        "lt" => dst.push('<'),
        "gt" => dst.push('>'),
        "quot" => dst.push('"'),
        "apos" => dst.push('\''),
        _ => {
            dst.push('&');
            dst.push_str(decoded);
            dst.push(';');
        }
    }
    Ok(())
}

/// Parses an `ISO-8601` `DASH` duration string (e.g., `PT1H2M3.5S`, `PT12.5S`, `P0DT0H0M16S`).
#[must_use]
pub fn parse_iso8601_duration_secs(raw: &str) -> Option<f64> {
    let body = raw.trim().strip_prefix('P')?;
    let mut in_time = false;
    let mut num_buf = String::new();
    let mut total = 0.0_f64;
    let mut matched_any = false;

    for ch in body.chars() {
        if ch == 'T' {
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() || ch == '.' {
            num_buf.push(ch);
            continue;
        }
        let val = num_buf.parse::<f64>().ok()?;
        if !val.is_finite() || val < 0.0 {
            return None;
        }
        num_buf.clear();
        matched_any = true;
        let mult = match (in_time, ch) {
            (false, 'Y') => 365.0 * 86_400.0,
            (false, 'M') => 30.0 * 86_400.0,
            (false, 'W') => 7.0 * 86_400.0,
            (false, 'D') => 86_400.0,
            (true, 'H') => 3_600.0,
            (true, 'M') => 60.0,
            (true, 'S') => 1.0,
            _ => return None,
        };
        total += val * mult;
    }

    (matched_any && num_buf.is_empty() && total.is_finite() && total <= 3.16e9).then_some(total)
}

pub(crate) fn expand_dash_template(
    template: &str,
    rep_id: &str,
    number: u64,
    time: u64,
    bandwidth: u64,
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
            "RepresentationID" => out.push_str(rep_id),
            "Number" => out.push_str(&format_dash_number(number, fmt_spec, trace_id)?),
            "Time" => out.push_str(&format_dash_number(time, fmt_spec, trace_id)?),
            "Bandwidth" => out.push_str(&format_dash_number(bandwidth, fmt_spec, trace_id)?),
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

fn format_dash_number(val: u64, fmt_spec: Option<&str>, trace_id: TraceId) -> AppResult<String> {
    let Some(spec) = fmt_spec else {
        return Ok(val.to_string());
    };
    let width_str = spec.strip_suffix('d').ok_or_else(|| {
        malformed_err(
            trace_id,
            format!("Unsupported DASH format specifier `%{spec}` (only %0Nd supported)"),
        )
    })?;
    let zero_pad = width_str.starts_with('0');
    let width = width_str
        .parse::<usize>()
        .map_err(|_| malformed_err(trace_id, format!("Invalid DASH format width `%{spec}`")))?;
    if width > 32 {
        return Err(sec_err(
            trace_id,
            format!("DASH format width `%{spec}` exceeds 32-char safety bound"),
        ));
    }
    if zero_pad {
        Ok(format!("{val:0width$}"))
    } else {
        Ok(format!("{val:>width$}"))
    }
}

pub(crate) fn has_drm_protection(node: &XmlNode) -> bool {
    node.children_named("ContentProtection")
        .any(is_drm_content_protection)
}

fn is_drm_content_protection(cp: &XmlNode) -> bool {
    if cp
        .attrs
        .iter()
        .any(|(k, _)| local_name(k).eq_ignore_ascii_case("default_kid"))
    {
        return true;
    }
    if cp.children.iter().any(|c| {
        matches!(
            local_name(&c.name).to_ascii_lowercase().as_str(),
            "pssh" | "pro" | "laurl"
        )
    }) {
        return true;
    }
    let scheme = cp
        .attr("schemeIdUri")
        .map_or_default(str::to_ascii_lowercase);
    if scheme.contains("urn:mpeg:dash:mp4protection:2011") {
        let val = cp.attr("value").map_or_default(str::to_ascii_lowercase);
        return !matches!(val.as_str(), "none" | "clear");
    }
    DASH_DRM_SCHEMES.iter().any(|pat| scheme.contains(pat))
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

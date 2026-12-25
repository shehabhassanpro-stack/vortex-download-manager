//! BOM-aware UTF-8/UTF-16 decoder, HTML root detector, XML-tokenized SVG XSS scanner,
//! script/registry/shortcut prefix sniffer, and binary polyglot detector (`C1-062`).

use crate::security::magic::DetectedMagic;

const HTML_ROOT_TAGS: &[&str] = &[
    "<html", "<head", "<body", "<script", "<iframe", "<meta", "<title", "<div", "<form", "<style",
];

/// Scans a binary file's `4 KiB` header window for embedded HTML/SVG active script polyglots.
pub(crate) fn scan_binary_polyglot(window: &[u8]) -> bool {
    let lower: String = window
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b.is_ascii_whitespace() {
                char::from(b.to_ascii_lowercase())
            } else {
                ' '
            }
        })
        .collect();
    has_tag_token(&lower, "<script")
        || lower.contains("<!doctype html")
        || detect_xml_svg_script(&lower)
}

/// Decodes up to `4 KiB` of text header bytes after skipping leading ASCII whitespace and
/// normalizing UTF-8, UTF-16LE, UTF-16BE (with or without BOM) without panicking.
pub(crate) fn decode_text_window(window: &[u8]) -> String {
    let ws_len = window
        .iter()
        .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C))
        .count();
    let trimmed = window.get(ws_len..).unwrap_or(&[]);

    if let Some(rest) = trimmed.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = trimmed.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16_lossy(rest, true);
    }
    if let Some(rest) = trimmed.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16_lossy(rest, false);
    }
    if looks_like_utf16(trimmed, true) {
        return decode_utf16_lossy(trimmed, true);
    }
    if looks_like_utf16(trimmed, false) {
        return decode_utf16_lossy(trimmed, false);
    }
    String::from_utf8_lossy(trimmed).into_owned()
}

/// Classifies decoded text prefixes into shebang/REG/URL shortcuts, SVG XSS, or HTML traps.
pub(crate) fn sniff_text_magic(text: &str) -> DetectedMagic {
    let trimmed = text.trim_start();
    if let Some(after_shebang) = trimmed.strip_prefix("#!") {
        let interp = after_shebang.trim_start_matches([' ', '\t']);
        if interp.starts_with('/') || interp.starts_with("env ") {
            return DetectedMagic::ShebangScript;
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("windows registry editor version ") || lower.starts_with("regedit4") {
        return DetectedMagic::RegScript;
    }
    if lower.starts_with("[internetshortcut]") {
        return DetectedMagic::InternetShortcut;
    }
    if detect_xml_svg_script(&lower) {
        return DetectedMagic::SvgWithScript;
    }
    if detect_html_root(&lower) {
        return DetectedMagic::Html;
    }
    DetectedMagic::Unknown
}

fn looks_like_utf16(bytes: &[u8], little_endian: bool) -> bool {
    let Some(sample) = bytes.get(..8) else {
        return false;
    };
    let (pairs, _) = sample.as_chunks::<2>();
    pairs.iter().all(|&[b0, b1]| {
        let (ascii, zero) = if little_endian { (b0, b1) } else { (b1, b0) };
        zero == 0 && (ascii.is_ascii_graphic() || ascii.is_ascii_whitespace())
    })
}

fn decode_utf16_lossy(bytes: &[u8], little_endian: bool) -> String {
    let (pairs, _) = bytes.as_chunks::<2>();
    let units = pairs.iter().map(|&arr| {
        if little_endian {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        }
    });
    char::decode_utf16(units)
        .map(|res| res.unwrap_or('\u{FFFD}'))
        .collect()
}

fn detect_html_root(lower: &str) -> bool {
    let mut rest = lower;
    loop {
        rest = rest.trim_start();
        if let Some(after_comment) = rest.strip_prefix("<!--") {
            let Some(end) = after_comment.find("-->") else {
                return false;
            };
            rest = after_comment.get(end + 3..).unwrap_or("");
            continue;
        }
        if let Some(after_pi) = rest.strip_prefix("<?") {
            let Some(end) = after_pi.find("?>") else {
                return false;
            };
            rest = after_pi.get(end + 2..).unwrap_or("");
            continue;
        }
        break;
    }

    rest.starts_with("<!doctype html")
        || HTML_ROOT_TAGS
            .iter()
            .any(|&tag| starts_with_tag_token(rest, tag))
}

fn starts_with_tag_token(text: &str, tag: &str) -> bool {
    let Some(after) = text.strip_prefix(tag) else {
        return false;
    };
    after
        .bytes()
        .next()
        .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}

fn has_tag_token(lower: &str, tag: &str) -> bool {
    let mut rest = lower;
    while let Some(pos) = rest.find(tag) {
        let candidate = rest.get(pos..).unwrap_or("");
        if starts_with_tag_token(candidate, tag) {
            return true;
        }
        rest = rest.get(pos + 1..).unwrap_or("");
    }
    false
}

fn detect_xml_svg_script(lower: &str) -> bool {
    let mut rest = lower;
    let mut has_svg = false;
    let mut has_danger = false;

    while let Some(lt) = rest.find('<') {
        let from_lt = rest.get(lt..).unwrap_or("");
        if let Some(next) = skip_xml_non_element(from_lt) {
            rest = next;
            continue;
        }

        let after_lt = from_lt.get(1..).unwrap_or("");
        let (tag_body, next_rest) = match find_tag_end(after_lt) {
            Some(end) => (
                after_lt.get(..end).unwrap_or(""),
                after_lt.get(end + 1..).unwrap_or(""),
            ),
            None => (after_lt, ""),
        };
        rest = next_rest;

        let trimmed_body = tag_body.trim_start_matches('/');
        let name_end = trimmed_body
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(trimmed_body.len());
        let raw_name = trimmed_body.get(..name_end).unwrap_or("");
        let local_name = raw_name.rsplit_once(':').map_or(raw_name, |(_, l)| l);
        let attrs = trimmed_body.get(name_end..).unwrap_or("");

        if local_name == "svg" {
            has_svg = true;
        }
        if matches!(local_name, "script" | "foreignobject")
            || attrs_have_event_handler(attrs)
            || attrs_have_script_uri(attrs)
        {
            has_danger = true;
        }
        if has_svg && has_danger {
            return true;
        }
    }

    false
}

fn skip_xml_non_element(from_lt: &str) -> Option<&str> {
    if let Some(after_comment) = from_lt.strip_prefix("<!--") {
        let end = after_comment
            .find("-->")
            .map_or(after_comment.len(), |i| i + 3);
        return Some(after_comment.get(end..).unwrap_or(""));
    }
    if let Some(after_pi) = from_lt.strip_prefix("<?") {
        let end = after_pi.find("?>").map_or(after_pi.len(), |i| i + 2);
        return Some(after_pi.get(end..).unwrap_or(""));
    }
    if from_lt.starts_with("<!") {
        let end = from_lt.find('>').map_or(from_lt.len(), |i| i + 1);
        return Some(from_lt.get(end..).unwrap_or(""));
    }
    None
}

fn find_tag_end(after_lt: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in after_lt.bytes().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            Some(_) | None => {}
        }
    }
    None
}

fn attrs_have_event_handler(attrs: &str) -> bool {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'"' || b == b'\'' {
            i += 1;
            while let Some(&q) = bytes.get(i) {
                i += 1;
                if q == b {
                    break;
                }
            }
            continue;
        }
        let preceded_by_boundary = i == 0
            || bytes
                .get(i - 1)
                .is_some_and(|&p| p.is_ascii_whitespace() || p == b'/');
        if preceded_by_boundary && bytes.get(i..i + 2) == Some(b"on") {
            let mut j = i + 2;
            while bytes.get(j).is_some_and(u8::is_ascii_alphabetic) {
                j += 1;
            }
            if j > i + 2 {
                while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'=') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn attrs_have_script_uri(attrs: &str) -> bool {
    let decoded = decode_ascii_entities_and_strip_ws(attrs);
    decoded.contains("javascript:")
        || decoded.contains("vbscript:")
        || decoded.contains("data:text/html")
}

fn decode_ascii_entities_and_strip_ws(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(ch) = rest.chars().next() {
        if ch == '&'
            && let Some(semi) = rest.find(';')
            && semi <= 12
        {
            let entity = rest.get(1..semi).unwrap_or("");
            if let Some(decoded) = decode_single_entity(entity) {
                if !decoded.is_ascii_whitespace() && !decoded.is_control() {
                    out.push(decoded.to_ascii_lowercase());
                }
                rest = rest.get(semi + 1..).unwrap_or("");
                continue;
            }
        }
        if !ch.is_ascii_whitespace() && !ch.is_control() {
            out.push(ch.to_ascii_lowercase());
        }
        rest = rest.get(ch.len_utf8()..).unwrap_or("");
    }
    out
}

fn decode_single_entity(entity: &str) -> Option<char> {
    match entity {
        "colon" => return Some(':'),
        "tab" => return Some('\t'),
        "newline" => return Some('\n'),
        _ => {}
    }
    if let Some(hex) = entity.strip_prefix("#x") {
        let code = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(code);
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let code = dec.parse::<u32>().ok()?;
        return char::from_u32(code);
    }
    None
}

//! `FFMETADATA1` chapter rendering, container-aware subtitle codec selection, and multi-segment
//! `WebVTT` normalization (`C3-051`, `C3-055`).

use std::fmt::Write as _;

use crate::media_paths::f64_round_to_u64_capped;
use crate::models::MediaChapter;

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Selects the container-compatible `FFmpeg` subtitle encoder codec (`C3-051` / `W3-R3-22`).
#[must_use]
pub fn select_subtitle_codec_for_container(output_ext: &str, subtitle_ext: &str) -> &'static str {
    let out = output_ext.trim().to_ascii_lowercase();
    let sub = subtitle_ext.trim().to_ascii_lowercase();
    match out.as_str() {
        "mp4" | "m4a" | "m4v" => "mov_text",
        "webm" => "webvtt",
        "mkv" => match sub.as_str() {
            "ass" | "ssa" => "ass",
            "vtt" | "webvtt" => "webvtt",
            _ => "srt",
        },
        _ => "srt",
    }
}

/// Normalizes a single `WebVTT` segment chunk into `out` (`C3-051` / `BP03 §2.5.6`).
pub fn normalize_segmented_webvtt_chunk(segment_idx: usize, raw: &[u8], out: &mut Vec<u8>) {
    let stripped_bom = raw.strip_prefix(UTF8_BOM).unwrap_or(raw);
    let text = String::from_utf8_lossy(stripped_bom)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let body = strip_webvtt_header_block(&text);

    if segment_idx == 0 && out.is_empty() {
        out.extend_from_slice(b"WEBVTT\n\n");
    }

    let trimmed = body.trim_start_matches('\n').trim_end_matches('\n');
    if trimmed.is_empty() {
        return;
    }

    if !out.is_empty() {
        if out.ends_with(b"\n\n") {
            // Already cleanly separated.
        } else if out.ends_with(b"\n") {
            out.push(b'\n');
        } else {
            out.extend_from_slice(b"\n\n");
        }
    }
    out.extend_from_slice(trimmed.as_bytes());
    out.push(b'\n');
}

/// Normalizes a complete (potentially multi-segment concatenated) `WebVTT` document (`C3-051`).
#[must_use]
pub(crate) fn normalize_webvtt_document(raw: &[u8]) -> Vec<u8> {
    let no_bom = raw.strip_prefix(UTF8_BOM).unwrap_or(raw);
    if !no_bom.starts_with(b"WEBVTT") {
        return raw.to_vec();
    }
    let text = String::from_utf8_lossy(no_bom)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut chunks: Vec<&str> = Vec::new();
    let mut start = 0_usize;
    let bytes = text.as_bytes();
    let mut idx = 1_usize;
    while idx < bytes.len() {
        if bytes.get(idx.saturating_sub(1)) == Some(&b'\n') {
            let rest = text.get(idx..).unwrap_or("");
            let rest_no_bom = rest.strip_prefix('\u{FEFF}').unwrap_or(rest);
            if rest_no_bom.starts_with("WEBVTT") {
                if let Some(seg) = text.get(start..idx) {
                    chunks.push(seg);
                }
                start = idx;
            }
        }
        idx += 1;
    }
    if let Some(tail) = text.get(start..) {
        chunks.push(tail);
    }

    let mut out = Vec::with_capacity(raw.len());
    for (seg_idx, chunk) in chunks.into_iter().enumerate() {
        normalize_segmented_webvtt_chunk(seg_idx, chunk.as_bytes(), &mut out);
    }
    out
}

fn strip_webvtt_header_block(text: &str) -> &str {
    let mut lines = text.split('\n');
    let Some(first) = lines.next() else {
        return "";
    };
    let trimmed_first = first.trim_start_matches('\u{FEFF}').trim();
    if !trimmed_first.starts_with("WEBVTT") {
        return text;
    }
    let mut offset = first.len();
    if text.as_bytes().get(offset) == Some(&b'\n') {
        offset += 1;
    }
    while let Some(rest) = text.get(offset..) {
        let line_end = rest.find('\n').unwrap_or(rest.len());
        let line = rest.get(..line_end).unwrap_or("").trim();
        let next_off = if line_end < rest.len() {
            offset + line_end + 1
        } else {
            text.len()
        };
        if line.is_empty() {
            offset = next_off;
            break;
        }
        if is_webvtt_header_metadata_line(line) {
            offset = next_off;
            continue;
        }
        break;
    }
    text.get(offset..).unwrap_or("")
}

fn is_webvtt_header_metadata_line(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.starts_with("X-TIMESTAMP-MAP")
        || upper.starts_with("KIND:")
        || upper.starts_with("LANGUAGE:")
        || upper.starts_with("REGION:")
}

/// Renders chapter markers in `FFmpeg` `FFMETADATA1` format with millisecond timebase.
#[must_use]
pub(crate) fn render_ffmetadata_chapters(chapters: &[MediaChapter]) -> String {
    let mut out = String::from(";FFMETADATA1\n");
    for ch in chapters {
        let start_ms = secs_to_millis(ch.start_time_secs);
        let end_ms = secs_to_millis(ch.end_time_secs).max(start_ms);
        let title = escape_ffmetadata_value(&ch.title);
        let _ = writeln!(
            out,
            "[CHAPTER]\nTIMEBASE=1/1000\nSTART={start_ms}\nEND={end_ms}\ntitle={title}"
        );
    }
    out
}

fn secs_to_millis(secs: f64) -> u64 {
    if !secs.is_finite() || secs <= 0.0 {
        return 0;
    }
    f64_round_to_u64_capped(secs * 1_000.0, 1_000_000_000_000_000).unwrap_or(0)
}

fn escape_ffmetadata_value(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '=' | ';' | '#' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '\n' | '\r' => escaped.push(' '),
            other if !other.is_control() => escaped.push(other),
            _ => {}
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_escaped_ffmetadata_and_normalizes_multi_segment_vtt() {
        let meta = render_ffmetadata_chapters(&[MediaChapter {
            start_time_secs: 1.5,
            end_time_secs: 10.25,
            title: "Part 1=Intro; #1\nNext".to_owned(),
        }]);
        assert!(meta.contains("START=1500\nEND=10250\ntitle=Part 1\\=Intro\\; \\#1 Next"));
        assert_eq!(
            select_subtitle_codec_for_container("mp4", "vtt"),
            "mov_text"
        );
        assert_eq!(select_subtitle_codec_for_container("mkv", "ass"), "ass");

        let raw = b"WEBVTT\r\nX-TIMESTAMP-MAP=MPEGTS:0,LOCAL:00:00:00.000\r\n\r\n00:00:00.000 --> 00:00:01.000\r\nHi\r\nWEBVTT\r\n\r\n00:00:01.000 --> 00:00:02.000\r\nBye\r\n";
        let norm = String::from_utf8(normalize_webvtt_document(raw)).unwrap_or_default();
        assert_eq!(norm.matches("WEBVTT").count(), 1);
        assert!(!norm.contains("X-TIMESTAMP-MAP"));
        assert!(norm.contains("Hi\n\n00:00:01.000"));
    }
}

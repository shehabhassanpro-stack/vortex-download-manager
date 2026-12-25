//! Filename length truncation, UTF-16 budget enforcement, compound-extension splitting,
//! collision assembly, and percent-decoding helpers (`C1-066`).

use crate::sanitization::filename::{
    MAX_FILENAME_BYTES, MAX_FILENAME_UTF16_UNITS, neutralize_reserved_device,
};

pub(crate) fn utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

pub(crate) fn split_stem_and_extension(name: &str) -> (&str, &str) {
    for compound in ["tar.gz", "tar.xz", "tar.bz2", "tar.zst"] {
        let suffix = format!(".{compound}");
        if name.len() > suffix.len()
            && name
                .get(name.len() - suffix.len()..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(&suffix))
            && let Some(stem) = name.get(..name.len() - suffix.len())
            && !stem.is_empty()
        {
            let ext = name.get(name.len() - compound.len()..).unwrap_or(compound);
            return (stem, ext);
        }
    }

    if let Some((stem, ext)) = name.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
        && ext.len() <= 16
    {
        return (stem, ext);
    }
    (name, "")
}

pub(crate) fn truncate_preserving_extension(
    name: &str,
    max_bytes: usize,
    max_utf16: usize,
) -> String {
    if name.len() <= max_bytes && utf16_len(name) <= max_utf16 {
        return name.to_owned();
    }
    let (stem, ext) = split_stem_and_extension(name);
    assemble_bounded_name(stem, "", ext, max_bytes, max_utf16)
}

pub(crate) fn assemble_bounded_collision_name(stem: &str, tag: &str, ext: &str) -> String {
    assemble_bounded_name(stem, tag, ext, MAX_FILENAME_BYTES, MAX_FILENAME_UTF16_UNITS)
}

fn assemble_bounded_name(
    stem: &str,
    tag: &str,
    ext: &str,
    max_bytes: usize,
    max_utf16: usize,
) -> String {
    let ext_suffix = if ext.is_empty() {
        String::new()
    } else {
        format!(".{ext}")
    };
    let tail = format!("{tag}{ext_suffix}");
    let byte_budget = max_bytes.saturating_sub(tail.len()).max(1);
    let utf16_budget = max_utf16.saturating_sub(utf16_len(&tail)).max(1);

    let truncated = cut_stem_to_budget(stem, byte_budget, utf16_budget);
    let candidate_stem = neutralize_reserved_device(truncated);
    let final_stem =
        if candidate_stem.len() > byte_budget || utf16_len(&candidate_stem) > utf16_budget {
            cut_stem_to_budget(&candidate_stem, byte_budget, utf16_budget).to_owned()
        } else {
            candidate_stem
        };
    format!("{final_stem}{tail}")
}

fn cut_stem_to_budget(stem: &str, byte_budget: usize, utf16_budget: usize) -> &str {
    let mut cut = 0_usize;
    let mut used_utf16 = 0_usize;
    for (idx, ch) in stem.char_indices() {
        let next_bytes = idx + ch.len_utf8();
        let next_utf16 = used_utf16 + ch.len_utf16();
        if next_bytes > byte_budget || next_utf16 > utf16_budget {
            break;
        }
        cut = next_bytes;
        used_utf16 = next_utf16;
    }
    let trimmed = stem
        .get(..cut)
        .unwrap_or("download")
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.') {
        "download"
    } else {
        trimmed
    }
}

pub(crate) fn percent_decode_utf8_lossy(input: &str) -> String {
    let raw = input.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw.get(i) == Some(&b'%')
            && let (Some(&hi), Some(&lo)) = (raw.get(i + 1), raw.get(i + 2))
            && let (Some(h), Some(l)) = (hex_val(hi), hex_val(lo))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        if let Some(&b) = raw.get(i) {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Zero-heap stack-buffered percent-decoding of the trailing `N` bytes of a URL segment (`C1-068`).
pub(crate) fn percent_decode_tail_into_stack<const N: usize>(
    raw: &[u8],
    out: &mut [u8; N],
) -> usize {
    let mut start = raw.len().saturating_sub(N);
    if start > 0 && raw.get(start.saturating_sub(1)) == Some(&b'%') {
        start = start.saturating_add(2).min(raw.len());
    } else if start > 1 && raw.get(start.saturating_sub(2)) == Some(&b'%') {
        start = start.saturating_add(1).min(raw.len());
    }

    let slice = raw.get(start..).unwrap_or(&[]);
    let mut i = 0;
    let mut written = 0;
    while i < slice.len() && written < out.len() {
        let byte = if slice.get(i) == Some(&b'%')
            && let (Some(&hi), Some(&lo)) = (slice.get(i + 1), slice.get(i + 2))
            && let (Some(h), Some(l)) = (hex_val(hi), hex_val(lo))
        {
            i += 3;
            (h << 4) | l
        } else {
            let b = slice.get(i).copied().unwrap_or(0);
            i += 1;
            b
        };
        if let Some(slot) = out.get_mut(written) {
            *slot = byte;
            written += 1;
        }
    }
    written
}

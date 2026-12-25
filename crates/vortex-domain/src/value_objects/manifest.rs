//! Multi-line GNU, BSD, OpenSSL, and `.b3sum` checksum manifest parser (`C1-041`).

use std::borrow::Cow;

use super::checksum::{Checksum, HashAlgorithm, fold_hex_to_stack};

/// Parses a multi-line GNU, BSD, OpenSSL, or `.b3sum` checksum manifest (`C1-041`), handling
/// GNU leading-`\` escaping (`\\`, `\n`, `\r`), preferring exact normalized relative paths before
/// unambiguous basenames (failing closed on ambiguous multi-dir basename collisions).
#[must_use]
pub fn parse_checksum_manifest(
    contents: &str,
    target_filename: &str,
    default_algo: Option<HashAlgorithm>,
) -> Option<Checksum> {
    let target_norm = normalize_manifest_path(target_filename)?;
    let target_base = target_norm.rsplit('/').find(|s| !s.is_empty())?;
    let mut exact: Option<Checksum> = None;
    let mut exact_conflict = false;
    let mut base: Option<Checksum> = None;
    let mut base_ambiguous = false;

    for line in contents
        .strip_prefix('\u{feff}')
        .unwrap_or(contents)
        .lines()
        .map(str::trim)
    {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((algo, raw_path, raw_hex, escaped)) = parse_manifest_line(line, default_algo)
        else {
            continue;
        };
        let Some(entry_norm) = normalize_manifest_path(&unescape_gnu_path(raw_path, escaped))
        else {
            continue;
        };
        let is_exact = manifest_paths_match(&entry_norm, &target_norm);
        let is_base = !is_exact
            && entry_norm
                .rsplit('/')
                .find(|s| !s.is_empty())
                .is_some_and(|b| manifest_paths_match(b, target_base));
        if (!is_exact && !is_base) || fold_hex_to_stack(raw_hex.trim(), algo.hex_len()).is_none() {
            continue;
        }
        let Ok(cs) = Checksum::new(algo, raw_hex) else {
            continue;
        };
        if is_exact {
            match &exact {
                None => exact = Some(cs),
                Some(prev) if !prev.ct_eq(&cs) => exact_conflict = true,
                Some(_) => {}
            }
        } else if base.is_some() {
            base_ambiguous = true;
        } else {
            base = Some(cs);
        }
    }

    if exact_conflict {
        None
    } else if exact.is_some() {
        exact
    } else if base_ambiguous {
        None
    } else {
        base
    }
}

pub(super) fn split_algo_prefix(s: &str) -> Option<(&str, &str)> {
    let (head, tail) = s.split_at(s.find([':', '='])?);
    let rest = tail.get(1..)?;
    (!head.is_empty() && !rest.is_empty()).then_some((head.trim(), rest.trim()))
}

pub(super) fn parse_bsd_tag_line(line: &str) -> Option<(HashAlgorithm, &str, &str)> {
    let (lhs, rhs) = line.rsplit_once('=')?;
    let (algo_raw, path_raw) = lhs.trim().strip_suffix(')')?.split_once('(')?;
    let (algo, path, hex) = (
        HashAlgorithm::parse_name(algo_raw)?,
        path_raw.trim(),
        rhs.trim(),
    );
    (!path.is_empty() && !hex.is_empty()).then_some((algo, path, hex))
}

fn parse_manifest_line(
    line: &str,
    default_algo: Option<HashAlgorithm>,
) -> Option<(HashAlgorithm, &str, &str, bool)> {
    let (escaped, body) = line.strip_prefix('\\').map_or((false, line), |r| (true, r));
    if let Some((algo, raw_path, hex_str)) = parse_bsd_tag_line(body) {
        return Some((algo, raw_path, hex_str, escaped));
    }
    let split_idx = body.find(char::is_whitespace)?;
    let (digest_token, rest) = body.split_at(split_idx);
    let raw_path = rest.trim_start();
    let raw_path = raw_path.strip_prefix('*').unwrap_or(raw_path).trim();
    if digest_token.is_empty() || raw_path.is_empty() {
        return None;
    }
    if let Some((algo_raw, hex_part)) = split_algo_prefix(digest_token) {
        return Some((
            HashAlgorithm::parse_name(algo_raw)?,
            raw_path,
            hex_part,
            escaped,
        ));
    }
    let algo = match default_algo {
        Some(explicit) if digest_token.len() == explicit.hex_len() => explicit,
        _ => HashAlgorithm::infer_from_hex_len(digest_token.len())?,
    };
    Some((algo, raw_path, digest_token, escaped))
}

fn unescape_gnu_path(raw: &str, escaped: bool) -> Cow<'_, str> {
    if !escaped || !raw.contains('\\') {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') | None => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

fn normalize_manifest_path(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim_matches(|c| matches!(c, ' ' | '\t' | '"'))
        .trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    let (mut out, mut prev_slash) = (String::with_capacity(trimmed.len()), false);
    for ch in trimmed.chars() {
        let mapped = if ch == '\\' { '/' } else { ch };
        if mapped == '/' {
            if !prev_slash && !out.is_empty() {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(mapped);
            prev_slash = false;
        }
    }
    let mut rel = out.trim_end_matches('/');
    while let Some(rest) = rel.strip_prefix("./") {
        rel = rest;
    }
    (!rel.is_empty()).then(|| rel.to_owned())
}

fn manifest_paths_match(candidate: &str, target: &str) -> bool {
    #[cfg(windows)]
    {
        candidate.to_lowercase() == target.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        candidate == target
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn manifest_matches_gnu_bsd_openssl_and_rejects_ambiguous_basenames() {
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        let manifest = format!(
            "\u{feff}# Official\n\
             {h1} *sub/dir/tools.zip\n\
             BLAKE3 (pkg/kernel.tar.zst) = {h2}\n"
        );
        assert_eq!(
            parse_checksum_manifest(&manifest, "tools.zip", None)
                .unwrap()
                .algorithm(),
            HashAlgorithm::Sha256
        );
        assert_eq!(
            parse_checksum_manifest(&manifest, "C:\\Downloads\\kernel.tar.zst", None)
                .unwrap()
                .algorithm(),
            HashAlgorithm::Blake3
        );
        assert!(parse_checksum_manifest(&manifest, "missing.bin", None).is_none());
    }
}

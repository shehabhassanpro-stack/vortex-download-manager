//! Pure domain clipboard URL classifier (`P2-T15`, `ADR-019`, `TH-03`, `TH-26`, `UX-M01`, `C1-068`).
//!
//! Zero I/O, zero `unsafe`, bounded input (`<= 8 KiB`), single-parse [`CanonicalUrl`] validation,
//! stack-buffered `256 B` percent-decoded compound extension extraction, and parsed IP/domain
//! exclusion matching.

use core::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::sanitization::{
    CanonicalUrl, FilenameSanitizer, is_bidi_or_zero_width_spoof, is_forbidden_ssrf_ip,
    percent_decode_tail_into_stack,
};
use crate::url_canonicalizer::UrlCanonicalizer;

/// Maximum raw clipboard UTF-8 payload accepted by the domain classifier (`8 KiB`).
pub const MAX_CLIPBOARD_INPUT_BYTES: usize = 8 * 1024;

/// Maximum length of an extracted ASCII file extension (excluding the leading dot).
const MAX_EXTENSION_LEN: usize = 12;

/// Stack buffer size used for zero-heap percent-decoding of the final URL path segment.
const STACK_DECODE_BYTES: usize = 256;

/// Known compound archive extensions checked prior to single-label fallback.
const COMPOUND_EXTENSIONS: &[&str] = &["tar.gz", "tar.xz", "tar.bz2", "tar.zst", "tar.lz4"];

/// Media platform or streaming manifest kind matched by the clipboard classifier (`P2-T15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ClipboardMediaKind {
    /// Standard `YouTube` video page (`youtube.com/watch?v=...`, `/embed/<id>`, `/live/<id>`, or `youtu.be/<id>`).
    YoutubeVideo,
    /// `YouTube` Shorts URL (`youtube.com/shorts/<id>`).
    YoutubeShorts,
    /// `YouTube` playlist URL (`youtube.com/playlist?list=...`).
    YoutubePlaylist,
    /// `YouTube` Music track URL (`music.youtube.com/watch?v=...`).
    YoutubeMusic,
    /// HTTP Live Streaming playlist manifest (`.m3u8`).
    HlsManifest,
    /// Dynamic Adaptive Streaming over HTTP manifest (`.mpd`).
    DashManifest,
}

/// Pure domain classification outcome for untrusted clipboard text (`P2-T15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClipboardUrlMatch {
    /// Direct downloadable file URL (matched `capture_extensions` or `UX-M01` canonicalized link).
    DirectFile {
        /// Validated target URL (canonicalized when `UrlCanonicalizer` transformed a viewer link).
        url: String,
        /// Sanitized filename derived via [`FilenameSanitizer`].
        suggested_filename: String,
        /// Matched lowercase file extension (without leading dot), if present in the URL path.
        extension: Option<String>,
    },
    /// Supported video page or streaming manifest URL over `http`/`https`.
    MediaUrl {
        /// Validated `http`/`https` media URL.
        url: String,
        /// Specific `YouTube` or HLS/DASH media classification.
        media_kind: ClipboardMediaKind,
    },
    /// Non-URL text, prose, multiline code, blocked scheme/host/IP, credentials, or excluded host.
    Ignore,
}

/// Policy configuration supplied to [`ClipboardUrlClassifier::classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardClassifierPolicy<'a> {
    /// Lowercase capture file extensions (e.g., `["zip", "iso", "mp4", "tar.gz"]`).
    pub capture_extensions: &'a [String],
    /// Excluded hosts matched case-insensitively on exact IP/domain or label-boundary subdomain.
    pub excluded_hosts: &'a [String],
}

/// Stateless pure domain classifier for clipboard URL candidates (`P2-T15`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClipboardUrlClassifier;

impl ClipboardUrlClassifier {
    /// Classifies raw clipboard text under strict `8 KiB`, `TH-03`, `TH-26`, and `UX-M01` guards.
    ///
    /// Never logs or retains input text; returns [`ClipboardUrlMatch::Ignore`] on any rejection.
    #[must_use]
    pub fn classify(raw: &str, policy: ClipboardClassifierPolicy<'_>) -> ClipboardUrlMatch {
        if raw.len() > MAX_CLIPBOARD_INPUT_BYTES {
            return ClipboardUrlMatch::Ignore;
        }

        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return ClipboardUrlMatch::Ignore;
        }

        let Ok(initial) = CanonicalUrl::parse_download(trimmed, false) else {
            return ClipboardUrlMatch::Ignore;
        };
        if is_forbidden_or_excluded_host(&initial, policy.excluded_hosts) {
            return ClipboardUrlMatch::Ignore;
        }

        let rewritten = UrlCanonicalizer::canonicalize_url(&initial);
        let active = if rewritten.transformed {
            let Ok(target) = CanonicalUrl::parse_http(&rewritten.resolved_url) else {
                return ClipboardUrlMatch::Ignore;
            };
            if is_forbidden_or_excluded_host(&target, policy.excluded_hosts) {
                return ClipboardUrlMatch::Ignore;
            }
            target
        } else {
            initial
        };

        let parsed = active.url();
        let is_http_family = matches!(parsed.scheme(), "http" | "https");
        let extension = extract_url_file_extension(parsed);

        if is_http_family
            && let Some(media_kind) = classify_media_url(&active, extension.as_deref())
        {
            return ClipboardUrlMatch::MediaUrl {
                url: active.as_str().to_owned(),
                media_kind,
            };
        }

        let ext_matches = extension
            .as_deref()
            .is_some_and(|ext| matches_capture_extension(ext, policy.capture_extensions));

        if ext_matches || rewritten.transformed {
            let suggested_filename = FilenameSanitizer::filename_from_url(parsed);
            return ClipboardUrlMatch::DirectFile {
                url: active.as_str().to_owned(),
                suggested_filename,
                extension,
            };
        }

        ClipboardUrlMatch::Ignore
    }
}

fn is_forbidden_or_excluded_host(canonical: &CanonicalUrl, excluded_hosts: &[String]) -> bool {
    if let Some(ip) = canonical.host_ip() {
        return is_forbidden_ssrf_ip(ip) || ip_matches_excluded(ip, excluded_hosts);
    }

    let Some(normalized) = canonical.normalized_host() else {
        return true;
    };
    if normalized == "localhost"
        || normalized
            .strip_suffix(".localhost")
            .is_some_and(|prefix| !prefix.is_empty())
        || normalized
            .strip_suffix(".local")
            .is_some_and(|prefix| !prefix.is_empty())
    {
        return true;
    }

    domain_matches_excluded(&normalized, excluded_hosts)
}

fn ip_matches_excluded(target_ip: IpAddr, excluded_hosts: &[String]) -> bool {
    excluded_hosts.iter().any(|entry| {
        let trimmed = entry.trim().trim_matches(['[', ']']);
        trimmed
            .parse::<IpAddr>()
            .is_ok_and(|excluded_ip| excluded_ip == target_ip)
    })
}

fn domain_matches_excluded(normalized_host: &str, excluded_hosts: &[String]) -> bool {
    excluded_hosts.iter().any(|entry| {
        let raw_pattern = entry
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .trim_end_matches('.');
        if raw_pattern.is_empty()
            || raw_pattern
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok()
        {
            return false;
        }
        let pattern = match Host::parse(raw_pattern) {
            Ok(Host::Domain(dom)) => dom.trim_end_matches('.').to_ascii_lowercase(),
            Ok(Host::Ipv4(_) | Host::Ipv6(_)) => return false,
            Err(_) => raw_pattern.to_ascii_lowercase(),
        };
        !pattern.is_empty()
            && (normalized_host == pattern
                || normalized_host
                    .strip_suffix(pattern.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.')))
    })
}

fn classify_media_url(
    canonical: &CanonicalUrl,
    extension: Option<&str>,
) -> Option<ClipboardMediaKind> {
    match extension {
        Some("m3u8") => return Some(ClipboardMediaKind::HlsManifest),
        Some("mpd") => return Some(ClipboardMediaKind::DashManifest),
        _ => {}
    }

    let parsed = canonical.url();
    let host = canonical.normalized_host()?;
    let path = parsed.path().trim_end_matches('/');

    if matches!(host.as_str(), "youtu.be" | "www.youtu.be") {
        let mut segments = parsed.path_segments()?.filter(|s| !s.is_empty());
        let first = segments.next()?;
        return (!first.is_empty() && segments.next().is_none())
            .then_some(ClipboardMediaKind::YoutubeVideo);
    }

    if host == "music.youtube.com" {
        if path.eq_ignore_ascii_case("/watch") && has_non_empty_query_param(parsed, "v") {
            return Some(ClipboardMediaKind::YoutubeMusic);
        }
        if path.eq_ignore_ascii_case("/playlist") && has_non_empty_query_param(parsed, "list") {
            return Some(ClipboardMediaKind::YoutubePlaylist);
        }
        return None;
    }

    if matches!(
        host.as_str(),
        "youtube.com"
            | "www.youtube.com"
            | "m.youtube.com"
            | "youtube-nocookie.com"
            | "www.youtube-nocookie.com"
    ) {
        return classify_youtube_standard_path(parsed, path);
    }

    None
}

fn classify_youtube_standard_path(parsed: &Url, path: &str) -> Option<ClipboardMediaKind> {
    if path.eq_ignore_ascii_case("/watch") && has_non_empty_query_param(parsed, "v") {
        return Some(ClipboardMediaKind::YoutubeVideo);
    }
    if path.eq_ignore_ascii_case("/playlist") && has_non_empty_query_param(parsed, "list") {
        return Some(ClipboardMediaKind::YoutubePlaylist);
    }

    let mut segments = parsed.path_segments()?.filter(|s| !s.is_empty());
    let (Some(head), Some(video_id)) = (segments.next(), segments.next()) else {
        return None;
    };
    if video_id.is_empty() {
        return None;
    }
    if head.eq_ignore_ascii_case("shorts") {
        Some(ClipboardMediaKind::YoutubeShorts)
    } else if head.eq_ignore_ascii_case("embed") || head.eq_ignore_ascii_case("live") {
        Some(ClipboardMediaKind::YoutubeVideo)
    } else {
        None
    }
}

fn has_non_empty_query_param(parsed: &Url, key: &str) -> bool {
    parsed
        .query_pairs()
        .any(|(k, v)| k == key && !v.trim().is_empty())
}

fn extract_url_file_extension(parsed: &Url) -> Option<String> {
    let path = parsed.path();
    if path.is_empty() || path.ends_with('/') {
        return None;
    }
    let raw_last = path.rsplit('/').next()?;
    let mut stack_buf = [0_u8; STACK_DECODE_BYTES];
    let decoded_len = percent_decode_tail_into_stack(raw_last.as_bytes(), &mut stack_buf);
    let decoded_bytes = stack_buf.get(..decoded_len)?;
    let decoded_cow = String::from_utf8_lossy(decoded_bytes);
    let after_sep = decoded_cow.rsplit(['/', '\\']).next()?;
    if after_sep.is_empty() || after_sep == "." || after_sep == ".." {
        return None;
    }

    let cleaned: String = after_sep
        .chars()
        .filter(|&c| !is_bidi_or_zero_width_spoof(c))
        .collect();
    if let Some(compound) = extract_compound_extension(&cleaned) {
        return Some(compound);
    }

    let (stem, ext) = cleaned.rsplit_once('.')?;
    if stem.is_empty()
        || ext.is_empty()
        || ext.len() > MAX_EXTENSION_LEN
        || !ext.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

fn extract_compound_extension(cleaned: &str) -> Option<String> {
    let lower = cleaned.to_ascii_lowercase();
    for &compound in COMPOUND_EXTENSIONS {
        if let Some(stem) = lower.strip_suffix(compound)
            && stem.ends_with('.')
            && stem.len() > 1
        {
            return Some(compound.to_owned());
        }
    }
    // Multi-volume split archive patterns such as `.7z.001` or `.zip.001`.
    let (before_vol, vol) = lower.rsplit_once('.')?;
    if vol.len() == 3 && vol.bytes().all(|b| b.is_ascii_digit()) {
        let (stem, archive) = before_vol.rsplit_once('.')?;
        if !stem.is_empty() && matches!(archive, "7z" | "zip" | "rar") {
            return Some(format!("{archive}.{vol}"));
        }
    }
    None
}

fn matches_capture_extension(ext: &str, capture_extensions: &[String]) -> bool {
    let final_part = ext.rsplit_once('.').map(|(_, tail)| tail);
    let prefix_part = ext.split_once('.').map(|(head, _)| head);
    capture_extensions.iter().any(|candidate| {
        let norm = candidate.trim().trim_start_matches('.');
        if norm.is_empty() {
            return false;
        }
        norm.eq_ignore_ascii_case(ext)
            || final_part.is_some_and(|tail| norm.eq_ignore_ascii_case(tail))
            || prefix_part.is_some_and(|head| {
                matches!(head, "7z" | "zip" | "rar") && norm.eq_ignore_ascii_case(head)
            })
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn default_exts() -> Vec<String> {
        ["zip", "iso", "mp4", "pdf", "gz", "exe", "bin"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    fn policy<'a>(exts: &'a [String], excluded: &'a [String]) -> ClipboardClassifierPolicy<'a> {
        ClipboardClassifierPolicy {
            capture_extensions: exts,
            excluded_hosts: excluded,
        }
    }

    #[test]
    fn rejects_empty_whitespace_prose_multiline_code_and_oversized_input() {
        let exts = default_exts();
        let excluded: Vec<String> = Vec::new();
        let p = policy(&exts, &excluded);

        assert_eq!(
            ClipboardUrlClassifier::classify("", p),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("   \t\r\n  ", p),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify(
                "Please download https://cdn.example.com/archive.zip soon",
                p
            ),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify(
                "https://cdn.example.com/a.zip\nhttps://cdn.example.com/b.zip",
                p
            ),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("fn main() {\n    println!(\"hi\");\n}", p),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("not a url at all", p),
            ClipboardUrlMatch::Ignore
        );

        let oversized = format!(
            "https://cdn.example.com/{}.zip",
            "a".repeat(MAX_CLIPBOARD_INPUT_BYTES)
        );
        assert!(oversized.len() > MAX_CLIPBOARD_INPUT_BYTES);
        assert_eq!(
            ClipboardUrlClassifier::classify(&oversized, p),
            ClipboardUrlMatch::Ignore
        );
    }

    #[test]
    fn enforces_th03_scheme_allowlist_blocks_unc_and_embedded_credentials() {
        let exts = default_exts();
        let excluded: Vec<String> = Vec::new();
        let p = policy(&exts, &excluded);

        for blocked in [
            "file:///C:/Windows/System32/calc.exe",
            "javascript:alert(1)//file.zip",
            "data:application/zip;base64,UEsDBAoAAAAAA",
            "blob:https://example.com/1234-5678.zip",
            r"\\attacker.example\share\payload.zip",
            "//attacker.example/share/payload.zip",
            "https://user:secretpass@cdn.example.com/archive.zip",
            "ftp://admin@files.example.org/backup.iso",
            "https://cdn.example.com/file.zip\0evil",
        ] {
            assert_eq!(
                ClipboardUrlClassifier::classify(blocked, p),
                ClipboardUrlMatch::Ignore,
                "must reject {blocked}"
            );
        }

        assert!(matches!(
            ClipboardUrlClassifier::classify("ftp://files.example.org/pub/linux.iso", p),
            ClipboardUrlMatch::DirectFile {
                ref suggested_filename,
                extension: Some(ref ext),
                ..
            } if suggested_filename == "linux.iso" && ext == "iso"
        ));
        assert!(matches!(
            ClipboardUrlClassifier::classify("ftps://files.example.org/pub/report.PDF", p),
            ClipboardUrlMatch::DirectFile {
                extension: Some(ref ext),
                ..
            } if ext == "pdf"
        ));
    }

    #[test]
    fn enforces_th26_ssrf_ip_localhost_dot_local_and_excluded_hosts() {
        let exts = default_exts();
        let excluded = vec![
            "blocked.example.com".to_owned(),
            "*.Internal.Corp".to_owned(),
        ];
        let p = policy(&exts, &excluded);

        for blocked in [
            "http://localhost/file.zip",
            "https://LOCALHOST./file.zip",
            "http://sub.localhost/file.zip",
            "http://printer.local/firmware.bin",
            "http://127.0.0.1:8080/file.zip",
            "http://169.254.169.254/latest/meta-data.zip",
            "http://10.0.0.5/archive.zip",
            "http://192.168.1.10/archive.zip",
            "http://172.16.4.2/archive.zip",
            "http://[::1]/archive.zip",
            "http://[::ffff:127.0.0.1]/archive.zip",
            "https://blocked.example.com/file.zip",
            "https://CDN.BLOCKED.EXAMPLE.COM/file.zip",
            "https://assets.internal.corp/build.iso",
            "https://internal.corp/build.iso",
        ] {
            assert_eq!(
                ClipboardUrlClassifier::classify(blocked, p),
                ClipboardUrlMatch::Ignore,
                "must reject host/IP {blocked}"
            );
        }

        assert!(matches!(
            ClipboardUrlClassifier::classify("https://notblocked.example.com/file.zip", p),
            ClipboardUrlMatch::DirectFile { .. }
        ));
        assert!(matches!(
            ClipboardUrlClassifier::classify("https://93.184.216.34/release.zip", p),
            ClipboardUrlMatch::DirectFile { .. }
        ));
    }

    #[test]
    fn classifies_direct_files_and_ux_m01_canonicalized_links() {
        let exts = default_exts();
        let excluded: Vec<String> = Vec::new();
        let p = policy(&exts, &excluded);

        assert_eq!(
            ClipboardUrlClassifier::classify(
                "  https://releases.ubuntu.com/26.04/ubuntu.iso\r\n",
                p
            ),
            ClipboardUrlMatch::DirectFile {
                url: "https://releases.ubuntu.com/26.04/ubuntu.iso".to_owned(),
                suggested_filename: "ubuntu.iso".to_owned(),
                extension: Some("iso".to_owned()),
            }
        );

        assert_eq!(
            ClipboardUrlClassifier::classify("https://pixeldrain.com/u/abc123XYZ", p),
            ClipboardUrlMatch::DirectFile {
                url: "https://pixeldrain.com/api/file/abc123XYZ?download".to_owned(),
                suggested_filename: "abc123XYZ".to_owned(),
                extension: None,
            }
        );

        assert_eq!(
            ClipboardUrlClassifier::classify("https://example.com/articles/rust-guide", p),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("https://example.com/folder.zip/", p),
            ClipboardUrlMatch::Ignore
        );
    }

    #[test]
    fn classifies_youtube_and_streaming_manifests_over_http_https_only() {
        let exts = default_exts();
        let excluded: Vec<String> = Vec::new();
        let p = policy(&exts, &excluded);

        assert_eq!(
            ClipboardUrlClassifier::classify("https://www.youtube.com/watch?v=dQw4w9WgXcQ", p),
            ClipboardUrlMatch::MediaUrl {
                url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                media_kind: ClipboardMediaKind::YoutubeVideo,
            }
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("https://youtu.be/dQw4w9WgXcQ?t=42", p),
            ClipboardUrlMatch::MediaUrl {
                url: "https://youtu.be/dQw4w9WgXcQ?t=42".to_owned(),
                media_kind: ClipboardMediaKind::YoutubeVideo,
            }
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("https://youtube.com/shorts/abcDEF12345", p),
            ClipboardUrlMatch::MediaUrl {
                url: "https://youtube.com/shorts/abcDEF12345".to_owned(),
                media_kind: ClipboardMediaKind::YoutubeShorts,
            }
        );
        assert_eq!(
            ClipboardUrlClassifier::classify(
                "https://www.youtube.com/playlist?list=PL1234567890",
                p
            ),
            ClipboardUrlMatch::MediaUrl {
                url: "https://www.youtube.com/playlist?list=PL1234567890".to_owned(),
                media_kind: ClipboardMediaKind::YoutubePlaylist,
            }
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("https://music.youtube.com/watch?v=abc123XYZ", p),
            ClipboardUrlMatch::MediaUrl {
                url: "https://music.youtube.com/watch?v=abc123XYZ".to_owned(),
                media_kind: ClipboardMediaKind::YoutubeMusic,
            }
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("https://cdn.example.com/live/master.m3u8?sig=1", p),
            ClipboardUrlMatch::MediaUrl {
                url: "https://cdn.example.com/live/master.m3u8?sig=1".to_owned(),
                media_kind: ClipboardMediaKind::HlsManifest,
            }
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("http://cdn.example.com/vod/manifest.mpd", p),
            ClipboardUrlMatch::MediaUrl {
                url: "http://cdn.example.com/vod/manifest.mpd".to_owned(),
                media_kind: ClipboardMediaKind::DashManifest,
            }
        );

        assert_eq!(
            ClipboardUrlClassifier::classify("https://www.youtube.com/", p),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify(
                "https://www.youtube.com/results?search_query=vortex",
                p
            ),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("ftp://cdn.example.com/vod/stream.m3u8", p),
            ClipboardUrlMatch::Ignore
        );
        assert_eq!(
            ClipboardUrlClassifier::classify("ftp://youtube.com/watch?v=abc123", p),
            ClipboardUrlMatch::Ignore
        );
    }
}

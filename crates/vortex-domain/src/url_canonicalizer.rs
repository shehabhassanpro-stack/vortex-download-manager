//! Pure, zero-I/O smart webpage-vs-direct-file URL canonicalizer (`P1.6-T02` / `UX-M01` / `C1-067`).
//!
//! Protects end-users who paste known file-host viewer pages (Pixeldrain, GitHub `/blob/`, Dropbox
//! file shares) by rewriting them deterministically after strict [`CanonicalUrl::parse_http`]
//! validation (rejecting CTLs, backslash authority confusion, embedded userinfo, and traversal).

use url::Url;

use crate::sanitization::CanonicalUrl;

/// Result of analyzing a user-supplied URL for known public viewer-to-direct transformations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUrlResult {
    /// Original URL pasted by the user.
    pub original_url: String,
    /// Canonical direct download URL (identical to `original_url` if unchanged).
    pub resolved_url: String,
    /// `true` if Vortex automatically converted a known public viewer page to its direct file endpoint.
    pub transformed: bool,
    /// Optional provider slug (`"pixeldrain"`, `"github_blob"`, `"dropbox"`, `"interactive_viewer"`).
    pub provider_hint: Option<&'static str>,
    /// `true` if this URL belongs to an interactive viewer host (e.g. Google Drive / `MediaFire` / Mega)
    /// that typically serves HTML and should be opened in the browser if probing yields `text/html`.
    #[cfg(any(test, feature = "test-utils"))]
    pub interactive_viewer_page: bool,
}

/// Deterministic, offline URL canonicalizer (`UX-M01`).
#[derive(Debug, Clone, Copy, Default)]
pub struct UrlCanonicalizer;

impl UrlCanonicalizer {
    /// Inspects `raw_url` and rewrites safe, deterministic public viewer patterns to direct download
    /// URLs while flagging interactive viewer pages that cannot be rewritten offline.
    #[must_use]
    pub fn canonicalize(raw_url: &str) -> CanonicalUrlResult {
        let trimmed = raw_url.trim();
        let Ok(canonical) = CanonicalUrl::parse_http(trimmed) else {
            return Self::unchanged(trimmed, false);
        };
        Self::canonicalize_parsed(trimmed, &canonical)
    }

    /// Rewrites an already-validated [`CanonicalUrl`] without re-parsing (`C1-068`).
    #[must_use]
    pub fn canonicalize_url(canonical: &CanonicalUrl) -> CanonicalUrlResult {
        if !matches!(canonical.url().scheme(), "http" | "https") {
            return Self::unchanged(canonical.as_str(), false);
        }
        Self::canonicalize_parsed(canonical.as_str(), canonical)
    }

    fn canonicalize_parsed(original: &str, canonical: &CanonicalUrl) -> CanonicalUrlResult {
        let parsed = canonical.url();
        let Some(host) = canonical.normalized_host() else {
            return Self::unchanged(original, false);
        };
        let segments: Vec<&str> = parsed
            .path_segments()
            .map_or_default(|s| s.filter(|p| !p.is_empty()).collect());

        if let Some(rewritten) = try_rewrite_pixeldrain(original, &host, parsed, &segments) {
            return rewritten;
        }
        if let Some(rewritten) = try_rewrite_github_blob(original, &host, parsed, &segments) {
            return rewritten;
        }
        if let Some(rewritten) = try_rewrite_dropbox(original, &host, parsed, &segments) {
            return rewritten;
        }

        let is_interactive_viewer = is_interactive_viewer_page(&host, parsed, &segments);
        Self::unchanged(original, is_interactive_viewer)
    }

    fn unchanged(url: &str, interactive_viewer_page: bool) -> CanonicalUrlResult {
        CanonicalUrlResult {
            original_url: url.to_owned(),
            resolved_url: url.to_owned(),
            transformed: false,
            provider_hint: interactive_viewer_page.then_some("interactive_viewer"),
            #[cfg(any(test, feature = "test-utils"))]
            interactive_viewer_page,
        }
    }
}

fn try_rewrite_pixeldrain(
    original: &str,
    host: &str,
    parsed: &Url,
    segments: &[&str],
) -> Option<CanonicalUrlResult> {
    if !matches!(host, "pixeldrain.com" | "www.pixeldrain.com") || segments.len() != 2 {
        return None;
    }
    if segments.first().copied() != Some("u") {
        return None;
    }
    let file_id = segments.get(1).copied()?;
    if !is_safe_path_token(file_id) {
        return None;
    }
    let port_part = format_port_suffix(parsed.port());
    Some(CanonicalUrlResult {
        original_url: original.to_owned(),
        resolved_url: format!("https://pixeldrain.com{port_part}/api/file/{file_id}?download"),
        transformed: true,
        provider_hint: Some("pixeldrain"),
        #[cfg(any(test, feature = "test-utils"))]
        interactive_viewer_page: false,
    })
}

fn try_rewrite_github_blob(
    original: &str,
    host: &str,
    parsed: &Url,
    segments: &[&str],
) -> Option<CanonicalUrlResult> {
    if !matches!(host, "github.com" | "www.github.com")
        || segments.len() < 5
        || segments.get(2).copied() != Some("blob")
    {
        return None;
    }
    let owner = segments.first().copied()?;
    let repo = segments.get(1).copied()?;
    let tail = segments.get(3..)?;
    if !is_safe_path_token(owner)
        || !is_safe_path_token(repo)
        || !tail.iter().all(|seg| is_safe_path_segment(seg))
    {
        return None;
    }

    let port_part = format_port_suffix(parsed.port());
    let rest = tail.join("/");
    let query_part = parsed.query().map_or_else(String::new, |q| format!("?{q}"));
    Some(CanonicalUrlResult {
        original_url: original.to_owned(),
        resolved_url: format!(
            "https://raw.githubusercontent.com{port_part}/{owner}/{repo}/{rest}{query_part}"
        ),
        transformed: true,
        provider_hint: Some("github_blob"),
        #[cfg(any(test, feature = "test-utils"))]
        interactive_viewer_page: false,
    })
}

fn try_rewrite_dropbox(
    original: &str,
    host: &str,
    parsed: &Url,
    segments: &[&str],
) -> Option<CanonicalUrlResult> {
    if !matches!(host, "dropbox.com" | "www.dropbox.com") {
        return None;
    }
    let valid_s_file = segments.len() >= 3
        && segments.first().copied() == Some("s")
        && segments.get(1).is_some_and(|id| is_safe_path_token(id))
        && segments
            .get(2)
            .is_some_and(|file| is_safe_path_segment(file));
    let valid_scl_file = segments.len() >= 4
        && segments.first().copied() == Some("scl")
        && segments.get(1).copied() == Some("fi")
        && segments.get(2).is_some_and(|id| is_safe_path_token(id))
        && segments
            .get(3)
            .is_some_and(|file| is_safe_path_segment(file));
    if !valid_s_file && !valid_scl_file {
        return None;
    }

    let mut rewritten = parsed.clone();
    if rewritten.set_host(Some(host)).is_err() {
        return None;
    }

    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut had_dl = false;
    let mut changed = false;
    for (k, v) in &mut pairs {
        if k == "dl" {
            had_dl = true;
            if v != "1" {
                "1".clone_into(v);
                changed = true;
            }
        }
    }
    if !had_dl {
        pairs.push(("dl".to_owned(), "1".to_owned()));
        changed = true;
    }
    if !changed {
        return None;
    }

    rewritten.query_pairs_mut().clear().extend_pairs(pairs);
    Some(CanonicalUrlResult {
        original_url: original.to_owned(),
        resolved_url: rewritten.into(),
        transformed: true,
        provider_hint: Some("dropbox"),
        #[cfg(any(test, feature = "test-utils"))]
        interactive_viewer_page: false,
    })
}

fn is_interactive_viewer_page(host: &str, parsed: &Url, segments: &[&str]) -> bool {
    (host == "drive.google.com" && segments.first().copied() == Some("file"))
        || (matches!(host, "mediafire.com" | "www.mediafire.com")
            && segments.first().copied() == Some("file"))
        || (matches!(host, "mega.nz" | "www.mega.nz")
            && matches!(segments.first().copied(), Some("file" | "folder")))
        || (matches!(host, "gofile.io" | "www.gofile.io") && segments.first().copied() == Some("d"))
        || (matches!(host, "1fichier.com" | "www.1fichier.com") && parsed.query().is_some())
}

fn format_port_suffix(port: Option<u16>) -> String {
    port.map_or_else(String::new, |p| format!(":{p}"))
}

fn is_safe_path_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token != "."
        && token != ".."
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_safe_path_segment(segment: &str) -> bool {
    if segment.is_empty() || segment == "." || segment == ".." {
        return false;
    }
    let lower = segment.to_ascii_lowercase();
    !lower.contains("%2e") && !lower.contains("%2f") && !lower.contains("%5c")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_pixeldrain_github_blob_and_dropbox_viewer_urls() {
        let pd = UrlCanonicalizer::canonicalize("https://pixeldrain.com/u/8nHKszgt");
        assert!(pd.transformed);
        assert_eq!(pd.provider_hint, Some("pixeldrain"));
        assert_eq!(
            pd.resolved_url,
            "https://pixeldrain.com/api/file/8nHKszgt?download"
        );

        let gh = UrlCanonicalizer::canonicalize(
            "https://github.com/vortex/releases/blob/main/dist/vortex.zip",
        );
        assert!(gh.transformed);
        assert_eq!(gh.provider_hint, Some("github_blob"));
        assert_eq!(
            gh.resolved_url,
            "https://raw.githubusercontent.com/vortex/releases/main/dist/vortex.zip"
        );

        let db = UrlCanonicalizer::canonicalize("https://www.dropbox.com/s/abc123/file.zip?dl=0");
        assert!(db.transformed);
        assert_eq!(db.provider_hint, Some("dropbox"));
        assert!(db.resolved_url.ends_with("dl=1"));
    }

    #[test]
    fn identifies_interactive_viewers_without_mangling_direct_urls() {
        let gdrive = UrlCanonicalizer::canonicalize(
            "https://drive.google.com/file/d/123456/view?usp=sharing",
        );
        assert!(!gdrive.transformed);
        assert!(gdrive.interactive_viewer_page);

        let mf =
            UrlCanonicalizer::canonicalize("https://www.mediafire.com/file/xyz123/game.zip/file");
        assert!(!mf.transformed);
        assert!(mf.interactive_viewer_page);

        let direct =
            UrlCanonicalizer::canonicalize("https://pixeldrain.com/api/file/8nHKszgt?download");
        assert!(!direct.transformed);
        assert!(!direct.interactive_viewer_page);
        assert_eq!(
            direct.resolved_url,
            "https://pixeldrain.com/api/file/8nHKszgt?download"
        );
    }
}

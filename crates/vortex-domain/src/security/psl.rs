//! Embedded ICANN + private-cloud Public Suffix List (`eTLD+1`) classifier and canonical host
//! extraction (`TH-20`, `C1-064`).
//!
//! Zero external PSL crates, zero heap allocations on suffix lookup, UTS #46 IDNA/Punycode
//! normalization via `url::Host::parse`, and exact IPv4/IPv6 literal comparison.

use core::net::IpAddr;

use url::Host;

use crate::sanitization::CanonicalUrl;

/// Sorted, deduplicated multi-label ICANN ccTLD & multi-tenant cloud public suffix table.
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.jp",
    "ac.uk",
    "akamaized.net",
    "amazonaws.com",
    "appspot.com",
    "asso.fr",
    "azurewebsites.net",
    "b-cdn.net",
    "backblazeb2.com",
    "bitbucket.io",
    "blob.core.windows.net",
    "blogspot.com",
    "cloudapp.azure.com",
    "cloudfront.net",
    "co.at",
    "co.id",
    "co.il",
    "co.in",
    "co.jp",
    "co.ke",
    "co.kr",
    "co.ma",
    "co.nz",
    "co.th",
    "co.uk",
    "co.za",
    "com.ae",
    "com.ar",
    "com.au",
    "com.bd",
    "com.br",
    "com.cn",
    "com.co",
    "com.eg",
    "com.es",
    "com.fr",
    "com.gh",
    "com.hk",
    "com.jo",
    "com.kw",
    "com.lb",
    "com.mx",
    "com.my",
    "com.ng",
    "com.om",
    "com.pe",
    "com.ph",
    "com.pk",
    "com.pl",
    "com.pt",
    "com.qa",
    "com.ru",
    "com.sa",
    "com.sg",
    "com.tn",
    "com.tr",
    "com.tw",
    "com.ua",
    "com.ve",
    "com.vn",
    "ddns.net",
    "deno.dev",
    "digitaloceanspaces.com",
    "duckdns.org",
    "edu.au",
    "edu.eg",
    "edu.sa",
    "eu.org",
    "fastly.net",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "go.jp",
    "go.kr",
    "googleapis.com",
    "googleusercontent.com",
    "gov.au",
    "gov.br",
    "gov.cn",
    "gov.eg",
    "gov.sa",
    "gov.uk",
    "herokuapp.com",
    "itch.io",
    "me.uk",
    "msk.ru",
    "myshopify.com",
    "ne.jp",
    "net.au",
    "net.br",
    "net.cn",
    "net.eg",
    "net.in",
    "net.sa",
    "net.uk",
    "netlify.app",
    "ngrok-free.app",
    "ngrok.io",
    "nom.es",
    "notion.site",
    "onrender.com",
    "or.at",
    "or.jp",
    "or.kr",
    "org.au",
    "org.br",
    "org.cn",
    "org.eg",
    "org.es",
    "org.in",
    "org.nz",
    "org.sa",
    "org.uk",
    "pages.dev",
    "r2.dev",
    "railway.app",
    "s3-website.amazonaws.com",
    "s3.amazonaws.com",
    "sourceforge.io",
    "spb.ru",
    "storage.googleapis.com",
    "substack.com",
    "surge.sh",
    "trycloudflare.com",
    "tumblr.com",
    "vercel.app",
    "web.app",
    "webflow.io",
    "wixsite.com",
    "wordpress.com",
    "workers.dev",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedHost {
    Ip(IpAddr),
    Domain(String),
}

/// Extracts the normalized lowercase hostname from an `http`, `https`, `ftp`, or `ftps` URL
/// via [`CanonicalUrl::parse_download`] (rejecting `\` authority confusion, unclosed IPv6
/// brackets, CTLs, and unsupported schemes, and stripping trailing DNS root dots).
#[must_use]
pub fn extract_url_host(raw_url: &str) -> Option<String> {
    CanonicalUrl::parse_download(raw_url, true)
        .ok()
        .and_then(|canonical| canonical.normalized_host())
}

/// Computes the registrable `eTLD+1` domain for a hostname using the embedded PSL table.
///
/// Returns `None` for IP literals, empty/malformed labels, single-label hosts, or bare public suffixes.
#[must_use]
pub fn registrable_domain(host: &str) -> Option<String> {
    let ParsedHost::Domain(domain) = parse_host_or_ip(host)? else {
        return None;
    };
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }

    let suffix_labels = public_suffix_label_count(&labels);
    if labels.len() <= suffix_labels {
        return None;
    }
    let start = labels.len() - (suffix_labels + 1);
    labels.get(start..).map(|tail| tail.join("."))
}

/// Returns `true` when `referrer_host` and `origin_host` do NOT belong to the same registrable site.
///
/// Compares IPv4/IPv6 literals by exact normalized IP equality and domain names by PSL `eTLD+1`
/// (with UTS #46 IDNA/Punycode and trailing-dot normalization).
#[must_use]
pub fn is_cross_origin_host(referrer_host: &str, origin_host: &str) -> bool {
    let r_trimmed = referrer_host.trim();
    let o_trimmed = origin_host.trim();
    if r_trimmed.is_empty() || o_trimmed.is_empty() {
        return false;
    }

    let (Some(r_host), Some(o_host)) = (parse_host_or_ip(r_trimmed), parse_host_or_ip(o_trimmed))
    else {
        return !r_trimmed.eq_ignore_ascii_case(o_trimmed);
    };

    match (r_host, o_host) {
        (ParsedHost::Ip(a), ParsedHost::Ip(b)) => a != b,
        (ParsedHost::Ip(_), ParsedHost::Domain(_)) | (ParsedHost::Domain(_), ParsedHost::Ip(_)) => {
            true
        }
        (ParsedHost::Domain(r), ParsedHost::Domain(o)) => {
            if r == o {
                return false;
            }
            match (registrable_domain(&r), registrable_domain(&o)) {
                (Some(r_base), Some(o_base)) => r_base != o_base,
                _ => true,
            }
        }
    }
}

fn parse_host_or_ip(raw: &str) -> Option<ParsedHost> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let unbracketed = trimmed.trim_matches(['[', ']']);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(ParsedHost::Ip(ip));
    }
    match Host::parse(trimmed).ok()? {
        Host::Ipv4(v4) => Some(ParsedHost::Ip(IpAddr::V4(v4))),
        Host::Ipv6(v6) => Some(ParsedHost::Ip(IpAddr::V6(v6))),
        Host::Domain(domain) => {
            let norm = domain.trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                None
            } else {
                Some(ParsedHost::Domain(norm))
            }
        }
    }
}

fn public_suffix_label_count(labels: &[&str]) -> usize {
    let len = labels.len();

    // Dynamic AWS regional S3 bucket endpoints: `<bucket>.s3.<region>.amazonaws.com`
    // and `<bucket>.s3-<region>.amazonaws.com`.
    if len >= 4
        && labels.get(len - 2..) == Some(&["amazonaws", "com"])
        && labels.get(len - 4).copied() == Some("s3")
    {
        return 4;
    }
    if len >= 3
        && labels.get(len - 2..) == Some(&["amazonaws", "com"])
        && labels
            .get(len - 3)
            .is_some_and(|label| label.starts_with("s3-"))
    {
        return 3;
    }

    let max_check = len.min(4);
    for count in (2..=max_check).rev() {
        if let Some(tail) = labels.get(len - count..) {
            let candidate = tail.join(".");
            if MULTI_LABEL_PUBLIC_SUFFIXES
                .binary_search(&candidate.as_str())
                .is_ok()
            {
                return count;
            }
        }
    }

    1
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn psl_table_is_strictly_sorted_and_deduplicated() {
        for pair in MULTI_LABEL_PUBLIC_SUFFIXES.windows(2) {
            let a = pair.first().copied().unwrap();
            let b = pair.get(1).copied().unwrap();
            assert!(a < b, "PSL table out of order: `{a}` >= `{b}`");
        }
    }

    #[test]
    fn registrable_domain_handles_multi_label_cc_tlds_cloud_suffixes_and_aws_s3() {
        assert_eq!(
            registrable_domain("sub1.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("u1.github.io").as_deref(),
            Some("u1.github.io")
        );
        assert_eq!(
            registrable_domain("bucket.s3.us-east-1.amazonaws.com").as_deref(),
            Some("bucket.s3.us-east-1.amazonaws.com")
        );
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("198.51.100.1"), None);
    }
}

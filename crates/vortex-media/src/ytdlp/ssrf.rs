//! Pre-spawn `TH-19`/`TH-26` URL validation and DNS SSRF/rebinding guard for `yt-dlp` (`C3-032`).

use std::net::{IpAddr, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use url::Url;
use vortex_application::AppResult;
use vortex_domain::{CanonicalUrl, is_forbidden_ssrf_ip};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::contains_ctl_or_crlf;

const YTDLP_DNS_PRECHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Pluggable host resolver callback for deterministic offline DNS-rebinding & SSRF tests (`C3-032`).
pub type HostResolverFn = Arc<dyn Fn(&str, u16) -> AppResult<Vec<IpAddr>> + Send + Sync>;

pub(crate) fn validate_ytdlp_target_url(raw_url: &str, trace_id: TraceId) -> AppResult<Url> {
    validate_ytdlp_canonical_url(raw_url, trace_id).map(CanonicalUrl::into_url)
}

pub(crate) fn validate_ytdlp_canonical_url(
    raw_url: &str,
    trace_id: TraceId,
) -> AppResult<CanonicalUrl> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || raw_url.starts_with('-')
        || trimmed.starts_with('-')
        || contains_ctl_or_crlf(raw_url)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected unsafe media URL containing leading `-` flag or control characters (TH-19)",
        ));
    }
    CanonicalUrl::parse_http(trimmed).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Rejected non-HTTP(S) or invalid media URL: {err}"),
        )
    })
}

pub(crate) async fn enforce_ssrf_precheck(
    canonical: &CanonicalUrl,
    custom_resolver: Option<HostResolverFn>,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(ip) = canonical.host_ip() {
        if is_forbidden_ssrf_ip(ip) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Blocked yt-dlp SSRF target literal IP `{ip}` (TH-26 / C3-032)"),
            ));
        }
        return Ok(());
    }

    let host = canonical.normalized_host().ok_or_else(|| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Media URL is missing a valid host (TH-26)",
        )
    })?;
    if is_local_reserved_hostname(&host) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Blocked yt-dlp SSRF local hostname `{host}` (TH-26 / C3-032)"),
        ));
    }

    let port = canonical.url().port_or_known_default().unwrap_or(443);
    let ips = resolve_host_ips(custom_resolver, host.clone(), port, trace_id).await?;
    if ips.is_empty() {
        return Err(VortexError::coded(
            ErrorCode::NetDnsFailure,
            trace_id,
            format!("Pre-spawn DNS resolution returned no addresses for `{host}`"),
        ));
    }
    for ip in ips {
        if is_forbidden_ssrf_ip(ip) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Blocked yt-dlp SSRF resolved IP `{ip}` for `{host}` (TH-26 / C3-032)"),
            ));
        }
    }
    Ok(())
}

async fn resolve_host_ips(
    custom: Option<HostResolverFn>,
    host: String,
    port: u16,
    trace_id: TraceId,
) -> AppResult<Vec<IpAddr>> {
    if let Some(resolver) = custom {
        return resolver(&host, port);
    }
    let host_for_err = host.clone();
    let task = tokio::task::spawn_blocking(move || -> AppResult<Vec<IpAddr>> {
        let addrs = (host.as_str(), port).to_socket_addrs().map_err(|err| {
            VortexError::coded(
                ErrorCode::NetDnsFailure,
                trace_id,
                format!("Pre-spawn DNS resolution failed for `{host}`: {err}"),
            )
        })?;
        Ok(addrs.map(|sa| sa.ip()).collect())
    });
    match tokio::time::timeout(YTDLP_DNS_PRECHECK_TIMEOUT, task).await {
        Ok(Ok(res)) => res,
        Ok(Err(join_err)) => Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("DNS precheck task panicked: {join_err}"),
        )),
        Err(_) => Err(VortexError::coded(
            ErrorCode::NetDnsFailure,
            trace_id,
            format!("Pre-spawn DNS resolution timed out for `{host_for_err}`"),
        )),
    }
}

fn is_local_reserved_hostname(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    matches!(
        labels.as_slice(),
        [.., "localhost" | "local" | "internal"] | [.., "home", "arpa"]
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn rejects_leading_dash_crlf_and_non_http_urls() {
        let trace = TraceId::new();
        for bad in [
            "--exec=calc",
            "  -v https://example.com",
            "https://example.com/v\r\nX-Inject: 1",
            "file:///C:/Windows/win.ini",
        ] {
            let err = validate_ytdlp_target_url(bad, trace).unwrap_err();
            assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        }
        assert!(validate_ytdlp_target_url("https://www.youtube.com/watch?v=abc", trace).is_ok());
    }

    #[tokio::test]
    async fn blocks_loopback_imds_and_local_hostnames() {
        let trace = TraceId::new();
        let imds = validate_ytdlp_canonical_url("http://169.254.169.254/latest", trace).unwrap();
        assert_eq!(
            enforce_ssrf_precheck(&imds, None, trace)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let local = validate_ytdlp_canonical_url("https://printer.local/video", trace).unwrap();
        assert_eq!(
            enforce_ssrf_precheck(&local, None, trace)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let pub_url = validate_ytdlp_canonical_url("https://example.test/v", trace).unwrap();
        let resolver: HostResolverFn =
            Arc::new(|_, _| Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]));
        assert!(
            enforce_ssrf_precheck(&pub_url, Some(resolver), trace)
                .await
                .is_ok()
        );
    }
}

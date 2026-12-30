//! Strict HTTP redirect policy, scheme/downgrade lock, and cross-origin credential/header/`Referer`
//! isolation (`C3-003` / `INV-NET-03` / `TH-04` / `TH-28`).

use http::header::LOCATION;
use http::{HeaderMap, StatusCode};
use url::Url;
use vortex_application::{AppResult, ResourceRequest};
use vortex_domain::CanonicalUrl;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::headers::is_same_origin;

/// Outcome of classifying an HTTP response status code for redirect eligibility (`C3-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirectStatusClass {
    /// RFC 9110 redirectable status (`301 | 302 | 303 | 307 | 308`).
    FollowRedirect,
    /// Deprecated/unsafe proxy redirect (`305 Use Proxy`) — rejected fail-closed (`VTX-SEC-001`).
    RejectProxy305,
    /// Non-redirect status (`2xx`, `304 Not Modified`, `4xx`, `5xx`, etc.).
    NotARedirect,
}

/// Classifies `status` strictly: only `301|302|303|307|308` are followed as HTTP redirects,
/// `305 Use Proxy` fails closed, and `304 Not Modified` passes through as non-redirect (`C3-003`).
#[must_use]
pub(crate) const fn classify_redirect_status(status: StatusCode) -> RedirectStatusClass {
    match status.as_u16() {
        301 | 302 | 303 | 307 | 308 => RedirectStatusClass::FollowRedirect,
        305 => RedirectStatusClass::RejectProxy305,
        _ => RedirectStatusClass::NotARedirect,
    }
}

/// Mutable per-request redirect state enforcing cross-origin isolation across hops (`C3-003`).
#[derive(Debug, Clone)]
pub(crate) struct RedirectSessionState {
    initial_url: Url,
    current_url: Url,
    send_credentials: bool,
    send_custom_headers: bool,
    effective_referer: Option<String>,
}

impl RedirectSessionState {
    /// Parses and validates the initial HTTP(S) target URL via [`CanonicalUrl::parse_http`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`ErrorCode::SecPolicyViolation`) if `req.url` is not a valid
    /// `http://` or `https://` URL without userinfo, port `0`, backslashes, or control chars.
    pub fn try_new(req: &ResourceRequest, trace_id: TraceId) -> AppResult<Self> {
        let canonical = parse_http_with_trace(&req.url, trace_id)?;
        let initial_url = canonical.into_url();
        let effective_referer = sanitize_initial_referer(req.referrer.as_deref(), &initial_url);
        Ok(Self {
            current_url: initial_url.clone(),
            initial_url,
            send_credentials: true,
            send_custom_headers: true,
            effective_referer,
        })
    }

    /// Current hop URL.
    #[must_use]
    pub const fn current_url(&self) -> &Url {
        &self.current_url
    }

    /// Whether any hop has left the initial request's `(scheme, host, port)` origin.
    #[must_use]
    pub fn has_crossed_origin(&self) -> bool {
        !is_same_origin(&self.initial_url, &self.current_url)
    }

    /// Whether `Cookie` / `Authorization` may still be attached to the current hop.
    #[must_use]
    pub const fn send_credentials(&self) -> bool {
        self.send_credentials
    }

    /// Whether caller-supplied custom headers (`req.headers`) may still be sent on the current hop.
    #[must_use]
    pub const fn send_custom_headers(&self) -> bool {
        self.send_custom_headers
    }

    /// Current outbound `Referer` value (already scrubbed to origin-only on cross-origin hops).
    #[must_use]
    pub fn effective_referer(&self) -> Option<&str> {
        self.effective_referer.as_deref()
    }

    /// Evaluates a `301|302|303|307|308` redirect hop, enforcing `http`/`https`-only targets,
    /// forbidding `https -> http` downgrades, and stripping cross-origin credentials, custom
    /// headers, and `Referer` path/query parameters (`C3-003`).
    ///
    /// # Errors
    /// Returns `VTX-NET-005` on missing `Location`, or `VTX-SEC-001` on scheme/downgrade violations.
    pub fn advance_redirect(
        &mut self,
        status: StatusCode,
        headers: &HeaderMap,
        trace_id: TraceId,
    ) -> AppResult<&Url> {
        let Some(loc_raw) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) else {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!("Redirect {status} missing Location header"),
            ));
        };
        let next_url = evaluate_redirect_target(&self.current_url, loc_raw, trace_id)?;

        if !is_same_origin(&self.current_url, &next_url) {
            if self.send_credentials || self.send_custom_headers {
                tracing::debug!(
                    trace_id = %trace_id,
                    from = %RedactedUrl::parse(self.current_url.as_str()),
                    to = %RedactedUrl::parse(next_url.as_str()),
                    "Cross-origin redirect detected; stripping credentials, custom headers, and scrubbing Referer"
                );
            }
            self.send_credentials = false;
            self.send_custom_headers = false;
            self.effective_referer =
                scrub_referer_cross_origin(self.effective_referer.as_deref(), &next_url);
        }

        self.current_url = next_url;
        Ok(&self.current_url)
    }
}

/// Resolves and validates a `Location` redirect target strictly against `INV-NET-03` (`C3-003`).
///
/// # Errors
/// Returns `VTX-SEC-001` for non-HTTP(S) schemes (including `ftp://`/`ftps://`), malformed targets,
/// embedded userinfo, or `https -> http` protocol downgrades.
pub fn evaluate_redirect_target(
    current_url: &Url,
    raw_location: &str,
    trace_id: TraceId,
) -> AppResult<Url> {
    let trimmed = raw_location.trim();
    if trimmed.is_empty() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Empty redirect Location header rejected",
        ));
    }
    let joined = current_url.join(trimmed).map_err(|e| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Invalid redirect Location URL: {e}"),
        )
    })?;
    let canonical = parse_http_with_trace(joined.as_str(), trace_id)?;
    let next_url = canonical.into_url();

    if current_url.scheme().eq_ignore_ascii_case("https")
        && next_url.scheme().eq_ignore_ascii_case("http")
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Blocked insecure HTTPS -> HTTP redirect downgrade (INV-NET-03)",
        ));
    }

    Ok(next_url)
}

/// Scrubs `Referer` on cross-origin hops per `strict-origin-when-cross-origin` (`C3-003`):
/// returns `"<scheme>://<host>[:<port>]/"` (zero path/query/fragment/userinfo) or `None` on
/// any `https -> http` downgrade or unparseable referrer.
#[must_use]
fn scrub_referer_cross_origin(referer: Option<&str>, target_url: &Url) -> Option<String> {
    let raw = referer?.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = CanonicalUrl::parse_http(raw).ok()?.into_url();
    if parsed.scheme().eq_ignore_ascii_case("https")
        && target_url.scheme().eq_ignore_ascii_case("http")
    {
        return None;
    }
    origin_referer_string(&parsed)
}

fn sanitize_initial_referer(referer: Option<&str>, target_url: &Url) -> Option<String> {
    let raw = referer?.trim();
    if raw.is_empty() {
        return None;
    }
    let Ok(canonical) = CanonicalUrl::parse_http(raw) else {
        return None;
    };
    let parsed = canonical.into_url();
    if parsed.scheme().eq_ignore_ascii_case("https")
        && target_url.scheme().eq_ignore_ascii_case("http")
    {
        return None;
    }
    if is_same_origin(&parsed, target_url) {
        let mut clean = parsed;
        clean.set_fragment(None);
        Some(clean.to_string())
    } else {
        origin_referer_string(&parsed)
    }
}

fn origin_referer_string(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let authority = match (scheme.as_str(), url.port()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => host.to_ascii_lowercase(),
        (_, Some(port)) => format!("{}:{port}", host.to_ascii_lowercase()),
    };
    Some(format!("{scheme}://{authority}/"))
}

fn parse_http_with_trace(raw: &str, trace_id: TraceId) -> AppResult<CanonicalUrl> {
    CanonicalUrl::parse_http(raw).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            err.as_api_error().technical_detail().to_owned(),
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use vortex_domain::DownloadId;

    #[test]
    fn redirect_policy_blocks_https_downgrade_ftp_smuggling_and_scrubs_cross_origin_referer() {
        let trace = TraceId::new();
        let https_a = Url::parse("https://a.test/dl?token=SEC").unwrap();

        let err_ftp = evaluate_redirect_target(&https_a, "ftps://target.test:990/a", trace)
            .expect_err("ftps:// redirect must fail closed");
        assert_eq!(err_ftp.code(), ErrorCode::SecPolicyViolation);

        let err_down = evaluate_redirect_target(&https_a, "http://b.test/dl", trace)
            .expect_err("https -> http downgrade must fail closed");
        assert_eq!(err_down.code(), ErrorCode::SecPolicyViolation);

        assert_eq!(
            classify_redirect_status(StatusCode::USE_PROXY),
            RedirectStatusClass::RejectProxy305
        );
        assert_eq!(
            classify_redirect_status(StatusCode::NOT_MODIFIED),
            RedirectStatusClass::NotARedirect
        );
        assert_eq!(
            classify_redirect_status(StatusCode::PERMANENT_REDIRECT),
            RedirectStatusClass::FollowRedirect
        );

        // Cross-origin `https://a.test` -> `https://b.test` strips custom headers/creds and scrubs Referer to origin-only.
        let mut req = ResourceRequest::new(DownloadId::new(), "https://a.test/dl?token=SEC", trace);
        req.referrer = Some("https://a.test/priv?k=2".to_owned());
        let mut state = RedirectSessionState::try_new(&req, trace).unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(LOCATION, "https://b.test/dl".parse().unwrap());
        let next = state
            .advance_redirect(StatusCode::FOUND, &hdrs, trace)
            .unwrap();
        assert_eq!(next.as_str(), "https://b.test/dl");
        assert!(!state.send_credentials());
        assert!(!state.send_custom_headers());
        assert_eq!(state.effective_referer(), Some("https://a.test/"));

        // `https://` Referer targeting `http://` is dropped completely!
        let http_target = Url::parse("http://b.test/dl").unwrap();
        assert_eq!(
            scrub_referer_cross_origin(Some("https://a.test/priv?k=2"), &http_target),
            None
        );
    }
}

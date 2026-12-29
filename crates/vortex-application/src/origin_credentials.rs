//! Compile-time non-nullable origin-pinned credentials (`TH-28` / `C1-071` / `INV-TH28-01`).
//!
//! Replaces nullable `SecretCredentials` (`origin_key: Option<String>`) so unpinned credentials
//! that fail open across cross-origin redirects are unrepresentable at compile time.

use std::fmt;

use vortex_domain::{CanonicalUrl, OriginKey};
use vortex_observability::SecretString;

use crate::AppResult;

/// Sensitive per-download credentials strictly pinned to a validated pre-redirect [`OriginKey`]
/// (`TH-28` Origin-Pinned Secret Vault).
///
/// - `pinned_origin` is private and non-optional: constructing credentials without a valid
///   `scheme://host:port` origin is impossible at compile time.
/// - [`fmt::Debug`] never exposes secret cookie or authorization contents.
/// - [`Self::origin_matches`] / [`Self::matches_target_url`] strictly fail closed (`false`) on
///   parse failure, cross-origin targets, or `https -> http` scheme downgrades.
#[derive(Clone)]
pub struct OriginPinnedCredentials {
    cookies: Option<SecretString>,
    authorization: Option<SecretString>,
    pinned_origin: OriginKey,
}

impl fmt::Debug for OriginPinnedCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginPinnedCredentials")
            .field("pinned_origin", &self.pinned_origin)
            .field("has_cookies", &self.cookies.is_some())
            .field("has_authorization", &self.authorization.is_some())
            .finish()
    }
}

impl OriginPinnedCredentials {
    /// Constructs [`OriginPinnedCredentials`] pinned strictly to `initial_pre_redirect_url`.
    ///
    /// Returns `None` if `initial_pre_redirect_url` fails canonical URL validation OR if both
    /// `cookies` and `authorization` are `None`.
    #[must_use]
    pub fn new(
        initial_pre_redirect_url: &str,
        cookies: Option<SecretString>,
        authorization: Option<SecretString>,
    ) -> Option<Self> {
        let canonical = CanonicalUrl::parse_download(initial_pre_redirect_url, true).ok()?;
        (cookies.is_some() || authorization.is_some()).then(|| Self {
            cookies,
            authorization,
            pinned_origin: canonical.into_origin_key(),
        })
    }

    /// Constructs [`OriginPinnedCredentials`] from an initial pre-redirect URL, returning
    /// `Ok(None)` when neither `cookies` nor `authorization` is supplied, and `Err(VTX-SEC-001)`
    /// if secrets were supplied with an invalid or unsupported URL.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`SecPolicyViolation`) if `initial_pre_redirect_url` cannot be
    /// validated by [`CanonicalUrl::parse_download`].
    pub fn try_new(
        initial_pre_redirect_url: &str,
        cookies: Option<SecretString>,
        authorization: Option<SecretString>,
    ) -> AppResult<Option<Self>> {
        if cookies.is_none() && authorization.is_none() {
            return Ok(None);
        }
        let canonical = CanonicalUrl::parse_download(initial_pre_redirect_url, true)?;
        Ok(Some(Self {
            cookies,
            authorization,
            pinned_origin: canonical.into_origin_key(),
        }))
    }

    /// Constructs [`OriginPinnedCredentials`] from an already-validated [`OriginKey`].
    ///
    /// Returns `None` when both `cookies` and `authorization` are `None`.
    #[must_use]
    pub fn with_verified_origin(
        pinned_origin: OriginKey,
        cookies: Option<SecretString>,
        authorization: Option<SecretString>,
    ) -> Option<Self> {
        (cookies.is_some() || authorization.is_some()).then_some(Self {
            cookies,
            authorization,
            pinned_origin,
        })
    }

    /// Extracts a canonical [`OriginKey`] (`scheme://host:port`) from a download URL (`TH-28`).
    #[must_use]
    pub fn origin_key_from_url(raw_url: &str) -> Option<OriginKey> {
        OriginKey::from_url(raw_url)
    }

    /// Strictly fail-closed (`TH-28`): returns `true` ONLY if `target_url` parses cleanly via
    /// [`CanonicalUrl::parse_download`] and its normalized `scheme://host:port` (without trailing
    /// DNS root dots) equals `self.pinned_origin` (which also blocks `https -> http` downgrades).
    #[must_use]
    pub fn origin_matches(&self, target_url: &str) -> bool {
        CanonicalUrl::parse_download(target_url, true)
            .is_ok_and(|u| u.origin_key() == &self.pinned_origin)
    }

    /// Alias for [`Self::origin_matches`].
    #[must_use]
    pub fn matches_target_url(&self, target_url: &str) -> bool {
        self.origin_matches(target_url)
    }

    /// Returns the immutable pinned [`OriginKey`].
    #[must_use]
    pub const fn pinned_origin(&self) -> &OriginKey {
        &self.pinned_origin
    }

    /// Borrows the zeroized cookie header, if present.
    #[must_use]
    pub const fn cookies(&self) -> Option<&SecretString> {
        self.cookies.as_ref()
    }

    /// Borrows the zeroized `Authorization` header, if present.
    #[must_use]
    pub const fn authorization(&self) -> Option<&SecretString> {
        self.authorization.as_ref()
    }

    /// Returns `true` when either `cookies` or `authorization` is populated.
    #[must_use]
    pub const fn has_secrets(&self) -> bool {
        self.cookies.is_some() || self.authorization.is_some()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn origin_pinned_credentials_fail_closed_across_origins_schemes_and_debug() {
        assert!(OriginPinnedCredentials::new("https://a.example.com/dl", None, None).is_none());
        let creds = OriginPinnedCredentials::try_new(
            "https://a.example.com/dl",
            Some(SecretString::from("sid=TOP_SECRET")),
            None,
        )
        .unwrap()
        .unwrap();
        assert!(creds.has_secrets());
        assert!(creds.origin_matches("https://a.example.com:443/other"));
        assert!(creds.origin_matches("https://A.EXAMPLE.COM./path"));
        assert!(!creds.origin_matches("http://a.example.com/other"));
        assert!(!creds.origin_matches("https://cdn.other.net/other"));
        assert!(!creds.origin_matches("not-a-valid-url"));
        assert!(!format!("{creds:?}").contains("TOP_SECRET"));
    }
}

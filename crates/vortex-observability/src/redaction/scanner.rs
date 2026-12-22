//! Zero-allocation ASCII case-folding secret pre-filter, scoped key classifier, and
//! residual-leak verifier (`C1-023`, `C1-027`, `C1-030`).

/// Context scope governing whether ambiguous keys (`code`, `key`, `policy`, `expires`) are sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveKeyScope {
    /// URL `?query` and `#fragment` parameters (includes `"code"`, `"key"`, `"policy"`, `"expires"`).
    UrlQueryOrFragment,
    /// HTTP header names (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, ...).
    HttpHeaderName,
    /// JSON AST object keys and `tracing::Event` field names (preserves `ApiError.code`, `"policy"`, `"expires"`).
    StructuredJsonKey,
}

/// Exact lowercase keys that are sensitive across every scope.
const COMMON_EXACT_KEYS: &[&[u8]] = &[
    b"token",
    b"access_token",
    b"refresh_token",
    b"id_token",
    b"auth",
    b"authorization",
    b"proxy_authorization",
    b"proxy-authorization",
    b"sig",
    b"signature",
    b"api_key",
    b"apikey",
    b"api-key",
    b"x-api-key",
    b"x_api_key",
    b"x-auth-token",
    b"x_auth_token",
    b"secret",
    b"client_secret",
    b"client-secret",
    b"password",
    b"passwd",
    b"pwd",
    b"pass",
    b"session",
    b"session_id",
    b"session-id",
    b"sid",
    b"cookie",
    b"cookies",
    b"set-cookie",
    b"set_cookie",
    b"jwt",
    b"bearer",
    b"x-amz-signature",
    b"x_amz_signature",
    b"x-amz-credential",
    b"x_amz_credential",
    b"x-amz-security-token",
    b"x_amz_security_token",
    b"x-goog-signature",
    b"x_goog_signature",
    b"x-goog-credential",
    b"x_goog_credential",
    b"hdnts",
    b"credential",
    b"credentials",
    b"private_key",
    b"private-key",
    b"access_key",
    b"access-key",
    b"auth_key",
    b"auth-key",
];

/// Exact lowercase keys sensitive only in URL query/fragment parameters (`C1-027`).
const URL_ONLY_EXACT_KEYS: &[&[u8]] = &[
    b"code",
    b"key",
    b"policy",
    b"expires",
    b"key-pair-id",
    b"key_pair_id",
];

/// Substring markers indicating a sensitive compound key name across every scope.
const COMMON_SUBSTRINGS: &[&[u8]] = &[
    b"token",
    b"secret",
    b"signature",
    b"passwd",
    b"password",
    b"credential",
    b"cookie",
    b"apikey",
    b"api_key",
    b"api-key",
    b"private_key",
    b"private-key",
    b"access_key",
    b"access-key",
    b"session_id",
    b"session-id",
];

const PREFILTER_FIRST_BYTES: &[u8] = b":\\/abcdehjknpst";

#[derive(Clone, Copy)]
struct ByteMask(u64, u64, u64, u64);

impl ByteMask {
    const EMPTY: Self = Self(0, 0, 0, 0);

    const fn insert(self, byte: u8) -> Self {
        let bit = 1_u64 << (byte & 63);
        match byte >> 6 {
            0 => Self(self.0 | bit, self.1, self.2, self.3),
            1 => Self(self.0, self.1 | bit, self.2, self.3),
            2 => Self(self.0, self.1, self.2 | bit, self.3),
            _ => Self(self.0, self.1, self.2, self.3 | bit),
        }
    }

    const fn contains(self, byte: u8) -> bool {
        let bit = 1_u64 << (byte & 63);
        let word = match byte >> 6 {
            0 => self.0,
            1 => self.1,
            2 => self.2,
            _ => self.3,
        };
        (word & bit) != 0
    }
}

const FIRST_BYTE_MASK: ByteMask = {
    let mut mask = ByteMask::EMPTY;
    let mut rest = PREFILTER_FIRST_BYTES;
    while let Some((&b, tail)) = rest.split_first() {
        mask = mask.insert(b);
        rest = tail;
    }
    mask
};

/// Folds ASCII uppercase bytes `A..=Z` to `a..=z` without allocating.
#[must_use]
pub(crate) const fn fold_ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b | 0x20 } else { b }
}

/// Case-insensitive ASCII prefix test against an already-lowercase needle.
#[must_use]
pub(crate) const fn starts_with_ascii_ci(mut hay: &[u8], mut needle_lower: &[u8]) -> bool {
    if hay.len() < needle_lower.len() {
        return false;
    }
    while let Some((&n, n_tail)) = needle_lower.split_first() {
        let Some((&h, h_tail)) = hay.split_first() else {
            return false;
        };
        if fold_ascii_lower(h) != n {
            return false;
        }
        hay = h_tail;
        needle_lower = n_tail;
    }
    true
}

/// Case-insensitive ASCII equality test against an already-lowercase literal.
#[must_use]
pub(crate) const fn eq_ascii_ci(a: &[u8], b_lower: &[u8]) -> bool {
    a.len() == b_lower.len() && starts_with_ascii_ci(a, b_lower)
}

const fn contains_ascii_ci(mut hay: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    while hay.len() >= needle_lower.len() {
        if starts_with_ascii_ci(hay, needle_lower) {
            return true;
        }
        let Some((_, tail)) = hay.split_first() else {
            break;
        };
        hay = tail;
    }
    false
}

const fn matches_any_exact(bytes: &[u8], list: &[&[u8]]) -> bool {
    let mut rest = list;
    while let Some((&item, tail)) = rest.split_first() {
        if eq_ascii_ci(bytes, item) {
            return true;
        }
        rest = tail;
    }
    false
}

const fn matches_any_substring(bytes: &[u8], list: &[&[u8]]) -> bool {
    let mut rest = list;
    while let Some((&item, tail)) = rest.split_first() {
        if contains_ascii_ci(bytes, item) {
            return true;
        }
        rest = tail;
    }
    false
}

/// Returns `true` if `key` holds sensitive data in the given [`SensitiveKeyScope`].
#[must_use]
pub const fn is_sensitive_key_in_scope(key: &str, scope: SensitiveKeyScope) -> bool {
    let bytes = key.as_bytes();
    if matches_any_exact(bytes, COMMON_EXACT_KEYS)
        || matches_any_substring(bytes, COMMON_SUBSTRINGS)
    {
        return true;
    }
    matches!(scope, SensitiveKeyScope::UrlQueryOrFragment)
        && matches_any_exact(bytes, URL_ONLY_EXACT_KEYS)
}

/// Returns `true` if `key` is sensitive in URL query/fragment scope (legacy helper).
#[must_use]
pub const fn is_sensitive_key(key: &str) -> bool {
    is_sensitive_key_in_scope(key, SensitiveKeyScope::UrlQueryOrFragment)
}

const fn is_key_boundary(prev: Option<u8>) -> bool {
    match prev {
        None => true,
        Some(b) => !b.is_ascii_alphanumeric(),
    }
}

const fn has_delimiter_within(mut slice: &[u8], max_dist: usize) -> bool {
    let mut step = 0;
    while step <= max_dist {
        let Some((&b, tail)) = slice.split_first() else {
            return false;
        };
        if b == b'=' || b == b':' {
            return true;
        }
        if b == b'\n' || b == b'\r' {
            return false;
        }
        slice = tail;
        step += 1;
    }
    false
}

const fn has_immediate_key_assign(slice: &[u8]) -> bool {
    let Some((&first, mut tail)) = slice.split_first() else {
        return false;
    };
    if first == b'=' || first == b':' {
        return true;
    }
    if first == b'"' || first == b'\'' {
        let mut skipped = 0;
        while skipped < 2 {
            let Some((&b, next)) = tail.split_first() else {
                return false;
            };
            if b == b':' || b == b'=' {
                return true;
            }
            if b != b' ' && b != b'\t' {
                return false;
            }
            tail = next;
            skipped += 1;
        }
    }
    false
}

const fn check_auth_needle(slice: &[u8], scheme: &[u8]) -> bool {
    if starts_with_ascii_ci(slice, scheme)
        && let Some((_, after)) = slice.split_at_checked(scheme.len())
        && let Some((&next, _)) = after.split_first()
    {
        return next == b' ' || next == b'\t' || next == b'\\';
    }
    false
}

const fn check_sub_needle(slice: &[u8], sub: &[u8]) -> bool {
    if starts_with_ascii_ci(slice, sub)
        && let Some((_, after)) = slice.split_at_checked(sub.len())
    {
        return has_delimiter_within(after, 8);
    }
    false
}

const fn check_short_needle(slice: &[u8], short: &[u8]) -> bool {
    if starts_with_ascii_ci(slice, short)
        && let Some((_, after)) = slice.split_at_checked(short.len())
    {
        return has_immediate_key_assign(after);
    }
    false
}

const fn matches_prefilter_at(first_lower: u8, slice: &[u8], prev: Option<u8>) -> bool {
    let at_boundary = is_key_boundary(prev);
    match first_lower {
        b':' => starts_with_ascii_ci(slice, b"://"),
        b'\\' => starts_with_ascii_ci(slice, b"\\\\") || starts_with_ascii_ci(slice, b"\\users\\"),
        b'/' => starts_with_ascii_ci(slice, b"/users/") || starts_with_ascii_ci(slice, b"/home/"),
        b'a' => {
            check_sub_needle(slice, b"apikey")
                || check_sub_needle(slice, b"api_key")
                || check_sub_needle(slice, b"api-key")
                || check_sub_needle(slice, b"authorization")
                || (at_boundary
                    && (check_auth_needle(slice, b"apikey")
                        || check_auth_needle(slice, b"aws4-hmac-sha256")
                        || check_short_needle(slice, b"auth")))
        }
        b'b' => {
            check_sub_needle(slice, b"bearer")
                || (at_boundary
                    && (check_auth_needle(slice, b"bearer") || check_auth_needle(slice, b"basic")))
        }
        b'c' => {
            check_sub_needle(slice, b"cookie")
                || check_sub_needle(slice, b"credential")
                || (at_boundary && check_short_needle(slice, b"code"))
        }
        b'd' => at_boundary && check_auth_needle(slice, b"digest"),
        b'e' => at_boundary && check_short_needle(slice, b"expires"),
        b'h' => at_boundary && check_short_needle(slice, b"hdnts"),
        b'j' => at_boundary && check_short_needle(slice, b"jwt"),
        b'k' => at_boundary && check_short_needle(slice, b"key"),
        b'n' => at_boundary && check_auth_needle(slice, b"negotiate"),
        b'p' => {
            check_sub_needle(slice, b"password")
                || check_sub_needle(slice, b"passwd")
                || (at_boundary
                    && (check_short_needle(slice, b"pwd")
                        || check_short_needle(slice, b"pass")
                        || check_short_needle(slice, b"policy")))
        }
        b's' => {
            check_sub_needle(slice, b"secret")
                || check_sub_needle(slice, b"signature")
                || check_sub_needle(slice, b"session")
                || (at_boundary
                    && (check_short_needle(slice, b"sig") || check_short_needle(slice, b"sid")))
        }
        b't' => check_sub_needle(slice, b"token"),
        _ => false,
    }
}

/// Zero-allocation `O(N)` ASCII case-folding pre-filter (`C1-023`, `C1-030`).
///
/// Guarantees `0` heap allocations (enforced at compile time as a `const fn`) and fails closed
/// (`true`) on invalid UTF-8 byte slices.
#[must_use]
pub const fn might_contain_unredacted_secret(bytes: &[u8]) -> bool {
    if core::str::from_utf8(bytes).is_err() {
        return true;
    }
    let mut slice = bytes;
    let mut prev: Option<u8> = None;
    while let Some((&raw_b, rest)) = slice.split_first() {
        let lower = fold_ascii_lower(raw_b);
        if FIRST_BYTE_MASK.contains(lower) && matches_prefilter_at(lower, slice, prev) {
            return true;
        }
        prev = Some(raw_b);
        slice = rest;
    }
    false
}

/// Post-export verification predicate returning `true` if `bytes` still contains any
/// unredacted secret, credential, or personal user/UNC path (`C3-076` support).
#[must_use]
pub fn contains_residual_unredacted_secret(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    if !might_contain_unredacted_secret(bytes) {
        return false;
    }
    let rescrubbed_secrets = crate::redaction::redact_sensitive_text(text);
    if rescrubbed_secrets != text {
        return true;
    }
    let rescrubbed_paths = crate::redaction::sanitize_path_for_export(text, None);
    rescrubbed_paths != text
}

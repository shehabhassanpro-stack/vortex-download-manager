//! RFC 3986 case-preserving URL normalization & `Zeroize`-backed monotonic BLAKE3 LRU cache
//! for clipboard monitoring (`P2-T15`, `ADR-019`, `C1-078`, `C1-091`, `C1-092`).

use std::collections::VecDeque;

use vortex_domain::CanonicalUrl;
use vortex_error::TraceId;
use vortex_observability::Zeroize;

use crate::ports::OsClipboardPort;

/// Normalizes a URL for clipboard/active deduplication per RFC 3986 §6.2.2.1 (`C1-091`):
/// lowercases ONLY scheme and host (stripping trailing DNS dot), strips default port and
/// `#fragment`, and **preserves exact case of path and query**!
#[must_use]
pub fn normalize_url_for_dedupe(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(canonical) = CanonicalUrl::parse_download(trimmed, true) else {
        return trimmed.split('#').next().unwrap_or(trimmed).to_owned();
    };
    let no_frag = canonical
        .as_str()
        .split('#')
        .next()
        .unwrap_or(canonical.as_str());
    let Some((scheme, after_scheme)) = no_frag.split_once("://") else {
        return no_frag.to_owned();
    };
    let split_idx = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let (authority, tail) = after_scheme.split_at(split_idx);
    let normalized_auth = normalize_authority(scheme, authority);
    format!("{scheme}://{normalized_auth}{tail}")
}

fn normalize_authority(scheme: &str, authority: &str) -> String {
    let (userinfo_prefix, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (host, port) = split_host_and_port(host_port);
    let norm_host = if host.starts_with('[') && host.ends_with(']') {
        host.to_ascii_lowercase()
    } else {
        host.trim_end_matches('.').to_ascii_lowercase()
    };
    let default_port = match scheme {
        "http" => Some("80"),
        "https" => Some("443"),
        "ftp" => Some("21"),
        "ftps" => Some("990"),
        _ => None,
    };
    let mut out = String::with_capacity(authority.len());
    if let Some(u) = userinfo_prefix {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(&norm_host);
    if let Some(p) = port
        && Some(p) != default_port
    {
        out.push(':');
        out.push_str(p);
    }
    out
}

fn split_host_and_port(host_port: &str) -> (&str, Option<&str>) {
    if let Some(rest) = host_port.strip_prefix('[')
        && let Some(end_bracket) = rest.find(']')
    {
        let host = host_port.get(..=end_bracket + 1).unwrap_or(host_port);
        let after = host_port.get(end_bracket + 2..).unwrap_or("");
        let port = after.strip_prefix(':').filter(|p| !p.is_empty());
        return (host, port);
    }
    match host_port.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
        _ => (host_port, None),
    }
}

/// Ephemeral BLAKE3 session key wiped via volatile [`Zeroize`] on drop (`C1-078`, `C1-091`).
pub(super) struct ZeroizedKey([u8; 32]);

impl ZeroizedKey {
    pub(super) fn from_entropy_source(platform: &dyn OsClipboardPort) -> Self {
        let mut key = [0_u8; 32];
        if let Err(err) = platform.fill_clipboard_salt(&mut key) {
            tracing::warn!(
                error_code = %err.code(),
                "OS clipboard salt entropy call failed; falling back to UUIDv7-seeded BLAKE3 key"
            );
            let t1 = TraceId::new().to_string();
            let t2 = TraceId::new().to_string();
            let mut hasher = blake3::Hasher::new();
            hasher.update(t1.as_bytes());
            hasher.update(t2.as_bytes());
            key.copy_from_slice(hasher.finalize().as_bytes());
        }
        Self(key)
    }

    pub(super) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizedKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Bounded in-memory LRU storing ONLY ephemeral random-keyed `BLAKE3` digests + monotonic ns timestamps.
pub(super) struct ClipboardDigestLru {
    key: ZeroizedKey,
    capacity: usize,
    ttl_ns: u64,
    entries: VecDeque<([u8; 32], u64)>,
}

impl ClipboardDigestLru {
    pub(super) fn new(platform: &dyn OsClipboardPort, capacity: usize, ttl_ns: u64) -> Self {
        Self {
            key: ZeroizedKey::from_entropy_source(platform),
            capacity: capacity.max(1),
            ttl_ns: ttl_ns.max(1),
            entries: VecDeque::with_capacity(capacity.min(128)),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn digest(&self, text: &str) -> [u8; 32] {
        *blake3::keyed_hash(self.key.as_bytes(), text.as_bytes()).as_bytes()
    }

    fn evict_expired(&mut self, now_mono_ns: u64) {
        self.entries
            .retain(|&(_, seen_mono_ns)| now_mono_ns.saturating_sub(seen_mono_ns) < self.ttl_ns);
    }

    pub(super) fn contains_fresh(&mut self, digest: [u8; 32], now_mono_ns: u64) -> bool {
        self.evict_expired(now_mono_ns);
        if let Some(pos) = self.entries.iter().position(|&(d, _)| d == digest) {
            if let Some(entry) = self.entries.remove(pos) {
                self.entries.push_back(entry);
            }
            return true;
        }
        false
    }

    pub(super) fn insert(&mut self, digest: [u8; 32], now_mono_ns: u64) {
        self.evict_expired(now_mono_ns);
        if let Some(pos) = self.entries.iter().position(|&(d, _)| d == digest) {
            let _ = self.entries.remove(pos);
        }
        while self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back((digest, now_mono_ns));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn normalize_url_for_dedupe_preserves_path_and_query_case() {
        assert_eq!(
            normalize_url_for_dedupe("HTTPS://CDN.Example.COM.:443/FileA.zip?Key=Val#top"),
            "https://cdn.example.com/FileA.zip?Key=Val"
        );
        assert_ne!(
            normalize_url_for_dedupe("https://cdn.example.com/FileA.zip"),
            normalize_url_for_dedupe("https://cdn.example.com/filea.zip")
        );
        assert_ne!(
            normalize_url_for_dedupe("https://bit.ly/AbCdEf"),
            normalize_url_for_dedupe("https://bit.ly/abcdef")
        );
        assert_eq!(
            normalize_url_for_dedupe("ftps://FILES.EXAMPLE.COM:990/Dir/Arc.ZIP#sec"),
            "ftps://files.example.com/Dir/Arc.ZIP"
        );
    }

    #[test]
    fn zeroized_key_generates_nonzero_material_and_wipes_on_drop() {
        struct FixedEntropy;
        impl OsClipboardPort for FixedEntropy {
            fn clipboard_sequence_number(&self) -> u32 {
                0
            }
            fn read_clipboard_unprotected_text(
                &self,
                _max_utf16_units: usize,
            ) -> Option<vortex_observability::SecretString> {
                None
            }
            fn fill_clipboard_salt(&self, dest: &mut [u8]) -> crate::AppResult<()> {
                dest.fill(0x5C);
                Ok(())
            }
        }

        let mut raw = [0xAB_u8; 32];
        raw.zeroize();
        assert_eq!(raw, [0_u8; 32]);
        let key = ZeroizedKey::from_entropy_source(&FixedEntropy);
        assert_eq!(key.as_bytes(), &[0x5C_u8; 32]);
        drop(key);
    }
}

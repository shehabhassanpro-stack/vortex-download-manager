//! Auth-partitioned `O(1)` LRU [`InspectionCache`] (`C3-037`, `BP01 §2.5`).
//!
//! Keys entries strictly by `(media_url, auth_digest, kind_slug, is_playlist)` where
//! `auth_digest` is a 32-byte `HMAC-SHA256` keyed by an ephemeral per-adapter random secret
//! (`ring::rand::SystemRandom`), storing ZERO raw cookies or auth headers in RAM (`TH-28`).

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ring::hmac;
use ring::rand::{SecureRandom as _, SystemRandom};
use vortex_application::MediaSourceKind;
use vortex_observability::ExposeSecret as _;

use crate::lru_map::BoundedLruMap;
use crate::models::{MediaAuthContext, ResolvedPlaylist, ResolvedVideo};
use crate::stream_catalog::ResolvedStreamManifest;

/// Maximum cached inspection catalogs retained in RAM (`TH-27` / `TH-28`).
pub(crate) const MAX_CACHED_INSPECTIONS: usize = 16;

/// Lifetime for cached inspection catalogs before re-inspection (`10 minutes`).
pub(crate) const INSPECTION_CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct InspectionCacheKey {
    media_url: String,
    auth_digest: [u8; 32],
    kind_slug: &'static str,
    is_playlist: bool,
}

pub(crate) enum CachedCatalog {
    Stream(ResolvedStreamManifest),
    Video(Box<ResolvedVideo>),
    Playlist(Box<ResolvedPlaylist>),
}

struct TimedEntry {
    inserted_at: Instant,
    catalog: CachedCatalog,
}

/// Thread-safe, poison-recovering, auth-partitioned `O(1)` LRU inspection cache (`C3-037`).
pub(crate) struct InspectionCache {
    hmac_key: hmac::Key,
    map: Mutex<BoundedLruMap<InspectionCacheKey, TimedEntry>>,
}

impl InspectionCache {
    pub(crate) fn new() -> Self {
        let mut raw_key = [0_u8; 32];
        let rng = SystemRandom::new();
        if rng.fill(&mut raw_key).is_err() {
            // Deterministic fallback only if OS CSPRNG fails; never panics.
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0_u128, |d| d.as_nanos());
            for (idx, byte) in raw_key.iter_mut().enumerate() {
                let shift = (idx % 16) * 8;
                let low = u8::try_from((seed >> shift) & 0xFF).unwrap_or(0);
                *byte = low ^ u8::try_from(idx).unwrap_or(0);
            }
        }
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &raw_key);
        zeroize::Zeroize::zeroize(&mut raw_key);
        Self {
            hmac_key,
            map: Mutex::new(BoundedLruMap::with_capacity(MAX_CACHED_INSPECTIONS)),
        }
    }

    pub(crate) fn make_key(
        &self,
        media_url: &str,
        auth: &MediaAuthContext,
        kind: MediaSourceKind,
        is_playlist: bool,
    ) -> InspectionCacheKey {
        InspectionCacheKey {
            media_url: media_url.to_owned(),
            auth_digest: self.compute_auth_digest(auth),
            kind_slug: kind.as_str(),
            is_playlist,
        }
    }

    fn compute_auth_digest(&self, auth: &MediaAuthContext) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.hmac_key);
        feed_opt_bytes(
            &mut ctx,
            b"ck",
            auth.cookies.as_ref().map(|s| s.expose_secret().as_bytes()),
        );
        feed_opt_bytes(
            &mut ctx,
            b"nc",
            auth.netscape_cookies
                .as_ref()
                .map(|s| s.expose_secret().as_bytes()),
        );
        feed_opt_bytes(
            &mut ctx,
            b"ua",
            auth.user_agent.as_deref().map(str::as_bytes),
        );
        feed_opt_bytes(&mut ctx, b"rf", auth.referrer.as_deref().map(str::as_bytes));
        feed_opt_bytes(
            &mut ctx,
            b"tl",
            auth.top_level_site.as_deref().map(str::as_bytes),
        );
        ctx.update(b"hd");
        let hdr_count = u64::try_from(auth.headers.len()).unwrap_or(u64::MAX);
        ctx.update(&hdr_count.to_le_bytes());
        for (k, v) in &auth.headers {
            feed_len_bytes(&mut ctx, k.as_bytes());
            feed_len_bytes(&mut ctx, v.as_bytes());
        }
        let tag = ctx.sign();
        let mut out = [0_u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    pub(crate) fn insert(&self, key: InspectionCacheKey, catalog: CachedCatalog) {
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            key,
            TimedEntry {
                inserted_at: Instant::now(),
                catalog,
            },
        );
    }

    pub(crate) fn remove(&self, key: &InspectionCacheKey) {
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = guard.remove(key);
    }

    pub(crate) fn get_stream(&self, key: &InspectionCacheKey) -> Option<ResolvedStreamManifest> {
        let now = Instant::now();
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = guard
            .peek(key)
            .is_some_and(|e| now.saturating_duration_since(e.inserted_at) >= INSPECTION_CACHE_TTL);
        if expired {
            let _ = guard.remove(key);
            return None;
        }
        match guard.get(key) {
            Some(TimedEntry {
                catalog: CachedCatalog::Stream(m),
                ..
            }) => Some(m.clone()),
            _ => None,
        }
    }

    pub(crate) fn get_video(&self, key: &InspectionCacheKey) -> Option<ResolvedVideo> {
        let now = Instant::now();
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = guard
            .peek(key)
            .is_some_and(|e| now.saturating_duration_since(e.inserted_at) >= INSPECTION_CACHE_TTL);
        if expired {
            let _ = guard.remove(key);
            return None;
        }
        match guard.get(key) {
            Some(TimedEntry {
                catalog: CachedCatalog::Video(v),
                ..
            }) => Some((**v).clone()),
            _ => None,
        }
    }

    pub(crate) fn get_playlist(&self, key: &InspectionCacheKey) -> Option<ResolvedPlaylist> {
        let now = Instant::now();
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = guard
            .peek(key)
            .is_some_and(|e| now.saturating_duration_since(e.inserted_at) >= INSPECTION_CACHE_TTL);
        if expired {
            let _ = guard.remove(key);
            return None;
        }
        match guard.get(key) {
            Some(TimedEntry {
                catalog: CachedCatalog::Playlist(p),
                ..
            }) => Some((**p).clone()),
            _ => None,
        }
    }
}

fn feed_opt_bytes(ctx: &mut hmac::Context, tag: &[u8], data: Option<&[u8]>) {
    ctx.update(tag);
    match data {
        Some(bytes) => {
            ctx.update(&[1]);
            feed_len_bytes(ctx, bytes);
        }
        None => ctx.update(&[0]),
    }
}

fn feed_len_bytes(ctx: &mut hmac::Context, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    ctx.update(&len.to_le_bytes());
    ctx.update(bytes);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::stream_catalog::StreamManifestFormat;
    use vortex_observability::SecretString;

    fn sample_stream(title: &str) -> ResolvedStreamManifest {
        ResolvedStreamManifest {
            format: StreamManifestFormat::Hls,
            source_url: format!("https://cdn.test/{title}.m3u8"),
            sanitized_title: title.to_owned(),
            duration_secs: Some(12.0),
            profiles: Vec::new(),
            subtitles: Vec::new(),
        }
    }

    #[test]
    fn cache_isolates_auth_contexts_and_evicts_lru_over_capacity() {
        let cache = InspectionCache::new();
        let auth_a = MediaAuthContext {
            cookies: Some(SecretString::from("sid=ALICE_SECRET")),
            ..MediaAuthContext::default()
        };
        let auth_b = MediaAuthContext {
            cookies: Some(SecretString::from("sid=BOB_SECRET")),
            ..MediaAuthContext::default()
        };

        let key_a = cache.make_key(
            "https://cdn.test/live.m3u8",
            &auth_a,
            MediaSourceKind::Hls,
            false,
        );
        let key_b = cache.make_key(
            "https://cdn.test/live.m3u8",
            &auth_b,
            MediaSourceKind::Hls,
            false,
        );
        assert_ne!(key_a, key_b);
        assert!(!format!("{key_a:?}").contains("ALICE_SECRET"));

        cache.insert(key_a.clone(), CachedCatalog::Stream(sample_stream("alice")));
        assert_eq!(cache.get_stream(&key_a).unwrap().sanitized_title, "alice");
        assert!(cache.get_stream(&key_b).is_none());

        // Insert MAX_CACHED_INSPECTIONS additional keys so key_a is evicted.
        for idx in 0..MAX_CACHED_INSPECTIONS {
            let k = cache.make_key(
                &format!("https://cdn.test/m{idx}.m3u8"),
                &auth_b,
                MediaSourceKind::Hls,
                false,
            );
            cache.insert(k, CachedCatalog::Stream(sample_stream(&format!("m{idx}"))));
        }
        assert!(cache.get_stream(&key_a).is_none());
    }
}

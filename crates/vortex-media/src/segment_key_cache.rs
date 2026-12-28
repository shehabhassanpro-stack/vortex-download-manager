//! Bounded `O(1)` LRU `AES-128` key cache with direct `Zeroizing<[u8; 16]>` streaming,
//! failed-cell eviction, origin-pinned credential scoping, and anti-downgrade (`C3-043`).

use std::sync::Arc;

use tokio::sync::{Mutex, OnceCell};
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, ByteStream, ProbeOutcome};
use vortex_domain::{CanonicalUrl, OriginKey};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;
use zeroize::Zeroizing;

use crate::hls_crypto::HLS_AES128_KEY_LEN;
use crate::lru_map::BoundedLruMap;
use crate::models::MediaAuthContext;
use crate::segment_http::{build_stream_request, verify_final_url_no_downgrade};

/// Default bounded LRU capacity of [`AesKeyCache`] (`64` entries — `BP01 §2.3.4`).
pub const DEFAULT_AES_KEY_CACHE_CAPACITY: usize = 64;

/// Hard maximum capacity of [`AesKeyCache`] (`256` entries — `BP01 §4.3`).
pub const MAX_AES_KEY_CACHE_CAPACITY: usize = 256;

/// Origin and HTTPS scheme scope derived from a manifest `URL` (`TH-28`, `C3-043`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFetchScope {
    /// Canonical `scheme://host:port` of the originating manifest.
    pub manifest_origin: OriginKey,
    /// `true` when the originating manifest (or any prior hop) used `https://`.
    pub manifest_is_https: bool,
}

impl StreamFetchScope {
    /// Parses `raw_url` into a canonical [`StreamFetchScope`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`SecPolicyViolation`) if `raw_url` is not a valid canonical HTTP(S) URL.
    pub fn from_url(raw_url: &str, trace_id: TraceId) -> AppResult<Self> {
        let canonical = CanonicalUrl::parse_http(raw_url).map_err(|err| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Rejected unsafe manifest origin URL `{}`: {err}",
                    RedactedUrl::parse(raw_url)
                ),
            )
        })?;
        let manifest_is_https = canonical.url().scheme() == "https";
        Ok(Self {
            manifest_origin: canonical.into_origin_key(),
            manifest_is_https,
        })
    }
}

type CachedAesKey = Arc<Zeroizing<[u8; HLS_AES128_KEY_LEN]>>;
type KeyCacheLru = BoundedLruMap<(String, bool), Arc<OnceCell<CachedAesKey>>>;

/// Bounded single-flight in-memory LRU cache of zeroized 16-byte `AES-128` keys keyed by `URI`.
///
/// Plaintext keys are streamed directly into pre-zeroed [`Zeroizing`] buffers (zero un-zeroized
/// intermediate `Vec<u8>`), failed cells are evicted immediately on error, and live entries never
/// exceed `capacity` (`<= 256` — `C3-043`).
pub struct AesKeyCache {
    entries: Mutex<KeyCacheLru>,
}

impl Default for AesKeyCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_AES_KEY_CACHE_CAPACITY)
    }
}

impl std::fmt::Debug for AesKeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AesKeyCache").finish_non_exhaustive()
    }
}

impl AesKeyCache {
    /// Creates an empty [`AesKeyCache`] with [`DEFAULT_AES_KEY_CACHE_CAPACITY`] (`64`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`AesKeyCache`] with bounded `capacity` clamped to `1..=256`.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let bounded = capacity.clamp(1, MAX_AES_KEY_CACHE_CAPACITY);
        Self {
            entries: Mutex::new(BoundedLruMap::with_capacity(bounded)),
        }
    }

    /// Returns the current number of cached key entries.
    pub async fn len(&self) -> usize {
        self.entries.lock().await.len()
    }

    /// Returns `true` when the cache holds zero entries.
    pub async fn is_empty(&self) -> bool {
        self.entries.lock().await.is_empty()
    }

    /// Fetches `key_uri` at most once across concurrent workers using `key_uri`'s own origin scope.
    ///
    /// # Errors
    /// - `VTX-SEC-001`: non-`HTTP(S)` key `URI`, `https -> http` downgrade, or `TH-26` `SSRF` block.
    /// - `VTX-NET-005`: key response is not exactly `16` bytes (`< 16` or `>= 17`).
    /// - `VTX-NET-002` / `VTX-RES-*`: transport error or cancellation.
    pub async fn get_or_fetch(
        &self,
        key_uri: &str,
        byte_source: &Arc<dyn ByteSource>,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<Arc<Zeroizing<[u8; HLS_AES128_KEY_LEN]>>> {
        let scope = StreamFetchScope::from_url(key_uri, trace_id)?;
        self.get_or_fetch_scoped(key_uri, Some(&scope), byte_source, auth, cancel, trace_id)
            .await
    }

    /// Fetches `key_uri` enforcing `scope` (`manifest_origin` credential pinning & `https -> http`
    /// anti-downgrade — `C3-043`) and evicting failed [`OnceCell`] entries immediately on error.
    ///
    /// # Errors
    /// - `VTX-SEC-001`: non-`HTTP(S)` key `URI`, `https -> http` downgrade, or `TH-26` `SSRF` block.
    /// - `VTX-NET-005`: key response is not exactly `16` bytes (`< 16` or `>= 17`).
    /// - `VTX-NET-002` / `VTX-RES-*`: transport error or cancellation.
    pub async fn get_or_fetch_scoped(
        &self,
        key_uri: &str,
        scope: Option<&StreamFetchScope>,
        byte_source: &Arc<dyn ByteSource>,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<Arc<Zeroizing<[u8; HLS_AES128_KEY_LEN]>>> {
        let req = build_stream_request(key_uri, auth, scope, trace_id)?;
        let same_origin_auth =
            req.cookies.is_some() || req.authorization.is_some() || !req.headers.is_empty();
        let cache_key = (req.url.clone(), same_origin_auth);
        let require_https =
            scope.is_some_and(|s| s.manifest_is_https) || req.url.starts_with("https://");

        let cell = {
            let mut guard = self.entries.lock().await;
            if let Some(existing) = guard.get(&cache_key) {
                Arc::clone(existing)
            } else {
                let fresh = Arc::new(OnceCell::new());
                guard.insert(cache_key.clone(), Arc::clone(&fresh));
                fresh
            }
        };

        let result = cell
            .get_or_try_init(|| async {
                let key =
                    fetch_exact_aes128_key(byte_source, &req, require_https, cancel, trace_id)
                        .await?;
                Ok(Arc::new(key))
            })
            .await;

        match result {
            Ok(key) => Ok(Arc::clone(key)),
            Err(err) => {
                // Evict the failed cell strictly if it is still the active pointer in LRU.
                let mut guard = self.entries.lock().await;
                if guard
                    .peek(&cache_key)
                    .is_some_and(|stored| Arc::ptr_eq(stored, &cell))
                {
                    let _ = guard.remove(&cache_key);
                }
                Err(err)
            }
        }
    }
}

/// Streams an `AES-128` key directly into a pre-zeroed `Zeroizing<[u8; 16]>` stack buffer with
/// zero intermediate `Vec<u8>` allocations, mapping any body length `!= 16` to `VTX-NET-005` (`C3-043`).
async fn fetch_exact_aes128_key(
    byte_source: &Arc<dyn ByteSource>,
    req: &vortex_application::ResourceRequest,
    require_https: bool,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<Zeroizing<[u8; HLS_AES128_KEY_LEN]>> {
    if cancel.is_cancelled() {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            "Cancelled HLS AES-128 key fetch",
        ));
    }
    let probe = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled HLS AES-128 key probe",
            ));
        }
        res = byte_source.probe_and_stream(req) => res?,
    };
    let (info, stream) = match probe {
        ProbeOutcome::Transferable {
            info,
            initial_stream,
        } => (info, initial_stream),
        ProbeOutcome::FallbackToBrowser {
            reason,
            status_code,
            detail,
        } => {
            return Err(VortexError::coded(
                ErrorCode::ResLinkExpired,
                trace_id,
                format!(
                    "HLS key fetch fell back to browser ({}, HTTP {status_code}): {detail}",
                    reason.as_str()
                ),
            ));
        }
    };
    let _ = verify_final_url_no_downgrade(&info.final_url, require_https, trace_id)?;
    if let Some(sz) = info.total_size
        && sz != u64::try_from(HLS_AES128_KEY_LEN).unwrap_or(16)
    {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!(
                "HLS AES-128 key response must be exactly {HLS_AES128_KEY_LEN} bytes (declared {sz})"
            ),
        ));
    }
    read_exact_key_into_zeroizing(stream, cancel, trace_id).await
}

async fn read_exact_key_into_zeroizing(
    mut stream: Box<dyn ByteStream>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<Zeroizing<[u8; HLS_AES128_KEY_LEN]>> {
    let mut key_buf = Zeroizing::new([0_u8; HLS_AES128_KEY_LEN]);
    let mut written = 0_usize;

    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "Cancelled HLS AES-128 key body read",
                ));
            }
            chunk = stream.next_chunk() => chunk?,
        };
        let Some(chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        let Some(end) = written.checked_add(chunk.len()) else {
            return Err(malformed_key_len_err(trace_id, usize::MAX));
        };
        if end > HLS_AES128_KEY_LEN {
            return Err(malformed_key_len_err(trace_id, end));
        }
        if let Some(dst) = key_buf.get_mut(written..end) {
            dst.copy_from_slice(&chunk);
        }
        written = end;
    }

    if written != HLS_AES128_KEY_LEN {
        return Err(malformed_key_len_err(trace_id, written));
    }
    Ok(key_buf)
}

fn malformed_key_len_err(trace_id: TraceId, got: usize) -> VortexError {
    VortexError::coded(
        ErrorCode::NetMalformedResponse,
        trace_id,
        format!("HLS AES-128 key response must be exactly {HLS_AES128_KEY_LEN} bytes (got {got})"),
    )
}

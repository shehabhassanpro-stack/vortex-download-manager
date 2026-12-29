//! Network / `ByteSource` & zero-box [`ByteStream`] ports (`vortex-net`, `vortex-proto-ftp`, `C1-071`, `C1-076`, `C1-077`).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use vortex_domain::{ByteRange, Checksum, DownloadId, ResumeValidators};
use vortex_error::TraceId;
use vortex_observability::SecretString;

use crate::AppResult;

/// Kernel- or protocol-level RTT telemetry feeding BBR/Gradient2 concurrency (`§8.5` & `P1-T14` / `P1.7-T04` / `P1.8-T03`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportMetrics {
    /// Smoothed or latest RTT in microseconds (`WSAIoctl(SIO_TCP_INFO)` or protocol ping).
    pub rtt_us: Option<u64>,
    /// Windowed minimum RTT in microseconds (`60s` min-filter or `TCP_INFO_v1::MinRtt`).
    pub min_rtt_us: Option<u64>,
    /// `true` when traffic traverses an HTTP/SOCKS proxy (`127.0.0.1` socket RTT ignored).
    pub is_proxied: bool,
    /// `true` if connection came warm from the HTTP Keep-Alive / H2 pool.
    pub reused_connection: bool,
    /// `true` when the active stream negotiated `HTTP/2` over `ALPN: h2` (`P1.7-T04`).
    pub is_http2: bool,
    /// Connected remote peer IP address (`Multi-IP CDN Slow-Edge Quarantine` — `P1.8-T03` / `ADR-022`).
    #[serde(default)]
    pub remote_ip: Option<IpAddr>,
}

/// Reason why `probe_and_stream` declined takeover so the browser continues seamlessly via `suggest()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    /// Cloudflare / WAF TLS JA3/JA4 fingerprint bound (`403`/`503` challenge).
    WafTlsBound,
    /// Single-use download token already consumed by browser's initial `GET` (`403`/`410`).
    SingleUseToken,
    /// Interactive session/authentication challenge (`401`/`407`).
    AuthChallenge,
}

impl FallbackReason {
    /// Wire identifier returned in `DownloadHandoffAck.fallback_reason`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WafTlsBound => "waf_tls_bound",
            Self::SingleUseToken => "single_use_token",
            Self::AuthChallenge => "auth_challenge",
        }
    }
}

/// Outbound network request context carrying redacted-safe [`SecretString`] credentials.
#[derive(Debug, Clone)]
pub struct ResourceRequest {
    /// Owning download ID.
    pub download_id: DownloadId,
    /// Target URL (`http://`, `https://`, `ftp://`, or `ftps://`).
    pub url: String,
    /// Optional `Referer`.
    pub referrer: Option<String>,
    /// Optional CHIPS `top_level_site`.
    pub top_level_site: Option<String>,
    /// Preserved browser `User-Agent`.
    pub user_agent: Option<String>,
    /// Additional non-secret HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Zeroized cookie header (`normal + CHIPS`).
    pub cookies: Option<SecretString>,
    /// Zeroized `Authorization` header.
    pub authorization: Option<SecretString>,
    /// Recorded validators for RFC 9110 `If-Range` / `206` verification.
    pub validators: ResumeValidators,
    /// Distributed correlation trace ID.
    pub trace_id: TraceId,
    /// Whether this request originated from a fresh live browser handoff (`403`/`410` -> `FallbackToBrowser`).
    pub is_browser_handoff: bool,
    /// Explicit user opt-in allowing redirects to private/loopback IPs (strictly `false` by default — `TH-04`).
    pub allow_private_redirect: bool,
    /// Optional per-request byte ceiling for each HTTP `Range` lease (e.g., `9 MiB` for
    /// `googlevideo.com` anti-throttle bypass — `P2-T08a`). `None` uses default adaptive sizing.
    pub max_chunk_lease_bytes: Option<u64>,
}

impl ResourceRequest {
    /// Creates a baseline [`ResourceRequest`] for `download_id` and `url`.
    #[must_use]
    pub fn new(download_id: DownloadId, url: impl Into<String>, trace_id: TraceId) -> Self {
        Self {
            download_id,
            url: url.into(),
            referrer: None,
            top_level_site: None,
            user_agent: None,
            headers: BTreeMap::new(),
            cookies: None,
            authorization: None,
            validators: ResumeValidators::default(),
            trace_id,
            is_browser_handoff: false,
            allow_private_redirect: false,
            max_chunk_lease_bytes: None,
        }
    }
}

/// Metadata discovered during `probe_and_stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceInfo {
    /// Final pinned URL after safe redirects (`<= 10`).
    pub final_url: String,
    /// Total resource byte length (`None` for chunked / unbounded).
    pub total_size: Option<u64>,
    /// `true` if server honored `Range: bytes=0-` with `206 Partial Content`.
    pub supports_range: bool,
    /// Cleaned `Content-Type`.
    pub mime_type: Option<String>,
    /// Sanitized filename parsed from `Content-Disposition` (RFC 6266 / 5987 / 2047).
    pub suggested_filename: Option<String>,
    /// Pre-sanitization filename from `Content-Disposition` so `TH-30` can detect `RTLO`/bidi spoofing.
    pub raw_suggested_filename: Option<String>,
    /// Extracted `ETag`, `Last-Modified` (+ `Date`), and `Content-Length`.
    pub validators: ResumeValidators,
    /// Optional server-advertised digest (`Repr-Digest` / `Content-MD5`).
    pub server_checksum: Option<Checksum>,
    /// Initial socket RTT metrics.
    pub transport_metrics: TransportMetrics,
}

/// Zero-box poll-based streaming byte reader over an open response or `16 MiB` probe buffer (`C1-076`).
///
/// Eliminates per-chunk `#[async_trait]` `Box::pin` heap allocation on hot 10 Gbps data paths.
pub trait ByteStream: Send + Unpin {
    /// Polls the next Zero-Copy [`Bytes`] chunk (`Poll::Ready(Ok(None))` at clean EOF).
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>>;

    /// Latest kernel/protocol RTT snapshot on the underlying socket.
    fn transport_metrics(&self) -> TransportMetrics;

    /// Bounds an unbounded probe stream (`Range: bytes=0-`) to stop pumping past `stop_offset`
    /// once Worker #1's tail is stolen by a peer (`P1.7-T03` / `C1-071` — explicit impl required).
    fn set_stop_offset(&self, stop_offset: u64);
}

/// Zero-allocation stack [`Future`] driving [`ByteStream::poll_next_chunk`] (`C1-076`).
pub struct NextChunkFuture<'a, S: ByteStream + ?Sized> {
    stream: &'a mut S,
}

impl<S: ByteStream + ?Sized> Future for NextChunkFuture<'_, S> {
    type Output = AppResult<Option<Bytes>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.stream).poll_next_chunk(cx)
    }
}

impl dyn ByteStream + '_ {
    /// Reads the next Zero-Copy [`Bytes`] chunk with ZERO per-chunk heap allocation (`C1-076`).
    pub fn next_chunk(&mut self) -> NextChunkFuture<'_, Self> {
        NextChunkFuture { stream: self }
    }
}

/// Extension trait offering `.next_chunk().await` on concrete `S: ByteStream` types with ZERO boxing (`C1-076`).
pub trait ByteStreamExt: ByteStream {
    /// Reads the next Zero-Copy [`Bytes`] chunk with ZERO per-chunk heap allocation.
    fn next_chunk(&mut self) -> NextChunkFuture<'_, Self> {
        NextChunkFuture { stream: self }
    }
}

impl<T: ByteStream + ?Sized> ByteStreamExt for T {}

/// Free-function zero-box helper awaiting [`ByteStream::poll_next_chunk`] (`BP03 §2.1.8` / `C1-076`).
///
/// # Errors
/// Propagates any transport or stall watchdog [`vortex_error::VortexError`] from `stream`.
pub async fn next_stream_chunk<S: ByteStream + ?Sized>(stream: &mut S) -> AppResult<Option<Bytes>> {
    std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next_chunk(cx)).await
}

/// Outcome of `ByteSource::probe_and_stream` (`§8.2` & `P1-T15`).
pub enum ProbeOutcome {
    /// Probe succeeded; `initial_stream` continues streaming from byte `0` (buffered up to `16 MiB`)
    /// so Worker #1 starts with **`0ms` wasted latency**!
    Transferable {
        /// Discovered resource metadata.
        info: Box<ResourceInfo>,
        /// Live open stream starting at offset `0`.
        initial_stream: Box<dyn ByteStream>,
    },
    /// WAF TLS lock (`403`/`503`) or single-use token (`410`) detected on browser handoff;
    /// Extension must call `suggest()` so browser finishes on its original open TCP socket!
    FallbackToBrowser {
        /// Structured fallback classification.
        reason: FallbackReason,
        /// HTTP status code received.
        status_code: u16,
        /// Sanitized diagnostic note.
        detail: String,
    },
}

impl std::fmt::Debug for ProbeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transferable { info, .. } => f
                .debug_struct("Transferable")
                .field("info", info)
                .finish_non_exhaustive(),
            Self::FallbackToBrowser {
                reason,
                status_code,
                detail,
            } => f
                .debug_struct("FallbackToBrowser")
                .field("reason", reason)
                .field("status_code", status_code)
                .field("detail", detail)
                .finish(),
        }
    }
}

/// Network protocol adapter port (`HTTP/1.1-2`, `FTP`/`FTPS`, and later `SFTP`).
#[async_trait]
pub trait ByteSource: Send + Sync {
    /// Sends a single `GET Range: bytes=0-` (`Accept-Encoding: identity`), classifies WAF/token
    /// fallbacks, and keeps the live stream open for Worker #1 (`0ms` start).
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome>;

    /// Opens a bounded or ranged stream `[range.start, range.end)` applying RFC 9110 `If-Range`
    /// and programmatic `206` validator verification.
    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)>;

    /// Reports a persistently slow CDN Edge IP (`< 25%` of peer median for `>= 4s`) so the
    /// transport pool temporarily quarantines it (`P1.8-T03` / `C1-071` — no silent no-op default).
    fn report_slow_peer(&self, ip: IpAddr);

    /// Quarantines a degraded remote peer IP strictly within the matching protocol `scheme`
    /// (`"http"`/`"https"` vs `"ftp"`/`"ftps"`) for `ttl` (`C1-077`).
    fn quarantine_slow_peer(&self, scheme: &str, ip: IpAddr, ttl: Duration);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    struct VecStream(VecDeque<Bytes>);

    impl ByteStream for VecStream {
        fn poll_next_chunk(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<AppResult<Option<Bytes>>> {
            Poll::Ready(Ok(self.0.pop_front()))
        }

        fn transport_metrics(&self) -> TransportMetrics {
            TransportMetrics::default()
        }

        fn set_stop_offset(&self, _stop_offset: u64) {}
    }

    #[tokio::test]
    async fn fallback_reason_request_defaults_and_zero_box_stream_work() {
        assert_eq!(FallbackReason::WafTlsBound.as_str(), "waf_tls_bound");
        assert_eq!(FallbackReason::SingleUseToken.as_str(), "single_use_token");
        assert_eq!(FallbackReason::AuthChallenge.as_str(), "auth_challenge");

        let req = ResourceRequest::new(
            DownloadId::new(),
            "https://example.com/a.bin",
            TraceId::new(),
        );
        assert!(!req.is_browser_handoff);
        assert!(!req.allow_private_redirect);

        let mut stream = VecStream(VecDeque::from([
            Bytes::from_static(b"hello"),
            Bytes::from_static(b"world"),
        ]));
        assert_eq!(
            next_stream_chunk(&mut stream).await.unwrap(),
            Some(Bytes::from_static(b"hello"))
        );
        assert_eq!(
            stream.next_chunk().await.unwrap(),
            Some(Bytes::from_static(b"world"))
        );
        assert_eq!(stream.next_chunk().await.unwrap(), None);
    }
}

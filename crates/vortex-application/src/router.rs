//! Scheme-dispatching zero-extra-box [`ProtocolRouterByteSource`] (`P2-T06`, `C1-077`).
//!
//! Lives in Level 2 (`vortex-application`) and operates strictly over `Arc<dyn ByteSource>`,
//! preserving complete decoupling between sibling Level 3 adapters (`vortex-net` and
//! `vortex-proto-ftp`) with zero extra `Box::pin` double-boxing on dispatch.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use vortex_domain::{ByteRange, CanonicalUrl};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::AppResult;
use crate::ports::{ByteSource, ByteStream, ProbeOutcome, ResourceRequest, TransportMetrics};

/// Dispatches [`ByteSource`] requests by canonical URL scheme (`http`/`https` -> HTTP adapter,
/// `ftp`/`ftps` -> FTP adapter, all other schemes/UNC/malformed URLs -> redacted `VTX-SEC-001`).
#[derive(Clone)]
pub struct ProtocolRouterByteSource {
    http: Arc<dyn ByteSource>,
    ftp: Arc<dyn ByteSource>,
}

impl std::fmt::Debug for ProtocolRouterByteSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolRouterByteSource")
            .field("schemes", &["http", "https", "ftp", "ftps"])
            .finish_non_exhaustive()
    }
}

impl ProtocolRouterByteSource {
    /// Creates a new [`ProtocolRouterByteSource`] routing `http`/`https` to `http` and
    /// `ftp`/`ftps` to `ftp`.
    #[must_use]
    pub fn new(http: Arc<dyn ByteSource>, ftp: Arc<dyn ByteSource>) -> Self {
        Self { http, ftp }
    }

    fn select_adapter(&self, raw_url: &str, trace_id: TraceId) -> AppResult<&dyn ByteSource> {
        let canonical = CanonicalUrl::parse_download(raw_url, true).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Invalid or unsupported URL rejected by protocol router; only canonical http/https/ftp/ftps URLs are allowed (TH-03)",
            )
        })?;

        match canonical.url().scheme() {
            "http" | "https" => Ok(self.http.as_ref()),
            "ftp" | "ftps" => Ok(self.ftp.as_ref()),
            _ => Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Unsupported URL scheme rejected by protocol router; only http/https/ftp/ftps are allowed (TH-03)",
            )),
        }
    }
}

impl ByteSource for ProtocolRouterByteSource {
    fn probe_and_stream<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 ResourceRequest,
    ) -> Pin<Box<dyn Future<Output = AppResult<ProbeOutcome>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        match self.select_adapter(&req.url, req.trace_id) {
            Ok(adapter) => adapter.probe_and_stream(req),
            Err(err) => Box::pin(std::future::ready(Err(err))),
        }
    }

    fn open_range<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 ResourceRequest,
        range: ByteRange,
    ) -> Pin<
        Box<
            dyn Future<Output = AppResult<(Box<dyn ByteStream>, TransportMetrics)>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        match self.select_adapter(&req.url, req.trace_id) {
            Ok(adapter) => adapter.open_range(req, range),
            Err(err) => Box::pin(std::future::ready(Err(err))),
        }
    }

    fn report_slow_peer(&self, ip: IpAddr) {
        self.http.report_slow_peer(ip);
        self.ftp.report_slow_peer(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: IpAddr, ttl: Duration) {
        match scheme.trim().to_ascii_lowercase().as_str() {
            "http" | "https" => self.http.quarantine_slow_peer(scheme, ip, ttl),
            "ftp" | "ftps" => self.ftp.quarantine_slow_peer(scheme, ip, ttl),
            _ => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use async_trait::async_trait;
    use bytes::Bytes;
    use vortex_domain::{DownloadId, ResumeValidators};

    use super::*;
    use crate::ports::ResourceInfo;

    struct EmptyStream;

    impl ByteStream for EmptyStream {
        fn poll_next_chunk(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<AppResult<Option<Bytes>>> {
            Poll::Ready(Ok(None))
        }

        fn transport_metrics(&self) -> TransportMetrics {
            TransportMetrics::default()
        }

        fn set_stop_offset(&self, _stop_offset: u64) {}
    }

    struct CountingByteSource {
        label: &'static str,
        probes: AtomicUsize,
        ranges: AtomicUsize,
        slow_peers: AtomicUsize,
        quarantines: AtomicUsize,
    }

    impl CountingByteSource {
        fn new(label: &'static str) -> Self {
            Self {
                label,
                probes: AtomicUsize::new(0),
                ranges: AtomicUsize::new(0),
                slow_peers: AtomicUsize::new(0),
                quarantines: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl ByteSource for CountingByteSource {
        async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
            self.probes.fetch_add(1, Ordering::Relaxed);
            Ok(ProbeOutcome::Transferable {
                info: Box::new(ResourceInfo {
                    final_url: format!("{}:{}", self.label, req.url),
                    total_size: Some(16),
                    supports_range: true,
                    mime_type: None,
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                }),
                initial_stream: Box::new(EmptyStream),
            })
        }

        async fn open_range(
            &self,
            _req: &ResourceRequest,
            _range: ByteRange,
        ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
            self.ranges.fetch_add(1, Ordering::Relaxed);
            Ok((Box::new(EmptyStream), TransportMetrics::default()))
        }

        fn report_slow_peer(&self, _ip: IpAddr) {
            self.slow_peers.fetch_add(1, Ordering::Relaxed);
        }

        fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {
            self.quarantines.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn routes_http_https_to_http_ftp_ftps_to_ftp_and_rejects_others() {
        let http = Arc::new(CountingByteSource::new("http-backend"));
        let ftp = Arc::new(CountingByteSource::new("ftp-backend"));
        let router = ProtocolRouterByteSource::new(http.clone(), ftp.clone());
        let range = ByteRange::new(0, 8, TraceId::new()).unwrap();

        for url in ["http://example.com/a.bin", "HTTPS://example.com/b.bin"] {
            let req = ResourceRequest::new(DownloadId::new(), url, TraceId::new());
            let ProbeOutcome::Transferable { info, .. } =
                router.probe_and_stream(&req).await.unwrap()
            else {
                unreachable!("mock always returns Transferable");
            };
            assert!(info.final_url.starts_with("http-backend:"));
            let _ = router.open_range(&req, range).await.unwrap();
        }
        assert_eq!(http.probes.load(Ordering::Relaxed), 2);
        assert_eq!(http.ranges.load(Ordering::Relaxed), 2);
        assert_eq!(ftp.probes.load(Ordering::Relaxed), 0);

        for url in [
            "ftp://mirror.example.org/pub/a.iso",
            "FTPS://secure.example.org:990/b.tar.gz",
        ] {
            let req = ResourceRequest::new(DownloadId::new(), url, TraceId::new());
            let ProbeOutcome::Transferable { info, .. } =
                router.probe_and_stream(&req).await.unwrap()
            else {
                unreachable!("mock always returns Transferable");
            };
            assert!(info.final_url.starts_with("ftp-backend:"));
            let _ = router.open_range(&req, range).await.unwrap();
        }
        assert_eq!(ftp.probes.load(Ordering::Relaxed), 2);
        assert_eq!(ftp.ranges.load(Ordering::Relaxed), 2);

        for forbidden in [
            "file:///C:/Windows/win.ini",
            r"\\attacker\share\payload.exe",
            "//attacker/share/payload.exe",
            "javascript:alert(1)",
            "data:text/plain;base64,QQ==",
            "sftp://host.example/a.bin",
            "http:missing-slashes",
            "http://good.test\\@evil.test/a.bin",
            "https://example.com:0/a.bin",
            "",
        ] {
            let req = ResourceRequest::new(DownloadId::new(), forbidden, TraceId::new());
            let err = router.probe_and_stream(&req).await.unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::SecPolicyViolation,
                "expected VTX-SEC-001 for `{forbidden}`"
            );
            let range_err = router.open_range(&req, range).await.err().unwrap();
            assert_eq!(range_err.code(), ErrorCode::SecPolicyViolation);
        }

        let ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        router.quarantine_slow_peer("https", ip, Duration::from_secs(60));
        assert_eq!(http.quarantines.load(Ordering::Relaxed), 1);
        assert_eq!(ftp.quarantines.load(Ordering::Relaxed), 0);

        router.quarantine_slow_peer("ftps", ip, Duration::from_secs(60));
        assert_eq!(http.quarantines.load(Ordering::Relaxed), 1);
        assert_eq!(ftp.quarantines.load(Ordering::Relaxed), 1);

        router.quarantine_slow_peer("gopher", ip, Duration::from_secs(60));
        assert_eq!(http.quarantines.load(Ordering::Relaxed), 1);
        assert_eq!(ftp.quarantines.load(Ordering::Relaxed), 1);

        router.report_slow_peer(ip);
        assert_eq!(http.slow_peers.load(Ordering::Relaxed), 1);
        assert_eq!(ftp.slow_peers.load(Ordering::Relaxed), 1);
    }
}

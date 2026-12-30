//! Lifetime-guarded kernel TCP RTT reader (`WSAIoctl(SIO_TCP_INFO)` `v1` -> `v0` fallback) and
//! canonical `vortex_domain::WindowedMinFilter` delegation (`C3-002`, `C3-011`, `W3-T01`, `W3-R3-06`).
//!
//! `TrackedTcpStream` revokes the shared `WinSock` `SOCKET` descriptor under an exclusive write lock
//! **strictly before** `TcpStream::drop` invokes `closesocket`, preventing descriptor-reuse (`ABA`)
//! races across cloned [`SocketMetricsProbe`] handles.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use vortex_application::TransportMetrics;

/// Re-export of the canonical Kathleen Nichols 3-point `60s` minimum filter from `vortex-domain`
/// (`C3-011` / `W3-R3-06`).
#[cfg(any(test, feature = "test-utils"))]
pub use vortex_domain::DEFAULT_MIN_RTT_WINDOW_NS;
pub use vortex_domain::WindowedMinFilter;

/// Converts millisecond timestamp `now_ms` into monotonic nanoseconds for [`WindowedMinFilter`].
#[must_use]
fn ms_to_mono_ns(now_ms: i64) -> u64 {
    u64::try_from(now_ms.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000_000)
}

/// Pure validator for `WSAIoctl(SIO_TCP_INFO)` output length and RTT fields (`C3-002`).
#[must_use]
pub(crate) fn extract_tcp_info_sample(
    rtt_us: u32,
    min_rtt_us: u32,
    bytes_returned: u32,
    expected_struct_bytes: usize,
) -> Option<(u64, Option<u64>)> {
    if (bytes_returned as usize) < expected_struct_bytes || rtt_us == 0 || rtt_us == u32::MAX {
        return None;
    }
    let min_opt = (min_rtt_us > 0 && min_rtt_us < u32::MAX).then_some(u64::from(min_rtt_us));
    Some((u64::from(rtt_us), min_opt))
}

/// Shared socket telemetry handle attached to every pooled connection so [`TransportMetrics`] can
/// be sampled safely without owning the [`TcpStream`] (`C3-002` / `INV-FFI-1`).
#[derive(Debug, Clone)]
pub struct SocketMetricsProbe {
    #[cfg(windows)]
    socket_slot: Arc<RwLock<Option<u64>>>,
    #[cfg(not(windows))]
    socket_slot: Arc<RwLock<Option<()>>>,
    ioctl_calls: Arc<AtomicU64>,
    remote_ip: Option<IpAddr>,
    is_proxied: bool,
    reused: bool,
    is_http2: bool,
    min_filter: Arc<Mutex<WindowedMinFilter>>,
    fallback_header_rtt_us: Option<u64>,
}

/// Ownership-coupled wrapper around [`TcpStream`] that revokes the raw OS socket descriptor in
/// [`SocketMetricsProbe`] **strictly before** `TcpStream::drop` executes `closesocket` (`C3-002`).
pub struct TrackedTcpStream {
    inner: Option<TcpStream>,
    probe: SocketMetricsProbe,
}

impl std::fmt::Debug for TrackedTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackedTcpStream")
            .field("alive", &self.inner.is_some())
            .field("remote_ip", &self.probe.remote_ip)
            .finish()
    }
}

impl TrackedTcpStream {
    /// Wraps a connected [`TcpStream`] and returns `(TrackedTcpStream, SocketMetricsProbe)`
    /// bound by a pre-close revocation guard (`INV-FFI-1`).
    #[must_use]
    pub fn new(
        stream: TcpStream,
        is_proxied: bool,
        reused: bool,
        min_filter: Arc<Mutex<WindowedMinFilter>>,
        fallback_header_rtt_us: Option<u64>,
    ) -> (Self, SocketMetricsProbe) {
        let remote_ip = stream.peer_addr().ok().map(|sa| sa.ip());
        #[cfg(windows)]
        let socket_slot = {
            use std::os::windows::io::AsRawSocket;
            Arc::new(RwLock::new(Some(stream.as_raw_socket())))
        };
        #[cfg(not(windows))]
        let socket_slot = Arc::new(RwLock::new(Some(())));

        let probe = SocketMetricsProbe {
            socket_slot,
            ioctl_calls: Arc::new(AtomicU64::new(0)),
            remote_ip,
            is_proxied,
            reused,
            is_http2: false,
            min_filter,
            fallback_header_rtt_us,
        };
        let tracked = Self {
            inner: Some(stream),
            probe: probe.clone(),
        };
        (tracked, probe)
    }

    /// Returns a cloned [`SocketMetricsProbe`] tied to this stream's lifetime.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn probe(&self) -> SocketMetricsProbe {
        self.probe.clone()
    }

    /// Peer IP address observed when wrapping the stream, if available.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn remote_ip(&self) -> Option<IpAddr> {
        self.probe.remote_ip
    }
}

impl Drop for TrackedTcpStream {
    fn drop(&mut self) {
        // CRITICAL ORDERING (`INV-FFI-1` / `C3-002`): Acquire exclusive write lock and clear
        // `socket_slot = None` BEFORE dropping `self.inner` (`closesocket`), guaranteeing any
        // concurrent `WSAIoctl` reader completes while the OS socket is still open.
        self.probe.revoke_socket_before_close();
        let _ = self.inner.take();
    }
}

impl AsyncRead for TrackedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(stream) => Pin::new(stream).poll_read(cx, buf),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TrackedTcpStream already closed",
            ))),
        }
    }
}

impl AsyncWrite for TrackedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.as_mut() {
            Some(stream) => Pin::new(stream).poll_write(cx, buf),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TrackedTcpStream already closed",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(stream) => Pin::new(stream).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(stream) => Pin::new(stream).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl SocketMetricsProbe {
    /// Creates a protocol-only [`SocketMetricsProbe`] (no raw OS socket handle) for proxied
    /// links, non-Windows paths, or deterministic RTT unit tests (`W3-R3-06`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn new_protocol_only(
        remote_ip: Option<IpAddr>,
        is_proxied: bool,
        reused: bool,
        min_filter: Arc<Mutex<WindowedMinFilter>>,
        fallback_header_rtt_us: Option<u64>,
    ) -> Self {
        Self {
            socket_slot: Arc::new(RwLock::new(None)),
            ioctl_calls: Arc::new(AtomicU64::new(0)),
            remote_ip,
            is_proxied,
            reused,
            is_http2: false,
            min_filter,
            fallback_header_rtt_us,
        }
    }

    /// Marks whether this connection negotiated `HTTP/2` (`ALPN: h2`).
    #[must_use]
    pub const fn with_http2(mut self, is_http2: bool) -> Self {
        self.is_http2 = is_http2;
        self
    }

    /// Marks this connection handle as warm/reused from the Keep-Alive / H2 pool.
    #[must_use]
    pub fn mark_reused(&self, header_rtt_us: Option<u64>) -> Self {
        let mut copy = self.clone();
        copy.reused = true;
        copy.fallback_header_rtt_us = header_rtt_us.or(self.fallback_header_rtt_us);
        copy
    }

    /// Returns `true` once the owning [`TrackedTcpStream`] has revoked its OS socket descriptor.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn is_socket_revoked(&self) -> bool {
        let slot = self
            .socket_slot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.is_none()
    }

    /// Total number of `WSAIoctl(SIO_TCP_INFO)` kernel invocations executed by this probe lineage.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn ioctl_call_count(&self) -> u64 {
        self.ioctl_calls.load(Ordering::Acquire)
    }

    /// Revokes the raw socket descriptor under an exclusive write lock prior to `closesocket`.
    pub(crate) fn revoke_socket_before_close(&self) {
        let mut slot = self
            .socket_slot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = None;
    }

    /// Samples RTT (`WSAIoctl(SIO_TCP_INFO)` on live direct Windows sockets; canonical `60s`
    /// [`WindowedMinFilter`] fallback when proxied, revoked, or on non-Windows targets).
    #[must_use]
    pub fn sample(&self, now_ms: i64) -> TransportMetrics {
        let sample_ns = ms_to_mono_ns(now_ms);
        #[cfg(windows)]
        if !self.is_proxied
            && let Some((rtt_us, kernel_min_us)) = self.query_kernel_tcp_info()
        {
            let obs_for_min = kernel_min_us.unwrap_or(rtt_us);
            let min_rtt_us = self.observe_min_filter(obs_for_min, sample_ns);
            return TransportMetrics {
                rtt_us: Some(rtt_us),
                min_rtt_us: Some(min_rtt_us),
                is_proxied: false,
                reused_connection: self.reused,
                is_http2: self.is_http2,
                remote_ip: self.remote_ip,
            };
        }

        if let Some(proto_rtt) = self.fallback_header_rtt_us {
            let min_us = self.observe_min_filter(proto_rtt, sample_ns);
            return TransportMetrics {
                rtt_us: Some(proto_rtt),
                min_rtt_us: Some(min_us),
                is_proxied: self.is_proxied,
                reused_connection: self.reused,
                is_http2: self.is_http2,
                remote_ip: self.remote_ip,
            };
        }

        let current_min = self
            .min_filter
            .lock()
            .ok()
            .and_then(|f| f.current_min_at(sample_ns));
        TransportMetrics {
            rtt_us: None,
            min_rtt_us: current_min,
            is_proxied: self.is_proxied,
            reused_connection: self.reused,
            is_http2: self.is_http2,
            remote_ip: self.remote_ip,
        }
    }

    /// Records a protocol-level RTT measurement (e.g., header-to-header RTT) into the shared
    /// `60s` [`WindowedMinFilter`] and returns updated [`TransportMetrics`] (`W3-R3-06`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample_with_protocol_rtt(&self, proto_rtt_us: u64, now_ms: i64) -> TransportMetrics {
        let sample_ns = ms_to_mono_ns(now_ms);
        let min_us = self.observe_min_filter(proto_rtt_us, sample_ns);
        TransportMetrics {
            rtt_us: Some(proto_rtt_us),
            min_rtt_us: Some(min_us),
            is_proxied: self.is_proxied,
            reused_connection: self.reused,
            is_http2: self.is_http2,
            remote_ip: self.remote_ip,
        }
    }

    fn observe_min_filter(&self, rtt_us: u64, sample_ns: u64) -> u64 {
        let clamped = rtt_us.max(1);
        self.min_filter
            .lock()
            .ok()
            .map_or(clamped, |mut f| f.observe(clamped, sample_ns))
    }

    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn query_kernel_tcp_info(&self) -> Option<(u64, Option<u64>)> {
        use windows_sys::Win32::Networking::WinSock::{
            SIO_TCP_INFO, SOCKET, TCP_INFO_v0, TCP_INFO_v1, WSAIoctl,
        };

        // Hold shared read lock for the entire synchronous `WSAIoctl` call so `TrackedTcpStream::drop`
        // cannot invoke `closesocket` until this syscall returns (`INV-FFI-1`).
        let slot_guard = self
            .socket_slot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let raw_socket = (*slot_guard)?;

        let sock: SOCKET = usize::try_from(raw_socket).ok()?;
        self.ioctl_calls.fetch_add(1, Ordering::AcqRel);

        let mut info_version_v1: u32 = 1;
        let mut info_v1 = TCP_INFO_v1::default();
        let mut bytes_returned: u32 = 0;

        // SAFETY: `slot_guard` holds a shared read lock proving `TrackedTcpStream` has not yet closed
        // `sock`; `info_version_v1` (4B) and `info_v1` (`TCP_INFO_v1`) match Win32 `SIO_TCP_INFO`.
        let rc_v1 = unsafe {
            WSAIoctl(
                sock,
                SIO_TCP_INFO,
                (&raw mut info_version_v1).cast(),
                u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
                (&raw mut info_v1).cast(),
                u32::try_from(std::mem::size_of::<TCP_INFO_v1>()).unwrap_or(0),
                &raw mut bytes_returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if rc_v1 == 0
            && let Some(sample) = extract_tcp_info_sample(
                info_v1.RttUs,
                info_v1.MinRttUs,
                bytes_returned,
                std::mem::size_of::<TCP_INFO_v1>(),
            )
        {
            return Some(sample);
        }

        let mut info_version_v0: u32 = 0;
        let mut info_v0 = TCP_INFO_v0::default();
        bytes_returned = 0;

        // SAFETY: `slot_guard` still guards `sock` alive; `info_version_v0` (4B) and `info_v0`
        // (`TCP_INFO_v0`) match Win32 `SIO_TCP_INFO` v0 output contract.
        let rc_v0 = unsafe {
            WSAIoctl(
                sock,
                SIO_TCP_INFO,
                (&raw mut info_version_v0).cast(),
                u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
                (&raw mut info_v0).cast(),
                u32::try_from(std::mem::size_of::<TCP_INFO_v0>()).unwrap_or(0),
                &raw mut bytes_returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if rc_v0 == 0 {
            return extract_tcp_info_sample(
                info_v0.RttUs,
                info_v0.MinRttUs,
                bytes_returned,
                std::mem::size_of::<TCP_INFO_v0>(),
            );
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::net::{TcpListener, TcpStream};
    use vortex_domain::{Clock, FakeClock};

    use super::*;

    #[test]
    fn tcp_info_extractor_enforces_struct_size_and_extracts_v0_min_rtt() {
        assert_eq!(extract_tcp_info_sample(25_000, 12_000, 16, 128), None);
        assert_eq!(extract_tcp_info_sample(0, 12_000, 128, 128), None);
        assert_eq!(extract_tcp_info_sample(u32::MAX, 12_000, 128, 128), None);
        assert_eq!(
            extract_tcp_info_sample(25_000, u32::MAX, 128, 128),
            Some((25_000, None))
        );
        assert_eq!(
            extract_tcp_info_sample(25_000, 12_000, 128, 128),
            Some((25_000, Some(12_000)))
        );
    }

    #[test]
    fn w3_r3_06_probe_delegates_to_canonical_60s_windowed_min_filter() {
        let clock = FakeClock::new(0);
        let filter = Arc::new(Mutex::new(WindowedMinFilter::new(
            DEFAULT_MIN_RTT_WINDOW_NS,
        )));
        let probe = SocketMetricsProbe::new_protocol_only(None, true, false, filter, None);

        assert_eq!(
            probe
                .sample_with_protocol_rtt(25_000, clock.now_unix_ms())
                .min_rtt_us,
            Some(25_000)
        );
        for _ in 0..3 {
            clock.advance_ms(16_000);
            assert_eq!(
                probe
                    .sample_with_protocol_rtt(80_000, clock.now_unix_ms())
                    .min_rtt_us,
                Some(25_000)
            );
        }
        clock.advance_ms(13_000); // t = 61s
        assert_eq!(
            probe
                .sample_with_protocol_rtt(80_000, clock.now_unix_ms())
                .min_rtt_us,
            Some(80_000)
        );
    }

    #[tokio::test]
    async fn w3_t01_tracked_tcp_stream_revokes_socket_before_close_under_multithreaded_sampling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });

        let filter = Arc::new(Mutex::new(WindowedMinFilter::default()));
        let raw_stream = TcpStream::connect(addr).await.unwrap();
        let (tracked, probe) =
            TrackedTcpStream::new(raw_stream, false, false, filter.clone(), None);

        let live = probe.sample(1_000);
        #[cfg(windows)]
        {
            assert!(live.rtt_us.is_some());
            assert!(live.min_rtt_us.is_some());
            assert!(filter.lock().unwrap().current_min().is_some());
            assert_eq!(probe.ioctl_call_count(), 1);
        }
        assert!(!probe.is_socket_revoked());

        // Drop TrackedTcpStream -> revokes raw socket BEFORE closesocket!
        drop(tracked);
        assert!(probe.is_socket_revoked());
        let ioctls_before_reuse = probe.ioctl_call_count();

        // Open brand-new unrelated sockets that may reuse OS socket descriptors.
        let mut decoys = Vec::new();
        for _ in 0..8 {
            decoys.push(TcpStream::connect(addr).await.unwrap());
        }

        // Sample concurrently from 4 OS threads -> 0 WSAIoctl calls on closed/recycled handles!
        let mut threads = Vec::new();
        for t in 0..4_i64 {
            let p = probe.clone();
            threads.push(std::thread::spawn(move || {
                for step in 0..25_i64 {
                    let m = p.sample(2_000 + t * 100 + step);
                    assert!(m.rtt_us.is_none());
                }
            }));
        }
        for th in threads {
            th.join().unwrap();
        }
        assert_eq!(
            probe.ioctl_call_count(),
            ioctls_before_reuse,
            "0 WSAIoctl calls permitted after TrackedTcpStream::drop"
        );

        drop(decoys);
        accept_task.abort();
    }
}

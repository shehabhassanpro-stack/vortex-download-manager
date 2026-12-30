//! High-BDP `HTTP/2` connection pool (`16 MiB` stream / `64 MiB` connection windows,
//! `adaptive_window(false)`), RAII [`Http2StreamLease`], and per-`PoolKey` single-flight
//! cold-dial coalescing (`C3-004`, `C3-005`, `C3-008`).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Empty;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

#[cfg(any(test, feature = "test-utils"))]
use super::OriginKey;
use super::PoolKey;
use crate::lru_pin::{BoundedLruMap, MAX_ACTIVE_HTTP2_ORIGINS};
use crate::metrics::SocketMetricsProbe;

/// High-BDP HTTP/2 per-stream flow-control window (`16 MiB` — `C3-004` / `ADR-021`).
pub const HTTP2_STREAM_WINDOW_BYTES: u32 = 16 * 1024 * 1024;

/// High-BDP HTTP/2 connection-level flow-control window (`64 MiB` — `C3-004` / `ADR-021`).
pub const HTTP2_CONN_WINDOW_BYTES: u32 = 64 * 1024 * 1024;

/// HTTP/2 max frame size (`64 KiB` frames — `C3-004` / `BP03 §2.3.3`).
const HTTP2_MAX_FRAME_SIZE_BYTES: u32 = 64 * 1024;

/// Maximum independent TCP+TLS+H2 connections per `(OriginKey, enforce_public_ip)` bucket.
const MAX_H2_CONNS_PER_ORIGIN: usize = 8;

/// Target max concurrent streams on one H2 socket before scaling out an extra H2 connection.
const TARGET_STREAMS_PER_H2_CONN: usize = 32;

/// TTL (`5 min`) for remembering HTTPS origins that negotiated ALPN `http/1.1` so parallel H1
/// workers do not serialize behind the H2 cold-dial single-flight mutex.
const H1_ONLY_ORIGIN_TTL: Duration = Duration::from_secs(300);

/// RAII stream-count guard attached to every checked-out HTTP/2 connection (`C3-005`).
///
/// Decrements `active_streams` strictly when the owning request/response body stream drops —
/// preventing permanent stream-count leaks across early cancels, panics, or error exits.
pub(crate) struct Http2StreamLease {
    active_streams: Arc<AtomicUsize>,
}

impl Http2StreamLease {
    fn acquire_existing(active_streams: &Arc<AtomicUsize>) -> Self {
        active_streams.fetch_add(1, Ordering::AcqRel);
        Self {
            active_streams: Arc::clone(active_streams),
        }
    }

    fn acquire_initial() -> (Arc<AtomicUsize>, Self) {
        let counter = Arc::new(AtomicUsize::new(1));
        let lease = Self {
            active_streams: Arc::clone(&counter),
        };
        (counter, lease)
    }
}

impl Drop for Http2StreamLease {
    fn drop(&mut self) {
        let _ = self
            .active_streams
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(1))
            });
    }
}

#[derive(Clone)]
struct PooledHttp2Conn {
    conn_id: u64,
    sender: http2::SendRequest<Empty<Bytes>>,
    metrics_probe: SocketMetricsProbe,
    peer_ip: IpAddr,
    active_streams: Arc<AtomicUsize>,
}

/// Checked-out HTTP/2 connection carrying its RAII [`Http2StreamLease`] and peer IP tag.
pub(crate) struct CheckedOutHttp2Conn {
    pub conn_id: u64,
    pub sender: http2::SendRequest<Empty<Bytes>>,
    pub metrics_probe: SocketMetricsProbe,
    pub peer_ip: IpAddr,
    pub enforce_public_ip: bool,
    pub reused: bool,
    _lease: Http2StreamLease,
}

/// Builds the High-BDP `hyper` HTTP/2 client builder (`C3-004`).
///
/// Explicitly disables `adaptive_window` so `hyper` / `h2` transmits the full
/// `16 MiB` stream window (`SETTINGS_INITIAL_WINDOW_SIZE`) and `64 MiB` connection window
/// (`WINDOW_UPDATE`) on handshake frame #1 rather than resetting to `65,535 B`.
#[must_use]
fn configure_high_bdp_h2_builder(max_header_list_size: u32) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
        .adaptive_window(false)
        .max_frame_size(Some(HTTP2_MAX_FRAME_SIZE_BYTES))
        .max_header_list_size(max_header_list_size)
        .keep_alive_interval(Some(Duration::from_secs(20)))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(false);
    builder
}

/// Bounded HTTP/2 connection pool + per-`PoolKey` single-flight cold-dial coalescer (`C3-005`).
#[derive(Clone)]
pub(crate) struct H2PoolState {
    active_pool: Arc<Mutex<BoundedLruMap<PoolKey, Vec<PooledHttp2Conn>>>>,
    dial_locks: Arc<Mutex<BoundedLruMap<PoolKey, Arc<tokio::sync::Mutex<()>>>>>,
    h1_only_origins: Arc<Mutex<BoundedLruMap<PoolKey, Instant>>>,
    next_conn_id: Arc<AtomicU64>,
}

impl H2PoolState {
    pub(crate) fn new() -> Self {
        Self {
            active_pool: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_ACTIVE_HTTP2_ORIGINS,
            ))),
            dial_locks: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_ACTIVE_HTTP2_ORIGINS,
            ))),
            h1_only_origins: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_ACTIVE_HTTP2_ORIGINS,
            ))),
            next_conn_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Attempts to check out a live pooled H2 connection under `key` with an RAII stream lease.
    pub(crate) fn checkout_candidate(&self, key: &PoolKey) -> Option<CheckedOutHttp2Conn> {
        let mut pool = self
            .active_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = pool.get_mut(key)?;
        list.retain(|c| !c.sender.is_closed());
        if list.is_empty() {
            let _ = pool.remove(key);
            return None;
        }
        let best = list
            .iter()
            .min_by_key(|c| c.active_streams.load(Ordering::Acquire))?;
        let load = best.active_streams.load(Ordering::Acquire);
        if load >= TARGET_STREAMS_PER_H2_CONN && list.len() < MAX_H2_CONNS_PER_ORIGIN {
            return None;
        }
        let lease = Http2StreamLease::acquire_existing(&best.active_streams);
        Some(CheckedOutHttp2Conn {
            conn_id: best.conn_id,
            sender: best.sender.clone(),
            metrics_probe: best.metrics_probe.mark_reused(None),
            peer_ip: best.peer_ip,
            enforce_public_ip: key.enforce_public_ip,
            reused: true,
            _lease: lease,
        })
    }

    /// Performs the High-BDP HTTP/2 handshake, registers the socket in the bounded pool, and
    /// returns the checked-out connection with initial stream lease (`active_streams = 1`).
    pub(crate) async fn handshake_and_register<T>(
        &self,
        key: &PoolKey,
        io: TokioIo<T>,
        metrics_probe: SocketMetricsProbe,
        peer_ip: IpAddr,
        max_header_bytes: usize,
        trace_id: TraceId,
    ) -> AppResult<CheckedOutHttp2Conn>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let max_hdr = u32::try_from(max_header_bytes).unwrap_or(65_536);
        let (sender, conn) = configure_high_bdp_h2_builder(max_hdr)
            .handshake(io)
            .await
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("HTTP/2 handshake failed: {e}"),
                )
            })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (active_streams, lease) = Http2StreamLease::acquire_initial();
        let entry = PooledHttp2Conn {
            conn_id,
            sender: sender.clone(),
            metrics_probe: metrics_probe.clone(),
            peer_ip,
            active_streams,
        };

        let mut pool = self
            .active_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(list) = pool.get_mut(key) {
            list.retain(|c| !c.sender.is_closed());
            if list.len() < MAX_H2_CONNS_PER_ORIGIN {
                list.push(entry);
            }
        } else {
            pool.insert(key.clone(), vec![entry]);
        }

        Ok(CheckedOutHttp2Conn {
            conn_id,
            sender,
            metrics_probe,
            peer_ip,
            enforce_public_ip: key.enforce_public_ip,
            reused: false,
            _lease: lease,
        })
    }

    /// Returns a per-`PoolKey` single-flight dial mutex if this origin may negotiate HTTP/2.
    pub(crate) fn single_flight_lock(&self, key: &PoolKey) -> Option<Arc<tokio::sync::Mutex<()>>> {
        if self.is_known_h1_only(key) {
            return None;
        }
        let mut locks = self
            .dial_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = locks.get(key) {
            return Some(Arc::clone(existing));
        }
        let fresh = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.clone(), Arc::clone(&fresh));
        Some(fresh)
    }

    /// Marks an HTTPS origin as ALPN `http/1.1`-only so subsequent parallel workers skip H2 dial locking.
    pub(crate) fn mark_h1_only(&self, key: &PoolKey) {
        let mut map = self
            .h1_only_origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(key.clone(), Instant::now() + H1_ONLY_ORIGIN_TTL);
    }

    fn is_known_h1_only(&self, key: &PoolKey) -> bool {
        let now = Instant::now();
        let mut map = self
            .h1_only_origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match map.peek(key).copied() {
            Some(until) if until > now => true,
            Some(_) => {
                let _ = map.remove(key);
                false
            }
            None => false,
        }
    }

    /// Evicts a specific dead or `GOAWAY` H2 connection ID and removes empty origin entries.
    pub(crate) fn evict_conn(&self, key: &PoolKey, conn_id: u64) {
        let mut pool = self
            .active_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let should_remove = if let Some(list) = pool.get_mut(key) {
            list.retain(|entry| entry.conn_id != conn_id && !entry.sender.is_closed());
            list.is_empty()
        } else {
            false
        };
        if should_remove {
            let _ = pool.remove(key);
        }
    }

    /// Prunes closed H2 connections under `key`, removing empty origin buckets (`C3-008`).
    pub(crate) fn prune_closed(&self, key: &PoolKey) {
        let mut pool = self
            .active_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let should_remove = if let Some(list) = pool.get_mut(key) {
            list.retain(|entry| !entry.sender.is_closed());
            list.is_empty()
        } else {
            false
        };
        if should_remove {
            let _ = pool.remove(key);
        }
    }

    /// Counts live non-closed H2 connections across both private and public-enforced buckets.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn live_conn_count_for_origin(&self, origin: &OriginKey) -> usize {
        let pool = self
            .active_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [false, true]
            .into_iter()
            .map(|enforce_public_ip| {
                let key = PoolKey {
                    origin: origin.clone(),
                    enforce_public_ip,
                };
                pool.peek(&key).map_or(0, |list| {
                    list.iter().filter(|c| !c.sender.is_closed()).count()
                })
            })
            .sum()
    }

    /// Counts total active in-flight H2 streams across live connections for `origin`.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn active_streams_for_origin(&self, origin: &OriginKey) -> usize {
        let pool = self
            .active_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [false, true]
            .into_iter()
            .map(|enforce_public_ip| {
                let key = PoolKey {
                    origin: origin.clone(),
                    enforce_public_ip,
                };
                pool.peek(&key).map_or(0, |list| {
                    list.iter()
                        .filter(|c| !c.sender.is_closed())
                        .map(|c| c.active_streams.load(Ordering::Acquire))
                        .sum()
                })
            })
            .sum()
    }
}

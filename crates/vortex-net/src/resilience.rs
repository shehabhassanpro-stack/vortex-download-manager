//! Network resilience engine: Monotonic Origin-Keyed Single-Trial Half-Open Circuit Breaker
//! (`C3-010` / `W3-R3-05`) and 30-second Stall Watchdog (`P1-T17`, `C3-017`).

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use url::Url;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::Clock;
use vortex_error::{ApiError, ErrorCode, Recoverability, SafeJsUint, TraceId, VortexError};

use crate::lru_pin::{BoundedLruMap, MAX_CIRCUIT_BREAKER_HOSTS, normalize_fqdn};

/// Default consecutive transient failure count before opening host circuit (`5`).
pub(crate) const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 5;

/// Default Circuit Breaker open-state cooldown (`15,000 ms`).
pub(crate) const DEFAULT_CIRCUIT_OPEN_MS: u64 = 15_000;

/// Default brief retry delay returned when a single `HalfOpen` trial is already in flight.
const HALF_OPEN_IN_FLIGHT_RETRY_MS: u64 = 250;

/// Circuit breaker state for an origin (`Closed -> Open -> HalfOpen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Healthy traffic allowed.
    Closed {
        /// Consecutive `5xx` / transport failures observed so far.
        consecutive_failures: u32,
    },
    /// Origin temporarily tripped; fast-fails until monotonic `reopen_at_mono_ns`.
    Open {
        /// Monotonic nanosecond deadline when a single `HalfOpen` trial is permitted (`C3-010`).
        reopen_at_mono_ns: u64,
    },
    /// Single trial request permitted via atomic CAS to test recovery (`C3-010`).
    HalfOpen,
}

#[derive(Debug, Clone)]
struct BreakerEntry {
    state: CircuitState,
    trial_in_flight: Arc<AtomicBool>,
}

/// Per-origin Circuit Breaker registry preventing retry storms against overloaded servers
/// (`P1-T17`, `C3-008`, `C3-010` / `W3-R3-05`).
#[derive(Debug, Clone)]
pub struct HostCircuitBreaker {
    clock: Arc<dyn Clock>,
    failure_threshold: u32,
    open_cooldown_ns: u64,
    hosts: Arc<Mutex<BoundedLruMap<String, BreakerEntry>>>,
}

impl HostCircuitBreaker {
    /// Creates a new [`HostCircuitBreaker`] driven by `clock.monotonic_ns()`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, failure_threshold: u32, open_cooldown_ms: u64) -> Self {
        Self {
            clock,
            failure_threshold: failure_threshold.max(1),
            open_cooldown_ns: open_cooldown_ms.max(100).saturating_mul(1_000_000),
            hosts: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_CIRCUIT_BREAKER_HOSTS,
            ))),
        }
    }

    /// Current number of tracked failing/open origin entries (`<= 1,024` — `C3-008`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn tracked_host_count(&self) -> usize {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Checks whether a request to `origin` is currently permitted, enforcing monotonic cooldowns
    /// and strictly single-flight `HalfOpen` trial admission via `AtomicBool` CAS (`C3-010`).
    ///
    /// # Errors
    /// Returns transient `VTX-NET-002` with `retry_after_ms` if the circuit is `Open` or another
    /// `HalfOpen` trial probe is already in flight.
    pub fn check_permitted(&self, origin: &str, trace_id: TraceId) -> AppResult<()> {
        let key = normalize_breaker_key(origin);
        let now_mono_ns = self.clock.monotonic_ns();
        let mut map = self
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(entry) = map.get_mut(&key) else {
            return Ok(());
        };

        match entry.state {
            CircuitState::Closed { .. } => Ok(()),
            CircuitState::Open { reopen_at_mono_ns } => {
                if now_mono_ns < reopen_at_mono_ns {
                    let wait_ms = reopen_at_mono_ns
                        .saturating_sub(now_mono_ns)
                        .div_ceil(1_000_000)
                        .max(1);
                    return Err(circuit_open_error(
                        trace_id,
                        wait_ms,
                        format!("Circuit breaker OPEN for origin `{key}` ({wait_ms}ms remaining)"),
                    ));
                }
                entry.state = CircuitState::HalfOpen;
                if entry
                    .trial_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    tracing::debug!(%trace_id, origin = %key, "Circuit breaker transitioned Open -> HalfOpen (single trial admitted)");
                    Ok(())
                } else {
                    Err(circuit_open_error(
                        trace_id,
                        HALF_OPEN_IN_FLIGHT_RETRY_MS,
                        format!("Circuit breaker HALF-OPEN trial already in flight for `{key}`"),
                    ))
                }
            }
            CircuitState::HalfOpen => {
                if entry
                    .trial_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    Ok(())
                } else {
                    Err(circuit_open_error(
                        trace_id,
                        HALF_OPEN_IN_FLIGHT_RETRY_MS,
                        format!("Circuit breaker HALF-OPEN trial already in flight for `{key}`"),
                    ))
                }
            }
        }
    }

    /// Records an HTTP status response for `origin` (`C3-010` / `W3-R3-05`): ONLY `5xx` responses
    /// increment consecutive failures; `2xx`, `3xx`, and `4xx` (including `404`/`416`/`429`) prove
    /// origin reachability and close the circuit without tripping.
    #[must_use]
    pub fn record_http_status(
        &self,
        origin: &str,
        status: StatusCode,
        trace_id: TraceId,
    ) -> CircuitState {
        if status.is_server_error() {
            self.record_transient_failure(origin, trace_id)
        } else {
            self.record_success(origin);
            CircuitState::Closed {
                consecutive_failures: 0,
            }
        }
    }

    /// Records a successful response from `origin`, resetting its circuit to `Closed(0)` without
    /// retaining healthy entries in the bounded LRU (`C3-008`).
    pub fn record_success(&self, origin: &str) {
        let key = normalize_breaker_key(origin);
        let mut map = self
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev) = map.remove(&key) {
            prev.trial_in_flight.store(false, Ordering::Release);
        }
    }

    /// Releases an in-flight `HalfOpen` trial slot if a request was cancelled before recording a
    /// transport or HTTP outcome so the breaker never wedges.
    pub fn release_half_open_trial(&self, origin: &str) {
        let key = normalize_breaker_key(origin);
        let map = self
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.peek(&key)
            && matches!(entry.state, CircuitState::HalfOpen)
        {
            entry.trial_in_flight.store(false, Ordering::Release);
        }
    }

    /// Records a transient transport or `5xx` failure on `origin`, tripping `Open` on threshold or
    /// `HalfOpen` trial failure.
    pub fn record_transient_failure(&self, origin: &str, trace_id: TraceId) -> CircuitState {
        let key = normalize_breaker_key(origin);
        let now_mono_ns = self.clock.monotonic_ns();
        let reopen_at_mono_ns = now_mono_ns.saturating_add(self.open_cooldown_ns);
        let mut map = self
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let existing = map.get(&key).cloned();
        let current = existing.as_ref().map_or(
            CircuitState::Closed {
                consecutive_failures: 0,
            },
            |e| e.state,
        );
        let trial_flag =
            existing.map_or_else(|| Arc::new(AtomicBool::new(false)), |e| e.trial_in_flight);
        trial_flag.store(false, Ordering::Release);

        let next = match current {
            CircuitState::Closed {
                consecutive_failures,
            } => {
                let count = consecutive_failures.saturating_add(1);
                if count >= self.failure_threshold {
                    tracing::warn!(
                        error_code = %ErrorCode::NetConnectionLost,
                        %trace_id,
                        origin = %key,
                        failures = count,
                        "Circuit breaker tripped OPEN"
                    );
                    CircuitState::Open { reopen_at_mono_ns }
                } else {
                    CircuitState::Closed {
                        consecutive_failures: count,
                    }
                }
            }
            CircuitState::HalfOpen | CircuitState::Open { .. } => {
                CircuitState::Open { reopen_at_mono_ns }
            }
        };

        map.insert(
            key,
            BreakerEntry {
                state: next,
                trial_in_flight: trial_flag,
            },
        );
        next
    }

    /// Inspects current [`CircuitState`] for `origin`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn state_of(&self, origin: &str) -> CircuitState {
        let key = normalize_breaker_key(origin);
        self.hosts
            .lock()
            .ok()
            .and_then(|m| m.peek(&key).map(|e| e.state))
            .unwrap_or(CircuitState::Closed {
                consecutive_failures: 0,
            })
    }
}

fn normalize_breaker_key(origin_or_host: &str) -> String {
    let trimmed = origin_or_host.trim();
    if trimmed.contains("://")
        && let Ok(parsed) = Url::parse(trimmed)
        && let (Some(host), Some(port)) = (parsed.host_str(), parsed.port_or_known_default())
    {
        return format!(
            "{}://{}:{port}",
            parsed.scheme().to_ascii_lowercase(),
            normalize_fqdn(host)
        );
    }
    normalize_fqdn(trimmed)
}

fn circuit_open_error(trace_id: TraceId, retry_after_ms: u64, detail: String) -> VortexError {
    VortexError::new(
        ApiError::new(ErrorCode::NetConnectionLost, trace_id)
            .with_recoverability(Recoverability::Transient {
                retry_after_ms: Some(SafeJsUint::saturating_new(retry_after_ms)),
            })
            .with_technical_detail(detail),
    )
}

/// Wraps an active [`ByteStream`] with a 30-second Stall Watchdog (`P1-T17` / `§8.6.2`, zero-box `C1-076`).
pub struct WatchdogByteStream<S> {
    inner: S,
    idle_timeout: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
    timer_armed: bool,
    trace_id: TraceId,
}

impl<S> WatchdogByteStream<S> {
    /// Wraps `inner` so any chunk stall exceeding `idle_timeout` fails cleanly with `VTX-NET-002`.
    #[must_use]
    pub fn new(inner: S, idle_timeout: Duration, trace_id: TraceId) -> Self {
        Self {
            inner,
            idle_timeout,
            sleep: Box::pin(tokio::time::sleep(idle_timeout)),
            timer_armed: false,
            trace_id,
        }
    }
}

impl<S: ByteStream> ByteStream for WatchdogByteStream<S> {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_next_chunk(cx) {
            Poll::Ready(res) => {
                this.timer_armed = false;
                Poll::Ready(res)
            }
            Poll::Pending => {
                if !this.timer_armed {
                    this.sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + this.idle_timeout);
                    this.timer_armed = true;
                }
                if this.sleep.as_mut().poll(cx).is_ready() {
                    this.timer_armed = false;
                    return Poll::Ready(Err(VortexError::coded(
                        ErrorCode::NetConnectionLost,
                        this.trace_id,
                        format!(
                            "Stall watchdog timed out after {}ms without receiving bytes",
                            this.idle_timeout.as_millis()
                        ),
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.inner.transport_metrics()
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        self.inner.set_stop_offset(stop_offset);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_domain::FakeClock;

    use super::*;

    #[test]
    fn w3_r3_05_circuit_breaker_5xx_only_origin_isolated_and_single_trial_cas() {
        let clock = Arc::new(FakeClock::new(100_000));
        let cb = HostCircuitBreaker::new(clock.clone(), 5, 5_000);
        let trace = TraceId::new();

        // 10x 404 & 416 keep circuit Closed!
        for _ in 0..10 {
            let st = cb.record_http_status("https://cdn.test:443", StatusCode::NOT_FOUND, trace);
            assert_eq!(
                st,
                CircuitState::Closed {
                    consecutive_failures: 0
                }
            );
            let st2 = cb.record_http_status(
                "https://cdn.test:443",
                StatusCode::RANGE_NOT_SATISFIABLE,
                trace,
            );
            assert_eq!(
                st2,
                CircuitState::Closed {
                    consecutive_failures: 0
                }
            );
        }

        // 5x 503 on :443 opens :443 while leaving :8443 Closed!
        for _ in 0..5 {
            let _ = cb.record_http_status(
                "https://cdn.test:443",
                StatusCode::SERVICE_UNAVAILABLE,
                trace,
            );
        }
        assert!(matches!(
            cb.state_of("https://cdn.test:443"),
            CircuitState::Open { .. }
        ));
        assert_eq!(
            cb.state_of("https://cdn.test:8443"),
            CircuitState::Closed {
                consecutive_failures: 0
            }
        );

        // Wall-clock rollback does not prematurely reopen; monotonic advance admits strictly 1 trial!
        clock.set_unix_ms(0);
        assert!(cb.check_permitted("https://cdn.test:443", trace).is_err());
        clock.advance_ms(5_001);
        let admitted = (0..8)
            .filter(|_| cb.check_permitted("https://cdn.test:443", trace).is_ok())
            .count();
        assert_eq!(admitted, 1);

        // Releasing cancelled trial re-permits a single trial without wedging
        cb.release_half_open_trial("https://cdn.test:443");
        assert!(cb.check_permitted("https://cdn.test:443", trace).is_ok());
        assert!(cb.check_permitted("https://cdn.test:443", trace).is_err());
    }

    #[tokio::test]
    async fn watchdog_byte_stream_delivers_ready_chunks_and_fails_on_stall() {
        use std::collections::VecDeque;
        use vortex_application::ByteStreamExt;

        struct StallingStream {
            chunks: VecDeque<Bytes>,
        }

        impl ByteStream for StallingStream {
            fn poll_next_chunk(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<AppResult<Option<Bytes>>> {
                if let Some(chunk) = self.chunks.pop_front() {
                    Poll::Ready(Ok(Some(chunk)))
                } else {
                    Poll::Pending
                }
            }

            fn transport_metrics(&self) -> TransportMetrics {
                TransportMetrics::default()
            }

            fn set_stop_offset(&self, _stop_offset: u64) {}
        }

        let trace = TraceId::new();
        let inner = StallingStream {
            chunks: VecDeque::from([Bytes::from_static(b"hello")]),
        };
        let mut guarded = WatchdogByteStream::new(inner, Duration::from_millis(20), trace);
        assert_eq!(
            guarded.next_chunk().await.unwrap(),
            Some(Bytes::from_static(b"hello"))
        );
        let err = guarded.next_chunk().await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::NetConnectionLost);
    }
}

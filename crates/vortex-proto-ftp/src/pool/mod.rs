//! Bounded authenticated `FtpControlPool` (`45s` idle TTL, `15s` `NOOP` health probe),
//! `WindowedMinFilter` RTT tracking, and stateful `EPSV`/`CWD` capability caching (`C3-023`, `C3-025`).

mod session;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};

use vortex_domain::{
    Clock, DEFAULT_MIN_RTT_WINDOW_NS, OriginKey, WindowedMinFilter, is_forbidden_ssrf_ip,
};
use vortex_error::TraceId;

pub(crate) use session::{ControlSession, FtpPoolKey};

use crate::lru_pin::{
    BoundedLruMap, MAX_HOST_MIN_FILTERS, MAX_ORIGIN_CAPABILITIES, MAX_POOL_ORIGINS,
};
use crate::protocol::{FtpCredentials, FtpSecurityMode};
use crate::ssrf::FtpResolver;
use crate::tls_session::credential_fingerprint;

/// Maximum idle authenticated control sessions retained per `(origin, mode, credentials)` key.
const MAX_IDLE_PER_ORIGIN: usize = 4;

/// Maximum idle lifetime (`45s`) before a pooled FTP control session is evicted (`C3-025`).
const CONTROL_IDLE_TTL_NS: u64 = 45_000_000_000;

/// Idle threshold (`15s`) after which a pooled control session is probed with `NOOP` (`C3-025`).
const CONTROL_NOOP_PROBE_NS: u64 = 15_000_000_000;

/// Snapshot counters for [`FtpControlPool`] diagnostics and deterministic tests.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FtpPoolStats {
    /// Total idle control sessions currently cached across all origins.
    pub idle_sessions: usize,
    /// Number of distinct origin keys currently cached.
    pub idle_origins: usize,
    /// Number of origins currently tracked in the RTT `WindowedMinFilter` map.
    pub tracked_rtt_origins: usize,
}

struct PooledEntry {
    session: ControlSession,
    returned_mono_ns: u64,
}

pub(crate) struct FtpControlPoolInner {
    sessions: Mutex<BoundedLruMap<FtpPoolKey, VecDeque<PooledEntry>>>,
    rtt_filters: Mutex<BoundedLruMap<OriginKey, WindowedMinFilter>>,
    origin_epsv_supported: Mutex<BoundedLruMap<OriginKey, bool>>,
    pool_salt: [u8; 32],
    clock: Arc<dyn Clock>,
}

impl Drop for FtpControlPoolInner {
    fn drop(&mut self) {
        let drained: Vec<ControlSession> = match self.sessions.lock() {
            Ok(mut map) => map
                .drain_values()
                .into_iter()
                .flat_map(|q| q.into_iter().map(|e| e.session))
                .collect(),
            Err(_) => Vec::new(),
        };
        if drained.is_empty() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                for sess in drained {
                    sess.quit_gracefully().await;
                }
            });
        }
    }
}

/// Shared bounded authenticated FTP/FTPS control-session pool & capability cache (`C3-023`, `C3-025`).
#[derive(Clone)]
pub(crate) struct FtpControlPool {
    inner: Arc<FtpControlPoolInner>,
    pub(super) clock: Arc<dyn Clock>,
}

impl FtpControlPool {
    /// Creates an empty [`FtpControlPool`] driven by `clock`.
    #[must_use]
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        let mut salt = [0_u8; 32];
        let id_a = *TraceId::new().as_uuid().as_bytes();
        let id_b = *TraceId::new().as_uuid().as_bytes();
        if let Some(first) = salt.get_mut(..16) {
            first.copy_from_slice(&id_a);
        }
        if let Some(second) = salt.get_mut(16..32) {
            second.copy_from_slice(&id_b);
        }
        let inner = Arc::new(FtpControlPoolInner {
            sessions: Mutex::new(BoundedLruMap::with_capacity(MAX_POOL_ORIGINS)),
            rtt_filters: Mutex::new(BoundedLruMap::with_capacity(MAX_HOST_MIN_FILTERS)),
            origin_epsv_supported: Mutex::new(BoundedLruMap::with_capacity(
                MAX_ORIGIN_CAPABILITIES,
            )),
            pool_salt: salt,
            clock: Arc::clone(&clock),
        });
        Self { inner, clock }
    }

    /// Weak back-reference embedded in active [`crate::transfer_stream::FtpByteStream`]s.
    #[must_use]
    pub(crate) fn downgrade(&self) -> Weak<FtpControlPoolInner> {
        Arc::downgrade(&self.inner)
    }

    /// Builds a zero-leakage [`FtpPoolKey`] partitioning sessions by origin, mode, credentials, and SSRF.
    #[must_use]
    pub(crate) fn make_key(
        &self,
        origin: OriginKey,
        security_mode: FtpSecurityMode,
        creds: &FtpCredentials,
        enforce_public_ip: bool,
    ) -> FtpPoolKey {
        FtpPoolKey {
            origin,
            security_mode,
            credential_fingerprint: credential_fingerprint(&self.inner.pool_salt, creds),
            enforce_public_ip,
        }
    }

    /// Records a live RTT sample (`>= 1 µs`) into the origin's 60-second [`WindowedMinFilter`].
    pub(crate) fn record_rtt(&self, origin: &OriginKey, rtt_us: u64) -> u64 {
        let now_ns = self.clock.monotonic_ns();
        let Ok(mut filters) = self.inner.rtt_filters.lock() else {
            return rtt_us;
        };
        if let Some(filter) = filters.get_mut(origin) {
            return filter.observe(rtt_us, now_ns);
        }
        let mut fresh = WindowedMinFilter::new(DEFAULT_MIN_RTT_WINDOW_NS);
        let min_us = fresh.observe(rtt_us, now_ns);
        let _ = filters.insert(origin.clone(), fresh);
        min_us
    }

    /// Returns whether `origin` is believed to support `EPSV` (default `true`; `false` after `500`/`501`/`502`).
    #[must_use]
    pub(crate) fn origin_supports_epsv(&self, origin: &OriginKey) -> bool {
        self.inner
            .origin_epsv_supported
            .lock()
            .ok()
            .and_then(|mut map| map.get(origin).copied())
            .unwrap_or(true)
    }

    /// Caches `EPSV` support status for `origin` (`C3-023`).
    pub(crate) fn set_origin_epsv_supported(&self, origin: &OriginKey, supported: bool) {
        if let Ok(mut map) = self.inner.origin_epsv_supported.lock() {
            let _ = map.insert(origin.clone(), supported);
        }
    }

    /// Checks out a healthy pooled [`ControlSession`], re-verifying `TH-26` SSRF/DNS-pin policy
    /// and probing stale (`> 15s`) sessions with `NOOP\r\n` (`C3-025`).
    pub(crate) async fn checkout(
        &self,
        key: &FtpPoolKey,
        resolver: &FtpResolver,
        trace_id: TraceId,
    ) -> Option<ControlSession> {
        loop {
            let (mut session, idle_ns) = self.pop_fresh_candidate(key)?;
            let must_be_public =
                key.enforce_public_ip || resolver.is_host_pinned_public(&session.host);
            if must_be_public && is_forbidden_ssrf_ip(session.peer_addr.ip()) {
                spawn_quit(session);
                continue;
            }
            session.trace_id = trace_id;
            session.reused_connection = true;

            if idle_ns > CONTROL_NOOP_PROBE_NS {
                match session.send_command("NOOP", Some(self)).await {
                    Ok(reply) if reply.code == 200 => return Some(session),
                    _ => {
                        spawn_quit(session);
                        continue;
                    }
                }
            }
            return Some(session);
        }
    }

    fn pop_fresh_candidate(&self, key: &FtpPoolKey) -> Option<(ControlSession, u64)> {
        let now_ns = self.clock.monotonic_ns();
        let mut expired = Vec::new();
        let found = {
            let mut map = self.inner.sessions.lock().ok()?;
            let mut result = None;
            let mut remove_key = false;
            if let Some(queue) = map.get_mut(key) {
                while let Some(entry) = queue.pop_front() {
                    let age = now_ns.saturating_sub(entry.returned_mono_ns);
                    if age <= CONTROL_IDLE_TTL_NS {
                        result = Some((entry.session, age));
                        break;
                    }
                    expired.push(entry.session);
                }
                remove_key = queue.is_empty();
            }
            if remove_key {
                let _ = map.remove(key);
            }
            result
        };
        for stale in expired {
            spawn_quit(stale);
        }
        found
    }

    /// Returns a clean, synchronized [`ControlSession`] to the pool (or sends `QUIT` if evicted).
    pub(crate) fn checkin_via_weak(pool_weak: &Weak<FtpControlPoolInner>, session: ControlSession) {
        let Some(inner) = pool_weak.upgrade() else {
            spawn_quit(session);
            return;
        };
        if !session.reader.buffer().is_empty() {
            spawn_quit(session);
            return;
        }
        let now_ns = inner.clock.monotonic_ns();
        let key = session.pool_key.clone();
        let entry = PooledEntry {
            session,
            returned_mono_ns: now_ns,
        };
        let mut evicted_sessions = Vec::new();
        if let Ok(mut map) = inner.sessions.lock() {
            if let Some(queue) = map.get_mut(&key) {
                queue.push_front(entry);
                while queue.len() > MAX_IDLE_PER_ORIGIN {
                    if let Some(old) = queue.pop_back() {
                        evicted_sessions.push(old.session);
                    }
                }
            } else {
                let mut queue = VecDeque::with_capacity(MAX_IDLE_PER_ORIGIN);
                queue.push_front(entry);
                if let Some((_, evicted_q)) = map.insert(key, queue) {
                    for old in evicted_q {
                        evicted_sessions.push(old.session);
                    }
                }
            }
        } else {
            evicted_sessions.push(entry.session);
        }
        for old in evicted_sessions {
            spawn_quit(old);
        }
    }

    /// Snapshot statistics for tests and diagnostics.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub(crate) fn stats(&self) -> FtpPoolStats {
        let (idle_origins, idle_sessions) = self.inner.sessions.lock().map_or((0, 0), |map| {
            let total = map.values().map(VecDeque::len).sum();
            (map.len(), total)
        });
        let tracked_rtt_origins = self.inner.rtt_filters.lock().map_or(0, |m| m.len());
        FtpPoolStats {
            idle_sessions,
            idle_origins,
            tracked_rtt_origins,
        }
    }
}

pub(crate) fn spawn_quit(session: ControlSession) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            session.quit_gracefully().await;
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use vortex_domain::{CanonicalUrl, FakeClock};
    use vortex_observability::SecretString;

    use super::*;

    #[test]
    fn pool_keys_isolate_credentials_and_cache_epsv_and_rtt_window() {
        let clock = Arc::new(FakeClock::new(1_000));
        let pool = FtpControlPool::new(clock.clone());
        let origin = CanonicalUrl::parse_download("ftp://files.example.org/a.bin", true)
            .unwrap()
            .into_origin_key();

        let creds_a = FtpCredentials {
            username: SecretString::from("alice".to_owned()),
            password: SecretString::from("secret-a".to_owned()),
        };
        let creds_b = FtpCredentials {
            username: SecretString::from("alice".to_owned()),
            password: SecretString::from("secret-b".to_owned()),
        };
        let key_a = pool.make_key(origin.clone(), FtpSecurityMode::Plain, &creds_a, true);
        let key_b = pool.make_key(origin.clone(), FtpSecurityMode::Plain, &creds_b, true);
        assert_ne!(key_a, key_b);

        assert!(pool.origin_supports_epsv(&origin));
        pool.set_origin_epsv_supported(&origin, false);
        assert!(!pool.origin_supports_epsv(&origin));

        assert_eq!(pool.record_rtt(&origin, 15_000), 15_000);
        clock.advance_ms(5_000);
        assert_eq!(pool.record_rtt(&origin, 25_000), 15_000);
        assert_eq!(pool.stats().tracked_rtt_origins, 1);
    }
}

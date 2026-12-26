//! Authenticated FTP/FTPS control-channel session, bounded `FtpControlPool` (`45s` idle TTL,
//! `15s` `NOOP` health probe), `WindowedMinFilter` RTT tracking, and stateful `EPSV`/`CWD`
//! capability caching (`C3-018`, `C3-023`, `C3-025`).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader};
use vortex_application::{AppResult, TransportMetrics};
use vortex_domain::{
    Clock, DEFAULT_MIN_RTT_WINDOW_NS, OriginKey, WindowedMinFilter, is_forbidden_ssrf_ip,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::lru_pin::{
    BoundedLruMap, MAX_HOST_MIN_FILTERS, MAX_ORIGIN_CAPABILITIES, MAX_POOL_ORIGINS,
};
use crate::protocol::{
    FtpCredentials, FtpReply, FtpSecurityMode, FtpUrlTarget, contains_forbidden_wire_byte,
    map_ftp_reply_error, read_ftp_reply,
};
use crate::ssrf::FtpResolver;
use crate::tls_session::{IsolatedFtpsConfig, credential_fingerprint};
use crate::transport::ControlStream;

/// Maximum idle authenticated control sessions retained per `(origin, mode, credentials)` key.
pub(crate) const MAX_IDLE_PER_ORIGIN: usize = 4;

/// Maximum idle lifetime (`45s`) before a pooled FTP control session is evicted (`C3-025`).
pub(crate) const CONTROL_IDLE_TTL_NS: u64 = 45_000_000_000;

/// Idle threshold (`15s`) after which a pooled control session is probed with `NOOP` (`C3-025`).
pub(crate) const CONTROL_NOOP_PROBE_NS: u64 = 15_000_000_000;

/// Pool partitioning key isolating origins, security modes, credentials, and SSRF policy (`C3-025`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FtpPoolKey {
    pub(crate) origin: OriginKey,
    pub(crate) security_mode: FtpSecurityMode,
    pub(crate) credential_fingerprint: [u8; 32],
    pub(crate) enforce_public_ip: bool,
}

/// Snapshot counters for [`FtpControlPool`] diagnostics and deterministic tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FtpPoolStats {
    /// Total idle control sessions currently cached across all origins.
    pub idle_sessions: usize,
    /// Number of distinct origin keys currently cached.
    pub idle_origins: usize,
    /// Number of origins currently tracked in the RTT `WindowedMinFilter` map.
    pub tracked_rtt_origins: usize,
}

/// Active authenticated FTP/FTPS control channel.
pub(crate) struct ControlSession {
    pub(crate) reader: BufReader<ControlStream>,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) host: String,
    pub(crate) pool_key: FtpPoolKey,
    pub(crate) tls_session: Option<IsolatedFtpsConfig>,
    pub(crate) current_cwd: Vec<String>,
    pub(crate) cwd_supported: bool,
    pub(crate) data_tls_protected: bool,
    pub(crate) command_timeout: Duration,
    pub(crate) last_rtt_us: Option<u64>,
    pub(crate) min_rtt_us: Option<u64>,
    pub(crate) reused_connection: bool,
    pub(crate) trace_id: TraceId,
}

impl ControlSession {
    /// Builds [`TransportMetrics`] from this session's live RTT & `WindowedMinFilter` state.
    #[must_use]
    pub(crate) fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics {
            rtt_us: self.last_rtt_us,
            min_rtt_us: self.min_rtt_us.or(self.last_rtt_us),
            is_proxied: false,
            reused_connection: self.reused_connection,
            is_http2: false,
            remote_ip: Some(self.peer_addr.ip()),
        }
    }

    /// Asserts that zero pipelined plaintext bytes remain buffered before TLS upgrade (`C3-018`).
    pub(crate) fn assert_empty_buffer_before_tls(&self, context: &str) -> AppResult<()> {
        if !self.reader.buffer().is_empty() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                self.trace_id,
                format!(
                    "FTPS {context} pipelined plaintext bytes detected before TLS handshake (CVE-2011-0411)"
                ),
            ));
        }
        Ok(())
    }

    /// Reads one bounded, strict-CRLF control reply under a single monotonic deadline (`C3-021`).
    pub(crate) async fn read_reply(&mut self) -> AppResult<FtpReply> {
        read_ftp_reply(&mut self.reader, self.command_timeout, self.trace_id).await
    }

    /// Reads a control reply with an explicit bounded timeout.
    pub(crate) async fn read_reply_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> AppResult<FtpReply> {
        read_ftp_reply(&mut self.reader, timeout, self.trace_id).await
    }

    /// Writes an FTP command line (`<cmd>\r\n`) without yet reading the reply (used before
    /// concurrent `RETR` `150` + data TLS handshake — `C3-020`).
    pub(crate) async fn write_command_only(&mut self, cmd: &str) -> AppResult<()> {
        if contains_forbidden_wire_byte(cmd.as_bytes()) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                self.trace_id,
                "FTP command rejected due to forbidden CR/LF/NUL/IAC bytes",
            ));
        }
        let mut wire = Vec::with_capacity(cmd.len() + 2);
        wire.extend_from_slice(cmd.as_bytes());
        wire.extend_from_slice(b"\r\n");
        self.write_all_timed(&wire, cmd).await
    }

    /// Sends a command, awaits its reply, and records live command RTT into `pool` (`C3-025`).
    pub(crate) async fn send_command(
        &mut self,
        cmd: &str,
        pool: Option<&FtpControlPool>,
    ) -> AppResult<FtpReply> {
        let start_ns = pool.map(|p| p.clock.monotonic_ns());
        self.write_command_only(cmd).await?;
        let reply = self.read_reply().await?;
        if let (Some(p), Some(t0)) = (pool, start_ns) {
            let elapsed_ns = p.clock.monotonic_ns().saturating_sub(t0);
            let rtt_us = (elapsed_ns / 1_000).max(1);
            let min_us = p.record_rtt(&self.pool_key.origin, rtt_us);
            self.last_rtt_us = Some(rtt_us);
            self.min_rtt_us = Some(min_us);
        }
        Ok(reply)
    }

    /// Sends a pre-encoded zeroized credential wire buffer (`USER` / `PASS`) without logging it.
    pub(crate) async fn send_raw_secret(
        &mut self,
        wire: &[u8],
        label: &str,
    ) -> AppResult<FtpReply> {
        self.write_all_timed(wire, label).await?;
        self.read_reply().await
    }

    /// Writes raw bytes on the control socket under `command_timeout`.
    pub(crate) async fn write_all_timed(&mut self, wire: &[u8], label: &str) -> AppResult<()> {
        tokio::time::timeout(self.command_timeout, async {
            let inner = self.reader.get_mut();
            inner.write_all(wire).await?;
            inner.flush().await
        })
        .await
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                self.trace_id,
                format!("FTP control channel timed out sending `{label}`"),
            )
        })?
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::NetConnectionLost,
                self.trace_id,
                format!("FTP control channel write error on `{label}`: {err}"),
            )
        })
    }

    /// Navigates directory segments via RFC 1738 `CWD` (`C3-023`), returning the exact file
    /// argument to pass to `SIZE`, `MDTM`, and `RETR`. Gracefully falls back to full `remote_path`
    /// only when the server does not implement `CWD` (`502`) AND `file_segment` has no `%2F`.
    pub(crate) async fn ensure_cwd(
        &mut self,
        target: &FtpUrlTarget,
        pool: &FtpControlPool,
    ) -> AppResult<String> {
        if target.cwd_segments.is_empty() {
            if !self.current_cwd.is_empty() && self.cwd_supported {
                let root_reply = self.send_command("CWD /", Some(pool)).await?;
                if root_reply.code == 250 {
                    self.current_cwd.clear();
                } else {
                    return Ok(target.remote_path.clone());
                }
            }
            return Ok(if self.cwd_supported {
                target.file_segment.clone()
            } else {
                target.remote_path.clone()
            });
        }

        if !self.cwd_supported && !target.requires_cwd_isolation() {
            return Ok(target.remote_path.clone());
        }
        if self.current_cwd == target.cwd_segments {
            return Ok(target.file_segment.clone());
        }
        if !self.current_cwd.is_empty() {
            let reset = self.send_command("CWD /", Some(pool)).await?;
            if reset.code != 250 {
                return self.handle_cwd_failure(&reset, target);
            }
            self.current_cwd.clear();
        }
        for seg in &target.cwd_segments {
            let reply = self.send_command(&format!("CWD {seg}"), Some(pool)).await?;
            if reply.code != 250 {
                return self.handle_cwd_failure(&reply, target);
            }
            self.current_cwd.push(seg.clone());
        }
        Ok(target.file_segment.clone())
    }

    fn handle_cwd_failure(&mut self, reply: &FtpReply, target: &FtpUrlTarget) -> AppResult<String> {
        if matches!(reply.code, 500 | 502) && !target.requires_cwd_isolation() {
            self.cwd_supported = false;
            self.current_cwd.clear();
            return Ok(target.remote_path.clone());
        }
        Err(map_ftp_reply_error("CWD", reply, self.trace_id))
    }

    /// Sends `QUIT\r\n`, drains an optional `221` within a tight timeout, and emits TLS
    /// `close_notify` cleanly before closing the socket (`C3-019`).
    pub(crate) async fn quit_gracefully(mut self) {
        let quit_budget = Duration::from_millis(500);
        let wrote = tokio::time::timeout(quit_budget, async {
            let inner = self.reader.get_mut();
            inner.write_all(b"QUIT\r\n").await?;
            inner.flush().await
        })
        .await;
        if matches!(wrote, Ok(Ok(()))) {
            let _ = self
                .read_reply_with_timeout(Duration::from_millis(300))
                .await;
        }
        self.reader.get_mut().shutdown_cleanly(quit_budget).await;
    }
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
    clock: Arc<dyn Clock>,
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

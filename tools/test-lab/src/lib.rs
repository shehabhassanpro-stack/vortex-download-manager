//! Vortex Test Lab (`tools/test-lab` — `P0-T15`, `C5-022`, `C5-023`, `C5-024`).
//!
//! Deterministic, programmable hostile HTTP/1.1 & HTTP/2 server simulating broken CDNs,
//! Weak `ETag` `If-Range` traps, Cloudflare JA4 challenges, single-use tokens, SSRF redirects,
//! RFC 5987/2047 filenames, per-connection & aggregate throttling, and `O(1)`-RAM streaming faults.

#![forbid(unsafe_code)]

mod h2;
mod range;
mod routes;
mod state;
mod streaming;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub use h2::h2_tls_client_config;
pub use range::DEFAULT_LAST_MODIFIED;
pub use state::{LabTelemetrySnapshot, TokenEndpointStats};
pub use streaming::{
    deterministic_blake3, deterministic_blake3_bytes, deterministic_bytes, deterministic_sha256,
    deterministic_sha256_bytes,
};

use h2::{SHUTDOWN_DRAIN_TIMEOUT, h2_tls_server_config, spawn_h2_task};
use routes::build_router;
use state::LabState;

/// Running instance of the local Vortex Test Lab server bound to an ephemeral loopback port.
pub struct TestLabServer {
    addr: SocketAddr,
    is_tls: bool,
    state: Arc<LabState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<JoinHandle<()>>,
}

impl TestLabServer {
    /// Spawns a fresh HTTP/1.1 Test Lab server on `127.0.0.1:0`.
    ///
    /// # Errors
    /// Returns an I/O error if binding the loopback TCP listener fails.
    pub async fn spawn() -> std::io::Result<Self> {
        Self::spawn_at("127.0.0.1:0").await
    }

    /// Spawns a fresh HTTP/1.1 Test Lab server bound to `bind_addr`.
    ///
    /// # Errors
    /// Returns an I/O error if binding `bind_addr` fails.
    pub async fn spawn_at(bind_addr: &str) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(LabState::default());
        let app = build_router(Arc::clone(&state));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let cancel = state.cancel.clone();

        let server_task = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                tokio::select! {
                    _ = shutdown_rx => {}
                    () = cancel.cancelled() => {}
                }
                cancel.cancel();
            });
            let _ = server.await;
        });

        Ok(Self {
            addr,
            is_tls: false,
            state,
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
        })
    }

    /// Spawns a real cleartext HTTP/2 (`h2c` prior-knowledge) high-BDP server on `127.0.0.1:0`
    /// supporting `/files/{size}`, `/throttled/{size}`, and `/header-bomb` (`P1.7-T10`, `C5-022`).
    ///
    /// # Errors
    /// Returns an I/O error if binding the loopback TCP listener fails.
    pub async fn spawn_h2() -> std::io::Result<Self> {
        Self::spawn_h2_at("127.0.0.1:0").await
    }

    /// Spawns a cleartext HTTP/2 (`h2c`) Test Lab server bound to `bind_addr`.
    ///
    /// # Errors
    /// Returns an I/O error if binding `bind_addr` fails.
    pub async fn spawn_h2_at(bind_addr: &str) -> std::io::Result<Self> {
        let state = Arc::new(LabState::default());
        let (addr, shutdown_tx, server_task) =
            spawn_h2_task(bind_addr, Arc::clone(&state), None).await?;
        Ok(Self {
            addr,
            is_tls: false,
            state,
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
        })
    }

    /// Spawns a TLS+ALPN `h2` Test Lab server on `127.0.0.1:0` using the loopback test CA (`C5-022`).
    ///
    /// Pair with [`h2_tls_client_config`] on the client side.
    ///
    /// # Errors
    /// Returns an I/O error if TLS initialization or binding `127.0.0.1:0` fails.
    pub async fn spawn_h2_tls() -> std::io::Result<Self> {
        let tls_cfg = h2_tls_server_config()?;
        let state = Arc::new(LabState::default());
        let (addr, shutdown_tx, server_task) =
            spawn_h2_task("127.0.0.1:0", Arc::clone(&state), Some(tls_cfg)).await?;
        Ok(Self {
            addr,
            is_tls: true,
            state,
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
        })
    }

    /// Returns a live snapshot of internal server counters without making an HTTP call (`P1.7-T10`).
    #[must_use]
    pub fn telemetry(&self) -> LabTelemetrySnapshot {
        self.state.snapshot()
    }

    /// Returns the [`SocketAddr`] the Test Lab is listening on.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the base HTTP/HTTPS URL (e.g. `http://127.0.0.1:54321`).
    #[must_use]
    pub fn base_url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        format!("{scheme}://{}", self.addr)
    }

    /// Bumps the `ETag`/version of a `/mutating-etag/{id}/{size}` resource mid-download.
    #[must_use]
    pub fn mutate_resource(&self, id: &str) -> u64 {
        if let Ok(mut guard) = self.state.mutating_versions.lock() {
            let entry = guard.get_or_insert_with(id.to_owned(), || 1);
            *entry = entry.saturating_add(1);
            *entry
        } else {
            1
        }
    }

    /// Marks a signed token on `/expiring-token/{token}/{size}` as expired (`403`/`410` — `P2-T14`).
    pub fn expire_token(&self, token: &str) {
        if let Ok(mut guard) = self.state.expired_tokens.lock() {
            guard.insert(token.to_owned());
        }
    }

    /// Returns all `(start, end)` byte ranges served on `/expiring-token/{token}/{size}` (`P2-T14`).
    #[must_use]
    pub fn token_ranges(&self, token: &str) -> Vec<(u64, u64)> {
        self.state
            .token_requested_ranges
            .lock()
            .ok()
            .and_then(|map| map.get(&token.to_owned()).cloned())
            .unwrap_or_default()
    }

    /// Returns all `Cookie` headers received on `/expiring-token/{token}/{size}` (`TH-28` / `P2-T14`).
    #[must_use]
    pub fn token_cookies(&self, token: &str) -> Vec<String> {
        self.state
            .token_received_cookies
            .lock()
            .ok()
            .and_then(|map| map.get(&token.to_owned()).cloned())
            .unwrap_or_default()
    }

    /// Signals immediate non-blocking cancellation & background drain (backward-compatible sync API).
    pub fn shutdown(mut self) {
        self.state.cancel.cancel();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }

    /// Signals graceful shutdown and awaits server + `JoinSet` connection drain with a `5s` fallback (`C5-022`).
    pub async fn shutdown_gracefully(mut self) {
        self.state.cancel.cancel();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut handle) = self.server_task.take()
            && tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for TestLabServer {
    fn drop(&mut self) {
        self.state.cancel.cancel();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

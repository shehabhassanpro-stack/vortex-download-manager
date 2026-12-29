//! Dual-plane [`EventBus`] isolating lossless discrete lifecycle transitions from coalesced
//! `<= 10 Hz` progress telemetry (`C2-009` / `BP02 §2.2.5`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{broadcast, watch};
use vortex_application::{AppEvent, EventBus, ProgressSnapshotDto};

/// Minimum lossless lifecycle ring capacity (`4,096` discrete events — `C2-009`).
pub const DEFAULT_LIFECYCLE_CAPACITY: usize = 4_096;

/// Typed outcome yielded by [`EventSubscription::recv`] (`C2-009`, `C4-003`).
#[derive(Debug, Clone)]
pub enum EventRecvOutcome {
    /// Either a lossless discrete lifecycle event or the latest coalesced `ProgressBatch`.
    Event(AppEvent),
    /// Lifecycle ring lagged by `u64` events; consumer should resync state and keep reading.
    LaggedResyncRequired(u64),
    /// Both planes closed because the bus was dropped.
    Closed,
}

/// Dual-plane subscriber prioritizing lossless lifecycle transitions strictly ahead of coalesced
/// `O(1)` progress telemetry snapshots (`C2-009`).
#[derive(Debug)]
pub struct EventSubscription {
    lifecycle_rx: broadcast::Receiver<AppEvent>,
    progress_rx: watch::Receiver<Arc<Vec<ProgressSnapshotDto>>>,
    lifecycle_closed: bool,
    progress_closed: bool,
}

impl EventSubscription {
    /// Awaits the next lifecycle event or coalesced progress snapshot.
    ///
    /// Uses `biased;` selection so all pending discrete lifecycle transitions drain before any
    /// coalesced `ProgressBatch` snapshot is delivered.
    pub async fn recv(&mut self) -> EventRecvOutcome {
        loop {
            if self.lifecycle_closed && self.progress_closed {
                return EventRecvOutcome::Closed;
            }
            tokio::select! {
                biased;

                res = self.lifecycle_rx.recv(), if !self.lifecycle_closed => {
                    match res {
                        Ok(ev) => return EventRecvOutcome::Event(ev),
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            return EventRecvOutcome::LaggedResyncRequired(skipped);
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            self.lifecycle_closed = true;
                        }
                    }
                }

                res = self.progress_rx.changed(), if !self.progress_closed => {
                    if res.is_ok() {
                        let batch = self.progress_rx.borrow_and_update().as_ref().clone();
                        return EventRecvOutcome::Event(AppEvent::ProgressBatch(batch));
                    }
                    self.progress_closed = true;
                }
            }
        }
    }

    /// Non-blocking poll draining pending lifecycle transitions ahead of coalesced progress.
    pub fn try_recv(&mut self) -> Option<EventRecvOutcome> {
        if !self.lifecycle_closed {
            match self.lifecycle_rx.try_recv() {
                Ok(ev) => return Some(EventRecvOutcome::Event(ev)),
                Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                    return Some(EventRecvOutcome::LaggedResyncRequired(skipped));
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.lifecycle_closed = true;
                }
                Err(broadcast::error::TryRecvError::Empty) => {}
            }
        }
        if !self.progress_closed {
            match self.progress_rx.has_changed() {
                Ok(true) => {
                    let batch = self.progress_rx.borrow_and_update().as_ref().clone();
                    return Some(EventRecvOutcome::Event(AppEvent::ProgressBatch(batch)));
                }
                Ok(false) => {}
                Err(_) => {
                    self.progress_closed = true;
                }
            }
        }
        if self.lifecycle_closed && self.progress_closed {
            Some(EventRecvOutcome::Closed)
        } else {
            None
        }
    }
}

/// Dual-plane non-blocking [`EventBus`] (`C2-009`):
/// 1. **Lossless Lifecycle Plane** (`>= 4,096` ring): carries ONLY discrete transitions (`Domain`,
///    `StagedDownloadsChanged`, `BringToFront`, `PostAction*`, `LowDiskSpace`, etc.) — `10 Hz`
///    `ProgressBatch` frames NEVER enter this ring.
/// 2. **Coalesced Telemetry Plane** (`watch::Sender<Arc<Vec<ProgressSnapshotDto>>>`): stores only
///    the latest progress batch in `O(1)` memory, overwriting unconsumed stale frames in place.
/// 3. **Zero-Cost Legacy Bridge**: only mirrors into `legacy_tx` when a legacy
///    [`EventBus::subscribe`] receiver is actively attached.
#[derive(Debug, Clone)]
pub struct DualPlaneEventBus {
    lifecycle_tx: broadcast::Sender<AppEvent>,
    progress_tx: watch::Sender<Arc<Vec<ProgressSnapshotDto>>>,
    progress_generation: Arc<AtomicU64>,
    legacy_tx: broadcast::Sender<AppEvent>,
}

/// Backward-compatible alias preserving all existing `BroadcastEventBus` call sites.
pub type BroadcastEventBus = DualPlaneEventBus;

impl DualPlaneEventBus {
    /// Creates a new [`DualPlaneEventBus`] with lifecycle ring capacity `>= 4,096`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let lifecycle_cap = capacity.max(DEFAULT_LIFECYCLE_CAPACITY);
        let legacy_cap = capacity.max(64);
        let (lifecycle_tx, _) = broadcast::channel(lifecycle_cap);
        let (progress_tx, _) = watch::channel(Arc::new(Vec::new()));
        let (legacy_tx, _) = broadcast::channel(legacy_cap);
        Self {
            lifecycle_tx,
            progress_tx,
            progress_generation: Arc::new(AtomicU64::new(0)),
            legacy_tx,
        }
    }

    /// Creates a [`DualPlaneEventBus`] with an explicit bounded lifecycle ring (`>= 16`) for
    /// deterministic lag-recovery testing.
    #[must_use]
    pub fn with_lifecycle_capacity(lifecycle_capacity: usize) -> Self {
        let cap = lifecycle_capacity.max(16);
        let (lifecycle_tx, _) = broadcast::channel(cap);
        let (progress_tx, _) = watch::channel(Arc::new(Vec::new()));
        let (legacy_tx, _) = broadcast::channel(cap.max(64));
        Self {
            lifecycle_tx,
            progress_tx,
            progress_generation: Arc::new(AtomicU64::new(0)),
            legacy_tx,
        }
    }

    /// Subscribes to both planes via a lossless-prioritized [`EventSubscription`].
    #[must_use]
    pub fn subscribe_dual_plane(&self) -> EventSubscription {
        EventSubscription {
            lifecycle_rx: self.lifecycle_tx.subscribe(),
            progress_rx: self.progress_tx.subscribe(),
            lifecycle_closed: false,
            progress_closed: false,
        }
    }

    /// Subscribes exclusively to the lossless discrete lifecycle plane (zero `ProgressBatch` noise).
    #[must_use]
    pub fn subscribe_lifecycle(&self) -> broadcast::Receiver<AppEvent> {
        self.lifecycle_tx.subscribe()
    }

    /// Subscribes exclusively to the `O(1)` coalesced progress telemetry plane.
    #[must_use]
    pub fn subscribe_progress(&self) -> watch::Receiver<Arc<Vec<ProgressSnapshotDto>>> {
        self.progress_tx.subscribe()
    }

    /// Returns the most recently published coalesced progress snapshot batch.
    #[must_use]
    pub fn latest_progress(&self) -> Arc<Vec<ProgressSnapshotDto>> {
        Arc::clone(&self.progress_tx.borrow())
    }

    /// Monotonic counter incremented on every published `ProgressBatch` frame.
    #[must_use]
    pub fn progress_generation(&self) -> u64 {
        self.progress_generation.load(Ordering::Relaxed)
    }
}

impl Default for DualPlaneEventBus {
    fn default() -> Self {
        Self::new(DEFAULT_LIFECYCLE_CAPACITY)
    }
}

impl EventBus for DualPlaneEventBus {
    fn publish(&self, event: AppEvent) {
        match event {
            AppEvent::ProgressBatch(batch) => {
                if self.legacy_tx.receiver_count() > 0 {
                    let _ = self.legacy_tx.send(AppEvent::ProgressBatch(batch.clone()));
                }
                self.progress_generation.fetch_add(1, Ordering::Relaxed);
                let _ = self.progress_tx.send(Arc::new(batch));
            }
            lifecycle_event => {
                if self.legacy_tx.receiver_count() > 0 {
                    let _ = self.legacy_tx.send(lifecycle_event.clone());
                }
                let _ = self.lifecycle_tx.send(lifecycle_event);
            }
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.legacy_tx.subscribe()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use vortex_domain::{DomainEvent, DomainEventEnvelope, DownloadId};
    use vortex_error::{SafeJsUint, TraceId};

    use super::*;

    fn sample_progress(seq: u64) -> AppEvent {
        AppEvent::ProgressBatch(vec![ProgressSnapshotDto {
            download_id: DownloadId::new().to_string(),
            state_slug: "downloading".to_owned(),
            downloaded_bytes: SafeJsUint::saturating_new(seq),
            total_size: Some(SafeJsUint::saturating_new(10_000)),
            speed_fast_bps: 1_000.0,
            speed_slow_bps: 1_000.0,
            eta_secs: Some(SafeJsUint::saturating_new(5)),
            active_workers: 1,
            protocol: None,
            concurrency_mode: None,
            bins: Vec::new(),
        }])
    }

    #[tokio::test]
    async fn dual_plane_delivers_all_lifecycle_events_losslessly_across_5000_progress_frames() {
        let bus = DualPlaneEventBus::default();
        let mut sub = bus.subscribe_dual_plane();
        let trace = TraceId::new();

        for idx in 0..10_u64 {
            let env = DomainEventEnvelope::new(
                DownloadId::new(),
                trace,
                1_000 + i64::try_from(idx).unwrap(),
                DomainEvent::DownloadCompleted {
                    final_size_bytes: 1_000 + idx,
                },
            );
            bus.publish(AppEvent::Domain(Box::new(env)));
        }
        for seq in 0..5_000_u64 {
            bus.publish(sample_progress(seq));
        }

        for expected in 0..10_u64 {
            match sub.recv().await {
                EventRecvOutcome::Event(AppEvent::Domain(env)) => {
                    assert_eq!(
                        env.event,
                        DomainEvent::DownloadCompleted {
                            final_size_bytes: 1_000 + expected,
                        }
                    );
                }
                other => panic!("expected Domain event #{expected}, got {other:?}"),
            }
        }

        match sub.recv().await {
            EventRecvOutcome::Event(AppEvent::ProgressBatch(batch)) => {
                assert_eq!(batch.len(), 1);
                assert_eq!(batch[0].downloaded_bytes.get(), 4_999);
            }
            other => panic!("expected latest coalesced ProgressBatch, got {other:?}"),
        }
        assert_eq!(bus.progress_generation(), 5_000);
        assert!(sub.try_recv().is_none());
    }

    #[tokio::test]
    async fn dual_plane_reports_lagged_resync_and_continues_delivering_events() {
        let bus = DualPlaneEventBus::with_lifecycle_capacity(16);
        let mut sub = bus.subscribe_dual_plane();
        for i in 0..24_usize {
            bus.publish(AppEvent::MeteredNetworkChanged {
                metered: i % 2 == 0,
            });
        }

        match sub.recv().await {
            EventRecvOutcome::LaggedResyncRequired(skipped) => assert!(skipped >= 8),
            other => panic!("expected LaggedResyncRequired, got {other:?}"),
        }
        assert!(matches!(
            sub.recv().await,
            EventRecvOutcome::Event(AppEvent::MeteredNetworkChanged { .. })
        ));
        drop(bus);
        while !matches!(sub.recv().await, EventRecvOutcome::Closed) {}
    }
}

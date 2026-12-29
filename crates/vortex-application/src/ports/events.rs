//! Broadcast application events (`AppEvent <= 96 B` — `INV-MOD02`), Link-Refresh broadcast
//! payload, and [`EventBus`] port (`P1-T06`, `C1-075`).

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::broadcast;
use vortex_domain::{DomainEventEnvelope, DownloadId, PostCompleteAction, QueueId};
use vortex_error::TraceId;

use crate::config::AppConfig;
use crate::dto::{ClipboardUrlDetectedDto, ProgressSnapshotDto};
use crate::media_port::MediaDetectedNoticeDto;

/// Server-to-extension broadcast payload arming Link-Refresh capture mode (`SADD §8.7` / `P2-T14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRefreshBeginPayload {
    /// Target expired/paused download ID.
    pub download_id: DownloadId,
    /// `TH-03`-validated `http(s)://` referrer URL (empty if absent or rejected).
    pub referrer_url: String,
    /// Expected sanitized filename for browser candidate matching.
    pub expected_name: String,
    /// Expected MIME type (empty if unknown).
    pub expected_mime: String,
    /// Expected total byte size, if known.
    pub expected_size_bytes: Option<u64>,
    /// End-to-end distributed correlation `TraceId`.
    pub trace_id: TraceId,
}

/// Broadcast application events consumed by UI Projection, Persistence, Tray, and IPC push (`§10.1`).
///
/// Heavy payloads (`DomainEventEnvelope`, `MediaDetectedNoticeDto`, `LinkRefreshBeginPayload`,
/// `ClipboardUrlDetectedDto`) are boxed so `std::mem::size_of::<AppEvent>() <= 96` bytes (`INV-MOD02`).
#[derive(Debug, Clone)]
pub enum AppEvent {
    /// Domain aggregate transition event (boxed to keep `AppEvent <= 96 B`).
    Domain(Box<DomainEventEnvelope>),
    /// Throttled (`<= 10Hz`) batch of active download progress snapshots.
    ProgressBatch(Vec<ProgressSnapshotDto>),
    /// Live configuration hot-reload notification.
    ConfigChanged(Arc<AppConfig>),
    /// Live disk monitor warning (`< 256 MiB` free).
    LowDiskSpace {
        /// Target folder path.
        target_dir: PathBuf,
        /// Remaining free bytes.
        free_bytes: u64,
    },
    /// Internet connectivity state transition.
    ConnectivityChanged {
        /// `true` when back online.
        online: bool,
    },
    /// Single-instance secondary launch requested focusing UI (and optionally adding `open_url`).
    BringToFront {
        /// Optional URL passed on command line.
        open_url: Option<String>,
    },
    /// Pending staged confirmation queue changed (UI pulls `cmd_list_staged_downloads` — zero cold-boot race!).
    StagedDownloadsChanged {
        /// Current count of pending staged items awaiting user confirmation.
        pending_count: usize,
        /// Most recently staged `DownloadId`, if any.
        latest_staged_id: Option<String>,
        /// `true` when multiple rapid handoffs arrived within `4s` (`Ad-Burst Storm` — `TH-20`).
        burst_detected: bool,
    },
    /// Passive browser-detected media stream or video page notification (`P2-T09`, boxed).
    MediaDetected(Box<MediaDetectedNoticeDto>),
    /// Cancellable 30-second countdown tick before executing a queue's post-completion action (`SADD §8.10` / `P2-T13`).
    PostActionCountdown {
        /// Queue whose completed run triggered the post-action.
        queue_id: QueueId,
        /// Safe post-completion action pending execution.
        action: PostCompleteAction,
        /// Seconds remaining before execution (`0..=30`; `0` indicates countdown elapsed and executing).
        seconds_remaining: u32,
    },
    /// Emitted immediately when a pending 30-second post-action countdown is cancelled (`P2-T13`).
    PostActionCancelled {
        /// Queue whose post-action countdown was cancelled.
        queue_id: QueueId,
    },
    /// Metered-network state transition (`P2-T13`).
    MeteredNetworkChanged {
        /// `true` when the active network connection is metered.
        metered: bool,
    },
    /// Server-to-extension push arming Link-Refresh capture mode (`SADD §8.7` / `P2-T14`, boxed).
    LinkRefreshRequested(Box<LinkRefreshBeginPayload>),
    /// Calm clipboard URL detection notice (`ADR-019` / `P2-T15`, `auto_start` always `false`, boxed).
    ClipboardUrlDetected(Box<ClipboardUrlDetectedDto>),
}

// Compile-time memory layout invariant (`BP05 §2.5.1 INV-MOD02`, `C1-075`).
const _: () = assert!(std::mem::size_of::<AppEvent>() <= 96);

/// Non-blocking publish/subscribe event bus port.
pub trait EventBus: Send + Sync {
    /// Publishes an [`AppEvent`] to all active subscribers.
    fn publish(&self, event: AppEvent);

    /// Subscribes a new broadcast receiver.
    fn subscribe(&self) -> broadcast::Receiver<AppEvent>;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_domain::DomainEvent;
    use vortex_error::SafeJsInt;

    use super::*;
    use crate::dto::ClipboardDetectedKind;

    #[test]
    fn app_event_footprint_is_strictly_bounded_at_or_below_96_bytes() {
        let size = std::mem::size_of::<AppEvent>();
        assert!(
            size <= 96,
            "INV-MOD02 violated: size_of::<AppEvent>() = {size} B > 96 B"
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            size, 48,
            "expected boxed AppEvent to remain 48 B on 64-bit targets"
        );
    }

    #[test]
    fn boxed_app_event_variants_clone_and_preserve_payloads() {
        let tid = TraceId::new();
        let did = DownloadId::new();
        let env = DomainEventEnvelope::new(
            did,
            tid,
            1_000,
            DomainEvent::DownloadPaused {
                downloaded_bytes: 128,
            },
        );
        let ev = AppEvent::Domain(Box::new(env.clone()));
        assert!(matches!(ev.clone(), AppEvent::Domain(inner) if inner.download_id == did));

        let clip = ClipboardUrlDetectedDto::try_new(
            "https://cdn.example.com/archive.zip",
            ClipboardDetectedKind::DirectFile,
            Some("archive.zip".to_owned()),
            Some("zip".to_owned()),
            None,
            SafeJsInt::saturating_new(2_000),
            tid,
        )
        .unwrap();
        let clip_ev = AppEvent::ClipboardUrlDetected(Box::new(clip));
        assert!(matches!(
            clip_ev,
            AppEvent::ClipboardUrlDetected(inner) if !inner.auto_start()
        ));
    }
}

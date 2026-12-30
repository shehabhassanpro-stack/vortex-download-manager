//! RAII logical disk-space reservation guard and jittered exponential backoff for transfer retries
//! (`C2-036`, `C2-039`).

use std::sync::Arc;

use tokio::sync::watch;
use vortex_application::{
    AppConfig, AppResult, ProgressSnapshotDto, SpaceReservationId, VolumeSpaceLedger,
};
use vortex_domain::Download;
use vortex_error::TraceId;

use super::EngineContext;
use super::retry::mark_needs_attention;

/// RAII guard guaranteeing logical disk space reservation release on normal exit, error,
/// cancellation, or panic unwind (`C2-036` / `W2-T16`).
pub(super) struct EngineSpaceReservationGuard {
    ledger: Arc<dyn VolumeSpaceLedger>,
    id: SpaceReservationId,
}

impl EngineSpaceReservationGuard {
    pub(super) const fn id(&self) -> SpaceReservationId {
        self.id
    }
}

impl Drop for EngineSpaceReservationGuard {
    fn drop(&mut self) {
        self.ledger.release(self.id);
    }
}

pub(super) async fn reserve_download_space(
    download: &mut Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
    snapshot_tx: &watch::Sender<Option<ProgressSnapshotDto>>,
    trace_id: TraceId,
) -> AppResult<EngineSpaceReservationGuard> {
    let ledger = ctx.sink_factory.space_ledger();
    if let Some(total) = download.total_size()
        && let Err(fs_err) = ledger.check_file_size_supported(download.save_dir(), total, trace_id)
    {
        let _ = mark_needs_attention(
            download,
            fs_err.code(),
            fs_err.as_api_error().technical_detail().to_owned(),
            ctx,
            snapshot_tx,
            trace_id,
        )
        .await;
        return Err(fs_err);
    }

    let remaining_needed = download
        .segments()
        .remaining_bytes()
        .unwrap_or(16 * 1024 * 1024);
    match ledger.reserve(
        download.save_dir(),
        remaining_needed,
        cfg.min_free_disk_bytes.get(),
        trace_id,
    ) {
        Ok(id) => Ok(EngineSpaceReservationGuard { ledger, id }),
        Err(space_err) => {
            let _ = mark_needs_attention(
                download,
                space_err.code(),
                space_err.as_api_error().technical_detail().to_owned(),
                ctx,
                snapshot_tx,
                trace_id,
            )
            .await;
            Err(space_err)
        }
    }
}

pub(super) fn compute_jittered_backoff(
    attempt: u32,
    retry_after_ms: Option<u64>,
    seed: u64,
) -> u64 {
    if let Some(server_ms) = retry_after_ms {
        return server_ms.clamp(50, 300_000);
    }
    let cap = 500_u64
        .saturating_mul(1_u64 << attempt.min(16))
        .min(300_000);
    let mut z = seed.wrapping_add(u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let rnd = z ^ (z >> 31);
    let span = cap.saturating_sub(50).saturating_add(1);
    50_u64.saturating_add(rnd % span)
}

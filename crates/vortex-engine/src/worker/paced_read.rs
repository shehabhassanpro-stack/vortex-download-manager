//! RAII `RatePermitGuard` paced chunk reads with concurrent in-flight disk-write draining
//! (`C2-016`, `C2-032`, `C2-037`, `C2-039`).

use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteStream};
use vortex_domain::WorkerId;

use super::env::SharedWorkerEnv;
use super::io_pipeline::{WorkerWriteQueue, commit_resolved_write};

const MIN_READ_PERMIT_BYTES: u64 = 16_384;
const MAX_READ_PERMIT_BYTES: u64 = 65_536;

impl WorkerWriteQueue {
    /// Acquires an RAII [`crate::RatePermitGuard`] strictly BEFORE `stream.next_chunk()`,
    /// concurrently draining finishing slabs while waiting on the socket (`C2-016`, `C2-032`, `C2-037`).
    pub(super) async fn read_chunk_paced_draining(
        &mut self,
        worker_id: WorkerId,
        stream: &mut dyn ByteStream,
        last_chunk_len: &mut u64,
        remaining: Option<u64>,
        env: &SharedWorkerEnv,
        cancel: &CancellationToken,
    ) -> Option<AppResult<Option<Bytes>>> {
        let base = (*last_chunk_len).clamp(MIN_READ_PERMIT_BYTES, MAX_READ_PERMIT_BYTES);
        let permit_bytes = remaining.map_or(base, |rem| base.min(rem).max(1));
        let qid = env.current_queue_id();
        let permit = env
            .rate_limiter
            .acquire_guarded(&qid, env.download_id, permit_bytes, cancel)
            .await?;

        let next_res = loop {
            let has_inflight = !self.inflight.is_empty();
            tokio::select! {
                biased;
                () = cancel.cancelled() => return None,
                join_res = async {
                    match self.inflight.front_mut() {
                        Some(front) => (&mut front.handle).await,
                        None => std::future::pending().await,
                    }
                }, if has_inflight => {
                    if let Some(front) = self.inflight.pop_front()
                        && let Err(disk_err) = commit_resolved_write(worker_id, front, join_res, env).await
                    {
                        self.poison_and_abort().await;
                        return Some(Err(disk_err));
                    }
                }
                r = stream.next_chunk() => break r,
            }
        };

        if let Ok(Some(chunk)) = &next_res {
            let actual = chunk.len() as u64;
            if actual > 0 {
                *last_chunk_len = actual;
            }
            permit.consume(actual);
        }
        Some(next_res)
    }
}

/// Acquires an RAII [`crate::RatePermitGuard`] strictly BEFORE `stream.next_chunk()` (`C2-037`).
pub(super) async fn read_chunk_paced_with_cancel(
    stream: &mut dyn ByteStream,
    last_chunk_len: &mut u64,
    remaining: Option<u64>,
    env: &SharedWorkerEnv,
    cancel: &CancellationToken,
) -> Option<AppResult<Option<Bytes>>> {
    let base = (*last_chunk_len).clamp(MIN_READ_PERMIT_BYTES, MAX_READ_PERMIT_BYTES);
    let permit_bytes = remaining.map_or(base, |rem| base.min(rem).max(1));
    let qid = env.current_queue_id();
    let permit = env
        .rate_limiter
        .acquire_guarded(&qid, env.download_id, permit_bytes, cancel)
        .await?;

    let next_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        r = stream.next_chunk() => r,
    };
    if let Ok(Some(chunk)) = &next_res {
        let actual = chunk.len() as u64;
        if actual > 0 {
            *last_chunk_len = actual;
        }
        permit.consume(actual);
    }
    Some(next_res)
}

/// Acquires an RAII bandwidth permit using the session-wide cancel token.
pub(super) async fn read_chunk_paced(
    stream: &mut dyn ByteStream,
    last_chunk_len: &mut u64,
    remaining: Option<u64>,
    env: &SharedWorkerEnv,
) -> Option<AppResult<Option<Bytes>>> {
    read_chunk_paced_with_cancel(stream, last_chunk_len, remaining, env, &env.cancel).await
}

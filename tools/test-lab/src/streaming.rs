//! Deterministic virtual payload generation, unified [`PacedVirtualStream`], and streaming gzip (`C5-022`, `C5-023`).

use std::io::Write;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::HeaderMap;
use axum::response::Response;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::range::{
    ResolvedRange, apply_entity_headers, range_not_satisfiable_response, resolve_range_request,
};
use crate::state::{LabState, PacerSlotGuard, SharedPipePacer};

/// Chunk size emitted by virtual file streams (`64 KiB`).
pub(crate) const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Minimum pacing floor (`1 KiB/s` — `C5-022`, lowered from `64 KiB/s`).
pub(crate) const MIN_PACING_BPS: u64 = 1_024;

#[inline]
const fn splitmix64_word(seed: u64, word_index: u64) -> u64 {
    let mut x = word_index.wrapping_add(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Deterministically generates `len` bytes starting at `offset` for a virtual file with `seed`.
///
/// Uses word-aligned 64-bit `SplitMix64` (`8` bytes per mix, `> 8 GB/s` per core) while
/// handling arbitrary unaligned `offset` and `len` boundaries so any `Range` split produces
/// bit-for-bit identical bytes without ever bottlenecking 10 Gbps benchmarks.
#[must_use]
pub fn deterministic_bytes(seed: u64, offset: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut pos = offset;
    let mut remaining = len;

    let head_lane = (pos & 7) as usize;
    if head_lane != 0 && remaining > 0 {
        let word = splitmix64_word(seed, pos >> 3).to_le_bytes();
        let take = remaining.min(8 - head_lane);
        if let Some(slice) = word.get(head_lane..head_lane + take) {
            out.extend_from_slice(slice);
        }
        pos = pos.saturating_add(take as u64);
        remaining -= take;
    }

    while remaining >= 8 {
        let word = splitmix64_word(seed, pos >> 3);
        out.extend_from_slice(&word.to_le_bytes());
        pos = pos.saturating_add(8);
        remaining -= 8;
    }

    if remaining > 0 {
        let word = splitmix64_word(seed, pos >> 3).to_le_bytes();
        if let Some(slice) = word.get(..remaining) {
            out.extend_from_slice(slice);
        }
    }

    out
}

/// Computes the exact lowercase hex SHA-256 digest of a virtual seeded file of `size` bytes.
#[must_use]
pub fn deterministic_sha256(seed: u64, size: u64) -> String {
    hex::encode(deterministic_sha256_bytes(seed, size))
}

/// Computes the exact 32-byte SHA-256 digest of a virtual seeded file of `size` bytes.
#[must_use]
pub fn deterministic_sha256_bytes(seed: u64, size: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut offset = 0_u64;
    while offset < size {
        let remaining = size.saturating_sub(offset);
        let chunk_len = usize::try_from(remaining.min(STREAM_CHUNK_SIZE as u64)).unwrap_or(0);
        if chunk_len == 0 {
            break;
        }
        let chunk = deterministic_bytes(seed, offset, chunk_len);
        hasher.update(&chunk);
        offset = offset.saturating_add(chunk_len as u64);
    }
    hasher.finalize().into()
}

/// Computes the exact 32-byte BLAKE3 digest of a virtual seeded file of `size` bytes.
#[must_use]
pub fn deterministic_blake3_bytes(seed: u64, size: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let mut offset = 0_u64;
    while offset < size {
        let remaining = size.saturating_sub(offset);
        let chunk_len = usize::try_from(remaining.min(STREAM_CHUNK_SIZE as u64)).unwrap_or(0);
        if chunk_len == 0 {
            break;
        }
        let chunk = deterministic_bytes(seed, offset, chunk_len);
        hasher.update(&chunk);
        offset = offset.saturating_add(chunk_len as u64);
    }
    *hasher.finalize().as_bytes()
}

/// Computes the exact lowercase hex BLAKE3 digest of a virtual seeded file of `size` bytes.
#[must_use]
pub fn deterministic_blake3(seed: u64, size: u64) -> String {
    hex::encode(deterministic_blake3_bytes(seed, size))
}

/// Pacing strategy for [`PacedVirtualStream`].
pub(crate) enum PacingMode {
    Unpaced,
    PerConnection {
        bps: u64,
    },
    Aggregate {
        bps: u64,
        pacer: Arc<Mutex<SharedPipePacer>>,
    },
}

/// Optional mid-stream fault or token-expiration behavior for [`PacedVirtualStream`].
pub(crate) enum StreamFault {
    None,
    DropAfterBytes {
        limit: u64,
        reason: &'static str,
    },
    ExpireTokenCumulative {
        state: Arc<LabState>,
        token: String,
        limit: u64,
    },
}

/// Unified configuration driving all virtual stream responses (`C5-023`).
pub(crate) struct PacedVirtualStream {
    pub(crate) seed: u64,
    pub(crate) start: u64,
    pub(crate) len: u64,
    pub(crate) pacing: PacingMode,
    pub(crate) fault: StreamFault,
    pub(crate) cancel: CancellationToken,
    pub(crate) guard: Option<Box<dyn Send>>,
}

struct ReceiverStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl futures_core::Stream for ReceiverStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

async fn sleep_cancelable(
    wait: Duration,
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    cancel: &CancellationToken,
) -> bool {
    if wait.is_zero() {
        return !tx.is_closed() && !cancel.is_cancelled();
    }
    tokio::select! {
        () = tokio::time::sleep(wait) => true,
        () = tx.closed() => false,
        () = cancel.cancelled() => false,
    }
}

fn record_cumulative_and_expire(state: &LabState, token: &str, added: u64, limit: u64) -> bool {
    let total = state.token_delivered_bytes.lock().map_or(added, |mut map| {
        let cur = map.get_or_insert_with(token.to_owned(), || 0);
        *cur = cur.saturating_add(added);
        *cur
    });
    if total >= limit {
        if let Ok(mut expired) = state.expired_tokens.lock() {
            expired.insert(token.to_owned());
        }
        true
    } else {
        false
    }
}

fn remaining_token_allowance(state: &LabState, token: &str, limit: u64) -> u64 {
    let delivered = state
        .token_delivered_bytes
        .lock()
        .ok()
        .and_then(|map| map.get(&token.to_owned()).copied())
        .unwrap_or(0);
    limit.saturating_sub(delivered)
}

async fn pace_and_send_chunk(
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    cancel: &CancellationToken,
    pacing: &PacingMode,
    stream_start: Instant,
    next_written: u64,
    data: Vec<u8>,
) -> bool {
    match pacing {
        PacingMode::Unpaced => tx.send(Ok(Bytes::from(data))).await.is_ok(),
        PacingMode::PerConnection { bps } => {
            let safe_bps = (*bps).max(MIN_PACING_BPS);
            let target_micros = next_written
                .saturating_mul(1_000_000)
                .checked_div(safe_bps)
                .unwrap_or(0);
            let wait = Duration::from_micros(target_micros)
                .checked_sub(stream_start.elapsed())
                .unwrap_or(Duration::ZERO);
            if !sleep_cancelable(wait, tx, cancel).await {
                return false;
            }
            tx.send(Ok(Bytes::from(data))).await.is_ok()
        }
        PacingMode::Aggregate { bps, pacer } => {
            let safe_bps = (*bps).max(MIN_PACING_BPS);
            let chunk_micros = (data.len() as u64)
                .saturating_mul(1_000_000)
                .checked_div(safe_bps)
                .unwrap_or(1)
                .max(1);
            let (mut slot_guard, slot) = PacerSlotGuard::reserve(Arc::clone(pacer), chunk_micros);
            let wait = slot
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::ZERO);
            if !sleep_cancelable(wait, tx, cancel).await {
                return false;
            }
            if tx.send(Ok(Bytes::from(data))).await.is_err() {
                return false;
            }
            slot_guard.commit();
            true
        }
    }
}

async fn run_stream_producer(
    spec: PacedVirtualStream,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
) {
    let _guard = spec.guard;
    let stream_start = Instant::now();
    let max_to_emit = match &spec.fault {
        StreamFault::None => spec.len,
        StreamFault::DropAfterBytes { limit, .. } => spec.len.min(*limit),
        StreamFault::ExpireTokenCumulative {
            state,
            token,
            limit,
        } => spec
            .len
            .min(remaining_token_allowance(state, token, *limit)),
    };

    let mut written = 0_u64;
    while written < max_to_emit {
        if spec.cancel.is_cancelled() || tx.is_closed() {
            return;
        }
        let chunk_size =
            usize::try_from((max_to_emit - written).min(STREAM_CHUNK_SIZE as u64)).unwrap_or(0);
        if chunk_size == 0 {
            break;
        }
        let data = deterministic_bytes(spec.seed, spec.start.saturating_add(written), chunk_size);
        let next_written = written.saturating_add(chunk_size as u64);
        if !pace_and_send_chunk(
            &tx,
            &spec.cancel,
            &spec.pacing,
            stream_start,
            next_written,
            data,
        )
        .await
        {
            return;
        }
        written = next_written;
    }

    match spec.fault {
        StreamFault::None => {}
        StreamFault::DropAfterBytes { reason, .. } => {
            let _ = tx
                .send(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    reason,
                )))
                .await;
        }
        StreamFault::ExpireTokenCumulative {
            state,
            token,
            limit,
        } => {
            let expired = record_cumulative_and_expire(&state, &token, written, limit);
            if expired && written < spec.len {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "signed token expired mid-transfer",
                    )))
                    .await;
            }
        }
    }
}

impl PacedVirtualStream {
    /// Spawns the unified producer task and returns a streaming [`Body`].
    pub(crate) fn into_body(self) -> Body {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
        tokio::spawn(run_stream_producer(self, tx));
        Body::from_stream(ReceiverStream { rx })
    }
}

/// Configuration for building a unified RFC 9110 `200`/`206`/`416` range response.
pub(crate) struct RangeResponseSpec {
    pub(crate) size: u64,
    pub(crate) seed: u64,
    pub(crate) etag: String,
    pub(crate) is_weak_etag: bool,
    pub(crate) strict_zero_416: bool,
    pub(crate) is_head: bool,
    pub(crate) pacing: PacingMode,
    pub(crate) fault: StreamFault,
    pub(crate) cancel: CancellationToken,
    pub(crate) guard: Option<Box<dyn Send>>,
}

/// Builds a unified RFC 9110 `200`/`206`/`416` response using [`PacedVirtualStream`].
#[must_use]
pub(crate) fn make_range_response(headers: &HeaderMap, spec: RangeResponseSpec) -> Response {
    let resolved = resolve_range_request(
        headers,
        spec.size,
        &spec.etag,
        spec.is_weak_etag,
        spec.strict_zero_416,
    );
    let (start, len) = match resolved {
        ResolvedRange::Unsatisfiable { total_size } => {
            return range_not_satisfiable_response(total_size);
        }
        ResolvedRange::Full { len } => (0, len),
        ResolvedRange::Partial { start, len, .. } => (start, len),
    };

    let body = if spec.is_head {
        Body::empty()
    } else {
        PacedVirtualStream {
            seed: spec.seed,
            start,
            len,
            pacing: spec.pacing,
            fault: spec.fault,
            cancel: spec.cancel,
            guard: spec.guard,
        }
        .into_body()
    };

    let mut resp = Response::new(body);
    apply_entity_headers(&mut resp, resolved, spec.size, &spec.etag);
    resp
}

/// Streams a gzip-compressed deterministic virtual file in `64 KiB` chunks without size truncation (`C5-022`).
pub(crate) fn build_gzip_stream_body(seed: u64, size: u64, cancel: CancellationToken) -> Body {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut offset = 0_u64;
        while offset < size {
            if cancel.is_cancelled() || tx.is_closed() {
                return;
            }
            let chunk_len =
                usize::try_from((size - offset).min(STREAM_CHUNK_SIZE as u64)).unwrap_or(0);
            if chunk_len == 0 {
                break;
            }
            let raw = deterministic_bytes(seed, offset, chunk_len);
            if let Err(err) = encoder.write_all(&raw) {
                let _ = tx.send(Err(err)).await;
                return;
            }
            if encoder.get_ref().len() >= STREAM_CHUNK_SIZE {
                let compressed_chunk = std::mem::take(encoder.get_mut());
                if tx.send(Ok(Bytes::from(compressed_chunk))).await.is_err() {
                    return;
                }
            }
            offset = offset.saturating_add(chunk_len as u64);
        }
        match encoder.finish() {
            Ok(tail) if !tail.is_empty() => {
                let _ = tx.send(Ok(Bytes::from(tail))).await;
            }
            Ok(_) => {}
            Err(err) => {
                let _ = tx.send(Err(err)).await;
            }
        }
    });
    Body::from_stream(ReceiverStream { rx })
}

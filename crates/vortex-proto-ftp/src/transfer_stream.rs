//! Bounded FTP/FTPS data stream enforcing mandatory `226`/`250` completion verification, `+1 B`
//! `TH-27` over-delivery probing, TLS `close_notify` truncation detection, `ABOR`/`NOOP`/`QUIT`
//! synchronization, and clean `Drop` cancellation teardown (`C3-019`).

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::pool::{ControlSession, FtpControlPool, FtpControlPoolInner};
use crate::protocol::map_ftp_reply_error;
use crate::transport::DataStream;

/// Chunk size read per `poll_next_chunk` call (`64 KiB`, aligned with `vortex-io` coalescing).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Transfer completion strategy for [`FtpByteStream`] (`C3-019`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FtpStreamMode {
    /// Expects natural server EOF at `expected_bytes` (probes `+1 B` for `TH-27` over-delivery
    /// and validates `226`/`250` on the control channel).
    ToEof { expected_bytes: Option<u64> },
    /// Bounded range lease ending strictly before file EOF (closes data with TLS `close_notify`,
    /// sends `ABOR\r\n`, drains reply, and returns clean control session to `FtpControlPool`).
    BoundedLease { lease_len: u64 },
}

/// Zero-per-chunk-alloc FTP/FTPS [`ByteStream`] (`C1-076` + `C3-019`).
pub(crate) struct FtpByteStream {
    data: Option<DataStream>,
    control: Option<ControlSession>,
    pool_return: Weak<FtpControlPoolInner>,
    mode: FtpStreamMode,
    finalizing: Option<Pin<Box<dyn Future<Output = AppResult<()>> + Send>>>,
    finished: bool,
    read_buf: BytesMut,
    bytes_delivered: u64,
    stop_offset: Arc<AtomicU64>,
    stall_timeout: Duration,
    stall_sleep: Pin<Box<tokio::time::Sleep>>,
    stall_armed: bool,
    metrics: TransportMetrics,
    trace_id: TraceId,
}

/// Initialization payload for [`FtpByteStream`].
pub(crate) struct FtpStreamInit {
    pub data: DataStream,
    pub control: ControlSession,
    pub pool_return: Weak<FtpControlPoolInner>,
    pub mode: FtpStreamMode,
    pub stall_timeout: Duration,
    pub metrics: TransportMetrics,
    pub trace_id: TraceId,
}

impl FtpByteStream {
    pub(crate) fn new(init: FtpStreamInit) -> Self {
        Self {
            data: Some(init.data),
            control: Some(init.control),
            pool_return: init.pool_return,
            mode: init.mode,
            finalizing: None,
            finished: false,
            read_buf: BytesMut::with_capacity(STREAM_CHUNK_BYTES),
            bytes_delivered: 0,
            stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
            stall_timeout: init.stall_timeout,
            stall_sleep: Box::pin(tokio::time::sleep(init.stall_timeout)),
            stall_armed: false,
            metrics: init.metrics,
            trace_id: init.trace_id,
        }
    }

    fn start_finalizing_and_poll(
        &mut self,
        cx: &mut Context<'_>,
        fut: Pin<Box<dyn Future<Output = AppResult<()>> + Send>>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        self.stall_armed = false;
        self.finalizing = Some(fut);
        self.poll_finalizing(cx)
    }

    fn poll_finalizing(&mut self, cx: &mut Context<'_>) -> Poll<AppResult<Option<Bytes>>> {
        let Some(fut) = self.finalizing.as_mut() else {
            self.finished = true;
            return Poll::Ready(Ok(None));
        };
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.finalizing = None;
                self.finished = true;
                Poll::Ready(Ok(None))
            }
            Poll::Ready(Err(err)) => {
                self.finalizing = None;
                self.finished = true;
                Poll::Ready(Err(err))
            }
        }
    }

    fn fail_stream(&mut self, err: VortexError) -> Poll<AppResult<Option<Bytes>>> {
        self.stall_armed = false;
        self.finished = true;
        let data = self.data.take();
        let control = self.control.take();
        spawn_teardown_abort_and_quit(data, control);
        Poll::Ready(Err(err))
    }

    fn compute_limits(&self, stop: u64) -> (u64, bool) {
        compute_stream_limits(self.mode, stop)
    }
}

const fn compute_stream_limits(mode: FtpStreamMode, stop: u64) -> (u64, bool) {
    match mode {
        FtpStreamMode::ToEof { expected_bytes } => match expected_bytes {
            Some(exp) => {
                let cap = if stop < exp { stop } else { exp };
                (cap, stop < exp)
            }
            None => (stop, stop < u64::MAX),
        },
        FtpStreamMode::BoundedLease { lease_len } => {
            let cap = if stop < lease_len { stop } else { lease_len };
            (cap, true)
        }
    }
}

impl Drop for FtpByteStream {
    fn drop(&mut self) {
        let data = self.data.take();
        let control = self.control.take();
        if data.is_some() || control.is_some() {
            spawn_teardown_abort_and_quit(data, control);
        }
    }
}

impl ByteStream for FtpByteStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if this.finished {
            return Poll::Ready(Ok(None));
        }
        if this.finalizing.is_some() {
            return this.poll_finalizing(cx);
        }

        let stop = this.stop_offset.load(Ordering::Acquire);
        let (effective_cap, is_early_or_bounded) = this.compute_limits(stop);

        if this.bytes_delivered >= effective_cap {
            let data = this.data.take();
            let control = this.control.take();
            let pool = this.pool_return.clone();
            let stall_timeout = this.stall_timeout;
            let trace_id = this.trace_id;
            let fut: Pin<Box<dyn Future<Output = AppResult<()>> + Send>> = if is_early_or_bounded {
                Box::pin(finalize_bounded_lease(data, control, pool))
            } else {
                Box::pin(finalize_to_eof(
                    data,
                    control,
                    pool,
                    stall_timeout,
                    trace_id,
                ))
            };
            return this.start_finalizing_and_poll(cx, fut);
        }

        let Some(data) = this.data.as_mut() else {
            this.finished = true;
            return Poll::Ready(Ok(None));
        };

        let rem = effective_cap.saturating_sub(this.bytes_delivered);
        let read_limit =
            usize::try_from(rem.min(STREAM_CHUNK_BYTES as u64)).unwrap_or(STREAM_CHUNK_BYTES);
        if this.read_buf.capacity() < read_limit {
            this.read_buf.reserve(read_limit);
        }
        this.read_buf.clear();
        this.read_buf.resize(read_limit, 0);
        let mut rb = ReadBuf::new(&mut this.read_buf);

        match Pin::new(data).poll_read(cx, &mut rb) {
            Poll::Pending => poll_stall_watchdog(this, cx),
            Poll::Ready(Err(err)) => {
                let vtx = VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    this.trace_id,
                    format!("FTP data stream read error: {err}"),
                );
                this.fail_stream(vtx)
            }
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                handle_data_read_ready(this, cx, n, effective_cap)
            }
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        let _ = self.stop_offset.fetch_min(stop_offset, Ordering::Release);
    }
}

fn poll_stall_watchdog(
    this: &mut FtpByteStream,
    cx: &mut Context<'_>,
) -> Poll<AppResult<Option<Bytes>>> {
    if !this.stall_armed {
        this.stall_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + this.stall_timeout);
        this.stall_armed = true;
    }
    if this.stall_sleep.as_mut().poll(cx).is_ready() {
        let vtx = VortexError::coded(
            ErrorCode::NetConnectionLost,
            this.trace_id,
            format!(
                "FTP data stream stalled for {}ms",
                this.stall_timeout.as_millis()
            ),
        );
        return this.fail_stream(vtx);
    }
    Poll::Pending
}

fn handle_data_read_ready(
    this: &mut FtpByteStream,
    cx: &mut Context<'_>,
    n: usize,
    effective_cap: u64,
) -> Poll<AppResult<Option<Bytes>>> {
    this.stall_armed = false;
    if n == 0 {
        let data = this.data.take();
        let expected_known = match this.mode {
            FtpStreamMode::ToEof {
                expected_bytes: Some(_),
            }
            | FtpStreamMode::BoundedLease { .. } => true,
            FtpStreamMode::ToEof {
                expected_bytes: None,
            } => false,
        };
        if expected_known && this.bytes_delivered < effective_cap {
            drop(data);
            let vtx = VortexError::coded(
                ErrorCode::NetConnectionLost,
                this.trace_id,
                format!(
                    "FTP data stream ended prematurely after {} of {effective_cap} expected bytes",
                    this.bytes_delivered
                ),
            );
            return this.fail_stream(vtx);
        }
        let control = this.control.take();
        let pool = this.pool_return.clone();
        let trace_id = this.trace_id;
        return this.start_finalizing_and_poll(
            cx,
            Box::pin(verify_completion_reply_and_checkin(
                data, control, pool, trace_id,
            )),
        );
    }

    let chunk = this.read_buf.split_to(n).freeze();
    this.bytes_delivered = this.bytes_delivered.saturating_add(n as u64);
    Poll::Ready(Ok(Some(chunk)))
}

/// Probes `+1 B` on `data` to enforce `TH-27` exact length (and TLS `close_notify` clean EOF),
/// then reads and validates mandatory `226`/`250` on `control` (`C3-019`).
async fn finalize_to_eof(
    data: Option<DataStream>,
    control: Option<ControlSession>,
    pool: Weak<FtpControlPoolInner>,
    stall_timeout: Duration,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(mut stream) = data {
        let mut probe = [0_u8; 1];
        let read_res = tokio::time::timeout(stall_timeout, stream.read(&mut probe)).await;
        match read_res {
            Ok(Ok(0)) => {
                stream.shutdown_cleanly(Duration::from_millis(250)).await;
                drop(stream);
            }
            Ok(Ok(_extra)) => {
                stream.shutdown_cleanly(Duration::from_millis(250)).await;
                drop(stream);
                if let Some(ctrl) = control {
                    abort_and_quit_control(ctrl).await;
                }
                return Err(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    trace_id,
                    "FTP server over-delivered bytes past declared SIZE (TH-27)",
                ));
            }
            Ok(Err(err)) => {
                drop(stream);
                if let Some(ctrl) = control {
                    ctrl.quit_gracefully().await;
                }
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("FTP data channel failed clean EOF / TLS close_notify check: {err}"),
                ));
            }
            Err(_) => {
                drop(stream);
                if let Some(ctrl) = control {
                    abort_and_quit_control(ctrl).await;
                }
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "FTP data channel timed out awaiting EOF after declared SIZE",
                ));
            }
        }
    }

    verify_completion_reply_and_checkin(None, control, pool, trace_id).await
}

async fn verify_completion_reply_and_checkin(
    data: Option<DataStream>,
    control: Option<ControlSession>,
    pool: Weak<FtpControlPoolInner>,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(mut stream) = data {
        stream.shutdown_cleanly(Duration::from_millis(250)).await;
        drop(stream);
    }
    let Some(mut ctrl) = control else {
        return Ok(());
    };
    let reply = ctrl.read_reply().await?;
    if matches!(reply.code, 226 | 250) {
        FtpControlPool::checkin_via_weak(&pool, ctrl);
        return Ok(());
    }
    let err = map_ftp_reply_error("TRANSFER_COMPLETE", &reply, trace_id);
    ctrl.quit_gracefully().await;
    Err(err)
}

/// Gracefully closes a client-bounded range lease (`TLS close_notify` + `ABOR\r\n` + reply sync)
/// and returns synchronized sessions to `FtpControlPool` (`C3-019`, `C3-025`).
async fn finalize_bounded_lease(
    data: Option<DataStream>,
    control: Option<ControlSession>,
    pool: Weak<FtpControlPoolInner>,
) -> AppResult<()> {
    if let Some(mut stream) = data {
        stream.shutdown_cleanly(Duration::from_millis(250)).await;
        drop(stream);
    }
    let Some(mut ctrl) = control else {
        return Ok(());
    };
    if drain_abor_and_sync(&mut ctrl).await {
        FtpControlPool::checkin_via_weak(&pool, ctrl);
    } else {
        ctrl.quit_gracefully().await;
    }
    Ok(())
}

/// Sends `ABOR\r\n`, drains `(426 -> 226/225)` or `(226 -> NOOP 200)` barrier so pooled control
/// channels never desync when small files complete inside the kernel TCP send buffer (`C3-019`).
async fn drain_abor_and_sync(ctrl: &mut ControlSession) -> bool {
    let budget = ctrl.command_timeout.min(Duration::from_secs(2));
    if ctrl.write_command_only("ABOR").await.is_err() {
        return false;
    }
    let Ok(r1) = ctrl.read_reply_with_timeout(budget).await else {
        return false;
    };
    if r1.code == 426 {
        return matches!(
            ctrl.read_reply_with_timeout(budget).await,
            Ok(r2) if matches!(r2.code, 225 | 226)
        ) && ctrl.reader.buffer().is_empty();
    }
    if !matches!(r1.code, 225 | 226) {
        return false;
    }
    // Synchronize via `NOOP` barrier in case `RETR` already emitted `226` before `ABOR`'s `226`!
    if ctrl.write_command_only("NOOP").await.is_err() {
        return false;
    }
    for _ in 0..2 {
        match ctrl.read_reply_with_timeout(budget).await {
            Ok(r) if r.code == 200 => return ctrl.reader.buffer().is_empty(),
            Ok(r) if matches!(r.code, 225 | 226) => {}
            _ => return false,
        }
    }
    false
}

async fn abort_and_quit_control(mut ctrl: ControlSession) {
    let budget = ctrl.command_timeout.min(Duration::from_millis(750));
    if ctrl.write_command_only("ABOR").await.is_ok()
        && let Ok(r1) = ctrl.read_reply_with_timeout(budget).await
        && r1.code == 426
    {
        let _ = ctrl.read_reply_with_timeout(budget).await;
    }
    ctrl.quit_gracefully().await;
}

fn spawn_teardown_abort_and_quit(data: Option<DataStream>, control: Option<ControlSession>) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            if let Some(mut stream) = data {
                stream.shutdown_cleanly(Duration::from_millis(250)).await;
                drop(stream);
            }
            if let Some(ctrl) = control {
                abort_and_quit_control(ctrl).await;
            }
        })
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_limit_calculator_distinguishes_natural_eof_from_early_stop_and_bounded_lease() {
        assert_eq!(
            compute_stream_limits(
                FtpStreamMode::ToEof {
                    expected_bytes: Some(4096)
                },
                u64::MAX
            ),
            (4096, false)
        );
        assert_eq!(
            compute_stream_limits(
                FtpStreamMode::ToEof {
                    expected_bytes: Some(4096)
                },
                1024
            ),
            (1024, true)
        );
        assert_eq!(
            compute_stream_limits(
                FtpStreamMode::ToEof {
                    expected_bytes: None
                },
                u64::MAX
            ),
            (u64::MAX, false)
        );
        assert_eq!(
            compute_stream_limits(
                FtpStreamMode::ToEof {
                    expected_bytes: None
                },
                2048
            ),
            (2048, true)
        );
        assert_eq!(
            compute_stream_limits(FtpStreamMode::BoundedLease { lease_len: 8192 }, u64::MAX),
            (8192, true)
        );
        assert_eq!(
            compute_stream_limits(FtpStreamMode::BoundedLease { lease_len: 8192 }, 512),
            (512, true)
        );
    }
}

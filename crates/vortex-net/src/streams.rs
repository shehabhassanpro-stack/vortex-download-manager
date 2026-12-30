//! Zero-box HTTP [`ByteStream`] adapters with `TH-27` chunked-trailer bounds (`C1-076`, `C3-006`).

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Incoming};
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::Clock;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::client::MAX_RESPONSE_HEADERS;
use crate::client::request::total_header_bytes;
use crate::connector::{ActiveHttpConn, MAX_HTTP1_HEADER_BUF_BYTES, OriginKey, TransportPool};

pub(crate) struct EmptyByteStream {
    pub(crate) metrics: TransportMetrics,
}

impl ByteStream for EmptyByteStream {
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(Ok(None))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.metrics
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

pub(crate) struct HyperBodyStream {
    body: Option<Incoming>,
    conn: Option<(OriginKey, ActiveHttpConn, TransportPool)>,
    expected_remaining: Option<u64>,
    trailer_count: usize,
    trailer_bytes: usize,
    clock: Arc<dyn Clock>,
    trace_id: TraceId,
}

impl HyperBodyStream {
    pub(crate) fn new(
        body: Incoming,
        conn: (OriginKey, ActiveHttpConn, TransportPool),
        expected_remaining: Option<u64>,
        clock: Arc<dyn Clock>,
        trace_id: TraceId,
    ) -> Self {
        Self {
            body: Some(body),
            conn: Some(conn),
            expected_remaining,
            trailer_count: 0,
            trailer_bytes: 0,
            clock,
            trace_id,
        }
    }

    fn abort_conn(&mut self) {
        self.body = None;
        if let Some((origin, conn, pool)) = self.conn.take() {
            pool.release_aborted(&origin, conn);
        }
    }

    fn handle_trailer_frame(&mut self, trailers: &http::HeaderMap) -> AppResult<()> {
        self.trailer_count = self.trailer_count.saturating_add(trailers.len());
        self.trailer_bytes = self
            .trailer_bytes
            .saturating_add(total_header_bytes(trailers));
        if self.trailer_count > MAX_RESPONSE_HEADERS
            || self.trailer_bytes > MAX_HTTP1_HEADER_BUF_BYTES
        {
            self.abort_conn();
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                self.trace_id,
                format!(
                    "HTTP chunked trailers exceeded bounds (count={} / max={}, bytes={} / max={MAX_HTTP1_HEADER_BUF_BYTES}) (TH-27)",
                    self.trailer_count, MAX_RESPONSE_HEADERS, self.trailer_bytes
                ),
            ));
        }
        Ok(())
    }
}

impl Drop for HyperBodyStream {
    fn drop(&mut self) {
        self.abort_conn();
    }
}

impl ByteStream for HyperBodyStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        loop {
            let Some(body) = this.body.as_mut() else {
                return Poll::Ready(Ok(None));
            };
            match Pin::new(body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) if !data.is_empty() => {
                        if let Some(rem) = &mut this.expected_remaining {
                            let len = data.len() as u64;
                            if len > *rem {
                                let expected = *rem;
                                this.abort_conn();
                                return Poll::Ready(Err(VortexError::coded(
                                    ErrorCode::NetMalformedResponse,
                                    this.trace_id,
                                    format!(
                                        "Server over-delivered {len} bytes exceeding expected remaining {expected} bytes (TH-27)"
                                    ),
                                )));
                            }
                            *rem -= len;
                        }
                        return Poll::Ready(Ok(Some(data)));
                    }
                    Ok(_) => {}
                    Err(non_data_frame) => {
                        if let Ok(trailers) = non_data_frame.into_trailers()
                            && let Err(err) = this.handle_trailer_frame(&trailers)
                        {
                            return Poll::Ready(Err(err));
                        }
                    }
                },
                Poll::Ready(Some(Err(err))) => {
                    this.abort_conn();
                    let code = if is_malformed_body_error(&err) {
                        ErrorCode::NetMalformedResponse
                    } else {
                        ErrorCode::NetConnectionLost
                    };
                    return Poll::Ready(Err(VortexError::coded(
                        code,
                        this.trace_id,
                        format!("Mid-stream HTTP read error: {err}"),
                    )));
                }
                Poll::Ready(None) => {
                    this.body = None;
                    if let Some(rem) = this.expected_remaining
                        && rem > 0
                    {
                        this.abort_conn();
                        return Poll::Ready(Err(VortexError::coded(
                            ErrorCode::NetConnectionLost,
                            this.trace_id,
                            format!("Premature EOF: {rem} bytes missing from HTTP body"),
                        )));
                    }
                    if let Some((origin, conn, pool)) = this.conn.take() {
                        pool.checkin(origin, conn);
                    }
                    return Poll::Ready(Ok(None));
                }
            }
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.conn
            .as_ref()
            .map_or_else(TransportMetrics::default, |(_, c, _)| {
                c.metrics_probe().sample(self.clock.now_unix_ms())
            })
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

fn is_malformed_body_error(err: &hyper::Error) -> bool {
    // `hyper::Error::is_parse()` already covers `Parse::TooLarge`/`Parse::UriTooLong`
    // in client-only `hyper` builds where `is_parse_too_large()` is feature-gated out.
    if err.is_parse() || err.is_parse_status() {
        return true;
    }
    let mut source = std::error::Error::source(err);
    while let Some(cur) = source {
        if let Some(io_err) = cur.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
            )
        {
            return true;
        }
        source = cur.source();
    }
    false
}

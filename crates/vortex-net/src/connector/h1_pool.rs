//! Bounded HTTP/1.1 Keep-Alive idle connection pool and unified [`ActiveHttpConn`] handle
//! (`C3-001`, `C3-008`, `C3-016`).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::Request;
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::client::conn::http1;

use super::h2_pool::CheckedOutHttp2Conn;
use super::{OriginKey, PoolKey};
use crate::lru_pin::{BoundedLruMap, MAX_IDLE_HTTP1_ORIGINS};
use crate::metrics::SocketMetricsProbe;

/// Maximum idle Keep-Alive HTTP/1.1 sockets retained per origin (`32`).
const MAX_IDLE_PER_ORIGIN: usize = 32;

pub(crate) struct PooledHttp1Conn {
    pub sender: http1::SendRequest<Empty<Bytes>>,
    pub metrics_probe: SocketMetricsProbe,
    pub peer_ip: IpAddr,
    pub enforce_public_ip: bool,
    pub reused: bool,
}

/// Active checked-out HTTP/1.1 or HTTP/2 connection.
pub(crate) enum ActiveHttpConn {
    Http1(PooledHttp1Conn),
    Http2(CheckedOutHttp2Conn),
}

impl ActiveHttpConn {
    pub(crate) fn metrics_probe(&self) -> &SocketMetricsProbe {
        match self {
            Self::Http1(c) => &c.metrics_probe,
            Self::Http2(c) => &c.metrics_probe,
        }
    }

    pub(crate) const fn is_reused(&self) -> bool {
        match self {
            Self::Http1(c) => c.reused,
            Self::Http2(c) => c.reused,
        }
    }

    pub(crate) async fn send_request(
        &mut self,
        req: Request<Empty<Bytes>>,
    ) -> Result<http::Response<Incoming>, hyper::Error> {
        match self {
            Self::Http1(c) => c.sender.send_request(req).await,
            Self::Http2(c) => c.sender.send_request(req).await,
        }
    }
}

/// Bounded per-`(OriginKey, enforce_public_ip)` HTTP/1.1 Keep-Alive idle socket pool (`C3-008`).
#[derive(Clone)]
pub(crate) struct H1IdlePool {
    idle: Arc<Mutex<BoundedLruMap<PoolKey, Vec<PooledHttp1Conn>>>>,
}

impl H1IdlePool {
    pub(crate) fn new() -> Self {
        Self {
            idle: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_IDLE_HTTP1_ORIGINS,
            ))),
        }
    }

    pub(crate) fn pop(&self, pool_key: &PoolKey) -> Option<PooledHttp1Conn> {
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let popped = map.get_mut(pool_key)?.pop();
        if map.peek(pool_key).is_some_and(Vec::is_empty) {
            let _ = map.remove(pool_key);
        }
        popped
    }

    pub(crate) fn checkin(&self, origin: OriginKey, conn: PooledHttp1Conn) {
        if conn.sender.is_closed() {
            return;
        }
        let key = PoolKey {
            origin,
            enforce_public_ip: conn.enforce_public_ip,
        };
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(list) = map.get_mut(&key) {
            if list.len() < MAX_IDLE_PER_ORIGIN {
                list.push(conn);
            }
        } else {
            map.insert(key, vec![conn]);
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn idle_count_for_origin(&self, origin: &OriginKey) -> usize {
        let map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [false, true]
            .into_iter()
            .map(|enforce_public_ip| {
                let key = PoolKey {
                    origin: origin.clone(),
                    enforce_public_ip,
                };
                map.peek(&key).map_or(0, Vec::len)
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_h1_idle_pool_reports_zero_and_pops_none() {
        let pool = H1IdlePool::new();
        let origin = OriginKey {
            scheme: "https".to_owned(),
            host: "cdn.example".to_owned(),
            port: 443,
        };
        let key = PoolKey {
            origin: origin.clone(),
            enforce_public_ip: true,
        };
        assert!(pool.pop(&key).is_none());
        assert_eq!(pool.idle_count_for_origin(&origin), 0);
    }
}

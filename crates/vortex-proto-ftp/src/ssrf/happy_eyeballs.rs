//! RFC 8305 Happy Eyeballs v2 dual-stack address interleaving, immediate-error racing, and
//! untouched-`SO_RCVBUF` TCP dialing (`C3-025`).

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

/// RFC 8305 Happy Eyeballs v2 connection stagger (`250ms`).
pub(crate) const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Maximum candidate IPs raced during one Happy Eyeballs v2 connection attempt.
const MAX_HAPPY_EYEBALLS_CANDIDATES: usize = 6;

/// Interleaves IPv6 and IPv4 addresses strictly by address family (`v6_0, v4_0, ...`) per RFC 8305 (`C3-025`).
#[must_use]
pub fn interleave_rfc8305_families(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    rotate_per_family_and_interleave(ips, 0)
}

/// Rotates healthy candidates Round-Robin within each address family and interleaves v6/v4.
#[must_use]
pub(crate) fn rotate_per_family_and_interleave(ips: Vec<IpAddr>, cursor: usize) -> Vec<IpAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for ip in ips {
        if ip.is_ipv6() {
            v6.push(ip);
        } else {
            v4.push(ip);
        }
    }
    if v6.len() > 1 {
        let rot = cursor % v6.len();
        v6.rotate_left(rot);
    }
    if v4.len() > 1 {
        let rot = cursor % v4.len();
        v4.rotate_left(rot);
    }
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

/// Races up to `6` interleaved IPs per RFC 8305 Happy Eyeballs v2 (`250ms` stagger + immediate
/// advance on early connect failure — `C3-025`).
pub(crate) async fn race_happy_eyeballs_v2<F>(
    ips: &[IpAddr],
    port: u16,
    connect_timeout: Duration,
    trace_id: TraceId,
    on_fail: F,
) -> AppResult<(IpAddr, TcpStream)>
where
    F: Fn(IpAddr),
{
    race_happy_eyeballs_with(
        ips,
        port,
        HAPPY_EYEBALLS_DELAY,
        trace_id,
        move |addr| connect_configured_socket(addr, connect_timeout),
        on_fail,
    )
    .await
}

/// Generic RFC 8305 Happy Eyeballs v2 racer supporting deterministic unit/integration tests (`C3-025`).
///
/// # Errors
/// Returns `VTX-NET-002` when every candidate fails or `ips` is empty.
pub async fn race_happy_eyeballs_with<T, Dial, Fut, FailCb>(
    ips: &[IpAddr],
    port: u16,
    stagger_delay: Duration,
    trace_id: TraceId,
    dial: Dial,
    on_fail: FailCb,
) -> AppResult<(IpAddr, T)>
where
    T: Send + 'static,
    Dial: Fn(SocketAddr) -> Fut + Send + Sync,
    Fut: Future<Output = std::io::Result<T>> + Send + 'static,
    FailCb: Fn(IpAddr),
{
    let candidates = ips
        .get(..ips.len().min(MAX_HAPPY_EYEBALLS_CANDIDATES))
        .unwrap_or(ips);
    let Some(&first_ip) = candidates.first() else {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            "Happy Eyeballs received 0 candidate IPs",
        ));
    };
    if candidates.len() == 1 {
        return dial(SocketAddr::new(first_ip, port))
            .await
            .map(|conn| (first_ip, conn))
            .map_err(|e| {
                on_fail(first_ip);
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("FTP TCP connect to {first_ip}:{port} failed: {e}"),
                )
            });
    }

    let mut in_flight: JoinSet<(IpAddr, std::io::Result<T>)> = JoinSet::new();
    spawn_candidate(&mut in_flight, first_ip, port, &dial);
    let mut next_idx = 1_usize;
    let mut stagger = Box::pin(tokio::time::sleep(stagger_delay));
    let mut last_err = String::from("all candidate IPs failed");

    while !in_flight.is_empty() {
        if let Some(&next_ip) = candidates.get(next_idx) {
            tokio::select! {
                joined = in_flight.join_next() => {
                    if let Some(winner) = handle_attempt(joined, &on_fail, &mut last_err) {
                        in_flight.abort_all();
                        return Ok(winner);
                    }
                    spawn_candidate(&mut in_flight, next_ip, port, &dial);
                    next_idx += 1;
                    stagger.as_mut().reset(tokio::time::Instant::now() + stagger_delay);
                }
                () = stagger.as_mut() => {
                    spawn_candidate(&mut in_flight, next_ip, port, &dial);
                    next_idx += 1;
                    stagger.as_mut().reset(tokio::time::Instant::now() + stagger_delay);
                }
            }
        } else if let Some(winner) =
            handle_attempt(in_flight.join_next().await, &on_fail, &mut last_err)
        {
            in_flight.abort_all();
            return Ok(winner);
        }
    }

    Err(VortexError::coded(
        ErrorCode::NetConnectionLost,
        trace_id,
        format!("FTP Happy Eyeballs TCP connect failed: {last_err}"),
    ))
}

/// Connects a non-blocking TCP socket with `TCP_NODELAY = true`, keepalive enabled, and untouched
/// `SO_RCVBUF` (preserving Windows TCP Receive Window Auto-Tuning).
pub(crate) async fn connect_configured_socket(
    addr: SocketAddr,
    connect_timeout: Duration,
) -> std::io::Result<TcpStream> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    let _ = socket.set_keepalive(true);
    // CRITICAL (`Engineering-Standards.md` §2.3): NEVER call `socket.set_recv_buffer_size(...)`!

    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(err) if is_connect_in_progress(&err) => {}
        Err(err) => return Err(err),
    }

    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;

    tokio::time::timeout(connect_timeout, stream.writable())
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "FTP TCP connect timed out")
        })??;

    if let Some(sock_err) = stream.take_error()? {
        return Err(sock_err);
    }
    Ok(stream)
}

fn spawn_candidate<T, Dial, Fut>(
    set: &mut JoinSet<(IpAddr, std::io::Result<T>)>,
    ip: IpAddr,
    port: u16,
    dial: &Dial,
) where
    T: Send + 'static,
    Dial: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<T>> + Send + 'static,
{
    let fut = dial(SocketAddr::new(ip, port));
    set.spawn(async move { (ip, fut.await) });
}

fn handle_attempt<T, FailCb>(
    joined: Option<Result<(IpAddr, std::io::Result<T>), tokio::task::JoinError>>,
    on_fail: &FailCb,
    last_err: &mut String,
) -> Option<(IpAddr, T)>
where
    FailCb: Fn(IpAddr),
{
    match joined {
        Some(Ok((ip, Ok(conn)))) => Some((ip, conn)),
        Some(Ok((bad_ip, Err(io_err)))) => {
            on_fail(bad_ip);
            *last_err = io_err.to_string();
            None
        }
        Some(Err(join_err)) => {
            *last_err = join_err.to_string();
            None
        }
        None => None,
    }
}

fn is_connect_in_progress(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::WouldBlock
        || matches!(err.raw_os_error(), Some(10035 | 115 | 36))
}

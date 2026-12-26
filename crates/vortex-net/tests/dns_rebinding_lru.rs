//! `C3-008` (`BP01 §2.5`, `BP01 §4.3`) — Anti-DNS-Rebinding `BoundedLruMap` & FQDN Normalization Tests.
//!
//! Verifies that `public_pinned_hosts` never executes `.clear()` wipe-alls past `4,096` hosts,
//! strips trailing FQDN root dots (`.` -> normalized host), and strictly bounds `quarantined_ips`
//! (`<= 2,048`) and `HostCircuitBreaker` (`<= 1,024`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vortex_application::{ByteSource, ResourceRequest};
use vortex_domain::{DownloadId, FakeClock, SystemClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_net::{
    HostCircuitBreaker, HttpByteSource, HttpClientConfig, MAX_CIRCUIT_BREAKER_HOSTS,
    MAX_PUBLIC_PINNED_HOSTS, MAX_QUARANTINED_IPS, TransportPool, normalize_fqdn,
};

async fn spawn_echo_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 1024];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn public_pinned_hosts_lru_retains_active_pins_past_4096_and_normalizes_trailing_dot() {
    let pool = TransportPool::new(Duration::from_secs(5)).unwrap();
    let trace = TraceId::new();
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let loopback_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 1. Pin `"rebind-target.example"` as public via resolved public IP.
    pool.validate_and_order_resolved_ips("rebind-target.example", vec![public_ip], false, trace)
        .unwrap();

    // 2. Resolve `4,100` distinct one-shot public hosts while refreshing `"rebind-target.example"`.
    //    `BoundedLruMap(4096)` MUST retain active pins and NEVER execute `.clear()` wipe-all!
    for i in 0..4_100_usize {
        let host = format!("oneshot-{i}.example");
        pool.validate_and_order_resolved_ips(&host, vec![public_ip], false, trace)
            .unwrap();
        if i % 512 == 0 {
            pool.validate_and_order_resolved_ips(
                "rebind-target.example",
                vec![public_ip],
                false,
                trace,
            )
            .unwrap();
        }
    }
    assert_eq!(pool.public_pinned_host_count(), MAX_PUBLIC_PINNED_HOSTS);
    assert_eq!(
        normalize_fqdn("rebind-target.example."),
        "rebind-target.example"
    );

    // 3. Re-query `"rebind-target.example."` (trailing FQDN root dot!) resolving to `127.0.0.1`
    //    under `enforce_public_ip = false`: MUST normalize and fail closed with `VTX-SEC-001`!
    let rebind_err = pool
        .validate_and_order_resolved_ips("rebind-target.example.", vec![loopback_ip], false, trace)
        .expect_err("trailing-dot FQDN must hit active LRU pin and block loopback rebind");
    assert_eq!(rebind_err.code(), ErrorCode::SecPolicyViolation);

    // 4. Insert `2,050` distinct quarantined IPs: MUST remain strictly `<= 2,048` in `O(1)` LRU!
    for i in 0..2_050_u32 {
        let oct3 = ((i >> 8) & 0xFF) as u8;
        let oct4 = (i & 0xFF) as u8;
        pool.quarantine_ip(IpAddr::V4(Ipv4Addr::new(198, 51, oct3, oct4)));
    }
    assert!(
        pool.quarantined_ip_count() <= MAX_QUARANTINED_IPS,
        "quarantined_ips must remain strictly <= {MAX_QUARANTINED_IPS}, got {}",
        pool.quarantined_ip_count()
    );
    assert_eq!(pool.quarantined_ip_count(), MAX_QUARANTINED_IPS);

    // 5. End-to-end HTTP request proof: `"http://localhost.:<port>"` normalizes to pinned `"localhost"`.
    let (addr, server_task) = spawn_echo_server().await;
    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    client
        .transport_pool()
        .pin_host_as_public_for_test("localhost");
    let trailing_dot_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://localhost.:{}/rebind", addr.port()),
        trace,
    );
    let err = client
        .probe_and_stream(&trailing_dot_req)
        .await
        .expect_err("trailing-dot FQDN request must match pinned localhost and block loopback");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    server_task.abort();
}

#[test]
fn host_circuit_breaker_stays_bounded_and_does_not_retain_healthy_hosts() {
    let clock = Arc::new(FakeClock::new(10_000));
    let breaker = HostCircuitBreaker::new(clock, 3, 5_000);
    let trace = TraceId::new();

    // Healthy hosts never allocate permanent entries.
    for i in 0..500_usize {
        breaker.record_success(&format!("healthy-{i}.example."));
    }
    assert_eq!(breaker.tracked_host_count(), 0);

    // Failing hosts stay strictly bounded at `MAX_CIRCUIT_BREAKER_HOSTS` (`1,024`) with FQDN normalization.
    for i in 0..2_000_usize {
        let _ = breaker.record_transient_failure(&format!("flaky-{i}.example."), trace);
    }
    assert_eq!(breaker.tracked_host_count(), MAX_CIRCUIT_BREAKER_HOSTS);

    // Trailing dot and canonical host share the exact same breaker entry.
    let _ = breaker.record_transient_failure("edge.example.", trace);
    let _ = breaker.record_transient_failure("edge.example", trace);
    let _ = breaker.record_transient_failure("EDGE.EXAMPLE.", trace);
    assert_eq!(
        breaker
            .check_permitted("edge.example", trace)
            .unwrap_err()
            .code(),
        ErrorCode::NetConnectionLost
    );
    breaker.record_success("edge.example.");
    assert!(breaker.check_permitted("edge.example", trace).is_ok());
}

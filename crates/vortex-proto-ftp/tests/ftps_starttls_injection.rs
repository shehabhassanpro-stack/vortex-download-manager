//! `C3-018` (`BP01 §2.5`, `BP01 §4.3`) — CVE-2011-0411 FTPS STARTTLS Injection Defense Tests.
//!
//! Verifies that `FtpByteSource` inspects `BufReader::buffer().is_empty()` strictly BEFORE
//! `AUTH TLS` TLS upgrade (`into_inner()`) and aborts immediately with `VTX-SEC-001`
//! (`ErrorCode::SecPolicyViolation`) without initiating a TLS handshake whenever a peer pipelines
//! plaintext bytes after `234` (or after `220` greeting).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use vortex_application::{ByteSource, ResourceRequest};
use vortex_domain::DownloadId;
use vortex_error::{ErrorCode, TraceId};
use vortex_proto_ftp::{FtpByteSource, FtpClientConfig, FtpsMode};

#[tokio::test]
async fn ftps_auth_tls_aborts_on_pipelined_post_234_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let saw_tls_client_hello = Arc::new(AtomicBool::new(false));
    let saw_clone = Arc::clone(&saw_tls_client_hello);

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"220 Vortex MITM STARTTLS Test\r\n")
            .await
            .unwrap();
        reader.get_mut().flush().await.unwrap();

        let mut cmd = String::new();
        let _ = reader.read_line(&mut cmd).await.unwrap();
        assert_eq!(cmd.trim(), "AUTH TLS");

        // CVE-2011-0411 attack vector: write `234` AND trailing injected plaintext command reply
        // inside a single TCP segment so the client's `BufReader` buffers both!
        reader
            .get_mut()
            .write_all(b"234 AUTH TLS successful\r\n500 INJECTED\r\n")
            .await
            .unwrap();
        reader.get_mut().flush().await.unwrap();

        // Check whether the client illegally proceeded to send a TLS ClientHello (0x16 0x03 ...)
        let mut probe = [0_u8; 8];
        if let Ok(Ok(n)) = tokio::time::timeout(
            Duration::from_millis(250),
            reader.get_mut().read(&mut probe),
        )
        .await
            && n > 0
        {
            saw_clone.store(true, Ordering::SeqCst);
        }
    });

    let (_, client_tls) = support::build_test_tls_configs();
    let ftp = FtpByteSource::new(FtpClientConfig {
        ftps_mode: FtpsMode::Explicit,
        custom_tls_config: Some(client_tls),
        ..FtpClientConfig::for_local_testing()
    })
    .unwrap();

    let req = ResourceRequest::new(
        DownloadId::new(),
        format!("ftps://127.0.0.1:{}/pub/secret.bin", addr.port()),
        TraceId::new(),
    );

    let err = ftp.probe_and_stream(&req).await.unwrap_err();
    server_task.await.unwrap();

    assert_eq!(
        err.code(),
        ErrorCode::SecPolicyViolation,
        "expected VTX-SEC-001 on pipelined post-234 STARTTLS bytes, got: {err}"
    );
    assert!(
        !saw_tls_client_hello.load(Ordering::SeqCst),
        "client MUST abort BEFORE starting TLS ClientHello when post-234 buffer is non-empty"
    );
}

#[tokio::test]
async fn ftps_explicit_aborts_on_pipelined_post_220_greeting_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // Pre-AUTH pipelined response smuggled alongside the `220` greeting
        stream
            .write_all(b"220 Ready\r\n234 Spoofed\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    let (_, client_tls) = support::build_test_tls_configs();
    let ftp = FtpByteSource::new(FtpClientConfig {
        ftps_mode: FtpsMode::Explicit,
        custom_tls_config: Some(client_tls),
        ..FtpClientConfig::for_local_testing()
    })
    .unwrap();

    let req = ResourceRequest::new(
        DownloadId::new(),
        format!("ftps://127.0.0.1:{}/pub/secret.bin", addr.port()),
        TraceId::new(),
    );

    let err = ftp.probe_and_stream(&req).await.unwrap_err();
    server_task.await.unwrap();

    assert_eq!(
        err.code(),
        ErrorCode::SecPolicyViolation,
        "expected VTX-SEC-001 on pipelined post-220 bytes before AUTH TLS, got: {err}"
    );
}

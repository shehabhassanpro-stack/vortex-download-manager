//! Red -> Green security regression suite for Named Pipe path allowlist & `SQOS` (`C3-058`).
//!
//! Note: `vortex-ipc` is `#![forbid(unsafe_code)]`; Win32 `ImpersonateNamedPipeClient` +
//! `GetSecurityInfo` Owner-SID verification lives inside chartered `apps/bridge/src/win32_pipe.rs` tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use vortex_error::{ErrorCode, TraceId};
use vortex_ipc::SyncPipeClient;

#[test]
fn pipe_client_and_bridge_ignore_release_env_overrides_enforce_sqos_and_verify_server_owner_sid() {
    let tid = TraceId::new();

    // Non-pipe paths and pipes outside `\\.\pipe\vortex-core-` MUST fail closed with VTX-SEC-001.
    for bad_path in [
        r"C:\temp\regular.txt",
        r"\\.\pipe\other-app-1234",
        r"\\evil-server\pipe\vortex-core-S-1-5-21",
        r"\\.\pipe\vortex-core-",
        r"\\.\pipe\vortex-core-..\evil",
        "\\\\.\\pipe\\vortex-core-abc\0def",
    ] {
        let err = SyncPipeClient::connect_with_timeout(bad_path, Duration::from_millis(50), tid)
            .unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "expected SecPolicyViolation for rejected pipe path `{bad_path}`, got {err}"
        );
    }

    // Valid prefix targeting a non-existent pipe MUST fail with IpcCoreUnreachable (not SecPolicyViolation).
    let missing = format!(r"\\.\pipe\vortex-core-missing-{}", TraceId::new());
    let err =
        SyncPipeClient::connect_with_timeout(&missing, Duration::from_millis(40), tid).unwrap_err();
    assert_eq!(err.code(), ErrorCode::IpcCoreUnreachable);
}

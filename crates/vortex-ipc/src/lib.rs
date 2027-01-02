//! Contract-first IPC protocol crate (`crates/vortex-ipc` — Level 3 Transport, `P0-T13`, `P0-T14`, `P1-T24`).
//!
//! Split via Cargo features (`client` vs `server`) without pulling `vortex-engine` or `SQLite`,
//! ensuring `vortex-bridge.exe` remains `< 760 KB` (`ADR-005` / `ADR-010` / `C3-067`).

#![forbid(unsafe_code)]

mod client;
mod framing;
mod json_bridge;
#[cfg(feature = "server")]
mod link_refresh_rpc;
#[cfg(feature = "server")]
mod media_rpc;
#[cfg(any(test, feature = "server", feature = "test-utils"))]
mod rate_limit;
#[cfg(feature = "server")]
mod server;
mod validation;

/// Generated `vortex.ipc.v1` Protobuf wire types from `proto/vortex_ipc.proto`.
#[allow(
    missing_docs,
    clippy::all,
    clippy::pedantic,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used
)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/vortex.ipc.v1.rs"));
}

pub use client::{SyncPipeClient, recv_envelope_from, send_envelope_to, validate_pipe_path};
pub use framing::{
    MAX_NATIVE_HOST_TO_EXT_BYTES, MAX_PIPE_FRAME_BYTES, MIN_SUPPORTED_PROTOCOL_VERSION,
    PROTOCOL_VERSION, decode_frame, encode_frame, negotiate_version, proto_error_from_api,
    proto_error_to_api,
};
pub use json_bridge::{
    json_bytes_to_proto_envelope, proto_envelope_to_json_bytes, read_native_json_frame,
    write_native_json_frame,
};
#[cfg(any(test, feature = "test-utils"))]
pub use rate_limit::IpcRateLimiter;
#[cfg(all(feature = "server", any(test, feature = "test-utils")))]
pub use server::{CORE_CAPABILITIES, MAX_CONSECUTIVE_RATE_LIMIT_VIOLATIONS, serve_ipc_stream};
#[cfg(feature = "server")]
pub use server::{ConnectedClientGuard, IpcServerState};
#[cfg(all(feature = "server", windows))]
pub use server::{PipeServerInstanceFactory, spawn_ipc_server, spawn_ipc_server_with_state};
pub use validation::fields::safe_reply_to;
pub use validation::{ValidatedUuidStr, validate_link_refresh_candidate};
#[cfg(any(test, feature = "test-utils"))]
pub use validation::{
    validate_download_handoff, validate_envelope_header, validate_hello_request,
    validate_media_download,
};

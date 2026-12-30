//! Binary length-delimited Protobuf framing, capability negotiation, strict header reader,
//! and `ApiError` conversion (`P0-T14`, `C3-062`, `C3-064`).

#[cfg(any(test, feature = "server", feature = "test-utils"))]
use std::collections::BTreeSet;
use std::io::Read;

use prost::Message;
use vortex_error::{
    ApiError, ErrorCategory, ErrorCode, MAX_API_ERROR_ACTIONS, MAX_API_ERROR_PARAMS,
    Recoverability, SuggestedAction, TraceId, VortexError,
};

use crate::proto;

/// Current IPC wire protocol version (`Protocol-Spec.md` §2.2).
pub const PROTOCOL_VERSION: u32 = 1;

/// Oldest IPC wire protocol version supported (`N / N-1 / N-2` policy).
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u32 = 1;

/// Maximum Named Pipe / UDS frame payload size (`4 MiB`).
pub const MAX_PIPE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum Native Messaging Host → Extension payload size (`1 MiB` browser hard cap).
pub const MAX_NATIVE_HOST_TO_EXT_BYTES: usize = 1024 * 1024;

/// Reads a 4-byte LE frame header or returns clean EOF (`Ok(None)`) ONLY when `0` bytes were read.
///
/// Rejects `1..=3` truncated header bytes followed by EOF with `VTX-IPC-003` (`C3-064`).
pub(crate) fn read_header_or_clean_eof<R: Read>(
    reader: &mut R,
    trace_id: TraceId,
) -> Result<Option<[u8; 4]>, VortexError> {
    let mut hdr = [0_u8; 4];
    let mut filled = 0_usize;
    while filled < 4 {
        let Some(dst) = hdr.get_mut(filled..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(VortexError::coded(
                    ErrorCode::IpcFrameInvalid,
                    trace_id,
                    format!("Truncated IPC frame header: EOF after {filled}/4 bytes"),
                ));
            }
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe && filled == 0 => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                return Err(VortexError::coded(
                    ErrorCode::IpcFrameInvalid,
                    trace_id,
                    format!("Truncated IPC frame header: broken pipe after {filled}/4 bytes"),
                ));
            }
            Err(e) => {
                return Err(VortexError::coded(
                    ErrorCode::IpcCoreUnreachable,
                    trace_id,
                    format!("IPC header read failed: {e}"),
                ));
            }
        }
    }
    Ok(Some(hdr))
}

/// Encodes a [`proto::Envelope`] with a 4-byte little-endian length prefix.
///
/// # Errors
/// Returns `VTX-IPC-003` if the encoded length is `0` or exceeds `max_frame_bytes`.
pub fn encode_frame(
    envelope: &proto::Envelope,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, VortexError> {
    let trace_id = envelope
        .trace_id
        .parse::<TraceId>()
        .unwrap_or_else(|_| TraceId::new());
    let payload_len = envelope.encoded_len();

    if payload_len == 0 || payload_len > max_frame_bytes {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!(
                "outbound IPC frame size {payload_len} out of allowed bounds [1, {max_frame_bytes}]"
            ),
        ));
    }

    let len_u32 = u32::try_from(payload_len).map_err(|_| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            "outbound IPC frame length exceeds u32::MAX",
        )
    })?;

    let mut out = Vec::with_capacity(4_usize.saturating_add(payload_len));
    out.extend_from_slice(&len_u32.to_le_bytes());
    envelope.encode(&mut out).map_err(|err| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!("protobuf encode error: {err}"),
        )
    })?;
    Ok(out)
}

/// Decodes a length-prefixed [`proto::Envelope`] while enforcing strict `DoS` frame bounds.
///
/// # Errors
/// Returns `VTX-IPC-003` if the frame header is truncated, length is `0` or exceeds
/// `max_frame_bytes`, payload length mismatches, or protobuf decoding fails.
pub fn decode_frame(framed: &[u8], max_frame_bytes: usize) -> Result<proto::Envelope, VortexError> {
    let trace_id = TraceId::new();
    let header_slice = framed.get(..4).ok_or_else(|| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            "IPC frame shorter than 4-byte length prefix",
        )
    })?;
    let header_arr: [u8; 4] = header_slice.try_into().map_err(|_| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            "invalid 4-byte IPC length header",
        )
    })?;
    let declared_len = u32::from_le_bytes(header_arr) as usize;

    if declared_len == 0 || declared_len > max_frame_bytes {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!(
                "inbound IPC frame size {declared_len} out of allowed bounds [1, {max_frame_bytes}]"
            ),
        ));
    }

    let payload = framed.get(4..).unwrap_or_default();
    if payload.len() != declared_len {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!(
                "IPC frame length mismatch: header declared {declared_len} bytes, got {}",
                payload.len()
            ),
        ));
    }

    proto::Envelope::decode(payload).map_err(|err| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!("protobuf decode error: {err}"),
        )
    })
}

/// Negotiates the highest mutually supported IPC protocol version (`Protocol-Spec.md` §3).
///
/// # Errors
/// Returns `VTX-IPC-002` (`IpcVersionMismatch`) if the version ranges do not overlap.
pub fn negotiate_version(
    client_min: u32,
    client_max: u32,
    core_min: u32,
    core_max: u32,
    trace_id: TraceId,
) -> Result<u32, VortexError> {
    let highest_common = client_max.min(core_max);
    let lowest_common = client_min.max(core_min);
    if client_min > client_max || core_min > core_max || highest_common < lowest_common {
        return Err(VortexError::coded(
            ErrorCode::IpcVersionMismatch,
            trace_id,
            format!(
                "incompatible IPC protocol ranges: client=[{client_min}..={client_max}], core=[{core_min}..={core_max}]"
            ),
        ));
    }
    Ok(highest_common)
}

/// Computes the deterministic sorted intersection of client and core capability sets.
#[cfg(any(test, feature = "server"))]
#[must_use]
pub(crate) fn negotiate_capabilities(client_caps: &[String], core_caps: &[&str]) -> Vec<String> {
    let core_set: BTreeSet<&str> = core_caps.iter().copied().collect();
    let mut matched = BTreeSet::new();
    for cap in client_caps {
        if core_set.contains(cap.as_str()) {
            matched.insert(cap.clone());
        }
    }
    matched.into_iter().collect()
}

/// Converts a domain [`ApiError`] into its Protobuf wire representation.
#[must_use]
pub fn proto_error_from_api(err: &ApiError) -> proto::ApiError {
    proto::ApiError {
        code: err.code().as_str().to_owned(),
        category: err.category().as_str().to_owned(),
        recoverability: err.recoverability().kind_str().to_owned(),
        retry_after_ms: err.recoverability().retry_after_ms(),
        user_message_key: err.user_message_key().to_owned(),
        message_params: err.message_params().clone(),
        suggested_actions: err
            .suggested_actions()
            .iter()
            .map(|a| a.as_str().to_owned())
            .collect(),
        technical_detail: err.technical_detail().to_owned(),
        trace_id: err.trace_id().to_string(),
    }
}

/// Converts a Protobuf [`proto::ApiError`] back into a strictly validated [`ApiError`].
///
/// # Errors
/// Returns `VTX-IPC-003` if `trace_id` is invalid/nil, `code`/`category` mismatch,
/// `recoverability` is invalid, bounds are exceeded, or any `suggested_actions` entry is unknown.
pub fn proto_error_to_api(wire: &proto::ApiError) -> Result<ApiError, VortexError> {
    proto_error_to_api_with_fallback(wire, TraceId::new())
}

pub(crate) fn proto_error_to_api_with_fallback(
    wire: &proto::ApiError,
    fallback_tid: TraceId,
) -> Result<ApiError, VortexError> {
    let tid: TraceId = wire.trace_id.parse().map_err(|_| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            fallback_tid,
            "ApiError.trace_id must be a valid non-nil UUID",
        )
    })?;
    let code: ErrorCode = wire.code.parse().map_err(|err| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            format!("invalid ApiError.code: {err}"),
        )
    })?;
    let category: ErrorCategory = wire.category.parse().map_err(|err| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            format!("invalid ApiError.category: {err}"),
        )
    })?;
    if category != code.category() {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            format!("ApiError.category `{category}` does not match code `{code}`"),
        ));
    }
    let recoverability = Recoverability::from_wire(&wire.recoverability, wire.retry_after_ms)
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::IpcFrameInvalid,
                tid,
                format!("invalid ApiError.recoverability: {err}"),
            )
        })?;
    if wire.user_message_key.trim().is_empty()
        || wire.user_message_key.chars().any(char::is_control)
        || wire.suggested_actions.len() > MAX_API_ERROR_ACTIONS
        || wire.message_params.len() > MAX_API_ERROR_PARAMS
    {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            tid,
            "ApiError key, actions, or message_params out of bounds",
        ));
    }
    let actions = wire
        .suggested_actions
        .iter()
        .map(|raw| {
            raw.parse::<SuggestedAction>().map_err(|err| {
                VortexError::coded(
                    ErrorCode::IpcFrameInvalid,
                    tid,
                    format!("invalid ApiError.suggested_actions: {err}"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut api = ApiError::new(code, tid)
        .with_recoverability(recoverability)
        .with_user_message_key(&wire.user_message_key)
        .with_actions(actions)
        .with_technical_detail(&wire.technical_detail);
    for (k, v) in &wire.message_params {
        api = api.with_param(k, v);
    }
    Ok(api)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn framing_rejects_zero_truncated_mismatched_corrupt_and_oversized_frames() {
        assert_eq!(
            decode_frame(&[1_u8, 2], MAX_PIPE_FRAME_BYTES)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
        assert_eq!(
            decode_frame(&[0_u8; 4], MAX_PIPE_FRAME_BYTES)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
        let too_large = (u32::try_from(MAX_PIPE_FRAME_BYTES).unwrap() + 1).to_le_bytes();
        assert_eq!(
            decode_frame(&too_large, MAX_PIPE_FRAME_BYTES)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
        let mut mismatch = Vec::from(10_u32.to_le_bytes());
        mismatch.extend_from_slice(&[0xAA, 0xBB]);
        assert_eq!(
            decode_frame(&mismatch, MAX_PIPE_FRAME_BYTES)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
        let mut corrupt = Vec::from(2_u32.to_le_bytes());
        corrupt.extend_from_slice(&[0xFF, 0xFF]);
        assert_eq!(
            decode_frame(&corrupt, MAX_PIPE_FRAME_BYTES)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
        assert_eq!(
            encode_frame(&proto::Envelope::default(), MAX_PIPE_FRAME_BYTES)
                .unwrap_err()
                .code(),
            ErrorCode::IpcFrameInvalid
        );
        assert!(
            read_header_or_clean_eof(&mut Cursor::new(&[][..]), TraceId::new())
                .unwrap()
                .is_none()
        );
        for n in 1..=3 {
            let err = read_header_or_clean_eof(&mut Cursor::new(vec![1_u8; n]), TraceId::new())
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::IpcFrameInvalid);
        }
    }

    #[test]
    fn handshake_version_and_capability_negotiation() {
        let tid = TraceId::new();
        assert_eq!(negotiate_version(1, 3, 1, 2, tid).unwrap(), 2);
        assert_eq!(
            negotiate_version(3, 4, 1, 2, tid).unwrap_err().code(),
            ErrorCode::IpcVersionMismatch
        );

        let caps = negotiate_capabilities(
            &[
                "handoff".to_owned(),
                "future-v9".to_owned(),
                "media".to_owned(),
            ],
            &["handoff", "media", "diag-dump"],
        );
        assert_eq!(caps, vec!["handoff", "media"]);
    }

    #[test]
    fn api_error_round_trips_and_rejects_mismatch_nil_trace_and_unknown_action() {
        let tid = TraceId::new();
        let original = ApiError::new(ErrorCode::NetRateLimited, tid)
            .with_recoverability(Recoverability::Transient {
                retry_after_ms: vortex_error::SafeJsUint::try_new(5_000),
            })
            .with_param("host", "cdn.example.com")
            .with_technical_detail("429 Too Many Requests");

        let wire = proto_error_from_api(&original);
        assert_eq!(proto_error_to_api(&wire).unwrap(), original);

        let mut bad_code = wire.clone();
        bad_code.code = "INVALID".to_owned();
        assert_eq!(
            proto_error_to_api(&bad_code).unwrap_err().code(),
            ErrorCode::IpcFrameInvalid
        );

        let mut bad_cat = wire.clone();
        bad_cat.category = "Disk".to_owned();
        assert_eq!(
            proto_error_to_api(&bad_cat).unwrap_err().code(),
            ErrorCode::IpcFrameInvalid
        );

        let mut bad_tid = wire.clone();
        bad_tid.trace_id = "00000000-0000-0000-0000-000000000000".to_owned();
        assert_eq!(
            proto_error_to_api(&bad_tid).unwrap_err().code(),
            ErrorCode::IpcFrameInvalid
        );

        let mut bad_action = wire.clone();
        bad_action.suggested_actions = vec!["NotARealAction".to_owned()];
        assert_eq!(
            proto_error_to_api(&bad_action).unwrap_err().code(),
            ErrorCode::IpcFrameInvalid
        );

        let mut bad_rec = wire;
        bad_rec.recoverability = "UNKNOWN".to_owned();
        assert_eq!(
            proto_error_to_api(&bad_rec).unwrap_err().code(),
            ErrorCode::IpcFrameInvalid
        );
    }
}

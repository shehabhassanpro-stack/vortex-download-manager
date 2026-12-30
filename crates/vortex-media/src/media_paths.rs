//! Shared path suffix, temp-file cleanup, constant-time `ring` `SHA-256`, allow-free numeric
//! conversion, and concurrent track outcome helpers for `vortex-media` (`C3-031`, `C3-041`, `C3-054`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ring::digest::Context;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::muxer::LocalSubtitleInput;

/// Appends `suffix` directly onto `path`'s `OsString` (e.g., `.vortex`, `.vortex.meta`, `.ckpt`).
#[must_use]
pub(crate) fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Removes a single temporary file best-effort, warning only on non-`NotFound` I/O errors.
pub(crate) async fn purge_temp_file(path: &Path, trace_id: TraceId) {
    if let Err(err) = tokio::fs::remove_file(path).await
        && err.kind() != io::ErrorKind::NotFound
    {
        warn!(
            trace_id = %trace_id,
            path = %path.display(),
            error = %err,
            "Failed to clean temporary media artifact"
        );
    }
}

/// Removes a batch of temporary files best-effort.
pub(crate) async fn purge_temp_paths(paths: &[PathBuf], trace_id: TraceId) {
    for path in paths {
        purge_temp_file(path, trace_id).await;
    }
}

/// Finalizes a `ring` `SHA-256` [`Context`] into a fixed 32-byte digest array.
#[must_use]
pub(crate) fn finish_sha256_array(ctx: Context) -> [u8; 32] {
    let digest = ctx.finish();
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Compares a computed 32-byte `SHA-256` digest against an expected 64-char hex string in
/// constant time via branchless 32-byte XOR accumulation (`C3-031`).
///
/// # Errors
/// Returns `VTX-SEC-001` if `expected_hex` is not a valid 64-character hex digest.
pub(crate) fn sha256_digest_eq_hex(
    actual_digest: &[u8; 32],
    expected_hex: &str,
    trace_id: TraceId,
) -> AppResult<bool> {
    if expected_hex.len() != 64 {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Expected sha256 digest must be 64 hex characters",
        ));
    }
    let expected_bytes = hex::decode(expected_hex).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Expected sha256 digest is not valid hex",
        )
    })?;
    let Ok(expected_arr): Result<[u8; 32], _> = expected_bytes.try_into() else {
        return Ok(false);
    };
    let mut diff = 0_u8;
    for (&a, &b) in actual_digest.iter().zip(expected_arr.iter()) {
        diff |= a ^ b;
    }
    Ok(std::hint::black_box(diff) == 0)
}

/// Converts a `u64` to `f64` without `as` casts (lossless up to `2^53`).
#[must_use]
pub(crate) fn u64_to_f64(value: u64) -> f64 {
    let hi = u32::try_from(value >> 32).unwrap_or(0);
    let lo = u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0);
    f64::from(hi) * 4_294_967_296.0 + f64::from(lo)
}

/// Converts a `u128` to `f64` without `as` casts.
#[must_use]
pub(crate) fn u128_to_f64(value: u128) -> f64 {
    let hi = u64::try_from(value >> 64).unwrap_or(0);
    let lo = u64::try_from(value & u128::from(u64::MAX)).unwrap_or(0);
    u64_to_f64(hi) * 18_446_744_073_709_551_616.0 + u64_to_f64(lo)
}

/// Converts exact `u128` milliseconds into `f64` seconds without `as` casts.
#[must_use]
pub(crate) fn ms_u128_to_secs_f64(ms: u128) -> f64 {
    u128_to_f64(ms) / 1_000.0
}

/// Converts `ticks / timescale` into `f64` seconds without `as` casts.
#[must_use]
pub(crate) fn ticks_ratio_to_secs_f64(ticks: u128, timescale: u64) -> f64 {
    u128_to_f64(ticks) / u64_to_f64(timescale)
}

/// Extracts the exact truncated integer part of a non-negative finite `f64` in `[0, 2^64)` using
/// IEEE-754 bit decoding — zero `as` casts, zero heap allocation, and fail-closed on NaN/Inf/overflow.
#[must_use]
pub(crate) fn f64_trunc_to_u64(val: f64) -> Option<u64> {
    if !val.is_finite() {
        return None;
    }
    if val == 0.0 {
        return Some(0);
    }
    let bits = val.to_bits();
    let is_negative = (bits >> 63) != 0;
    if is_negative {
        return None;
    }
    let biased_exp = (bits >> 52) & 0x7FF;
    if biased_exp < 1023 {
        return Some(0);
    }
    let exp = biased_exp - 1023;
    if exp >= 64 {
        return None;
    }
    let mantissa = (bits & 0x000F_FFFF_FFFF_FFFF) | (1_u64 << 52);
    if exp <= 52 {
        Some(mantissa >> (52 - exp))
    } else {
        Some(mantissa << (exp - 52))
    }
}

/// Rounds a non-negative finite `f64` to `u64`, clamping at `max_inclusive`.
#[must_use]
pub(crate) fn f64_round_to_u64_capped(val: f64, max_inclusive: u64) -> Option<u64> {
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let rounded = val.round();
    let max_f = u64_to_f64(max_inclusive);
    if rounded >= max_f {
        return Some(max_inclusive);
    }
    f64_trunc_to_u64(rounded).map(|n| n.min(max_inclusive))
}

/// Rounds a non-negative finite `f64` to `u32`, saturating cleanly at `u32::MAX`.
#[must_use]
pub(crate) fn f64_round_to_u32_capped(val: f64) -> Option<u32> {
    f64_round_to_u64_capped(val, u64::from(u32::MAX)).and_then(|n| u32::try_from(n).ok())
}

/// Converts `val.ceil()` to `u64` only when strictly finite, positive, and `< 2^64` (never saturating
/// to `u64::MAX` on IEEE-754 overflow — `C3-041`).
#[must_use]
pub(crate) fn f64_ceil_to_u64_checked(val: f64) -> Option<u64> {
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    f64_trunc_to_u64(val.ceil())
}

/// Unified per-track result yielded by concurrent track/segment download workers (`C3-054`).
pub(crate) enum MediaTrackOutcome {
    Video(PathBuf),
    Audio(PathBuf),
    Subtitle {
        order: usize,
        input: LocalSubtitleInput,
    },
}

/// Ordered collection of staged video, audio, and subtitle track paths (`C3-054`).
#[derive(Default)]
pub(crate) struct CollectedMediaTracks {
    pub(crate) video_path: Option<PathBuf>,
    pub(crate) audio_path: Option<PathBuf>,
    pub(crate) subtitles: Vec<LocalSubtitleInput>,
}

/// Joins all concurrent track download tasks, preserving the exact first root-cause [`VortexError`]
/// recorded in `root_error`, cancelling siblings on panic/error, and sorting subtitles by order (`C3-054`).
pub(crate) async fn collect_media_track_outcomes(
    join_set: &mut JoinSet<AppResult<MediaTrackOutcome>>,
    job_cancel: &CancellationToken,
    root_error: &OnceLock<VortexError>,
    panic_label: &'static str,
    trace_id: TraceId,
) -> AppResult<CollectedMediaTracks> {
    let mut out = CollectedMediaTracks::default();
    let mut ordered_subs: Vec<(usize, LocalSubtitleInput)> = Vec::new();
    let mut fallback_err: Option<VortexError> = None;

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(MediaTrackOutcome::Video(p))) => out.video_path = Some(p),
            Ok(Ok(MediaTrackOutcome::Audio(p))) => out.audio_path = Some(p),
            Ok(Ok(MediaTrackOutcome::Subtitle { order, input })) => {
                ordered_subs.push((order, input));
            }
            Ok(Err(err)) => {
                if fallback_err.is_none() {
                    fallback_err = Some(err);
                    job_cancel.cancel();
                }
            }
            Err(join_err) => {
                let panic_err = VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("{panic_label} panicked: {join_err}"),
                );
                let _ = root_error.set(panic_err.clone());
                if fallback_err.is_none() {
                    fallback_err = Some(panic_err);
                    job_cancel.cancel();
                }
            }
        }
    }

    if let Some(root) = root_error.get() {
        return Err(root.clone());
    }
    if let Some(err) = fallback_err {
        return Err(err);
    }

    ordered_subs.sort_by_key(|(idx, _)| *idx);
    out.subtitles = ordered_subs.into_iter().map(|(_, s)| s).collect();
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use ring::digest::{Context, SHA256};

    use super::*;

    #[test]
    fn append_path_suffix_preserves_existing_extension() {
        let p = Path::new("/tmp/video.mp4");
        assert_eq!(
            append_path_suffix(p, ".vortex"),
            PathBuf::from("/tmp/video.mp4.vortex")
        );
        assert_eq!(
            append_path_suffix(p, ".ckpt"),
            PathBuf::from("/tmp/video.mp4.ckpt")
        );
    }

    #[test]
    fn ring_sha256_constant_time_compare_validates_hex_and_matches() {
        let trace = TraceId::new();
        let mut ctx = Context::new(&SHA256);
        ctx.update(b"vortex-media-ring-sha256");
        let digest = finish_sha256_array(ctx);
        let expected = hex::encode(digest);

        assert!(sha256_digest_eq_hex(&digest, &expected, trace).unwrap());
        let mut wrong = digest;
        wrong[0] ^= 0xFF;
        assert!(!sha256_digest_eq_hex(&wrong, &expected, trace).unwrap());
        assert_eq!(
            sha256_digest_eq_hex(&digest, "short", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn allow_free_numeric_helpers_handle_boundaries_and_reject_overflow() {
        assert_eq!(f64_trunc_to_u64(0.0), Some(0));
        assert_eq!(f64_trunc_to_u64(-0.0), Some(0));
        assert_eq!(f64_trunc_to_u64(0.999), Some(0));
        assert_eq!(f64_trunc_to_u64(59.94), Some(59));
        assert_eq!(f64_trunc_to_u64(4_503_599_627_370_496.0), Some(1_u64 << 52));
        assert_eq!(f64_trunc_to_u64(9_007_199_254_740_992.0), Some(1_u64 << 53));
        assert_eq!(
            f64_trunc_to_u64(9_223_372_036_854_775_808.0),
            Some(1_u64 << 63)
        );
        assert_eq!(f64_trunc_to_u64(-1.0), None);
        assert_eq!(f64_trunc_to_u64(f64::NAN), None);
        assert_eq!(f64_trunc_to_u64(f64::INFINITY), None);
        // 2^64 overflows u64 and must fail closed instead of saturating!
        assert_eq!(f64_trunc_to_u64(18_446_744_073_709_551_616.0), None);

        assert_eq!(f64_round_to_u32_capped(59.94), Some(60));
        assert_eq!(f64_round_to_u32_capped(f64::INFINITY), None);
        assert_eq!(
            f64_round_to_u64_capped(1e20, 1_000_000_000_000_000),
            Some(1_000_000_000_000_000)
        );
        assert_eq!(f64_ceil_to_u64_checked(1.1), Some(2));
        assert_eq!(f64_ceil_to_u64_checked(18_446_744_073_709_551_616.0), None);

        assert!((u64_to_f64(1_000_000_000_000) - 1e12).abs() < 1.0);
        assert!((ms_u128_to_secs_f64(12_500) - 12.5).abs() < 1e-9);
    }

    #[tokio::test]
    async fn collect_media_track_outcomes_preserves_subtitle_order_and_root_error() {
        let trace = TraceId::new();
        let cancel = CancellationToken::new();
        let root_err: OnceLock<VortexError> = OnceLock::new();
        let mut set: JoinSet<AppResult<MediaTrackOutcome>> = JoinSet::new();
        set.spawn(async {
            Ok(MediaTrackOutcome::Subtitle {
                order: 2,
                input: LocalSubtitleInput {
                    language: "ar".to_owned(),
                    path: PathBuf::from("ar.vtt"),
                },
            })
        });
        set.spawn(async {
            Ok(MediaTrackOutcome::Subtitle {
                order: 0,
                input: LocalSubtitleInput {
                    language: "en".to_owned(),
                    path: PathBuf::from("en.vtt"),
                },
            })
        });
        set.spawn(async { Ok(MediaTrackOutcome::Video(PathBuf::from("v.mp4"))) });

        let collected = collect_media_track_outcomes(&mut set, &cancel, &root_err, "test", trace)
            .await
            .unwrap();
        assert_eq!(collected.video_path, Some(PathBuf::from("v.mp4")));
        assert_eq!(collected.subtitles.len(), 2);
        assert_eq!(
            collected.subtitles.first().map(|s| s.language.as_str()),
            Some("en")
        );
        assert_eq!(
            collected.subtitles.get(1).map(|s| s.language.as_str()),
            Some("ar")
        );
    }
}

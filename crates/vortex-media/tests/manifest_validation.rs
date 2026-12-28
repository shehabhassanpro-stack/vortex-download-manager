//! Adversarial manifest validation tests (`C3-035` — `BP01 §2.5, §4.3`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use vortex_error::{ErrorCode, TraceId};
use vortex_media::{
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, current_target_triple, verify_detached_ed25519_signature,
};

fn valid_spec() -> ArtifactSpec {
    ArtifactSpec {
        version: "2026.06.01".to_owned(),
        filename: "ffmpeg.exe".to_owned(),
        url: "https://cdn.example.com/ffmpeg.exe".to_owned(),
        sha256: "a".repeat(64),
        size_bytes: 4096,
        license: "GPL-3.0-or-later".to_owned(),
    }
}

#[test]
fn manifest_rejects_receipt_filename_collision_windows_devices_and_cleartext_http_artifacts() {
    let trace = TraceId::new();

    // 1. C3-035: Leading-dot / `.verified.json` receipt collision filename MUST be rejected!
    for bad_name in [".verified.json", ".hidden.exe", ".state"] {
        let mut spec = valid_spec();
        spec.filename = bad_name.to_owned();
        let err = spec
            .validate("ffmpeg-min", trace)
            .expect_err("C3-035: leading-dot filename MUST be rejected");
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "for filename `{bad_name}`"
        );
    }

    // 2. C3-035: Windows reserved devices in `version` AND trimmed stems in `filename`!
    for bad_version in [
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM1.2",
    ] {
        let mut spec = valid_spec();
        spec.version = bad_version.to_owned();
        let err = spec
            .validate("yt-dlp", trace)
            .expect_err("C3-035: Windows reserved device version MUST be rejected");
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "for version `{bad_version}`"
        );
    }
    for bad_filename in [
        "CONIN$.exe",
        "CONOUT$.exe",
        "CLOCK$.exe",
        "AUX .exe",
        "COM0.exe",
    ] {
        let mut spec = valid_spec();
        spec.filename = bad_filename.to_owned();
        let err = spec
            .validate("yt-dlp", trace)
            .expect_err("C3-035: Windows reserved device filename MUST be rejected");
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "for filename `{bad_filename}`"
        );
    }

    // 3. C3-035: Cleartext `http://` artifact URL MUST be rejected (strictly `https://`)!
    let mut http_spec = valid_spec();
    http_spec.url = "http://cdn.example.com/ffmpeg.exe".to_owned();
    let http_err = http_spec
        .validate("ffmpeg-min", trace)
        .expect_err("C3-035: cleartext http:// artifact URL MUST be rejected");
    assert_eq!(http_err.code(), ErrorCode::SecPolicyViolation);

    // 4. C3-035 / C3-029: All-zero `[0u8; 32]` Ed25519 public key MUST be explicitly rejected!
    let zero_key = [0_u8; ED25519_PUBLIC_KEY_LEN];
    let dummy_sig = "00".repeat(64);
    let zero_err = verify_detached_ed25519_signature(b"{}", &dummy_sig, &zero_key, trace)
        .expect_err("all-zero public key MUST be rejected");
    assert_eq!(zero_err.code(), ErrorCode::SecPolicyViolation);
    assert!(
        zero_err.to_string().to_ascii_lowercase().contains("zero"),
        "expected explicit all-zero public key error, got: {zero_err}"
    );

    // 5. C3-035: Target triple matches the compiled OS/arch.
    let triple = current_target_triple();
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    assert_eq!(triple, "x86_64-pc-windows-msvc");
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    assert_eq!(triple, "aarch64-pc-windows-msvc");
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    assert_eq!(triple, "x86_64-unknown-linux-gnu");
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    assert_eq!(triple, "aarch64-apple-darwin");
}

//! Tauri v2 build script with target-aware `vortex-bridge.exe` staging (`P1-T30`, `C4-009`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

fn resolve_profile_dir_from_out_dir() -> Option<PathBuf> {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR")?);
    // `<CARGO_TARGET_DIR>[/<triple>]/<profile>/build/<pkg>-<hash>/out` -> 3 ancestors up = `<profile>`.
    out_dir.parent()?.parent()?.parent().map(Path::to_path_buf)
}

fn ensure_staged_bridge_resource() {
    let manifest_dir = match std::env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    let stage_dir = manifest_dir.join("target-resources");
    let staged_bridge = stage_dir.join("vortex-bridge.exe");
    println!("cargo:rerun-if-changed={}", staged_bridge.to_string_lossy());

    if let Some(profile_dir) = resolve_profile_dir_from_out_dir() {
        let candidate = profile_dir.join("vortex-bridge.exe");
        if candidate.is_file() {
            let needs_copy = match (
                std::fs::metadata(&candidate).and_then(|m| m.modified()),
                std::fs::metadata(&staged_bridge).and_then(|m| m.modified()),
            ) {
                (Ok(src_t), Ok(dst_t)) => src_t > dst_t,
                _ => true,
            };
            if needs_copy && std::fs::create_dir_all(&stage_dir).is_ok() {
                let _ = std::fs::copy(&candidate, &staged_bridge);
            }
            return;
        }
    }

    // In debug/test/clippy builds on a fresh checkout where `vortex-bridge.exe` has not yet been
    // staged by `scripts/stage-bridge.ps1`, create a 0-byte sentinel so `tauri_build` metadata
    // generation succeeds. Release bundling strictly requires a real binary from `stage-bridge.ps1`.
    let is_release = std::env::var("PROFILE").is_ok_and(|p| p == "release");
    if !is_release && !staged_bridge.exists() && std::fs::create_dir_all(&stage_dir).is_ok() {
        let _ = std::fs::write(&staged_bridge, b"");
    }
}

fn main() {
    ensure_staged_bridge_resource();
    tauri_build::build();
}

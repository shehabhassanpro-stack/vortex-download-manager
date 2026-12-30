//! Single-flight Vortex Core auto-spawn and Named Pipe reconnect orchestration (`C3-064`, `C3-066`).

#![forbid(unsafe_code)]

use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use vortex_error::{ErrorCode, TraceId, VortexError};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::pipe_policy::{
    OverlappedPipeReader, OverlappedPipeWriter, open_overlapped_pipe_pair, try_to_wide_nul,
    validate_sid_str,
};
use crate::win32_pipe::AutoSpawnMutexGuard;

/// Formats the validated per-SID named mutex protecting single-flight Core auto-spawn (`C3-064`).
pub(crate) fn format_autospawn_mutex_name(sid: &str) -> Option<Vec<u16>> {
    if !validate_sid_str(sid) {
        return None;
    }
    try_to_wide_nul(&format!(r"Local\VortexCoreAutoSpawn_{sid}"))
}

/// Locates the sibling `vortex.exe` / `vortex-desktop.exe` binary (`VORTEX_CORE_EXE` debug-only).
pub(crate) fn find_sibling_core_exe() -> Option<PathBuf> {
    #[cfg(any(test, debug_assertions))]
    if let Some(custom) = std::env::var_os("VORTEX_CORE_EXE") {
        let p = PathBuf::from(custom);
        if p.exists() {
            return Some(p);
        }
    }
    let self_exe = std::env::current_exe().ok()?;
    let parent = self_exe.parent()?;
    for candidate_name in ["vortex.exe", "vortex-desktop.exe"] {
        let candidate = parent.join(candidate_name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

/// Spawns `core_exe --background` with `CREATE_NO_WINDOW` only (no conflicting `DETACHED_PROCESS`).
pub(crate) fn try_autospawn_core_background(core_exe: &Path) -> Result<(), io::Error> {
    let _child = Command::new(core_exe)
        .arg("--background")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

/// Connects to `pipe_path`, or performs single-flight Core auto-spawn guarded by
/// `Local\VortexCoreAutoSpawn_<SID>` + `WaitNamedPipeW` readiness (`C3-064`).
pub(crate) fn connect_or_autospawn_pipe(
    pipe_path: &str,
    sid: &str,
    trace_id: TraceId,
    on_spawn_log: impl FnOnce(&str),
) -> Result<(OverlappedPipeReader, OverlappedPipeWriter), VortexError> {
    match open_overlapped_pipe_pair(pipe_path, Duration::from_millis(80), trace_id) {
        Ok(pair) => return Ok(pair),
        Err(err) if err.code() == ErrorCode::SecPolicyViolation => return Err(err),
        Err(_) => {}
    }

    let _spawn_guard = AutoSpawnMutexGuard::acquire(sid, 3_000);
    match open_overlapped_pipe_pair(pipe_path, Duration::from_millis(100), trace_id) {
        Ok(pair) => return Ok(pair),
        Err(err) if err.code() == ErrorCode::SecPolicyViolation => return Err(err),
        Err(_) => {}
    }

    if let Some(core_exe) = find_sibling_core_exe() {
        match try_autospawn_core_background(&core_exe) {
            Ok(()) => on_spawn_log("Auto-spawned Vortex Core in --background mode"),
            Err(e) => on_spawn_log(&format!("Failed auto-spawning Vortex Core: {e}")),
        }
        return open_overlapped_pipe_pair(pipe_path, Duration::from_millis(2_500), trace_id);
    }

    open_overlapped_pipe_pair(pipe_path, Duration::from_millis(150), trace_id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn autospawn_mutex_name_rejects_malformed_sid_and_accepts_canonical_sid() {
        assert!(format_autospawn_mutex_name("S-1-5-21-1000-2000-3000-1001").is_some());
        assert!(format_autospawn_mutex_name("S-1-5-18)(A;;GA;;;WD").is_none());
        assert!(format_autospawn_mutex_name("..\\bad").is_none());
    }
}

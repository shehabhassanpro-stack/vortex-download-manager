//! Hardened Startup Self-Healing (`§24.2`, `C3-073`, `INV-DB-3`, `W3-T09`).
//!
//! 100% safe Rust (`0` `unsafe`):
//! - Reconciles active dirty DB rows cleanly to `Paused` in one step (never calling contradictory
//!   post-mutation `DownloadCommand::Pause`) while preserving all committed byte ranges.
//! - Offloads depth-2 directory scanning, `TH-29` handle-verified `<= 64 KiB` `.vortex.meta`
//!   parsing, and verified `0`-byte-only orphan `.vortex` cleanup to `tokio::task::spawn_blocking`.
//! - Never clobbers existing SQLite rows and never deletes non-empty or sharing-locked `.vortex`
//!   partials (`ERROR_SHARING_VIOLATION` safe).

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf, Prefix};

use vortex_application::{AppResult, DownloadRepository, SidecarMetadata};
use vortex_domain::{
    CategorizationPolicy, Clock, Download, DownloadId, DownloadState, FilenameSanitizer,
    PersistedDownload, Priority, QueueId, Resource, SegmentMap, Timestamps,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::handle_guard::verify_open_file_handle;

/// Maximum directory depth walked below each scan root (`root = 0`, category subdirs `1..=2`).
const MAX_SELF_HEAL_SCAN_DEPTH: usize = 2;

/// Maximum `.vortex.meta` sidecar JSON size read during startup self-healing (`64 KiB`).
const MAX_SELF_HEAL_SIDECAR_BYTES: u64 = 64 * 1024;

/// Summary returned by [`run_startup_self_healing`] (`§24.2`, `P1-T22`, `C3-073`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfHealingSummary {
    /// Downloads that were active during a prior crash and cleanly reconciled to `Paused`.
    pub reconciled_dirty_ids: Vec<DownloadId>,
    /// Orphan `.vortex.meta` sidecars re-imported into SQLite without clobbering existing rows.
    pub imported_sidecar_ids: Vec<DownloadId>,
    /// Confirmed `0`-byte regular orphan `.vortex` files safely cleaned up.
    pub cleaned_orphan_files: usize,
}

struct DiskScanOutcome {
    recovered_downloads: Vec<Download>,
    cleaned_orphan_files: usize,
}

/// Reconciles prior dirty active states to resumable `Paused` and safely audits `.vortex` /
/// `.vortex.meta` files across `scan_dirs` up to depth `2` off the Tokio runtime (`C3-073`, `W3-T09`).
///
/// # Errors
/// Returns an error if querying or saving reconciled downloads in SQLite fails or the blocking
/// filesystem scan task panics.
pub async fn run_startup_self_healing(
    download_repo: &dyn DownloadRepository,
    scan_dirs: &[PathBuf],
    clock: &dyn Clock,
    trace_id: TraceId,
) -> AppResult<SelfHealingSummary> {
    let mut summary = SelfHealingSummary::default();
    let existing = download_repo.list_all(trace_id).await?;
    let mut known_ids: HashSet<DownloadId> = HashSet::with_capacity(existing.len());
    let mut known_temp_paths: HashSet<PathBuf> = HashSet::with_capacity(existing.len());
    let now_ms = clock.now_unix_ms();

    // 1. Single-step crash reconciliation preserving committed ranges (zero contradictory Pause apply)
    for mut dl in existing {
        known_ids.insert(dl.id());
        known_temp_paths.insert(dl.temp_path());
        if dl.state().is_active() {
            dl.reconcile_crash_to_paused(now_ms);
            download_repo.save(&dl, trace_id).await?;
            summary.reconciled_dirty_ids.push(dl.id());
        }
    }

    // 2. Offload depth-2 TH-29 sidecar scan & verified 0-byte orphan sweep to `spawn_blocking`
    let dirs_owned = scan_dirs.to_vec();
    let known_ids_snapshot = known_ids.clone();
    let disk_outcome = tokio::task::spawn_blocking(move || {
        scan_and_clean_on_disk(
            &dirs_owned,
            &known_ids_snapshot,
            &known_temp_paths,
            now_ms,
            trace_id,
        )
    })
    .await
    .map_err(|join_err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Startup self-healing scan task panicked: {join_err}"),
        )
    })?;

    // 3. Non-clobbering sidecar import (`find(id).is_none()` guard mirrors `ON CONFLICT DO NOTHING`)
    for recovered in disk_outcome.recovered_downloads {
        if known_ids.contains(&recovered.id()) {
            continue;
        }
        if download_repo
            .find(recovered.id(), trace_id)
            .await?
            .is_some()
        {
            known_ids.insert(recovered.id());
            continue;
        }
        download_repo.save(&recovered, trace_id).await?;
        known_ids.insert(recovered.id());
        summary.imported_sidecar_ids.push(recovered.id());
    }
    summary.cleaned_orphan_files = disk_outcome.cleaned_orphan_files;

    Ok(summary)
}

fn scan_and_clean_on_disk(
    scan_dirs: &[PathBuf],
    known_ids: &HashSet<DownloadId>,
    known_temp_paths: &HashSet<PathBuf>,
    now_ms: i64,
    trace_id: TraceId,
) -> DiskScanOutcome {
    let canonical_roots = canonicalize_safe_roots(scan_dirs);
    if canonical_roots.is_empty() {
        return DiskScanOutcome {
            recovered_downloads: Vec::new(),
            cleaned_orphan_files: 0,
        };
    }

    let mut meta_files = Vec::new();
    let mut vortex_files = Vec::new();
    for dir in scan_dirs {
        collect_depth_bounded_files(dir, 0, &mut meta_files, &mut vortex_files);
    }

    let mut known_canonical: HashSet<PathBuf> = known_temp_paths
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let mut seen_ids = known_ids.clone();
    let mut recovered_downloads = Vec::new();

    for meta_path in meta_files {
        let Some(dl) =
            parse_verified_sidecar(&meta_path, &canonical_roots, &seen_ids, now_ms, trace_id)
        else {
            continue;
        };
        let canonical_temp = fs::canonicalize(dl.temp_path()).unwrap_or_else(|_| dl.temp_path());
        seen_ids.insert(dl.id());
        known_canonical.insert(canonical_temp);
        recovered_downloads.push(dl);
    }

    let mut cleaned_orphan_files = 0_usize;
    for vortex_path in vortex_files {
        if try_remove_verified_zero_byte_orphan(&vortex_path, &known_canonical) {
            cleaned_orphan_files += 1;
        }
    }

    DiskScanOutcome {
        recovered_downloads,
        cleaned_orphan_files,
    }
}

fn canonicalize_safe_roots(scan_dirs: &[PathBuf]) -> Vec<PathBuf> {
    scan_dirs
        .iter()
        .filter_map(|root| {
            let meta = fs::symlink_metadata(root).ok()?;
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return None;
            }
            fs::canonicalize(root).ok()
        })
        .collect()
}

fn collect_depth_bounded_files(
    dir: &Path,
    depth: usize,
    meta_out: &mut Vec<PathBuf>,
    vortex_out: &mut Vec<PathBuf>,
) {
    if depth > MAX_SELF_HEAL_SCAN_DEPTH {
        return;
    }
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            collect_depth_bounded_files(&path, depth + 1, meta_out, vortex_out);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".vortex.meta") {
            meta_out.push(path);
        } else if Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("vortex"))
        {
            vortex_out.push(path);
        }
    }
}

fn open_nofollow_readonly(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

fn read_verified_sidecar_json(
    meta_path: &Path,
    canonical_roots: &[PathBuf],
    trace_id: TraceId,
) -> Option<SidecarMetadata> {
    let file = open_nofollow_readonly(meta_path).ok()?;
    let verified = canonical_roots
        .iter()
        .any(|root| verify_open_file_handle(&file, root, trace_id).is_ok());
    if !verified {
        return None;
    }
    let file_meta = file.metadata().ok()?;
    if !file_meta.is_file() || file_meta.len() > MAX_SELF_HEAL_SIDECAR_BYTES {
        return None;
    }
    let cap = usize::try_from(file_meta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_SELF_HEAL_SIDECAR_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_SELF_HEAL_SIDECAR_BYTES {
        return None;
    }
    serde_json::from_slice::<SidecarMetadata>(&buf).ok()
}

fn parse_verified_sidecar(
    meta_path: &Path,
    canonical_roots: &[PathBuf],
    known_ids: &HashSet<DownloadId>,
    now_ms: i64,
    trace_id: TraceId,
) -> Option<Download> {
    let meta = read_verified_sidecar_json(meta_path, canonical_roots, trace_id)?;
    if known_ids.contains(&meta.download_id) {
        return None;
    }
    if FilenameSanitizer::validate_download_url(&meta.url).is_err() {
        return None;
    }
    if let Some(final_url) = meta.final_url.as_deref()
        && FilenameSanitizer::validate_download_url(final_url).is_err()
    {
        return None;
    }
    let validated_name = FilenameSanitizer::validate_strict_filename(&meta.file_name).ok()?;
    let canonical_save = validate_contained_save_dir(&meta.save_dir, canonical_roots)?;
    let temp_vortex = canonical_save.join(format!("{validated_name}.vortex"));
    let vortex_meta = fs::symlink_metadata(&temp_vortex).ok()?;
    if is_symlink_or_reparse(&vortex_meta) || !vortex_meta.is_file() {
        return None;
    }

    let mut resource = Resource::new(meta.url);
    resource.final_url = meta.final_url;
    resource.validators = meta.validators;
    let cat = CategorizationPolicy::classify(&validated_name, None).id;
    let segments = SegmentMap::from_completed(
        meta.total_size,
        meta.supports_range,
        meta.completed_ranges,
        trace_id,
    )
    .ok()?;
    let downloaded = segments.completed_bytes();
    let effective_ms = now_ms.max(meta.updated_at_ms);
    let times = Timestamps::from_parts(
        meta.updated_at_ms,
        Some(meta.updated_at_ms),
        effective_ms,
        None,
    )
    .unwrap_or_else(|_| Timestamps::new(effective_ms));

    Download::from_persisted(
        PersistedDownload {
            id: meta.download_id,
            resource,
            save_dir: meta.save_dir,
            file_name: validated_name,
            state: DownloadState::Paused {
                paused_at_ms: effective_ms,
                downloaded_bytes: downloaded,
            },
            segments,
            priority: Priority::Normal,
            category_id: cat,
            queue_id: QueueId::main_queue(),
            expected_hash: meta.expected_hash,
            times,
        },
        trace_id,
    )
    .ok()
}

fn validate_contained_save_dir(save_dir: &Path, canonical_roots: &[PathBuf]) -> Option<PathBuf> {
    if has_forbidden_path_components(save_dir) {
        return None;
    }
    let dir_meta = fs::symlink_metadata(save_dir).ok()?;
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return None;
    }
    let canonical_save = fs::canonicalize(save_dir).ok()?;
    let matching_root = canonical_roots
        .iter()
        .find(|root| canonical_save.starts_with(root))?;

    let mut cursor = matching_root.clone();
    if let Ok(rel) = canonical_save.strip_prefix(matching_root) {
        for comp in rel.components() {
            cursor.push(comp);
            let meta = fs::symlink_metadata(&cursor).ok()?;
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return None;
            }
        }
    }
    Some(canonical_save)
}

fn has_forbidden_path_components(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\") || raw.starts_with("//") || !path.is_absolute() {
        return true;
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => return true,
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                Prefix::UNC(..)
                | Prefix::VerbatimUNC(..)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_) => return true,
            },
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }
    false
}

fn try_remove_verified_zero_byte_orphan(
    vortex_path: &Path,
    known_canonical_temps: &HashSet<PathBuf>,
) -> bool {
    let canonical = fs::canonicalize(vortex_path).unwrap_or_else(|_| vortex_path.to_path_buf());
    if known_canonical_temps.contains(&canonical) {
        return false;
    }
    let companion_meta = PathBuf::from(format!("{}.meta", vortex_path.display()));
    // Fail-closed: unlink ONLY when companion `.meta` is explicitly confirmed NotFound!
    if !matches!(fs::symlink_metadata(&companion_meta), Err(e) if e.kind() == ErrorKind::NotFound) {
        return false;
    }
    // Fail-closed: unlink ONLY when `.vortex` is confirmed regular, non-reparse, and 0 bytes!
    match fs::symlink_metadata(vortex_path) {
        Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_file() && meta.len() == 0 => {
            fs::remove_file(vortex_path).is_ok()
        }
        Ok(_) => {
            tracing::warn!("Leaving non-empty or non-regular orphan .vortex partial untouched");
            false
        }
        Err(_) => {
            tracing::warn!(
                "Skipping orphan .vortex partial whose metadata could not be verified safely"
            );
            false
        }
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_path_components_rejects_relative_unc_and_parent_traversal() {
        assert!(has_forbidden_path_components(Path::new("relative/dir")));
        assert!(has_forbidden_path_components(Path::new(r"\\evil\share")));
        assert!(has_forbidden_path_components(Path::new(
            r"C:\Downloads\..\Windows"
        )));
        assert!(!has_forbidden_path_components(Path::new(
            r"C:\Downloads\Vortex"
        )));
    }

    #[test]
    fn orphan_cleanup_removes_only_zero_byte_untracked_partials_without_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let zero = dir.path().join("empty.vortex");
        let non_empty = dir.path().join("partial.vortex");
        let with_meta = dir.path().join("tracked.vortex");
        fs::write(&zero, b"").unwrap();
        fs::write(&non_empty, b"bytes").unwrap();
        fs::write(&with_meta, b"").unwrap();
        fs::write(dir.path().join("tracked.vortex.meta"), b"{}").unwrap();

        let known = HashSet::new();
        assert!(try_remove_verified_zero_byte_orphan(&zero, &known));
        assert!(!zero.exists());
        assert!(!try_remove_verified_zero_byte_orphan(&non_empty, &known));
        assert!(non_empty.exists());
        assert!(!try_remove_verified_zero_byte_orphan(&with_meta, &known));
        assert!(with_meta.exists());
    }
}

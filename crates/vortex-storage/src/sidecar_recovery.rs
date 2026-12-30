//! Unified depth-2 `.vortex.meta` sidecar recovery & verified `0`-byte orphan `.vortex`
//! cleanup (`INV-DB-3`, `C2-055`, `C3-073`).

use std::collections::HashSet;
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::io::Read;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::Arc;

use vortex_application::{AppResult, SidecarMetadata};
use vortex_domain::{
    CategorizationPolicy, Clock, Download, DownloadId, DownloadState, FilenameSanitizer,
    PersistedDownload, Priority, QueueId, Resource, SegmentMap, Timestamps,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db::SqliteDatabase;
use crate::repos::insert_recovered_download_if_absent;

/// Maximum directory traversal depth below each scan root (`root` = 0, category subdirs = 1..=2).
const MAX_SIDECAR_SCAN_DEPTH: usize = 2;

/// Strict byte ceiling for `.vortex.meta` sidecar JSON files (`64 KiB`).
const MAX_SIDECAR_JSON_BYTES: u64 = 64 * 1024;

/// Summary produced by [`recover_orphan_sidecars`] / [`recover_orphan_sidecars_sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SidecarRecoveryReport {
    /// Download IDs newly inserted from valid `.vortex.meta` sidecars (`ON CONFLICT DO NOTHING`).
    pub imported_ids: Vec<DownloadId>,
    /// Count of confirmed `0`-byte regular orphan `.vortex` files safely removed.
    pub cleaned_orphan_files: usize,
}

/// Imports valid `.vortex.meta` sidecars from `scan_dirs` (strictly contained in `allowed_roots`)
/// using `INSERT ... ON CONFLICT(id) DO NOTHING` without deleting any `.vortex` files (`C2-055`).
pub(crate) fn import_sidecars_from_dirs_sync(
    db: &SqliteDatabase,
    scan_dirs: &[PathBuf],
    allowed_roots: &[PathBuf],
    trace_id: TraceId,
) -> AppResult<usize> {
    let canonical_roots = canonicalize_allowed_roots(allowed_roots);
    if canonical_roots.is_empty() {
        return Ok(0);
    }
    let mut meta_files = Vec::new();
    let mut vortex_files = Vec::new();
    for dir in scan_dirs {
        collect_recovery_files(dir, 0, &mut meta_files, &mut vortex_files);
    }

    let mut imported = 0_usize;
    for meta_path in meta_files {
        let Some(restored) =
            parse_and_validate_sidecar(&meta_path, &canonical_roots, None, trace_id)
        else {
            continue;
        };
        if insert_recovered_download_if_absent(db, &restored, trace_id)? {
            imported += 1;
        }
    }
    Ok(imported)
}

/// Unified synchronous sidecar import + verified `0`-byte-only orphan `.vortex` cleanup (`INV-DB-3`).
///
/// # Errors
/// Returns mapped SQLite errors if inserting recovered rows fails.
pub(crate) fn recover_orphan_sidecars_sync<S: BuildHasher>(
    db: &SqliteDatabase,
    scan_dirs: &[PathBuf],
    allowed_roots: &[PathBuf],
    known_temp_paths: &HashSet<PathBuf, S>,
    clock: &dyn Clock,
    trace_id: TraceId,
) -> AppResult<SidecarRecoveryReport> {
    let canonical_roots = canonicalize_allowed_roots(allowed_roots);
    if canonical_roots.is_empty() {
        return Ok(SidecarRecoveryReport::default());
    }

    let mut meta_files = Vec::new();
    let mut vortex_files = Vec::new();
    for dir in scan_dirs {
        collect_recovery_files(dir, 0, &mut meta_files, &mut vortex_files);
    }

    let mut known_canonical: HashSet<PathBuf> = known_temp_paths
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();

    let mut report = SidecarRecoveryReport::default();
    let now_ms = clock.now_unix_ms();

    for meta_path in meta_files {
        let Some(restored) =
            parse_and_validate_sidecar(&meta_path, &canonical_roots, Some(now_ms), trace_id)
        else {
            continue;
        };
        let canonical_temp =
            fs::canonicalize(restored.temp_path()).unwrap_or_else(|_| restored.temp_path());
        if insert_recovered_download_if_absent(db, &restored, trace_id)? {
            report.imported_ids.push(restored.id());
        }
        known_canonical.insert(canonical_temp);
    }

    for vortex_path in vortex_files {
        if try_remove_verified_zero_byte_orphan(&vortex_path, &known_canonical) {
            report.cleaned_orphan_files += 1;
        }
    }

    Ok(report)
}

/// Async wrapper offloading [`recover_orphan_sidecars_sync`] onto `tokio::task::spawn_blocking`.
///
/// # Errors
/// Propagates SQLite errors or `VTX-BUG-001` on blocking task panic.
pub(crate) async fn recover_orphan_sidecars<S: BuildHasher + Send + 'static>(
    db: SqliteDatabase,
    scan_dirs: Vec<PathBuf>,
    allowed_roots: Vec<PathBuf>,
    known_temp_paths: HashSet<PathBuf, S>,
    clock: Arc<dyn Clock>,
    trace_id: TraceId,
) -> AppResult<SidecarRecoveryReport> {
    tokio::task::spawn_blocking(move || {
        recover_orphan_sidecars_sync(
            &db,
            &scan_dirs,
            &allowed_roots,
            &known_temp_paths,
            clock.as_ref(),
            trace_id,
        )
    })
    .await
    .map_err(|join_err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Sidecar recovery task panicked: {join_err}"),
        )
    })?
}

fn canonicalize_allowed_roots(allowed_roots: &[PathBuf]) -> Vec<PathBuf> {
    allowed_roots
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

fn collect_recovery_files(
    dir: &Path,
    depth: usize,
    meta_out: &mut Vec<PathBuf>,
    vortex_out: &mut Vec<PathBuf>,
) {
    if depth > MAX_SIDECAR_SCAN_DEPTH {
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
            collect_recovery_files(&path, depth + 1, meta_out, vortex_out);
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

fn parse_and_validate_sidecar(
    meta_path: &Path,
    canonical_roots: &[PathBuf],
    override_now_ms: Option<i64>,
    trace_id: TraceId,
) -> Option<Download> {
    let meta = read_bounded_sidecar_json(meta_path)?;
    if FilenameSanitizer::validate_download_url(&meta.url).is_err() {
        tracing::warn!(%trace_id, "Skipping .vortex.meta with invalid URL scheme/host");
        return None;
    }
    if let Some(final_url) = meta.final_url.as_deref()
        && FilenameSanitizer::validate_download_url(final_url).is_err()
    {
        tracing::warn!(%trace_id, "Skipping .vortex.meta with invalid final_url");
        return None;
    }

    let Ok(validated_name) = FilenameSanitizer::validate_strict_filename(&meta.file_name) else {
        tracing::warn!(%trace_id, "Skipping .vortex.meta with unsafe filename");
        return None;
    };

    let canonical_save = validate_contained_save_dir(&meta.save_dir, canonical_roots)?;
    let temp_vortex = canonical_save.join(format!("{validated_name}.vortex"));
    let Ok(vortex_meta) = fs::symlink_metadata(&temp_vortex) else {
        tracing::warn!(%trace_id, "Skipping .vortex.meta without companion .vortex partial file");
        return None;
    };
    if is_symlink_or_reparse(&vortex_meta) || !vortex_meta.is_file() {
        tracing::warn!(%trace_id, "Skipping .vortex.meta whose companion .vortex is not a regular file");
        return None;
    }

    build_recovered_download(meta, validated_name, override_now_ms, trace_id)
}

fn read_bounded_sidecar_json(meta_path: &Path) -> Option<SidecarMetadata> {
    let file_meta = fs::symlink_metadata(meta_path).ok()?;
    if is_symlink_or_reparse(&file_meta)
        || !file_meta.is_file()
        || file_meta.len() > MAX_SIDECAR_JSON_BYTES
    {
        return None;
    }
    let file = File::open(meta_path).ok()?;
    let cap = usize::try_from(file_meta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_SIDECAR_JSON_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_SIDECAR_JSON_BYTES {
        return None;
    }
    serde_json::from_slice::<SidecarMetadata>(&buf).ok()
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

    // Walk every intermediate directory between matching_root and canonical_save for reparse traps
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

fn build_recovered_download(
    meta: SidecarMetadata,
    validated_name: String,
    override_now_ms: Option<i64>,
    trace_id: TraceId,
) -> Option<Download> {
    let mut resource = Resource::new(meta.url);
    resource.final_url = meta.final_url;
    resource.validators = meta.validators;
    let category = CategorizationPolicy::classify(&validated_name, None).id;
    let segments = SegmentMap::from_completed(
        meta.total_size,
        meta.supports_range,
        meta.completed_ranges,
        trace_id,
    )
    .ok()?;
    let downloaded = segments.completed_bytes();
    let effective_ms =
        override_now_ms.map_or(meta.updated_at_ms, |now| now.max(meta.updated_at_ms));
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
            category_id: category,
            queue_id: QueueId::main_queue(),
            expected_hash: meta.expected_hash,
            times,
        },
        trace_id,
    )
    .ok()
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
    if companion_meta.exists() {
        return false;
    }
    match fs::symlink_metadata(vortex_path) {
        Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_file() && meta.len() == 0 => {
            fs::remove_file(vortex_path).is_ok()
        }
        Ok(_) => {
            tracing::warn!("Leaving non-empty or non-regular orphan .vortex file untouched");
            false
        }
        Err(_) => {
            tracing::warn!(
                "Skipping orphan .vortex file because metadata could not be verified safely"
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

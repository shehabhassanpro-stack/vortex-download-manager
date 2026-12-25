//! Race-free filename collision reservation registry and RAII staged disk-space guard
//! (`C1-080`, `C1-081`, `C1-082`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, PoisonError};

use vortex_domain::FilenameSanitizer;
use vortex_error::TraceId;

use crate::AppResult;
use crate::ports::{FileSinkFactory, SpaceReservationId, VolumeSpaceLedger};
use crate::use_cases::run_blocking_io;

/// Case-insensitive normalized `(directory, basename)` target key matching NTFS semantics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NormalizedTargetKey {
    dir: String,
    file_name: String,
}

impl NormalizedTargetKey {
    pub(crate) fn new(normalized_dir: &str, file_name: &str) -> Self {
        Self {
            dir: normalized_dir.to_owned(),
            file_name: file_name.to_lowercase(),
        }
    }

    /// Returns `true` when `dir` and `file_name` resolve to the same target key as `self`.
    pub(crate) fn matches(&self, dir: &Path, file_name: &str) -> bool {
        let norm_dir = normalize_dir_for_key(dir);
        self.dir == norm_dir && self.file_name == file_name.to_lowercase()
    }
}

/// Normalizes a save directory path for case-insensitive collision keys.
pub(crate) fn normalize_dir_for_key(dir: &Path) -> String {
    let resolved = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase()
}

/// In-memory target path reservation table shared across active, queued, staged, and undo-pending
/// downloads so concurrent operations never race onto the same filename (`C1-081`).
#[derive(Debug, Default)]
pub(crate) struct FilenameReservationRegistry {
    next_token: AtomicU64,
    reserved: SyncMutex<HashMap<NormalizedTargetKey, u64>>,
}

impl FilenameReservationRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_token: AtomicU64::new(1),
            reserved: SyncMutex::new(HashMap::new()),
        }
    }

    /// Atomically chooses a collision-free filename on `tokio::task::spawn_blocking`, checking
    /// both in-memory reservations and on-disk files/partials, and returns an RAII guard.
    pub(crate) async fn reserve_unique(
        self: &Arc<Self>,
        save_dir: PathBuf,
        base_sanitized: String,
        overwrite_existing: bool,
        trace_id: TraceId,
    ) -> AppResult<(String, FilenameReservationGuard)> {
        let registry = Arc::clone(self);
        run_blocking_io(trace_id, move || {
            let norm_dir = normalize_dir_for_key(&save_dir);
            let mut map = registry
                .reserved
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let chosen = if overwrite_existing {
                FilenameSanitizer::resolve_collision(&base_sanitized, |cand| {
                    map.contains_key(&NormalizedTargetKey::new(&norm_dir, cand))
                })
            } else {
                FilenameSanitizer::resolve_collision(&base_sanitized, |cand| {
                    let key = NormalizedTargetKey::new(&norm_dir, cand);
                    map.contains_key(&key)
                        || save_dir.join(cand).exists()
                        || save_dir.join(format!("{cand}.vortex")).exists()
                })
            };
            let _ = FilenameSanitizer::safe_join(&save_dir, &chosen)?;
            let key = NormalizedTargetKey::new(&norm_dir, &chosen);
            let token = registry.next_token.fetch_add(1, Ordering::Relaxed);
            map.insert(key.clone(), token);
            drop(map);
            Ok((
                chosen,
                FilenameReservationGuard {
                    registry,
                    key,
                    token,
                },
            ))
        })
        .await
    }

    /// Reserves an exact `(save_dir, file_name)` target (used to lock paths during the `6s` undo
    /// deletion window so concurrent downloads cannot reuse a pending-deletion path — `C1-080`).
    pub(crate) async fn reserve_exact(
        self: &Arc<Self>,
        save_dir: PathBuf,
        file_name: String,
        trace_id: TraceId,
    ) -> AppResult<FilenameReservationGuard> {
        let registry = Arc::clone(self);
        run_blocking_io(trace_id, move || {
            let norm_dir = normalize_dir_for_key(&save_dir);
            let key = NormalizedTargetKey::new(&norm_dir, &file_name);
            let token = registry.next_token.fetch_add(1, Ordering::Relaxed);
            let mut map = registry
                .reserved
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.insert(key.clone(), token);
            drop(map);
            Ok(FilenameReservationGuard {
                registry,
                key,
                token,
            })
        })
        .await
    }

    fn release(&self, key: &NormalizedTargetKey, token: u64) {
        let mut map = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        if map.get(key).copied() == Some(token) {
            let _ = map.remove(key);
        }
    }
}

/// RAII guard releasing a reserved `(save_dir, file_name)` slot automatically on drop.
#[derive(Debug)]
pub(crate) struct FilenameReservationGuard {
    registry: Arc<FilenameReservationRegistry>,
    key: NormalizedTargetKey,
    token: u64,
}

impl FilenameReservationGuard {
    /// Checks whether this guard already covers `(save_dir, file_name)` on a blocking worker.
    pub(crate) async fn matches_target(
        &self,
        save_dir: PathBuf,
        file_name: String,
        trace_id: TraceId,
    ) -> AppResult<bool> {
        let key = self.key.clone();
        run_blocking_io(trace_id, move || Ok(key.matches(&save_dir, &file_name))).await
    }
}

impl Drop for FilenameReservationGuard {
    fn drop(&mut self) {
        self.registry.release(&self.key, self.token);
    }
}

/// RAII guard releasing a logical [`VolumeSpaceLedger`] reservation when a staged download is
/// discarded, evicted, or handed off to the engine (`C1-081`).
pub(crate) struct SpaceReservationGuard {
    ledger: Arc<dyn VolumeSpaceLedger>,
    id: SpaceReservationId,
}

impl Drop for SpaceReservationGuard {
    fn drop(&mut self) {
        self.ledger.release(self.id);
    }
}

/// Acquires a logical [`VolumeSpaceLedger`] reservation on `spawn_blocking` for staged downloads
/// with known size so concurrent staged dialogs cannot over-commit volume capacity (`C1-081`).
pub(crate) async fn reserve_staged_space(
    sink_factory: Option<Arc<dyn FileSinkFactory>>,
    save_dir: PathBuf,
    total_size: Option<u64>,
    min_free_reserve: u64,
    trace_id: TraceId,
) -> AppResult<Option<SpaceReservationGuard>> {
    let (Some(factory), Some(bytes)) = (sink_factory, total_size) else {
        return Ok(None);
    };
    if bytes == 0 {
        return Ok(None);
    }
    run_blocking_io(trace_id, move || {
        let ledger = factory.space_ledger();
        ledger.check_file_size_supported(&save_dir, bytes, trace_id)?;
        let id = ledger.reserve(&save_dir, bytes, min_free_reserve, trace_id)?;
        Ok(Some(SpaceReservationGuard { ledger, id }))
    })
    .await
}

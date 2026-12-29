//! Crash-safe size-rotating JSONL log file with streaming gzip pre-rotation (under `full`),
//! zero-gzip atomic rotation (under minimal `--no-default-features` for `vortex-bridge`),
//! `ENOSPC` circuit-breaker, and structured drop/error counters
//! (`P0-T11`, `R1-T03`, `C1-011`, `C1-014`, `C1-020`, `C1-021`).

mod prune;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[cfg(feature = "full")]
use flate2::Compression;
#[cfg(feature = "full")]
use flate2::write::GzEncoder;

pub use prune::{is_numbered_archive_filename, is_storage_full_error};
use prune::{
    is_symlink_or_reparse, prepare_hardened_log_dir, prune_expired_archives,
    reject_symlink_or_reparse, remove_regular_file_checked,
};

/// Default per-file rotation limit: `10 MiB` (`10 MiB × 5 = 50 MiB` cap).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Default maximum rotated archives kept alongside the active file.
pub const DEFAULT_MAX_FILES: usize = 5;

/// Default retention window for archived log files (`14 days`).
pub const DEFAULT_RETENTION_DAYS: u64 = 14;

/// Monotonic cooldown window (`5,000ms`) after encountering `ENOSPC` (`C1-011`).
const ENOSPC_COOLDOWN_NS: u64 = 5_000_000_000;

/// Streaming copy/gzip buffer size (`8 KiB` — prevents `10 MiB` rotation RAM spikes).
const ROTATION_STREAM_BUF_BYTES: usize = 8 * 1024;

/// Outcome of a single [`SizeRotatingFile::write_line`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// Record was written to the active log file.
    Written,
    /// Record was dropped in `O(1)` while the `ENOSPC` circuit breaker is open.
    DroppedCircuitOpen,
}

/// Structured operational drop and error counters maintained by [`SizeRotatingFile`] (`C1-021`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RotationStats {
    /// Total lines dropped while the `ENOSPC` circuit breaker was open.
    pub dropped_lines: u64,
    /// Total failed rotation attempts.
    pub rotation_errors: u64,
    /// Total non-fatal archive/temp cleanup errors.
    pub cleanup_errors: u64,
    /// Total non-fatal archive pruning errors.
    pub prune_errors: u64,
}

/// Configuration for [`SizeRotatingFile`] and `NonBlockingLogSink`.
#[derive(Debug, Clone)]
pub struct RotatingFileConfig {
    /// Directory where log files are written.
    pub log_dir: PathBuf,
    /// Base filename stem (e.g. `"core"` → `core.jsonl`).
    pub file_stem: String,
    /// Maximum size of the active `.jsonl` file before rotating.
    pub max_file_bytes: u64,
    /// Maximum number of log files (active + rotated archives).
    pub max_files: usize,
    /// Maximum age of archived log files in days (clamped to `>= 1`).
    pub retention_days: u64,
}

impl RotatingFileConfig {
    /// Builds a configuration with Vortex production defaults (`10 MiB × 5`, `14 days`).
    #[must_use]
    pub fn production_defaults(log_dir: PathBuf, file_stem: impl Into<String>) -> Self {
        Self {
            log_dir,
            file_stem: file_stem.into(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            retention_days: DEFAULT_RETENTION_DAYS,
        }
    }

    /// Path to the active JSONL file.
    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.log_dir.join(format!("{}.jsonl", self.file_stem))
    }

    /// Path to rotated archive slot `index` (`1..max_files`): `.jsonl.gz` under `full`,
    /// or uncompressed `.jsonl` in minimal `--no-default-features` mode (`C1-021`).
    #[must_use]
    pub fn archive_path(&self, index: usize) -> PathBuf {
        #[cfg(feature = "full")]
        {
            self.log_dir
                .join(format!("{}.{index}.jsonl.gz", self.file_stem))
        }
        #[cfg(not(feature = "full"))]
        {
            self.log_dir
                .join(format!("{}.{index}.jsonl", self.file_stem))
        }
    }

    /// Temporary staging path used for atomic pre-rotation (`C1-011`).
    #[must_use]
    pub(crate) fn archive_tmp_path(&self) -> PathBuf {
        #[cfg(feature = "full")]
        {
            self.log_dir
                .join(format!("{}.1.jsonl.gz.tmp", self.file_stem))
        }
        #[cfg(not(feature = "full"))]
        {
            self.log_dir.join(format!("{}.1.jsonl.tmp", self.file_stem))
        }
    }
}

fn saturating_atomic_add(atom: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let mut cur = atom.load(Ordering::Relaxed);
    while let Err(observed) = atom.compare_exchange_weak(
        cur,
        cur.saturating_add(delta),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = observed;
    }
}

/// Monotonic `5,000ms` circuit breaker tripped on `ENOSPC` to prevent per-line disk retry storms.
#[derive(Debug, Default)]
struct DiskFullCircuitBreaker {
    cooldown_until_mono_ns: AtomicU64,
    pending_dropped_lines: AtomicU64,
    total_dropped_lines: AtomicU64,
}

impl DiskFullCircuitBreaker {
    fn is_tripped(&self, now_mono_ns: u64) -> bool {
        let until = self.cooldown_until_mono_ns.load(Ordering::Acquire);
        until != 0 && now_mono_ns < until
    }

    fn trip(&self, until_mono_ns: u64) {
        self.cooldown_until_mono_ns
            .store(until_mono_ns.max(1), Ordering::Release);
    }

    fn record_drop(&self) {
        saturating_atomic_add(&self.pending_dropped_lines, 1);
        saturating_atomic_add(&self.total_dropped_lines, 1);
    }

    fn restore_drops(&self, count: u64) {
        saturating_atomic_add(&self.pending_dropped_lines, count);
    }

    fn take_recovered_drops(&self) -> u64 {
        self.cooldown_until_mono_ns.store(0, Ordering::Release);
        self.pending_dropped_lines.swap(0, Ordering::AcqRel)
    }

    fn total_dropped(&self) -> u64 {
        self.total_dropped_lines.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct RotationCounters {
    rotations: AtomicU64,
    cleanups: AtomicU64,
    prunes: AtomicU64,
}

impl RotationCounters {
    fn record_rotation_error(&self) {
        saturating_atomic_add(&self.rotations, 1);
    }

    fn record_cleanup_error(&self) {
        saturating_atomic_add(&self.cleanups, 1);
    }

    fn record_prune_errors(&self, count: u64) {
        saturating_atomic_add(&self.prunes, count);
    }
}

/// Crash-safe synchronous size-rotating JSONL log file writer (`C1-011`, `C1-014`, `C1-020`, `C1-021`).
///
/// The active [`File`] handle is non-optional and is never closed before a replacement handle is
/// open. Rotation pre-stages into a sibling `.tmp` file + `sync_all()` + atomic rename, and
/// `ENOSPC` trips a `5,000ms` monotonic circuit breaker emitting a single recovery notice.
pub struct SizeRotatingFile {
    config: RotatingFileConfig,
    active_file: File,
    current_bytes: u64,
    epoch: Instant,
    breaker: DiskFullCircuitBreaker,
    counters: RotationCounters,
    #[cfg(test)]
    inject_tmp_enospc: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    disk_write_syscalls: std::sync::Arc<AtomicU64>,
}

impl SizeRotatingFile {
    /// Opens or creates the active JSONL file, cleans stale `.tmp` files, and prunes expired archives.
    ///
    /// # Errors
    /// Returns an I/O error if `log_dir`/`file_stem` fails validation, targets a symlink/reparse
    /// point, or cannot be opened.
    pub fn open(config: RotatingFileConfig) -> io::Result<Self> {
        prepare_hardened_log_dir(&config)?;
        let counters = RotationCounters::default();
        let stale_tmp = config.archive_tmp_path();
        if remove_regular_file_checked(&stale_tmp).1 {
            counters.record_cleanup_error();
        }
        counters.record_prune_errors(prune_expired_archives(&config));

        let active = config.active_path();
        reject_symlink_or_reparse(&active)?;
        let active_file = OpenOptions::new().create(true).append(true).open(&active)?;
        let meta = active_file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "active log path is not a regular file",
            ));
        }

        Ok(Self {
            config,
            active_file,
            current_bytes: meta.len(),
            epoch: Instant::now(),
            breaker: DiskFullCircuitBreaker::default(),
            counters,
            #[cfg(test)]
            inject_tmp_enospc: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            disk_write_syscalls: std::sync::Arc::new(AtomicU64::new(0)),
        })
    }

    /// Snapshot of structured drop, rotation, cleanup, and pruning counters (`C1-021`).
    #[must_use]
    pub fn stats(&self) -> RotationStats {
        RotationStats {
            dropped_lines: self.breaker.total_dropped(),
            rotation_errors: self.counters.rotations.load(Ordering::Relaxed),
            cleanup_errors: self.counters.cleanups.load(Ordering::Relaxed),
            prune_errors: self.counters.prunes.load(Ordering::Relaxed),
        }
    }

    /// Writes `bytes` to the active file using the internal monotonic clock, rotating cleanly
    /// when `max_file_bytes` is exceeded.
    ///
    /// # Errors
    /// Returns a non-`ENOSPC` I/O error if writing or rotating fails.
    pub fn write_record(&mut self, bytes: &[u8]) -> io::Result<()> {
        let now_mono_ns = u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX);
        match self.write_line(bytes, now_mono_ns)? {
            WriteOutcome::Written | WriteOutcome::DroppedCircuitOpen => Ok(()),
        }
    }

    /// Writes `line` at explicit monotonic timestamp `now_mono_ns`, enforcing the `5,000ms`
    /// `ENOSPC` circuit breaker and recovery drop summary (`C1-011`).
    ///
    /// # Errors
    /// Returns non-`ENOSPC` I/O errors encountered during rotation or active file writes.
    pub fn write_line(&mut self, line: &[u8], now_mono_ns: u64) -> io::Result<WriteOutcome> {
        if self.breaker.is_tripped(now_mono_ns) {
            self.breaker.record_drop();
            return Ok(WriteOutcome::DroppedCircuitOpen);
        }

        let line_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if self.current_bytes > 0
            && self.current_bytes.saturating_add(line_len) > self.config.max_file_bytes
            && let Err(err) = self.try_rotate_safely()
        {
            self.counters.record_rotation_error();
            if is_storage_full_error(&err) {
                self.breaker
                    .trip(now_mono_ns.saturating_add(ENOSPC_COOLDOWN_NS));
                self.breaker.record_drop();
                return Ok(WriteOutcome::DroppedCircuitOpen);
            }
            return Err(err);
        }

        let recovered_drops = self.breaker.take_recovered_drops();
        if recovered_drops > 0
            && let Err(err) = self.write_recovery_notice(recovered_drops)
        {
            if is_storage_full_error(&err) {
                self.breaker.restore_drops(recovered_drops);
                self.breaker.record_drop();
                self.breaker
                    .trip(now_mono_ns.saturating_add(ENOSPC_COOLDOWN_NS));
                return Ok(WriteOutcome::DroppedCircuitOpen);
            }
            return Err(err);
        }

        if let Err(err) = self.write_raw_to_active(line) {
            if is_storage_full_error(&err) {
                self.breaker
                    .trip(now_mono_ns.saturating_add(ENOSPC_COOLDOWN_NS));
                self.breaker.record_drop();
                return Ok(WriteOutcome::DroppedCircuitOpen);
            }
            return Err(err);
        }
        Ok(WriteOutcome::Written)
    }

    /// Flushes OS buffers for the active log file.
    ///
    /// # Errors
    /// Returns an I/O error if flushing fails.
    pub fn flush(&mut self) -> io::Result<()> {
        self.active_file.flush()
    }

    fn write_recovery_notice(&mut self, dropped_lines: u64) -> io::Result<()> {
        let notice = format!(
            "{{\"level\":\"WARN\",\"target\":\"vortex_observability::rotation\",\"msg\":\"dropped {dropped_lines} lines due to ENOSPC\",\"dropped_lines\":{dropped_lines}}}\n"
        );
        self.write_raw_to_active(notice.as_bytes())
    }

    fn write_raw_to_active(&mut self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        self.disk_write_syscalls.fetch_add(1, Ordering::Relaxed);
        self.active_file.write_all(bytes)?;
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.current_bytes = self.current_bytes.saturating_add(len);
        Ok(())
    }

    fn try_rotate_safely(&mut self) -> io::Result<()> {
        self.active_file.flush()?;
        let active = self.config.active_path();
        let max_archives = self.config.max_files.saturating_sub(1);

        if max_archives > 0 {
            self.stage_active_to_tmp_with_reclaim(max_archives)?;
            shift_archives_and_promote_tmp(&self.config, max_archives, &self.counters)?;
        }

        reject_symlink_or_reparse(&active)?;
        let reopened = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&active)?;
        self.active_file = reopened;
        self.current_bytes = 0;

        self.counters
            .record_prune_errors(prune_expired_archives(&self.config));
        Ok(())
    }

    fn stage_active_to_tmp_with_reclaim(&self, max_archives: usize) -> io::Result<()> {
        let tmp_path = self.config.archive_tmp_path();
        match self.stage_active_to_tmp(&tmp_path) {
            Ok(()) => Ok(()),
            Err(err) => {
                remove_tmp_counted(&tmp_path, &self.counters);
                if is_storage_full_error(&err) {
                    let oldest = self.config.archive_path(max_archives);
                    let (removed, had_err) = remove_regular_file_checked(&oldest);
                    if had_err {
                        self.counters.record_cleanup_error();
                    }
                    if removed {
                        if let Err(retry_err) = self.stage_active_to_tmp(&tmp_path) {
                            remove_tmp_counted(&tmp_path, &self.counters);
                            return Err(retry_err);
                        }
                        return Ok(());
                    }
                }
                Err(err)
            }
        }
    }

    fn stage_active_to_tmp(&self, tmp_path: &Path) -> io::Result<()> {
        reject_symlink_or_reparse(tmp_path)?;
        let active = self.config.active_path();
        reject_symlink_or_reparse(&active)?;

        let src_file = File::open(&active)?;
        let mut reader = BufReader::with_capacity(ROTATION_STREAM_BUF_BYTES, src_file);
        let tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(tmp_path)?;

        #[cfg(test)]
        if self.inject_tmp_enospc.load(Ordering::Acquire) {
            drop(tmp_file);
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected ENOSPC inside archive .tmp writer",
            ));
        }

        #[cfg(feature = "full")]
        {
            let mut encoder = GzEncoder::new(tmp_file, Compression::default());
            io::copy(&mut reader, &mut encoder)?;
            let mut finished = encoder.finish()?;
            finished.flush()?;
            finished.sync_all()?;
        }
        #[cfg(not(feature = "full"))]
        {
            let mut tmp_file = tmp_file;
            io::copy(&mut reader, &mut tmp_file)?;
            tmp_file.flush()?;
            tmp_file.sync_all()?;
        }
        Ok(())
    }
}

fn remove_tmp_counted(path: &Path, counters: &RotationCounters) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        counters.record_cleanup_error();
    }
}

fn shift_archives_and_promote_tmp(
    config: &RotatingFileConfig,
    max_archives: usize,
    counters: &RotationCounters,
) -> io::Result<()> {
    let tmp_path = config.archive_tmp_path();
    let oldest = config.archive_path(max_archives);
    reject_symlink_or_reparse(&oldest)?;
    if remove_regular_file_checked(&oldest).1 {
        counters.record_cleanup_error();
    }

    for slot in (1..max_archives).rev() {
        let src = config.archive_path(slot);
        let dst = config.archive_path(slot + 1);
        reject_symlink_or_reparse(&src)?;
        reject_symlink_or_reparse(&dst)?;
        if fs::symlink_metadata(&src).is_ok_and(|m| m.is_file() && !is_symlink_or_reparse(&m)) {
            if remove_regular_file_checked(&dst).1 {
                counters.record_cleanup_error();
            }
            fs::rename(&src, &dst)?;
        }
    }

    let first_archive = config.archive_path(1);
    reject_symlink_or_reparse(&first_archive)?;
    if let Ok(meta) = fs::symlink_metadata(&first_archive) {
        if !meta.is_file() || is_symlink_or_reparse(&meta) {
            remove_tmp_counted(&tmp_path, counters);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "archive slot 1 path is not a regular file",
            ));
        }
        if remove_regular_file_checked(&first_archive).1 {
            counters.record_cleanup_error();
        }
    }

    if let Err(err) = fs::rename(&tmp_path, &first_archive) {
        remove_tmp_counted(&tmp_path, counters);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use prune::prune_expired_archives_at;

    #[test]
    fn size_rotating_file_rotates_and_streams_archives() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 120,
            max_files: 3,
            retention_days: 14,
        };
        let mut writer = SizeRotatingFile::open(cfg.clone()).unwrap();

        for i in 0..8 {
            let line = format!("{{\"seq\":{i},\"msg\":\"payload-line-for-rotation-test\"}}\n");
            writer.write_record(line.as_bytes()).unwrap();
        }
        writer.flush().unwrap();

        assert!(cfg.active_path().is_file());
        assert!(cfg.archive_path(1).is_file());
        assert!(cfg.archive_path(2).is_file());
        assert!(!cfg.archive_path(3).exists());
        assert!(!cfg.archive_tmp_path().exists());

        #[cfg(feature = "full")]
        let content = {
            let gz_file = File::open(cfg.archive_path(1)).unwrap();
            let mut decoder = flate2::read::GzDecoder::new(gz_file);
            let mut payload = String::new();
            io::Read::read_to_string(&mut decoder, &mut payload).unwrap();
            payload
        };
        #[cfg(not(feature = "full"))]
        let content = fs::read_to_string(cfg.archive_path(1)).unwrap();

        assert!(content.contains("payload-line-for-rotation-test"));
        assert_eq!(writer.stats(), RotationStats::default());
    }

    #[test]
    fn w1_t01_enospc_rotation_preserves_active_handle_and_circuit_breaker_recovers() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 60,
            max_files: 3,
            retention_days: 14,
        };
        let mut writer = SizeRotatingFile::open(cfg.clone()).unwrap();
        let seed = b"{\"seq\":0,\"msg\":\"fill-active-to-rotation-threshold\"}\n";
        assert_eq!(
            writer.write_line(seed, 1_000_000).unwrap(),
            WriteOutcome::Written
        );

        writer.inject_tmp_enospc.store(true, Ordering::Release);
        let syscalls_before_enospc = writer.disk_write_syscalls.load(Ordering::Relaxed);

        let trigger_t = 10_000_000_u64;
        assert_eq!(
            writer
                .write_line(b"{\"seq\":1,\"msg\":\"trigger-enospc-line\"}\n", trigger_t)
                .unwrap(),
            WriteOutcome::DroppedCircuitOpen
        );
        assert!(
            !cfg.archive_tmp_path().exists(),
            "failed staging .tmp must be unlinked immediately"
        );

        for i in 0..99_u64 {
            let ts = trigger_t + (i + 1) * 40_000_000;
            let line = format!(
                "{{\"seq\":{},\"msg\":\"dropped-during-cooldown\"}}\n",
                i + 2
            );
            assert_eq!(
                writer.write_line(line.as_bytes(), ts).unwrap(),
                WriteOutcome::DroppedCircuitOpen
            );
        }
        assert_eq!(writer.stats().dropped_lines, 100);
        assert_eq!(writer.stats().rotation_errors, 1);
        assert_eq!(
            writer.disk_write_syscalls.load(Ordering::Relaxed),
            syscalls_before_enospc,
            "lines dropped during ENOSPC cooldown must perform 0 disk write syscalls"
        );

        writer.inject_tmp_enospc.store(false, Ordering::Release);
        let recovered_t = trigger_t + 5_001_000_000;
        assert_eq!(
            writer
                .write_line(b"{\"seq\":101,\"msg\":\"resumed-cleanly\"}\n", recovered_t)
                .unwrap(),
            WriteOutcome::Written
        );
        writer.flush().unwrap();

        assert!(cfg.archive_path(1).is_file());
        assert!(!cfg.archive_tmp_path().exists());

        let active_content = fs::read_to_string(cfg.active_path()).unwrap();
        assert!(
            active_content.contains("dropped 100 lines due to ENOSPC"),
            "expected recovery notice in active log: `{active_content}`"
        );
        assert!(
            active_content.contains("resumed-cleanly"),
            "expected resumed line in active log: `{active_content}`"
        );
        for line in active_content.lines() {
            let _: serde_json::Value = serde_json::from_str(line).unwrap();
        }
    }

    #[test]
    fn c1_011_failed_rotation_must_not_strand_active_file_handle() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 40,
            max_files: 3,
            retention_days: 14,
        };
        let mut writer = SizeRotatingFile::open(cfg.clone()).unwrap();
        writer
            .write_record(b"{\"seq\":1,\"msg\":\"seed-record-for-fill\"}\n")
            .unwrap();

        fs::create_dir(cfg.archive_path(1)).unwrap();
        assert!(
            writer
                .write_record(b"{\"seq\":2,\"msg\":\"trigger-rotate-fail\"}\n")
                .is_err()
        );
        assert!(!cfg.archive_tmp_path().exists());
        assert_eq!(writer.stats().rotation_errors, 1);

        fs::remove_dir(cfg.archive_path(1)).unwrap();
        writer
            .write_record(b"{\"seq\":3,\"msg\":\"after-failed-rotate\"}\n")
            .unwrap();
        writer.flush().unwrap();

        let active = fs::read_to_string(cfg.active_path()).unwrap();
        assert!(
            active.contains("after-failed-rotate"),
            "active handle was stranded after failed rotation! active=`{active}`"
        );
    }

    #[test]
    fn c1_020_prune_expired_archives_strict_matching_and_retention_clamp() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 120,
            max_files: 3,
            retention_days: 0,
        };
        let unrelated = tmp.path().join("core.backup.gz");
        let zero_archive = tmp.path().join("core.0.jsonl.gz");
        let fresh_archive = cfg.archive_path(1);
        let panic_archive = tmp.path().join("panic-report.1.jsonl.gz");
        let panic_flight = tmp.path().join("panic-flight-latest.jsonl");

        fs::write(&unrelated, b"keep-me").unwrap();
        fs::write(&zero_archive, b"keep-zero").unwrap();
        fs::write(&fresh_archive, b"fresh-archive").unwrap();
        fs::write(&panic_archive, b"panic-gz").unwrap();
        fs::write(&panic_flight, b"panic-flight").unwrap();

        assert_eq!(prune_expired_archives(&cfg), 0);
        assert!(unrelated.is_file(), "unrelated .gz file was wrongly pruned");
        assert!(zero_archive.is_file(), "slot 0 was wrongly pruned");
        assert!(
            fresh_archive.is_file(),
            "retention_days=0 pruned brand-new archive instead of clamping to >= 1 day"
        );

        let future_now = SystemTime::now() + Duration::from_hours(48);
        assert_eq!(prune_expired_archives_at(&cfg, future_now), 0);
        assert!(unrelated.is_file(), "unrelated .gz must never be pruned");
        assert!(zero_archive.is_file(), "invalid slot must never be pruned");
        assert!(
            !fresh_archive.exists(),
            "expired numbered archive must prune"
        );
        assert!(
            !panic_archive.exists(),
            "expired panic-report archive must prune"
        );
        assert!(
            !panic_flight.exists(),
            "expired panic-flight-latest.jsonl must prune"
        );

        fs::write(&fresh_archive, b"future-skew-archive").unwrap();
        let past_now = SystemTime::now() - Duration::from_hours(48);
        assert_eq!(prune_expired_archives_at(&cfg, past_now), 0);
        assert!(
            !fresh_archive.exists(),
            "archive with > max_age future clock skew must be pruned"
        );
    }

    #[test]
    fn c1_014_open_rejects_traversal_file_stems() {
        let tmp = tempfile::tempdir().unwrap();
        for bad_stem in ["", ".", "..", "../escape", r"sub\core", "sub/core", "a:b"] {
            let cfg = RotatingFileConfig::production_defaults(tmp.path().to_path_buf(), bad_stem);
            assert!(
                SizeRotatingFile::open(cfg).is_err(),
                "must reject invalid stem `{bad_stem}`"
            );
        }
    }
}

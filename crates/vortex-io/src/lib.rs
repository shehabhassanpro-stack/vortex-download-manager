//! Sparse positional disk I/O (`FSCTL_SET_SPARSE`), Win32 IOCP overlapped writes (`C2-044`),
//! handle-anchored NTFS `TH-29` `fs_guard` (`C2-045`), epoch-fenced `.vortex.meta` sidecar I/O
//! (`C2-046`), mount-point-accurate `VolumeSpaceManager` (`C2-047`), cancel-aware bounded
//! `IntegrityVerifier` (`C2-048`), compile-gated `failpoints` (`C2-050`), and `4 KiB`-aligned
//! zero-copy `AlignedSlabPool` (`C2-051`) (`crates/vortex-io` — Level 3).

pub mod failpoints;
pub mod fs_guard;
mod fs_guard_os;
pub mod integrity;
pub mod iocp;
mod iocp_ops;
pub mod sidecar_io;
pub mod sink;
mod sink_factory;
pub mod slab;
pub mod space;
mod space_os;

#[cfg(feature = "failpoints")]
pub use failpoints::{
    FailAction, ScopedFailpoint, ScopedFailpointGuard, clear_all_failpoints, configure_failpoint,
    remove_failpoint,
};
pub use failpoints::{check_failpoint, eval as eval_failpoint};
pub use fs_guard::{
    NTFS_MAX_EXTENDED_PATH_UTF16, SafeOpenMode, ensure_verified_dir, open_verified_regular_file,
    rename_verified_no_overwrite, validate_lexical_containment, validate_lexical_path,
};
pub use integrity::{
    BLAKE3_RAYON_BUF_BYTES, IntegrityVerifier, MAX_CONCURRENT_VERIFIERS, MAX_POOLED_HASH_BUFFERS,
    STREAM_HASH_BUF_BYTES,
};
pub use iocp::{
    IocpDispatcher, MAX_IOCP_CHUNK_BYTES, WIN32_INVALID_FILE_SIZE, allocated_bytes_on_disk,
    decode_compressed_file_size,
};
pub use sidecar_io::{MAX_SINK_READ_AT_BYTES, SidecarCoordinator, SidecarFenceState};
pub use sink::{SparseFileSink, SparseFileSinkFactory};
pub use slab::{
    AlignedSlabPool, AlignedStagingBuffer, AlignedWriteSlabMut, DEFAULT_COALESCE_BYTES,
    DEFAULT_MAX_SLABS, MAX_CONFIGURED_SLABS, SECTOR_ALIGN_BYTES,
};
pub use space::{
    FAT16_MAX_FILE_BYTES, FAT32_MAX_FILE_BYTES, SpaceReservationGuard, VolumeSpaceManager,
    map_disk_io_error, spawn_disk_space_monitor, spawn_disk_space_monitor_with_interval,
    to_os_extended_path, volume_key,
};

/// Layer identifier used by Composition Root smoke checks.
#[must_use]
pub const fn layer_name() -> &'static str {
    let _ = vortex_application::layer_name();
    "vortex-io"
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use bytes::Bytes;
    use tempfile::tempdir;
    #[cfg(feature = "failpoints")]
    use vortex_application::SidecarMetadata;
    use vortex_application::{FileSink, FileSinkFactory, VolumeSpaceLedger};
    #[cfg(feature = "failpoints")]
    use vortex_domain::{ByteRange, DownloadId, HashAlgorithm, RangeSet, ResumeValidators};
    use vortex_error::{ErrorCode, TraceId};

    use super::*;

    #[tokio::test]
    async fn sparse_20gb_tail_write_completes_under_250ms_with_zero_zerofill() {
        let dir = tempdir().unwrap();
        let temp_path = dir.path().join("ubuntu-20gb.iso.vortex");
        let meta_path = dir.path().join("ubuntu-20gb.iso.vortex.meta");
        let trace = TraceId::new();

        let factory = SparseFileSinkFactory::default();
        let sink = factory
            .open_concrete_in_anchor(dir.path(), &temp_path, &meta_path, trace)
            .await
            .unwrap();

        let twenty_gib: u64 = 20 * 1024 * 1024 * 1024;
        let last_mib_offset = twenty_gib - (1024 * 1024);
        let tail_payload = Bytes::from(vec![0xAB_u8; 1024 * 1024]);

        let t0 = Instant::now();
        let is_sparse = sink.prepare(Some(twenty_gib), trace).await.unwrap();
        sink.write_at(last_mib_offset, tail_payload, trace)
            .await
            .unwrap();
        let elapsed = t0.elapsed();

        assert!(is_sparse);
        assert!(
            elapsed.as_millis() < 250,
            "20 GiB sparse tail write took too long: {elapsed:?}"
        );

        let read_back = sink.read_at(last_mib_offset, 16, trace).await.unwrap();
        assert_eq!(&read_back[..], &[0xAB_u8; 16]);
        drop(sink);
        let _ = std::fs::remove_file(&temp_path);
    }

    #[tokio::test]
    async fn volume_space_manager_blocks_concurrent_sparse_overcommit() {
        let dir = tempdir().unwrap();
        let trace = TraceId::new();
        let mgr = VolumeSpaceManager::new();
        mgr.set_simulated_free_bytes(Some(1024 * 1024 * 1024));
        let reserve_floor = 256 * 1024 * 1024;

        let r1 = mgr
            .reserve(dir.path(), 400 * 1024 * 1024, reserve_floor, trace)
            .unwrap();
        let r2 = mgr
            .reserve(dir.path(), 300 * 1024 * 1024, reserve_floor, trace)
            .unwrap();
        let err = mgr
            .reserve(dir.path(), 200 * 1024 * 1024, reserve_floor, trace)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiskInsufficientSpace);

        mgr.release(r1);
        let r3 = mgr
            .reserve(dir.path(), 200 * 1024 * 1024, reserve_floor, trace)
            .unwrap();
        mgr.record_written(r2, 100 * 1024 * 1024);
        mgr.release(r2);
        mgr.release(r3);
        assert_eq!(mgr.reserved_on_volume(dir.path()), 0);
    }

    #[cfg(feature = "failpoints")]
    #[tokio::test]
    async fn non_fatal_set_sparse_false_and_av_sharing_violation_retry() {
        let dir = tempdir().unwrap();
        let temp_path = dir.path().join("installer.exe.vortex");
        let meta_path = dir.path().join("installer.exe.vortex.meta");
        let final_path = dir.path().join("installer.exe");
        let trace = TraceId::new();

        let pool = Arc::new(AlignedSlabPool::default());
        assert!(pool.checkout().is_4k_aligned());
        let factory = SparseFileSinkFactory::new(Arc::new(VolumeSpaceManager::new()), pool);
        let sink = factory.open(&temp_path, &meta_path, trace).await.unwrap();

        let payload = b"VORTEX_SAFE_EXECUTABLE_PAYLOAD_1234567890";
        sink.prepare(Some(payload.len() as u64), trace)
            .await
            .unwrap();
        sink.write_at(0, Bytes::from_static(payload), trace)
            .await
            .unwrap();

        let mut completed = RangeSet::new();
        completed.insert(ByteRange::new(0, payload.len() as u64, trace).unwrap());
        let sidecar = SidecarMetadata {
            version: 1,
            download_id: DownloadId::new(),
            url: "https://cdn.example.com/installer.exe".to_owned(),
            final_url: None,
            file_name: "installer.exe".to_owned(),
            save_dir: dir.path().to_path_buf(),
            total_size: Some(payload.len() as u64),
            supports_range: true,
            validators: ResumeValidators::default(),
            completed_ranges: completed,
            expected_hash: None,
            updated_at_ms: 1_000,
        };
        sink.flush_durable(&sidecar, trace).await.unwrap();
        assert!(meta_path.exists());

        let sha256_hex = sink
            .verify_hash(HashAlgorithm::Sha256, trace)
            .await
            .unwrap();
        assert_eq!(sha256_hex.len(), 64);

        let _fp_sparse = ScopedFailpoint::arm(
            "io.set_sparse_false_refused",
            FailAction::CountedError {
                code: ErrorCode::DiskFileLocked,
                remaining: 1,
            },
        );
        let _fp_rename = ScopedFailpoint::arm(
            "io.rename_sharing_violation",
            FailAction::CountedError {
                code: ErrorCode::DiskFileLocked,
                remaining: 2,
            },
        );

        let final_size = sink.finalize(&final_path, trace).await.unwrap();
        assert_eq!(final_size, payload.len() as u64);
        assert!(final_path.exists());
        assert!(!temp_path.exists());
        assert!(!meta_path.exists());
    }

    #[test]
    fn fat32_file_size_limit_and_antivirus_quarantine_os_error_mapping() {
        let dir = tempdir().unwrap();
        let trace = TraceId::new();
        let mgr = VolumeSpaceManager::new();
        mgr.set_simulated_fs_name(Some("FAT32".to_owned()));

        mgr.check_file_size_supported(dir.path(), 4_000_000_000, trace)
            .unwrap();
        let err = mgr
            .check_file_size_supported(dir.path(), 5 * 1024 * 1024 * 1024, trace)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiskFilesystemLimit);

        mgr.set_simulated_fs_name(Some("NTFS".to_owned()));
        mgr.check_file_size_supported(dir.path(), 5 * 1024 * 1024 * 1024, trace)
            .unwrap();

        #[cfg(windows)]
        {
            let av_err = map_disk_io_error(
                &std::io::Error::from_raw_os_error(225),
                &dir.path().join("quarantined.exe"),
                trace,
            );
            assert_eq!(av_err.code(), ErrorCode::SecAntivirusQuarantined);
            let av_del = map_disk_io_error(
                &std::io::Error::from_raw_os_error(226),
                &dir.path().join("deleted.exe"),
                trace,
            );
            assert_eq!(av_del.code(), ErrorCode::SecAntivirusQuarantined);
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn blocks_ntfs_directory_junction_download_escape_th29() {
        let dir = tempdir().unwrap();
        let real_target = dir.path().join("outside_secret_dir");
        std::fs::create_dir_all(&real_target).unwrap();
        let junction_dir = dir.path().join("evil_junction");

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.display().to_string(),
                &real_target.display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");

        let factory = SparseFileSinkFactory::default();
        let err = factory
            .open(
                &junction_dir.join("payload.bin.vortex"),
                &junction_dir.join("payload.bin.vortex.meta"),
                TraceId::new(),
            )
            .await
            .err()
            .expect("NTFS junction open must fail with VTX-SEC-001");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert!(!real_target.join("payload.bin.vortex").exists());
    }

    #[tokio::test]
    async fn concurrent_overlapped_positional_writes_execute_in_parallel_with_exact_integrity() {
        let dir = tempdir().unwrap();
        let temp_path = dir.path().join("parallel-16mb.bin.vortex");
        let meta_path = dir.path().join("parallel-16mb.bin.vortex.meta");
        let final_path = dir.path().join("parallel-16mb.bin");
        let trace = TraceId::new();

        let factory = SparseFileSinkFactory::default();
        let sink = factory
            .open_concrete_in_anchor(dir.path(), &temp_path, &meta_path, trace)
            .await
            .unwrap();
        let slab_size: usize = 2 * 1024 * 1024;
        let workers: usize = 8;
        let total = (slab_size * workers) as u64;
        sink.prepare(Some(total), trace).await.unwrap();

        let mut joins = tokio::task::JoinSet::new();
        for w in 0..workers {
            let s = Arc::clone(&sink);
            let offset = (w * slab_size) as u64;
            let fill = u8::try_from(w + 1).unwrap();
            joins.spawn(async move {
                let buf = Bytes::from(vec![fill; slab_size]);
                s.write_at(offset, buf, trace).await
            });
        }
        while let Some(res) = joins.join_next().await {
            res.unwrap().unwrap();
        }

        assert_eq!(sink.write_syscall_count(), workers as u64);
        assert_eq!(sink.total_bytes_written(), total);

        let final_size = sink.finalize(&final_path, trace).await.unwrap();
        assert_eq!(final_size, total);
        let raw = std::fs::read(&final_path).unwrap();
        for w in 0..workers {
            let fill = u8::try_from(w + 1).unwrap();
            let start = w * slab_size;
            assert_eq!(raw.get(start), Some(&fill));
            assert_eq!(raw.get(start + slab_size - 1), Some(&fill));
        }
    }
}

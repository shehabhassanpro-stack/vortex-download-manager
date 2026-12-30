//! `C2-045` (`BP01 §2.4` / `§4.2`) Handle-Anchored NTFS `TH-29` Reparse-Point & TOCTOU Suite.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use bytes::Bytes;
use tempfile::tempdir;
use vortex_application::{FileSink, FileSinkFactory};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::{
    RenamePolicy, SafeOpenMode, SparseFileSinkFactory, open_verified_regular_file,
    rename_verified_no_overwrite,
};

#[tokio::test]
async fn safe_handle_blocks_ancestor_junctions_sibling_prefix_escape_and_missing_slice_creation() {
    let dir = tempdir().unwrap();
    let trace = TraceId::new();
    let factory = SparseFileSinkFactory::default();

    // (1) Ancestor junction: `<root>\junction_dir\sub\file.vortex` where `junction_dir` -> `<outside>`.
    #[cfg(windows)]
    {
        let outside = dir.path().join("outside_secret");
        let outside_sub = outside.join("sub");
        std::fs::create_dir_all(&outside_sub).unwrap();
        let junction_dir = dir.path().join("junction_dir");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.display().to_string(),
                &outside.display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");

        let escaped_temp = junction_dir.join("sub").join("payload.bin.vortex");
        let escaped_meta = junction_dir.join("sub").join("payload.bin.vortex.meta");
        let open_res = factory.open(&escaped_temp, &escaped_meta, trace).await;
        let err = open_res
            .err()
            .expect("C2-045: ancestor junction MUST fail with SecPolicyViolation");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert!(
            !outside_sub.join("payload.bin.vortex").exists(),
            "C2-045: ancestor junction created file outside anchor!"
        );
    }

    // (2) Sibling prefix escape: `<root>` MUST NOT match `<root>_evil\file.vortex`!
    let anchor_root = dir.path().join("downloads");
    let evil_sibling = dir.path().join("downloads_evil");
    std::fs::create_dir_all(&anchor_root).unwrap();
    std::fs::create_dir_all(&evil_sibling).unwrap();
    let sibling_file = evil_sibling.join("escape.bin.vortex");
    std::fs::write(&sibling_file, b"SIBLING_SECRET").unwrap();

    let sibling_err = open_verified_regular_file(
        &anchor_root,
        &sibling_file,
        SafeOpenMode::ReadExisting,
        false,
        trace,
    )
    .unwrap_err();
    assert_eq!(
        sibling_err.code(),
        ErrorCode::SecPolicyViolation,
        "C2-045: sibling prefix <root>_evil must be rejected"
    );

    let sibling_sink_err = factory
        .open_concrete_in_anchor(
            &anchor_root,
            &sibling_file,
            &evil_sibling.join("escape.bin.vortex.meta"),
            trace,
        )
        .await
        .unwrap_err();
    assert_eq!(sibling_sink_err.code(), ErrorCode::SecPolicyViolation);

    // (3) `read_existing_slice` on non-existent `.vortex` MUST fail with DiskPartialFileMissing and create 0 files,
    //     and on an existing READ-ONLY `.vortex` MUST succeed without requiring write access!
    let missing_temp = anchor_root.join("missing.bin.vortex");
    let missing_meta = anchor_root.join("missing.bin.vortex.meta");
    let missing_err = factory
        .read_existing_slice(&missing_temp, &missing_meta, 0, 64, trace)
        .await
        .unwrap_err();
    assert_eq!(missing_err.code(), ErrorCode::DiskPartialFileMissing);
    assert!(
        !missing_temp.exists(),
        "C2-045: read_existing_slice must never create missing .vortex file"
    );

    let ro_temp = anchor_root.join("readonly.bin.vortex");
    let ro_meta = anchor_root.join("readonly.bin.vortex.meta");
    std::fs::write(&ro_temp, b"READ_ONLY_EXISTING_SLICE_DATA").unwrap();
    let mut perms = std::fs::metadata(&ro_temp).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&ro_temp, perms).unwrap();

    let ro_read = factory
        .read_existing_slice(&ro_temp, &ro_meta, 0, 18, trace)
        .await;
    let mut rw_perms = std::fs::metadata(&ro_temp).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    rw_perms.set_readonly(false);
    let _ = std::fs::set_permissions(&ro_temp, rw_perms);

    let slice =
        ro_read.expect("C2-045: read_existing_slice must open read-only without write(true)");
    assert_eq!(&slice[..], b"READ_ONLY_EXISTING");

    // (4) `finalize_verified` MUST NOT overwrite an existing `final_path`, AND MUST reject swapped junction parent!
    let temp_no_clobber = anchor_root.join("new.bin.vortex");
    let meta_no_clobber = anchor_root.join("new.bin.vortex.meta");
    let existing_final = anchor_root.join("existing.bin");
    std::fs::write(&existing_final, b"ORIGINAL_PROTECTED_CONTENT").unwrap();

    let sink = factory
        .open_concrete_in_anchor(&anchor_root, &temp_no_clobber, &meta_no_clobber, trace)
        .await
        .unwrap();
    sink.write_at(0, Bytes::from_static(b"NEW_OVERWRITE_ATTEMPT"), trace)
        .await
        .unwrap();
    let finalize_res = sink
        .finalize_verified(&anchor_root, &existing_final, false, trace)
        .await;
    assert!(
        finalize_res.is_err(),
        "C2-045: finalize_verified must refuse overwriting an existing final_path"
    );
    assert_eq!(
        std::fs::read(&existing_final).unwrap(),
        b"ORIGINAL_PROTECTED_CONTENT",
        "C2-045: existing final_path was clobbered!"
    );

    #[cfg(windows)]
    {
        let swapped_outside = dir.path().join("swapped_outside");
        std::fs::create_dir_all(&swapped_outside).unwrap();
        let swapped_dst_dir = anchor_root.join("swapped_dir");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &swapped_dst_dir.display().to_string(),
                &swapped_outside.display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J swapped_dir failed");

        let swap_src = anchor_root.join("swap_src.vortex");
        std::fs::write(&swap_src, b"DATA").unwrap();
        let rename_err = rename_verified_no_overwrite(
            &anchor_root,
            &swap_src,
            &swapped_dst_dir.join("escaped.bin"),
            RenamePolicy {
                overwrite_existing: false,
                allow_unc: false,
                retry_access_denied: false,
                delays_ms: &[],
            },
            trace,
        )
        .unwrap_err();
        assert_eq!(rename_err.code(), ErrorCode::SecPolicyViolation);
        assert!(!swapped_outside.join("escaped.bin").exists());
    }
}

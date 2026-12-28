//! Red -> Green security invariants for `C3-068`, `C3-069`, and `C3-079` (`BP01 §2.4`, `§4.3`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

#[cfg(windows)]
mod windows_tests {
    use std::fs;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::process::Command;

    use tempfile::tempdir;
    use vortex_application::PlatformIntegration;
    use vortex_error::{ErrorCode, TraceId};
    use vortex_platform::{
        FOLDER_DIALOG_OPTIONS, HkcuTestKeyGuard, ValidatedSid, WindowsPlatform,
        build_explorer_select_command, build_zone_identifier_content,
        create_owner_only_pipe_server, enforce_owner_only_directory_acl,
        inspect_handle_kernel_dacl, inspect_path_kernel_dacl, query_current_user_sid,
        query_free_disk_bytes, read_hkcu_default_sz, read_windows_clipboard_unprotected_text,
        resolve_system_explorer_exe, sta_worker_thread_id, try_to_wide_nul,
        validate_and_canonicalize_browser_url, validate_open_file_target,
        win32_security::run_with_excluded_clipboard_for_test, write_hkcu_default_expand_sz,
        write_zone_identifier_ads,
    };

    fn create_dir_junction(link: &Path, target: &Path) {
        let out = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.display().to_string(),
                &target.display().to_string(),
            ])
            .output()
            .expect("invoke cmd mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[tokio::test]
    async fn validated_sid_blocks_sddl_injection_to_wide_nul_blocks_embedded_nul_and_handle_dacl_protects_dir()
     {
        let trace = TraceId::new();
        let owner_sid = query_current_user_sid(trace).unwrap();

        // 1. SDDL ACE injection & interior NUL MUST fail closed (`C3-068`).
        let injected_sid = "S-1-5-18)(A;;GA;;;WD";
        assert_eq!(
            ValidatedSid::parse(injected_sid, trace).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
        let pipe_name = format!(r"\\.\pipe\vortex-r3t10-sddl-{}", TraceId::new());
        assert_eq!(
            create_owner_only_pipe_server(&pipe_name, injected_sid, true, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            try_to_wide_nul("foo\0bar", trace).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );

        // 2. Junction targeting an outside folder MUST be rejected via FILE_FLAG_OPEN_REPARSE_POINT (`C3-068`).
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside_victim");
        fs::create_dir_all(&outside).unwrap();
        let junction = dir.path().join("junction_dir");
        create_dir_junction(&junction, &outside);

        assert_eq!(
            enforce_owner_only_directory_acl(&junction, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // 3. Real directory containing a pre-existing file with an explicit Everyone ACE MUST
        // verify via real Win32 GetSecurityInfo with SE_DACL_PROTECTED and ONLY Owner SID + SYSTEM (`C3-068`).
        let protected = dir.path().join("protected_dir");
        fs::create_dir_all(&protected).unwrap();
        let child = protected.join("secret.db");
        fs::write(&child, b"secret-data").unwrap();
        let grant = Command::new("icacls")
            .args([&child.display().to_string(), "/grant", "*S-1-1-0:R"])
            .output()
            .expect("icacls grant Everyone");
        assert!(grant.status.success());

        enforce_owner_only_directory_acl(&protected, trace).unwrap();

        for target in [&protected, &child] {
            let audit = inspect_path_kernel_dacl(target, trace).unwrap();
            assert!(
                audit.dacl_protected,
                "SE_DACL_PROTECTED must be set on {}",
                target.display()
            );
            assert!(
                audit.ace_sids.iter().any(|s| s == &owner_sid),
                "Owner SID missing on {}",
                target.display()
            );
            assert!(
                audit
                    .ace_sids
                    .iter()
                    .all(|s| s == &owner_sid || s == "S-1-5-18"),
                "Found non-Owner/non-SYSTEM ACEs on {}: {:?}",
                target.display(),
                audit.ace_sids
            );
        }
    }

    #[tokio::test]
    async fn shell_helpers_pin_system_explorer_canonicalize_urls_block_unc_and_isolate_sta_com_threads()
     {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();
        let platform = WindowsPlatform::new(dir.path().join("manifests"));

        // 1. `FOS_NOCHANGEDIR` (`0x0000_0008`) MUST be set on folder picker options (`C3-069`).
        assert_ne!(
            FOLDER_DIALOG_OPTIONS & 0x0000_0008,
            0,
            "FOS_NOCHANGEDIR must be set"
        );

        // 2. Plant a decoy `explorer.exe` locally; system Explorer MUST resolve `%SystemRoot%\explorer.exe`!
        let decoy_explorer = dir.path().join("explorer.exe");
        fs::write(&decoy_explorer, b"DECOY").unwrap();
        let sample_file = dir.path().join("report.pdf");
        fs::write(&sample_file, b"%PDF-1.7").unwrap();

        let sys_explorer = resolve_system_explorer_exe(trace).unwrap();
        let (cmd_exe, select_arg) = build_explorer_select_command(&sample_file, trace).unwrap();
        assert_eq!(cmd_exe, sys_explorer);
        assert_ne!(cmd_exe, decoy_explorer);
        assert!(
            cmd_exe
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(r"\explorer.exe")
        );
        assert!(select_arg.starts_with(r#"/select,"\\?\"#));
        assert!(select_arg.ends_with('"'));

        // 3. URL canonicalizer MUST percent-encode `"` as `%22` and reject userinfo (`C3-069`).
        let canonical =
            validate_and_canonicalize_browser_url("https://example.com/a\" -- utility-cmd", trace)
                .unwrap();
        assert!(
            canonical.contains("%22"),
            "Expected quote percent-encoded as %22, got `{canonical}`"
        );
        assert!(
            !canonical.contains('"'),
            "Raw double quote must never survive canonicalization: `{canonical}`"
        );
        assert_eq!(
            validate_and_canonicalize_browser_url("https://user:pass@example.com/a", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // 4. UNC paths fail closed (`Err(SecPolicyViolation)` / `None`, `0` SMB traffic) (`C3-069`).
        let unc_path = Path::new(r"\\127.0.0.1\share\a.pdf");
        assert_eq!(
            platform
                .open_file_safely(unc_path, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(query_free_disk_bytes(unc_path), None);
        assert_eq!(query_free_disk_bytes(Path::new(r"..\relative")), None);
        assert!(query_free_disk_bytes(&sample_file).is_some_and(|b| b > 0));

        // 5. High-risk executables lacking `:Zone.Identifier` MUST fail closed (`TH-23` / `C3-069`).
        let untagged_exe = dir.path().join("untagged_payload.exe");
        fs::write(&untagged_exe, b"MZ-dummy").unwrap();
        assert_eq!(
            platform
                .open_file_safely(&untagged_exe, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // Tampered `ZoneId=0` MUST still fail closed (`TH-23`).
        write_zone_identifier_ads(&untagged_exe, "[ZoneTransfer]\r\nZoneId=0\r\n", trace).unwrap();
        assert_eq!(
            validate_open_file_target(&untagged_exe, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // Legitimate `ZoneId=3` MotW passes `validate_open_file_target`!
        let valid_zone =
            build_zone_identifier_content("https://releases.example/untagged_payload.exe", None);
        write_zone_identifier_ads(&untagged_exe, &valid_zone, trace).unwrap();
        assert!(validate_open_file_target(&untagged_exe, trace).is_ok());

        // 6. Dedicated `vortex-win32-sta` OS thread is distinct from Tokio worker threads!
        let caller_tid = std::thread::current().id();
        let sta_tid = sta_worker_thread_id(trace).unwrap();
        assert_ne!(
            sta_tid, caller_tid,
            "STA COM operations must execute on dedicated vortex-win32-sta thread, never Tokio worker"
        );
        assert_eq!(
            sta_worker_thread_id(trace).unwrap(),
            sta_tid,
            "STA dispatcher must reuse the single dedicated STA thread"
        );
    }

    #[tokio::test]
    async fn live_win32_acl_pipe_clipboard_and_raii_registry_assertions_verify_kernel_security_descriptors()
     {
        let trace = TraceId::new();
        let owner_sid = query_current_user_sid(trace).unwrap();

        // 1. Hardened `data_dir` kernel security descriptor via `GetSecurityInfo` (`C3-079`).
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("vortex_data");
        enforce_owner_only_directory_acl(&data_dir, trace).unwrap();
        let dir_audit = inspect_path_kernel_dacl(&data_dir, trace).unwrap();
        assert!(dir_audit.dacl_protected);
        assert!(
            dir_audit
                .ace_sids
                .iter()
                .all(|s| s == &owner_sid || s == "S-1-5-18"),
            "data_dir DACL had unexpected ACEs: {:?}",
            dir_audit.ace_sids
        );
        assert!(
            !dir_audit
                .ace_sids
                .iter()
                .any(|s| s == "S-1-1-0" || s == "S-1-5-32-545")
        );

        // 2. Owner-Only Named Pipe kernel DACL + `FILE_FLAG_FIRST_PIPE_INSTANCE` squatting block (`C3-079`).
        let pipe_name = format!(r"\\.\pipe\vortex-core-r3t10-squat-{}", TraceId::new());
        let first = create_owner_only_pipe_server(&pipe_name, &owner_sid, true, trace).unwrap();
        let pipe_audit = inspect_handle_kernel_dacl(first.as_raw_handle(), true, trace).unwrap();
        assert!(
            pipe_audit.dacl_protected,
            "Named Pipe must carry SE_DACL_PROTECTED"
        );
        assert_eq!(
            pipe_audit.ace_sids,
            vec![owner_sid.clone()],
            "Named Pipe DACL must grant access exclusively to Owner SID"
        );
        assert!(
            create_owner_only_pipe_server(&pipe_name, &owner_sid, true, trace).is_err(),
            "FILE_FLAG_FIRST_PIPE_INSTANCE must reject second pipe bind"
        );
        drop(first);

        // 3. Live `Win32ClipboardBackend` ADR-019 exclusion suppression (`C3-079`).
        let suppressed = run_with_excluded_clipboard_for_test(
            "https://secret.example.test/private.zip?token=CLIP_SECRET",
            || read_windows_clipboard_unprotected_text(4_096),
        );
        if let Some(read_res) = suppressed {
            assert!(
                read_res.is_none(),
                "ExcludeClipboardContentFromMonitorProcessing MUST suppress live Win32 clipboard read"
            );
        }

        // 4. `HkcuTestKeyGuard` unwind cleanup on panic (`C3-079`).
        let unwind_root = format!(r"Software\VortexAutomatedTest\Unwind_{}", TraceId::new());
        let unwind_leaf = format!(r"{unwind_root}\Leaf");
        let panicked = std::panic::catch_unwind(|| {
            let _guard = HkcuTestKeyGuard::new(&unwind_root, trace).unwrap();
            write_hkcu_default_expand_sz(&unwind_leaf, r"%TEMP%\vortex-test.json", trace).unwrap();
            assert!(read_hkcu_default_sz(&unwind_leaf).is_some());
            panic!("intentional unwind test for HkcuTestKeyGuard");
        });
        assert!(panicked.is_err());
        assert_eq!(
            read_hkcu_default_sz(&unwind_leaf),
            None,
            "HkcuTestKeyGuard MUST delete temporary HKCU subtree on unwind!"
        );
    }
}

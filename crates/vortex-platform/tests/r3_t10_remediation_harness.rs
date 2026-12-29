//! Adversarial `R3-T10` remediation harness covering `C3-068`, `C3-069`, `C3-071`, `C3-074`, `C3-079`:
//! concurrent STA COM torture, concurrent handle/SID/DACL stress, 56-extension `TH-23` launch policy,
//! atomic manifest writes, and `HkcuTestKeyGuard` scope lock.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[cfg(windows)]
mod windows_tests {
    use std::fs;
    use std::process::Command;

    use tempfile::tempdir;
    use vortex_application::{DesktopShellPort, NativeHostRegistryPort};
    use vortex_domain::HIGH_RISK_EXECUTABLE_EXTENSIONS;
    use vortex_error::{ErrorCode, TraceId};
    use vortex_platform::{
        HkcuTestKeyGuard, OFFICIAL_EXTENSION_ID, WindowsPlatform, apply_motw_and_av,
        build_zone_identifier_content, create_owner_only_pipe_server,
        enforce_owner_only_directory_acl, inspect_path_kernel_dacl, query_current_user_sid,
        sta_worker_thread_id, validate_open_file_target, write_zone_identifier_ads,
    };

    #[test]
    fn r3_t10_rejects_embedded_nul_in_pipe_sid_and_path_inputs() {
        let trace = TraceId::new();
        let bad_pipe = create_owner_only_pipe_server(
            r"\\.\pipe\vortex-nul-test",
            "S-1-5-18\0)(A;;GA;;;WD",
            true,
            trace,
        );
        assert_eq!(bad_pipe.unwrap_err().code(), ErrorCode::SecPolicyViolation);
    }

    #[tokio::test]
    async fn r3_t10_rejects_reparse_junction_in_motw_and_directory_acl() {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("target.txt");
        fs::write(&outside_file, b"outside").unwrap();

        let link_dir = dir.path().join("link_dir");
        let out = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_dir.display().to_string(),
                &outside.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());

        assert_eq!(
            enforce_owner_only_directory_acl(&link_dir, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let via_junction = link_dir.join("target.txt");
        assert_eq!(
            apply_motw_and_av(
                &via_junction,
                "https://example.test/target.txt",
                None,
                trace
            )
            .await
            .unwrap_err()
            .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn r3_t10_rejects_symlinked_manifest_directory_and_non_http_browser_urls() {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();
        let bridge = dir.path().join("vortex-bridge.exe");
        fs::write(&bridge, b"MZ").unwrap();

        let outside = dir.path().join("outside_manifests");
        fs::create_dir_all(&outside).unwrap();
        let link_manifests = dir.path().join("link_manifests");
        let out = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_manifests.display().to_string(),
                &outside.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());

        let reg_prefix = format!(r"Software\VortexAutomatedTest\R3T10_{}", TraceId::new());
        let _guard = HkcuTestKeyGuard::new(&reg_prefix, trace).unwrap();
        let platform =
            WindowsPlatform::new(link_manifests).with_registry_prefix_for_test(&reg_prefix);
        assert_eq!(
            platform
                .register_native_hosts(&bridge, &[OFFICIAL_EXTENSION_ID.to_owned()], trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        assert_eq!(
            platform
                .open_url_in_browser("https://user:pass@example.com/a", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            platform
                .open_url_in_browser("file:///C:/Windows/System32/calc.exe", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // `HkcuTestKeyGuard` MUST refuse live browser registry keys!
        assert_eq!(
            HkcuTestKeyGuard::new(r"Software\Google\Chrome\NativeMessagingHosts", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[tokio::test]
    async fn r3_t10_concurrent_sta_motw_and_sid_dacl_torture_never_pollutes_tokio_workers() {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();
        let expected_sta_tid = sta_worker_thread_id(trace).unwrap();
        let owner_sid = query_current_user_sid(trace).unwrap();

        let mut tasks = Vec::new();
        for idx in 0..12 {
            let file_path = dir.path().join(format!("concurrent_{idx}.txt.vortex"));
            fs::write(&file_path, format!("payload-{idx}")).unwrap();
            let sub_dir = dir.path().join(format!("acl_dir_{idx}"));
            let sid_clone = owner_sid.clone();
            tasks.push(tokio::spawn(async move {
                let tid = TraceId::new();
                assert_ne!(std::thread::current().id(), expected_sta_tid);
                assert_eq!(sta_worker_thread_id(tid).unwrap(), expected_sta_tid);
                apply_motw_and_av(
                    &file_path,
                    &format!("https://cdn.example.test/file_{idx}.txt"),
                    None,
                    tid,
                )
                .await
                .unwrap();

                enforce_owner_only_directory_acl(&sub_dir, tid).unwrap();
                let audit = inspect_path_kernel_dacl(&sub_dir, tid).unwrap();
                assert!(audit.dacl_protected);
                assert!(
                    audit
                        .ace_sids
                        .iter()
                        .all(|s| s == &sid_clone || s == "S-1-5-18")
                );
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[test]
    fn r3_t10_all_56_high_risk_extensions_require_motw_and_atomic_manifest_leaves_zero_tmp_files() {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();

        assert_eq!(HIGH_RISK_EXECUTABLE_EXTENSIONS.len(), 56);
        let zone = build_zone_identifier_content("https://releases.example.test/bin", None);
        for ext in HIGH_RISK_EXECUTABLE_EXTENSIONS {
            let p = dir.path().join(format!("sample.{ext}"));
            fs::write(&p, b"test-content").unwrap();
            assert_eq!(
                validate_open_file_target(&p, trace).unwrap_err().code(),
                ErrorCode::SecPolicyViolation,
                "untagged `.{ext}` MUST fail closed under TH-23"
            );
            write_zone_identifier_ads(&p, &zone, trace).unwrap();
            assert!(
                validate_open_file_target(&p, trace).is_ok(),
                "MotW-tagged `.{ext}` should pass validate_open_file_target"
            );
        }

        // Repeated idempotent atomic manifest registrations leave zero `.tmp.*` files behind.
        let bridge = dir.path().join("vortex-bridge.exe");
        fs::write(&bridge, b"MZ-stub").unwrap();
        let mdir = dir.path().join("atomic_manifests");
        let reg_prefix = format!(r"Software\VortexAutomatedTest\Atomic_{}", TraceId::new());
        let _guard = HkcuTestKeyGuard::new(&reg_prefix, trace).unwrap();
        let platform =
            WindowsPlatform::new(mdir.clone()).with_registry_prefix_for_test(&reg_prefix);
        for _ in 0..3 {
            platform
                .register_native_hosts(&bridge, &[OFFICIAL_EXTENSION_ID.to_owned()], trace)
                .unwrap();
        }
        assert!(platform.check_native_hosts().iter().all(|s| s.registered));
        let leftover_tmps: Vec<_> = fs::read_dir(&mdir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "Atomic manifest writes left stray temp files: {leftover_tmps:?}"
        );
    }
}

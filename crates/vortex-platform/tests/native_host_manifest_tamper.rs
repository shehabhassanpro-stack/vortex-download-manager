//! Red -> Green regression tests for `C3-071` Native Host manifest validation, tamper detection,
//! dynamic `ERROR_MORE_DATA` / `REG_EXPAND_SZ` reads, and installer path matching (`BP01 §2.4`, `§4.3`).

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
    use std::path::Path;

    use tempfile::tempdir;
    use vortex_application::NativeHostRegistryPort;
    use vortex_error::{ErrorCode, TraceId};
    use vortex_platform::{
        FIREFOX_NATIVE_HOST_MANIFEST_FILE, HkcuTestKeyGuard, NATIVE_HOST_NAME,
        OFFICIAL_EXTENSION_ID, OFFICIAL_FIREFOX_EXTENSION_ID, WindowsPlatform,
        build_chromium_manifest_json, build_firefox_manifest_json, is_valid_chromium_extension_id,
        is_valid_firefox_extension_id, read_hkcu_default_sz, write_hkcu_default_expand_sz,
    };

    #[test]
    fn native_host_manifests_enforce_extension_id_grammar_detect_tampering_and_handle_installer_paths()
     {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();
        let bridge = dir.path().join("vortex-bridge.exe");
        fs::write(&bridge, b"MZ-stub").unwrap();
        let manifests_dir = dir.path().join("manifests");
        let reg_prefix = format!(r"Software\VortexAutomatedTest\C3071_{}", TraceId::new());
        let _reg_guard = HkcuTestKeyGuard::new(&reg_prefix, trace).unwrap();

        // 1. Direct `build_chromium_manifest_json` & `build_firefox_manifest_json` grammar checks (`C3-071`).
        assert!(is_valid_chromium_extension_id(OFFICIAL_EXTENSION_ID));
        assert!(!is_valid_chromium_extension_id("*"));
        assert!(!is_valid_chromium_extension_id("@"));
        assert!(!is_valid_chromium_extension_id(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
        ));
        assert!(is_valid_firefox_extension_id(OFFICIAL_FIREFOX_EXTENSION_ID));
        assert!(is_valid_firefox_extension_id(
            "{12345678-1234-1234-1234-123456789abc}"
        ));
        assert!(!is_valid_firefox_extension_id("@"));
        assert!(!is_valid_firefox_extension_id("*"));
        assert!(!is_valid_firefox_extension_id("bad@"));
        assert!(!is_valid_firefox_extension_id("{not-a-uuid}"));

        for bad_ids in [
            vec![],
            vec!["*".to_owned()],
            vec!["@".to_owned()],
            vec!["UPPERCASE_INVALID_ID_12345678901".to_owned()],
        ] {
            let raw = build_chromium_manifest_json(&bridge, &bad_ids, trace).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(
                parsed["allowed_origins"],
                serde_json::json!([format!("chrome-extension://{OFFICIAL_EXTENSION_ID}/")]),
                "bad Chromium IDs {bad_ids:?} must fall back strictly to OFFICIAL_EXTENSION_ID"
            );

            let ff_raw = build_firefox_manifest_json(&bridge, &bad_ids, trace).unwrap();
            let ff_parsed: serde_json::Value = serde_json::from_str(&ff_raw).unwrap();
            assert_eq!(
                ff_parsed["allowed_extensions"],
                serde_json::json!([OFFICIAL_FIREFOX_EXTENSION_ID]),
                "bad Firefox IDs {bad_ids:?} must fall back strictly to OFFICIAL_FIREFOX_EXTENSION_ID"
            );
        }

        // 2. Register and verify tamper detection (`allowed_origins` hijacked or emptied).
        let platform =
            WindowsPlatform::new(manifests_dir.clone()).with_registry_prefix_for_test(&reg_prefix);
        platform
            .register_native_hosts(&bridge, &[OFFICIAL_EXTENSION_ID.to_owned()], trace)
            .unwrap();
        assert!(platform.check_native_hosts().iter().all(|s| s.registered));

        let chromium_manifest = manifests_dir.join(format!("{NATIVE_HOST_NAME}.json"));
        for tampered_origins in [
            serde_json::json!(["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]),
            serde_json::json!([]),
        ] {
            let mut doc: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&chromium_manifest).unwrap()).unwrap();
            doc["allowed_origins"] = tampered_origins.clone();
            fs::write(
                &chromium_manifest,
                serde_json::to_string_pretty(&doc).unwrap(),
            )
            .unwrap();

            let statuses = platform.check_native_hosts();
            for status in statuses.iter().filter(|s| s.browser != "Firefox") {
                assert!(
                    !status.registered,
                    "check_native_hosts must reject tampered allowed_origins {tampered_origins} for {}",
                    status.browser
                );
            }
        }

        // Tamper Firefox manifest to non-official extension ID -> must detect!
        let ff_manifest = manifests_dir.join(FIREFOX_NATIVE_HOST_MANIFEST_FILE);
        let mut ff_doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&ff_manifest).unwrap()).unwrap();
        ff_doc["allowed_extensions"] = serde_json::json!(["evil@attacker.example"]);
        fs::write(&ff_manifest, serde_json::to_string_pretty(&ff_doc).unwrap()).unwrap();
        let ff_status = platform
            .check_native_hosts()
            .into_iter()
            .find(|s| s.browser == "Firefox")
            .unwrap();
        assert!(!ff_status.registered);

        // 3. Dynamic `ERROR_MORE_DATA` (`> 2,048` B) & `REG_EXPAND_SZ` + case-insensitive installer path!
        let long_key = format!(r"{reg_prefix}\LongExpandValue");
        let long_payload = format!(r"%TEMP%\{}", "a".repeat(2_400));
        write_hkcu_default_expand_sz(&long_key, &long_payload, trace).unwrap();
        let read_back = read_hkcu_default_sz(&long_key).expect("must read >2048 B REG_EXPAND_SZ");
        assert!(
            read_back.len() > 2_400 && !read_back.contains("%TEMP%"),
            "REG_EXPAND_SZ >2048 B must expand cleanly via ERROR_MORE_DATA loop"
        );

        let installer_dir = dir.path().join("Program Files Installer");
        fs::create_dir_all(&installer_dir).unwrap();
        let inst_chromium = installer_dir.join(format!("{NATIVE_HOST_NAME}.json"));
        let inst_firefox = installer_dir.join(FIREFOX_NATIVE_HOST_MANIFEST_FILE);
        fs::write(
            &inst_chromium,
            build_chromium_manifest_json(&bridge, &[OFFICIAL_EXTENSION_ID.to_owned()], trace)
                .unwrap(),
        )
        .unwrap();
        fs::write(
            &inst_firefox,
            build_firefox_manifest_json(
                &bridge,
                &[OFFICIAL_FIREFOX_EXTENSION_ID.to_owned()],
                trace,
            )
            .unwrap(),
        )
        .unwrap();

        let upper_inst_chromium = inst_chromium.display().to_string().to_ascii_uppercase();
        let upper_inst_firefox = inst_firefox.display().to_string().to_ascii_uppercase();
        for base in [
            r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            r"Software\Google\Chrome\NativeMessagingHosts",
            r"Software\Microsoft\Edge\NativeMessagingHosts",
        ] {
            write_hkcu_default_expand_sz(
                &format!(r"{reg_prefix}\{base}\{NATIVE_HOST_NAME}"),
                &upper_inst_chromium,
                trace,
            )
            .unwrap();
        }
        write_hkcu_default_expand_sz(
            &format!(r"{reg_prefix}\Software\Mozilla\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            &upper_inst_firefox,
            trace,
        )
        .unwrap();

        let installer_platform = WindowsPlatform::new(manifests_dir)
            .with_installer_manifest_dir(installer_dir)
            .with_registry_prefix_for_test(&reg_prefix);
        assert!(
            installer_platform
                .check_native_hosts()
                .iter()
                .all(|s| s.registered),
            "Case-insensitive REG_EXPAND_SZ installer registration must validate cleanly"
        );

        // 4. Relative or missing bridge executable MUST fail closed (`C3-071`).
        assert_eq!(
            installer_platform
                .register_native_hosts(
                    Path::new("relative\\vortex-bridge.exe"),
                    &[OFFICIAL_EXTENSION_ID.to_owned()],
                    trace
                )
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            installer_platform
                .register_native_hosts(
                    &dir.path().join("missing-bridge.exe"),
                    &[OFFICIAL_EXTENSION_ID.to_owned()],
                    trace
                )
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn w5_g01_installer_relative_manifest_path_validates_independent_of_cwd_and_rejects_traversal()
    {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();
        let inst_dir = dir.path().join("Vortex Download Manager");
        fs::create_dir_all(&inst_dir).unwrap();
        let inst_bridge = inst_dir.join("vortex-bridge.exe");
        fs::write(&inst_bridge, b"MZ-stub-installer-bridge").unwrap();

        let manifests_dir = dir.path().join("localappdata_manifests");
        let reg_prefix = format!(r"Software\VortexAutomatedTest\W5G01_{}", TraceId::new());
        let _reg_guard = HkcuTestKeyGuard::new(&reg_prefix, trace).unwrap();

        let chromium_manifest = inst_dir.join(format!("{NATIVE_HOST_NAME}.json"));
        let firefox_manifest = inst_dir.join(FIREFOX_NATIVE_HOST_MANIFEST_FILE);
        fs::write(
            &chromium_manifest,
            serde_json::to_string_pretty(&serde_json::json!({
                "name": NATIVE_HOST_NAME,
                "description": "Vortex Download Manager Native Messaging Bridge",
                "path": "vortex-bridge.exe",
                "type": "stdio",
                "allowed_origins": [format!("chrome-extension://{OFFICIAL_EXTENSION_ID}/")]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            &firefox_manifest,
            serde_json::to_string_pretty(&serde_json::json!({
                "name": NATIVE_HOST_NAME,
                "description": "Vortex Download Manager Native Messaging Bridge",
                "path": "vortex-bridge.exe",
                "type": "stdio",
                "allowed_extensions": [OFFICIAL_FIREFOX_EXTENSION_ID]
            }))
            .unwrap(),
        )
        .unwrap();

        for base in [
            r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            r"Software\Google\Chrome\NativeMessagingHosts",
            r"Software\Microsoft\Edge\NativeMessagingHosts",
        ] {
            write_hkcu_default_expand_sz(
                &format!(r"{reg_prefix}\{base}\{NATIVE_HOST_NAME}"),
                &chromium_manifest.display().to_string(),
                trace,
            )
            .unwrap();
        }
        write_hkcu_default_expand_sz(
            &format!(r"{reg_prefix}\Software\Mozilla\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            &firefox_manifest.display().to_string(),
            trace,
        )
        .unwrap();

        let platform = WindowsPlatform::new(manifests_dir)
            .with_installer_manifest_dir(inst_dir.clone())
            .with_registry_prefix_for_test(&reg_prefix);

        let statuses = platform.check_native_hosts();
        assert_eq!(statuses.len(), 4);
        assert!(
            statuses.iter().all(|s| s.registered),
            "Clean MSI/NSIS relative path 'vortex-bridge.exe' must resolve against manifest parent dir independent of CWD: {statuses:?}"
        );
        assert!(
            platform.native_hosts_match_bridge_exe(&inst_bridge),
            "Valid installed HKCU manifests resolving to inst_bridge must be preserved without boot churn"
        );
        let other_bridge = dir.path().join("other-bridge.exe");
        fs::write(&other_bridge, b"MZ-other").unwrap();
        assert!(
            !platform.native_hosts_match_bridge_exe(&other_bridge),
            "Different bridge binary must trigger reconciliation rather than silently skipping registration"
        );

        // Path traversal relative path (`..\\evil.exe`) MUST still be rejected fail-closed!
        let parent_evil = dir.path().join("evil.exe");
        fs::write(&parent_evil, b"MZ-evil").unwrap();
        fs::write(
            &chromium_manifest,
            serde_json::to_string_pretty(&serde_json::json!({
                "name": NATIVE_HOST_NAME,
                "description": "Vortex Download Manager Native Messaging Bridge",
                "path": "..\\evil.exe",
                "type": "stdio",
                "allowed_origins": [format!("chrome-extension://{OFFICIAL_EXTENSION_ID}/")]
            }))
            .unwrap(),
        )
        .unwrap();
        let after_traversal = platform.check_native_hosts();
        for s in after_traversal.iter().filter(|s| s.browser != "Firefox") {
            assert!(
                !s.registered,
                "Relative parent-traversal manifest path must be rejected for {}",
                s.browser
            );
        }
    }
}

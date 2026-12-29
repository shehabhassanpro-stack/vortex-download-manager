//! Wave 5A (`R5-T01`) Contract Audit for Windows Installers, Native Messaging, Brand Assets & E2E
//! (`C4-009`, `C5-010`, `C5-011`, `C5-016`, `C5-017`, `C5-018` / Gates `W5-G01`..`W5-G04`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::path::PathBuf;

use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

#[test]
fn w5_g01_unified_native_messaging_manifests_and_installer_hooks() {
    let root = repo_root();
    let inst = root.join("installer").join("windows");

    // 1. Static Chromium & Firefox Native Messaging manifests match strict TH-05 schemas.
    let chromium: Value = serde_json::from_str(
        &std::fs::read_to_string(inst.join("com.vortex.bridge.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        chromium["name"].as_str(),
        Some(vortex_platform::NATIVE_HOST_NAME)
    );
    assert_eq!(chromium["type"].as_str(), Some("stdio"));
    assert_eq!(chromium["path"].as_str(), Some("vortex-bridge.exe"));
    assert_eq!(
        chromium["allowed_origins"],
        serde_json::json!([format!(
            "chrome-extension://{}/",
            vortex_platform::OFFICIAL_EXTENSION_ID
        )])
    );
    assert!(
        chromium.get("allowed_extensions").is_none(),
        "Chromium manifest must never declare allowed_extensions"
    );

    let firefox: Value = serde_json::from_str(
        &std::fs::read_to_string(inst.join("com.vortex.bridge.firefox.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        firefox["name"].as_str(),
        Some(vortex_platform::NATIVE_HOST_NAME)
    );
    assert_eq!(firefox["type"].as_str(), Some("stdio"));
    assert_eq!(firefox["path"].as_str(), Some("vortex-bridge.exe"));
    assert_eq!(
        firefox["allowed_extensions"],
        serde_json::json!([vortex_platform::OFFICIAL_FIREFOX_EXTENSION_ID])
    );
    assert!(
        firefox.get("allowed_origins").is_none(),
        "Firefox manifest must never declare allowed_origins"
    );

    // 2. WiX native-hosts.wxs uses ForceDeleteOnUninstall="yes", dedicated KeyPath, and cleans runtime manifests.
    let wxs = std::fs::read_to_string(inst.join("native-hosts.wxs")).unwrap();
    assert!(
        !wxs.contains("SetProperty Id=\"ALLUSERS\""),
        "ALLUSERS must live natively in main.wxs, not native-hosts.wxs fragment"
    );
    assert_eq!(
        wxs.matches("ForceDeleteOnUninstall=\"yes\"").count(),
        5,
        "All 4 browser RegistryKeys + dedicated installer marker must set ForceDeleteOnUninstall=\"yes\""
    );
    assert!(
        wxs.contains("Name=\"NativeHostsInstalled\""),
        "native-hosts.wxs must move KeyPath onto dedicated NativeHostsInstalled marker"
    );
    assert!(
        wxs.contains("VortexRuntimeManifestsDir"),
        "native-hosts.wxs must remove runtime manifests on uninstall"
    );

    // 3. NSIS hooks register all 4 HKCU keys and purge runtime manifests on uninstall.
    let nsh = std::fs::read_to_string(inst.join("nsis-hooks.nsh")).unwrap();
    for browser_key in [
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.vortex.bridge",
        r"Software\Google\Chrome\NativeMessagingHosts\com.vortex.bridge",
        r"Software\Microsoft\Edge\NativeMessagingHosts\com.vortex.bridge",
        r"Software\Mozilla\NativeMessagingHosts\com.vortex.bridge",
    ] {
        assert!(
            nsh.contains(browser_key),
            "nsis-hooks.nsh missing HKCU key {browser_key}"
        );
    }
    assert!(
        nsh.contains(r"$LOCALAPPDATA\Vortex\manifests\com.vortex.bridge.json"),
        "nsis-hooks.nsh PREUNINSTALL must clean runtime Chromium manifest"
    );
    assert!(
        nsh.contains(r"$LOCALAPPDATA\Vortex\manifests\com.vortex.bridge.firefox.json"),
        "nsis-hooks.nsh PREUNINSTALL must clean runtime Firefox manifest"
    );
}

#[test]
fn w5_g02_g03_compile_time_per_user_msi_and_readonly_verify_script() {
    let root = repo_root();
    let main_wxs_path = root.join("installer").join("windows").join("main.wxs");
    assert!(
        main_wxs_path.is_file(),
        "Custom compile-time No-UAC installer/windows/main.wxs must exist (C5-017)"
    );
    let main_wxs = std::fs::read_to_string(&main_wxs_path).unwrap();
    assert!(
        main_wxs.contains("InstallScope=\"perUser\"")
            || main_wxs.contains("InstallPrivileges=\"limited\""),
        "main.wxs must configure per-user / limited privileges at compile time"
    );
    assert!(
        main_wxs.contains("<Property Id=\"ALLUSERS\" Value=\"2\""),
        "main.wxs must emit Property ALLUSERS=2 at compile time"
    );
    assert!(
        main_wxs.contains("<Property Id=\"MSIINSTALLPERUSER\" Value=\"1\""),
        "main.wxs must emit Property MSIINSTALLPERUSER=1 at compile time"
    );
    assert!(
        main_wxs.contains("Id=\"LocalAppDataFolder\""),
        "main.wxs must anchor INSTALLDIR under LocalAppDataFolder (zero Program Files / zero UAC)"
    );

    let tauri_conf: Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("apps")
                .join("desktop")
                .join("src-tauri")
                .join("tauri.conf.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        tauri_conf["bundle"]["windows"]["wix"]["template"].as_str(),
        Some("../../../installer/windows/main.wxs"),
        "tauri.conf.json must wire installer/windows/main.wxs"
    );

    let verify_ps1 =
        std::fs::read_to_string(root.join("scripts").join("verify-installers.ps1")).unwrap();
    assert!(
        verify_ps1.contains("Set-StrictMode -Version Latest"),
        "verify-installers.ps1 must enforce Set-StrictMode -Version Latest (C5-018)"
    );
    assert!(
        !verify_ps1.contains("OpenDatabase\", \"InvokeMethod\", $null, $Installer, @($MsiPath, 1)")
            && !verify_ps1.contains("UPDATE Property SET Value"),
        "verify-installers.ps1 must NEVER mutate .msi binaries post-build (C5-017)"
    );
    for required_check in [
        "Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\com.vortex.bridge",
        "Software\\Google\\Chrome\\NativeMessagingHosts\\com.vortex.bridge",
        "Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.vortex.bridge",
        "Software\\Mozilla\\NativeMessagingHosts\\com.vortex.bridge",
        "FROM `File`",
        "vortex-bridge.exe",
        "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/",
        "vortex@vortex-dm.org",
    ] {
        assert!(
            verify_ps1.contains(required_check),
            "verify-installers.ps1 missing required check `{required_check}` (C5-018)"
        );
    }
}

#[test]
fn c4_009_and_c5_011_brand_assets_orphan_purge_and_bundle_hygiene() {
    let root = repo_root();

    // 1. Orphan icon generator script under scripts/ deleted (`C5-011`).
    let orphan_generators: Vec<String> = std::fs::read_dir(root.join("scripts"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| {
            name.starts_with("generate-")
                && std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("mjs"))
        })
        .collect();
    assert!(
        orphan_generators.is_empty(),
        "Orphan icon generator scripts must be deleted (C5-011): {orphan_generators:?}"
    );

    // 2. Brand SVG synced 1:1 with VortexLogo.tsx (`C5-011`).
    let svg = std::fs::read_to_string(root.join("assets").join("vortex-logo.svg")).unwrap();
    assert!(
        !svg.contains("vtx-glow"),
        "assets/vortex-logo.svg must not contain drifted vtx-glow radial gradient"
    );
    assert!(
        !svg.contains("stroke-dasharray"),
        "assets/vortex-logo.svg must not contain drifted dashed orbital ring"
    );
    assert!(
        svg.contains("role=\"img\"") && svg.contains("<title"),
        "assets/vortex-logo.svg must include role=\"img\" and <title> metadata"
    );
    assert!(
        svg.contains("stop-opacity=\"0.48\"")
            && svg.contains("stop-opacity=\"0.18\"")
            && svg.contains("stop-opacity=\"0.32\"")
            && svg.contains("stroke-width=\"12\""),
        "assets/vortex-logo.svg must match VortexLogo.tsx rim opacities & chevron stroke width"
    );

    // 3. Optimized icon.ico < 45 KiB & all Tauri icons wired in tauri.conf.json (`C4-009`, `C5-011`).
    let ico_meta = std::fs::metadata(
        root.join("apps")
            .join("desktop")
            .join("src-tauri")
            .join("icons")
            .join("icon.ico"),
    )
    .unwrap();
    assert!(
        ico_meta.len() <= 46_080,
        "icon.ico must be <= 45 KiB (46,080 B), got {} bytes",
        ico_meta.len()
    );

    let tauri_conf: Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("apps")
                .join("desktop")
                .join("src-tauri")
                .join("tauri.conf.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let icons: Vec<&str> = tauri_conf["bundle"]["icon"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        icons.first().copied(),
        Some("icons/128x128.png"),
        "bundle.icon must place icons/128x128.png first so Unix default_window_icon is crisp 128x128"
    );
    for required_icon in [
        "icons/128x128.png",
        "icons/128x128@2x.png",
        "icons/32x32.png",
        "icons/icon.png",
        "icons/icon.ico",
    ] {
        assert!(
            icons.contains(&required_icon),
            "bundle.icon missing tracked icon `{required_icon}` (C4-009)"
        );
    }

    let resources = tauri_conf["bundle"]["resources"].as_object().unwrap();
    assert!(
        !resources.contains_key("../../../target/release/vortex-bridge.exe"),
        "bundle.resources must not hardcode ../../../target/release/vortex-bridge.exe (C4-009)"
    );
}

#[test]
fn w5_g04_safe_4_browser_e2e_harness_invariants() {
    let root = repo_root();
    let e2e = std::fs::read_to_string(
        root.join("tests")
            .join("e2e")
            .join("brave-and-desktop.e2e.ts"),
    )
    .unwrap();

    // All 4 HKCU browser registry keys (including Firefox) snapshotted & restored.
    for key in [
        "Software\\\\BraveSoftware\\\\Brave-Browser\\\\NativeMessagingHosts\\\\com.vortex.bridge",
        "Software\\\\Google\\\\Chrome\\\\NativeMessagingHosts\\\\com.vortex.bridge",
        "Software\\\\Microsoft\\\\Edge\\\\NativeMessagingHosts\\\\com.vortex.bridge",
        "Software\\\\Mozilla\\\\NativeMessagingHosts\\\\com.vortex.bridge",
    ] {
        assert!(
            e2e.contains(key),
            "E2E harness must snapshot & restore HKCU key `{key}` (C5-010)"
        );
    }

    assert!(
        e2e.contains("VORTEX_E2E_BROWSER_EXE"),
        "E2E harness must support portable VORTEX_E2E_BROWSER_EXE resolution (C5-010)"
    );
    assert!(
        !e2e.contains("const BRAVE_EXE = \"C:\\\\Program Files"),
        "E2E harness must not hardcode a machine-local BRAVE_EXE constant (C5-010)"
    );
    assert!(
        e2e.contains("SIGINT") && e2e.contains("SIGTERM"),
        "E2E harness must install SIGINT/SIGTERM registry restore traps (C5-010)"
    );
    assert!(
        e2e.contains("taskkill.exe"),
        "E2E harness must terminate child process trees via taskkill.exe /F /T (C5-010)"
    );
    assert!(
        !e2e.contains("TAURI_DRIVER_URL"),
        "Unused TAURI_DRIVER_URL dead probe must be removed (C5-010)"
    );
}

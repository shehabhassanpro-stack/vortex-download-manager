//! Adversarial Tauri v2 Capabilities, CSP, and Structural Hardening Audit (`C4-001`..`C4-008`).
//!
//! Verifies least-privilege split window capabilities (`capabilities/main.json` &
//! `capabilities/confirm.json`), strict non-inline CSP + `freezePrototype: true` in
//! `tauri.conf.json`, and release security structural invariants across `apps/desktop/src-tauri`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn parse_csp_directives(csp: &str) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    for raw in csp.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let Some(directive) = parts.next() {
            let sources: Vec<String> = parts.map(str::to_owned).collect();
            map.insert(directive.to_ascii_lowercase(), sources);
        }
    }
    map
}

fn read_json(path: &Path) -> Value {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()))
}

fn string_array(val: &Value, key: &str, ctx: &str) -> Vec<String> {
    val.get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing array `{key}` in {ctx}"))
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .unwrap_or_else(|| panic!("non-string entry in `{key}` of {ctx}: {entry}"))
                .to_owned()
        })
        .collect()
}

#[test]
fn tauri_capabilities_isolate_confirm_window_and_csp_enforces_strict_directives_and_freeze_prototype()
 {
    let root = manifest_dir();
    let caps_dir = root.join("capabilities");

    // 1. Over-privileged shared `capabilities/default.json` MUST be deleted (`C4-008`).
    assert!(
        !caps_dir.join("default.json").exists(),
        "Shared over-privileged capabilities/default.json must be deleted and replaced by split main.json & confirm.json"
    );

    let main_cap = read_json(&caps_dir.join("main.json"));
    let confirm_cap = read_json(&caps_dir.join("confirm.json"));

    assert_eq!(
        string_array(&main_cap, "windows", "capabilities/main.json"),
        vec!["main".to_owned()],
        "capabilities/main.json must scope strictly to window `main`"
    );
    assert_eq!(
        string_array(&confirm_cap, "windows", "capabilities/confirm.json"),
        vec!["confirm".to_owned()],
        "capabilities/confirm.json must scope strictly to window `confirm`"
    );

    let main_perms = string_array(&main_cap, "permissions", "capabilities/main.json");
    let confirm_perms = string_array(&confirm_cap, "permissions", "capabilities/confirm.json");

    for (file, perms) in [
        ("capabilities/main.json", &main_perms),
        ("capabilities/confirm.json", &confirm_perms),
    ] {
        for perm in perms {
            assert_ne!(perm, "core:default", "{file} must not grant core:default");
            assert_ne!(
                perm, "core:event:default",
                "{file} must not grant core:event:default"
            );
            assert_ne!(
                perm, "core:window:default",
                "{file} must not grant core:window:default"
            );
            assert!(
                !perm.starts_with("core:event:allow-emit"),
                "{file} must not grant frontend event emission (`{perm}`)"
            );
            assert!(
                !perm.starts_with("core:tray:"),
                "{file} must not grant tray mutation (`{perm}`)"
            );
            assert!(
                !perm.starts_with("core:menu:"),
                "{file} must not grant menu mutation (`{perm}`)"
            );
            assert!(
                !perm.starts_with("notification:"),
                "{file} must not grant frontend notification capability (`{perm}`)"
            );
            assert!(
                !perm.contains('*'),
                "{file} must not contain wildcard capability `{perm}`"
            );
        }
        assert!(
            perms.iter().any(|p| p == "core:event:allow-listen"),
            "{file} must explicitly allow event listening"
        );
        assert!(
            perms.iter().any(|p| p == "core:event:allow-unlisten"),
            "{file} must explicitly allow event unlistening"
        );
    }

    // Confirm popup must have strictly fewer window controls than main (no show/unminimize).
    assert!(
        !confirm_perms.iter().any(|p| p == "core:window:allow-show"),
        "confirm.json must not grant core:window:allow-show"
    );
    assert!(
        !confirm_perms
            .iter()
            .any(|p| p == "core:window:allow-unminimize"),
        "confirm.json must not grant core:window:allow-unminimize"
    );

    // 2. Strict CSP & `freezePrototype: true` in `tauri.conf.json` (`C4-008`).
    let conf = read_json(&root.join("tauri.conf.json"));
    let security = conf
        .get("app")
        .and_then(|a| a.get("security"))
        .expect("tauri.conf.json must define app.security");

    assert_eq!(
        security.get("freezePrototype").and_then(Value::as_bool),
        Some(true),
        "tauri.conf.json app.security.freezePrototype must be true"
    );

    let csp = security
        .get("csp")
        .and_then(Value::as_str)
        .expect("tauri.conf.json app.security.csp must be a string");
    assert!(
        !csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"),
        "CSP must not allow unsafe-inline or unsafe-eval: {csp}"
    );
    let directives = parse_csp_directives(csp);
    assert_eq!(
        directives.get("default-src").map(Vec::as_slice),
        Some(&["'self'".to_owned()][..])
    );
    assert_eq!(
        directives.get("script-src").map(Vec::as_slice),
        Some(&["'self'".to_owned()][..])
    );
    assert_eq!(
        directives.get("style-src").map(Vec::as_slice),
        Some(&["'self'".to_owned()][..])
    );
    for none_dir in [
        "base-uri",
        "form-action",
        "frame-ancestors",
        "object-src",
        "frame-src",
        "worker-src",
    ] {
        assert_eq!(
            directives.get(none_dir).map(Vec::as_slice),
            Some(&["'none'".to_owned()][..]),
            "CSP directive `{none_dir}` must be strictly `'none'` in: {csp}"
        );
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn src_tauri_enforces_forbid_unsafe_and_zero_legacy_antipatterns() {
    let src_dir = manifest_dir().join("src");
    let main_src = std::fs::read_to_string(src_dir.join("main.rs")).unwrap();

    assert!(
        main_src.contains("#![forbid(unsafe_code)]"),
        "apps/desktop/src-tauri/src/main.rs must declare #![forbid(unsafe_code)] (R4-T01)"
    );

    let mut rs_files = Vec::new();
    collect_rs_files(&src_dir, &mut rs_files);
    rs_files.sort();
    assert!(rs_files.len() >= 10);

    let mut total_commands = 0_usize;
    let mut total_authz_calls = 0_usize;
    for path in &rs_files {
        let src = std::fs::read_to_string(path).unwrap();
        let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
        let rel = path.strip_prefix(&src_dir).unwrap().display();
        assert!(
            !prod.contains("S-1-5-21-LOCAL"),
            "{rel} must not contain synthetic S-1-5-21-LOCAL fallback SID (C4-002)"
        );
        assert!(
            !prod.contains("while let Ok(ev) = rx.recv().await"),
            "{rel} must not break the EventBus loop on RecvError::Lagged (C4-003)"
        );
        assert!(
            !prod.contains("[0_u8; ED25519_PUBLIC_KEY_LEN]"),
            "{rel} must not embed placeholder all-zero Ed25519 public key (C4-002)"
        );
        assert!(
            !prod.contains("Arc::new(|| true)"),
            "{rel} must not stub connectivity monitor with Arc::new(|| true) (C4-005)"
        );

        let cmds = prod.matches("#[tauri::command]").count();
        let guards = prod.matches("authorize_window(").count();
        if cmds > 0 {
            assert_eq!(
                cmds, guards,
                "{rel} has {cmds} #[tauri::command] handlers but {guards} authorize_window(...) guards"
            );
            total_commands += cmds;
            total_authz_calls += guards;
        }
    }
    assert_eq!(
        total_commands, 49,
        "expected 44 core + 2 Wave-4 + 3 UI-03 commands"
    );
    assert_eq!(total_authz_calls, 49);
}

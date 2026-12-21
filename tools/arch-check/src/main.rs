#![forbid(unsafe_code)]
//! Vortex Architecture Fitness Function (`tools/arch-check` — `P0-T08` / `R0-T03`).
//!
//! Enforces: 5-level crate DAG with `package = "..."` rename resolution & glob expansion,
//! `vortex-ipc` `client`/`server` split, token-lexed Rust `unsafe`/purity/waiver rules,
//! CI SHA-pinning, and the monotonic `<= 650` Prod LOC ratchet gate.

mod lexer;
mod manifest;
mod rules;
mod size_gate;

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Describes a single architectural rule violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Violation {
    pub(crate) rule: &'static str,
    pub(crate) location: String,
    pub(crate) message: String,
}

/// Parsed workspace member metadata shared across manifest and source audits.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceMember {
    pub(crate) crate_name: String,
    pub(crate) manifest_rel: String,
    pub(crate) member_dir: PathBuf,
    pub(crate) manifest: toml::Value,
}

/// Appends a rule violation to `out`.
pub(crate) fn err(
    out: &mut Vec<Violation>,
    rule: &'static str,
    location: impl Into<String>,
    message: impl Into<String>,
) {
    out.push(Violation {
        rule,
        location: location.into(),
        message: message.into(),
    });
}

macro_rules! fail {
    ($out:expr, $rule:expr, $loc:expr, $($arg:tt)+) => {
        crate::err($out, $rule, $loc, format!($($arg)+))
    };
}
pub(crate) use fail;

/// Parses a TOML document via `toml::from_str` (ready for `toml 1.x`).
pub(crate) fn parse_toml(text: &str, label: &str) -> Result<toml::Value, String> {
    toml::from_str::<toml::Value>(text).map_err(|e| format!("parse {label}: {e}"))
}

/// Navigates nested TOML tables by key path.
pub(crate) fn toml_path<'a>(mut val: &'a toml::Value, keys: &[&str]) -> Option<&'a toml::Value> {
    for &key in keys {
        val = val.get(key)?;
    }
    Some(val)
}

/// Reads a string array at `keys` from a TOML value.
pub(crate) fn toml_strs<'a>(val: &'a toml::Value, keys: &[&str]) -> Vec<&'a str> {
    toml_path(val, keys)
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .collect()
}

/// Reads a boolean at `keys` from a TOML value.
pub(crate) fn toml_bool(val: &toml::Value, keys: &[&str]) -> Option<bool> {
    toml_path(val, keys).and_then(toml::Value::as_bool)
}

/// Converts `path` relative to `root` into a forward-slash string.
pub(crate) fn rel_slash(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn glob_match(pat: &[u8], txt: &[u8]) -> bool {
    match (pat.split_first(), txt.split_first()) {
        (None, None) => true,
        (Some((b'*', pr)), _) => {
            glob_match(pr, txt) || txt.split_first().is_some_and(|(_, tr)| glob_match(pat, tr))
        }
        (Some((p, pr)), Some((t, tr))) if p == t => glob_match(pr, tr),
        _ => false,
    }
}

fn expand_glob(base: &Path, segs: &[&str], pfx: &str, out: &mut Vec<String>) -> Result<(), String> {
    let Some((&seg, rest)) = segs.split_first() else {
        if base.join("Cargo.toml").is_file() {
            out.push(pfx.to_owned());
        }
        return Ok(());
    };
    let join = |n: &str| {
        if pfx.is_empty() {
            n.to_owned()
        } else {
            format!("{pfx}/{n}")
        }
    };
    if !seg.contains('*') {
        return expand_glob(&base.join(seg), rest, &join(seg), out);
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(base).map_err(|e| format!("read {}: {e}", base.display()))? {
        let p = entry.map_err(|e| format!("dir entry: {e}"))?.path();
        if p.is_dir()
            && let Some(n) = p.file_name().and_then(|s| s.to_str())
            && glob_match(seg.as_bytes(), n.as_bytes())
        {
            names.push(n.to_owned());
        }
    }
    names.sort();
    for n in names {
        expand_glob(&base.join(&n), rest, &join(&n), out)?;
    }
    Ok(())
}

/// Expands `[workspace].members` (including Cargo globs) and parses all member manifests.
pub(crate) fn load_workspace_members(
    root: &Path,
    doc: &toml::Value,
) -> Result<Vec<WorkspaceMember>, String> {
    let members = toml_strs(doc, &["workspace", "members"]);
    if members.is_empty() {
        return Err("root Cargo.toml missing [workspace].members".to_owned());
    }
    let excl: BTreeSet<String> = toml_strs(doc, &["workspace", "exclude"])
        .into_iter()
        .map(|s| s.replace('\\', "/"))
        .collect();
    let mut rels = Vec::new();
    for raw in members {
        let norm = raw.replace('\\', "/");
        if norm.contains('*') {
            let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
            expand_glob(root, &segs, "", &mut rels)?;
        } else {
            rels.push(norm);
        }
    }
    let (mut loaded, mut seen) = (Vec::new(), BTreeSet::new());
    for rel in rels {
        if excl.contains(&rel) || !seen.insert(rel.clone()) {
            continue;
        }
        let dir = root.join(&rel);
        let manifest_rel = format!("{rel}/Cargo.toml");
        let text = fs::read_to_string(dir.join("Cargo.toml"))
            .map_err(|e| format!("read {manifest_rel}: {e}"))?;
        let manifest = parse_toml(&text, &manifest_rel)?;
        let crate_name = toml_path(&manifest, &["package", "name"])
            .and_then(toml::Value::as_str)
            .ok_or_else(|| format!("{manifest_rel} missing [package].name"))?
            .to_owned();
        loaded.push(WorkspaceMember {
            crate_name,
            manifest_rel,
            member_dir: dir,
            manifest,
        });
    }
    Ok(loaded)
}

/// Recursively collects files matching `exts`, skipping `ignored_dirs`, sorted deterministically.
pub(crate) fn walk_files(
    dir: &Path,
    ignored_dirs: &[&str],
    exts: &[&str],
    out: &mut Vec<PathBuf>,
) -> io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| ignored_dirs.contains(&name));
            if !skip {
                walk_files(&path, ignored_dirs, exts, out)?;
            }
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| exts.contains(&ext))
        {
            out.push(path);
        }
    }
    out.sort();
    Ok(())
}

fn scan_member_sources(
    root: &Path,
    member: &WorkspaceMember,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let mut targets = Vec::new();
    for (sub, is_test_dir) in [
        ("src", false),
        ("tests", true),
        ("benches", true),
        ("examples", false),
    ] {
        let mut found = Vec::new();
        walk_files(
            &member.member_dir.join(sub),
            &["target"],
            &["rs"],
            &mut found,
        )
        .map_err(|e| format!("scan {sub}: {e}"))?;
        for path in found {
            let is_test = is_test_dir
                || path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "tests.rs" || n.ends_with("_test.rs"));
            targets.push((path, is_test));
        }
    }
    let build_rs = member.member_dir.join("build.rs");
    if build_rs.is_file() {
        targets.push((build_rs, false));
    }
    for (path, is_test) in targets {
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        rules::check_source_file(
            &member.crate_name,
            &rel_slash(root, &path),
            &text,
            is_test,
            violations,
        );
    }
    Ok(())
}

fn find_workspace_root() -> io::Result<PathBuf> {
    let mut dir = std::env::current_dir()?;
    loop {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file() && fs::read_to_string(&candidate)?.contains("[workspace]") {
            return Ok(dir);
        }
        if !dir.pop() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Could not locate Vortex workspace root Cargo.toml",
            ));
        }
    }
}

/// Runs the complete architecture, static-analysis, CI-pinning, and size-gate audit.
pub(crate) fn run_audit(workspace_root: &Path) -> Result<Vec<Violation>, String> {
    let root_text = fs::read_to_string(workspace_root.join("Cargo.toml"))
        .map_err(|e| format!("failed to read root Cargo.toml: {e}"))?;
    let root_doc = parse_toml(&root_text, "root Cargo.toml")?;

    let mut violations = Vec::new();
    manifest::check_root_manifest_invariants(&root_doc, &mut violations);

    let members = load_workspace_members(workspace_root, &root_doc)?;
    manifest::check_workspace_manifests(&root_doc, &members, &mut violations);

    for member in &members {
        scan_member_sources(workspace_root, member, &mut violations)?;
    }

    rules::check_ci_workflows(workspace_root, &mut violations)?;
    size_gate::check_workspace_sizes(workspace_root, &mut violations)?;
    Ok(violations)
}

fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let root = match find_workspace_root() {
        Ok(path) => path,
        Err(err_msg) => {
            let _ = writeln!(stderr, "arch-check error: {err_msg}");
            return ExitCode::FAILURE;
        }
    };

    match run_audit(&root) {
        Ok(violations) if violations.is_empty() => {
            let _ = writeln!(
                stdout,
                "vortex-arch-check: OK (5-level crate DAG, package renames, ipc feature split, token-lexed unsafe/domain/waiver rules, CI SHA pins, and <= 650 Prod LOC ratchet verified)"
            );
            ExitCode::SUCCESS
        }
        Ok(violations) => {
            let _ = writeln!(
                stderr,
                "vortex-arch-check: FAILED with {} violation(s):",
                violations.len()
            );
            for v in violations {
                let _ = writeln!(stderr, "  [{}] {} — {}", v.rule, v.location, v.message);
            }
            ExitCode::FAILURE
        }
        Err(err_msg) => {
            let _ = writeln!(stderr, "vortex-arch-check internal error: {err_msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempWorkspace {
        root: PathBuf,
    }

    impl TempWorkspace {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "vortex-arch-check-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        fn write(&self, rel: &str, content: &str) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn build_17_member_fixture(ws: &TempWorkspace) {
        ws.write(
            "Cargo.toml",
            r#"
[workspace]
members = ["crates/*", "apps/bridge", "apps/desktop/src-tauri", "tools/*"]
exclude = ["crates/ignored-scratch"]

[workspace.lints.rust]
unsafe_code = "warn"
rust_2024_compatibility = { level = "deny", priority = -1 }

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
await_holding_lock = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
print_stdout = "deny"
print_stderr = "deny"

[workspace.dependencies]
vortex-ipc = { path = "crates/vortex-ipc", default-features = false }

[profile.release]
panic = "unwind"
"#,
        );

        let members: &[(&str, &str, &str, &str)] = &[
            (
                "crates/vortex-error",
                "vortex-error",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "crates/vortex-observability",
                "vortex-observability",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "crates/vortex-domain",
                "vortex-domain",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "crates/vortex-application",
                "vortex-application",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "crates/vortex-engine",
                "vortex-engine",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "crates/vortex-net",
                "vortex-net",
                "src/lib.rs",
                "pub fn net() {}\n",
            ),
            (
                "crates/vortex-proto-ftp",
                "vortex-proto-ftp",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "crates/vortex-media",
                "vortex-media",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "crates/vortex-storage",
                "vortex-storage",
                "src/lib.rs",
                "pub fn storage() {}\n",
            ),
            (
                "crates/vortex-io",
                "vortex-io",
                "src/lib.rs",
                "mod integrity;\n",
            ),
            (
                "crates/vortex-platform",
                "vortex-platform",
                "src/lib.rs",
                "pub fn plat() {}\n",
            ),
            (
                "apps/desktop/src-tauri",
                "vortex-desktop",
                "src/main.rs",
                "#![forbid(unsafe_code)]\nfn main() {}\n",
            ),
            (
                "tools/arch-check",
                "vortex-arch-check",
                "src/main.rs",
                "#![forbid(unsafe_code)]\nfn main() {}\n",
            ),
            (
                "tools/test-lab",
                "vortex-test-lab",
                "src/lib.rs",
                "#![forbid(unsafe_code)]\n",
            ),
            (
                "tools/bench",
                "vortex-bench",
                "src/lib.rs",
                "pub fn bench() {}\n",
            ),
        ];

        for &(dir, name, entry, code) in members {
            ws.write(
                &format!("{dir}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n\n[lints]\nworkspace = true\n"),
            );
            ws.write(&format!("{dir}/{entry}"), code);
        }
        ws.write(
            "crates/vortex-io/src/integrity.rs",
            "#![forbid(unsafe_code)]\n",
        );
        ws.write(
            "crates/ignored-scratch/Cargo.toml",
            "[package]\nname = \"ignored\"\n",
        );

        ws.write(
            "crates/vortex-ipc/Cargo.toml",
            r#"
[package]
name = "vortex-ipc"
version = "0.1.0"

[lints]
workspace = true

[features]
default = ["client"]
client = []
server = ["dep:vortex-application", "dep:tokio"]

[dependencies]
vortex-error = { path = "../vortex-error" }
vortex-application = { path = "../vortex-application", optional = true }
tokio = { version = "1", optional = true }
"#,
        );
        ws.write("crates/vortex-ipc/src/lib.rs", "#![forbid(unsafe_code)]\n");

        ws.write(
            "apps/bridge/Cargo.toml",
            r#"
[package]
name = "vortex-bridge"
version = "0.1.0"

[lints]
workspace = true

[dependencies]
vortex-ipc = { workspace = true, features = ["client"] }
"#,
        );
        ws.write("apps/bridge/src/main.rs", "fn main() {}\n");

        ws.write(
            ".github/workflows/ci.yml",
            r"
permissions:
  contents: read

jobs:
  rust:
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
",
        );
    }

    #[test]
    fn run_audit_passes_clean_17_member_glob_fixture_and_catches_injected_bypasses() {
        let ws = TempWorkspace::new("full-audit");
        build_17_member_fixture(&ws);

        let clean = run_audit(&ws.root).unwrap();
        assert_eq!(clean, [] as [Violation; 0]);

        ws.write(
            "crates/vortex-domain/Cargo.toml",
            r#"
[package]
name = "vortex-domain"
version = "0.1.0"

[lints]
workspace = true

[dependencies]
rt = { package = "tokio", version = "1" }
"#,
        );
        ws.write(
            "crates/vortex-domain/src/bypass.rs",
            "/* \" */ unsafe { evil(); }\n#[cfg(test)] fn t(){} fn p(){ std::fs::read(\"x\"); }\n",
        );
        let bloated = "const LINE: u8 = 1;\n".repeat(651);
        ws.write("crates/vortex-engine/src/bloated.rs", &bloated);
        ws.write(
            ".github/workflows/security.yml",
            "permissions:\n  contents: read\njobs:\n  s:\n    steps:\n      - uses: actions/checkout@v4\n",
        );

        let dirty = run_audit(&ws.root).unwrap();
        let rules: Vec<&str> = dirty.iter().map(|v| v.rule).collect();
        assert!(rules.contains(&"DOMAIN_IO_BAN"), "rules: {rules:?}");
        assert!(rules.contains(&"UNSAFE_BANNED"), "rules: {rules:?}");
        assert!(rules.contains(&"GOD_FILE_LIMIT"), "rules: {rules:?}");
        assert!(rules.contains(&"CI_UNPINNED_ACTION"), "rules: {rules:?}");
    }
}

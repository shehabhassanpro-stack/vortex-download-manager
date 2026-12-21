//! Monotonic `<= 650` Prod LOC ratchet gate across `.rs`, `.ts`, `.tsx`, and `.css`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::lexer::{TokenKind, lex_rust};
use crate::{Violation, err, rel_slash, walk_files};

/// Hard maximum production LOC per source file (`<= 650`).
pub(crate) const MAX_PROD_LOC: usize = 650;

/// Permanently exempted auto-generated binding files.
const PERMANENT_EXEMPTIONS: &[&str] = &["apps/desktop/ui/src/bindings/generated.ts"];

/// Workspace source directories scanned by the size gate.
const SCAN_ROOTS: &[&str] = &["crates", "apps", "packages", "extension", "tools"];

/// Directories ignored during traversal.
const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    ".output",
    ".wxt",
    "gen",
];

/// Frozen Wave 0 grandfather allowlist (`17` audited non-generated `GOD-FILE`s).
/// Every entry drops to `0` in Wave 5 (`R5-T02`..`R5-T11`); growth above baseline fails CI!
pub(crate) const GOD_FILE_ALLOWLIST: &[(&str, usize)] = &[
    ("tools/test-lab/src/lib.rs", 1922),
    ("crates/vortex-application/src/use_cases.rs", 1839),
    ("apps/desktop/ui/src/styles.css", 1510),
    ("crates/vortex-media/src/toolchain.rs", 1325),
    ("crates/vortex-platform/src/windows_os.rs", 1215),
    ("apps/desktop/ui/src/bindings/client.ts", 1197),
    ("crates/vortex-domain/src/download.rs", 1153),
    ("crates/vortex-io/src/sink.rs", 1148),
    ("crates/vortex-net/src/client.rs", 1136),
    ("crates/vortex-application/src/ports.rs", 1031),
    ("crates/vortex-domain/src/value_objects.rs", 961),
    ("crates/vortex-proto-ftp/src/client.rs", 899),
    ("crates/vortex-storage/src/repos.rs", 881),
    ("apps/desktop/ui/src/App.tsx", 836),
    ("crates/vortex-net/src/connector.rs", 774),
    (
        "apps/desktop/ui/src/features/capture/SmartConfirmModal.tsx",
        701,
    ),
    ("crates/vortex-error/src/codes.rs", 665),
];

fn is_dedicated_test_or_bench(rel_path: &str) -> bool {
    let mut parts = rel_path.split('/');
    if parts
        .clone()
        .any(|seg| matches!(seg, "tests" | "benches" | "__tests__" | "e2e"))
    {
        return true;
    }
    let file_name = parts.next_back().unwrap_or("");
    file_name == "tests.rs"
        || file_name.ends_with("_test.rs")
        || file_name.ends_with(".test.ts")
        || file_name.ends_with(".test.tsx")
        || file_name.ends_with(".spec.ts")
        || file_name.ends_with(".spec.tsx")
}

/// Counts production lines in a Rust source file (excluding lines inside `#[cfg(test)]` blocks).
#[must_use]
pub(crate) fn count_rust_prod_loc(source: &str) -> usize {
    let total = source.lines().count();
    if total == 0 {
        return 0;
    }
    let lexed = lex_rust(source);
    let prod: BTreeSet<usize> = lexed
        .tokens
        .iter()
        .filter(|t| !t.in_cfg_test && !matches!(t.kind, TokenKind::Comment(_)))
        .map(|t| t.line)
        .collect();
    let mut test_only = BTreeSet::new();
    for &(s, e) in &lexed.cfg_test_spans {
        for ln in s..=e.min(total) {
            if !prod.contains(&ln) {
                test_only.insert(ln);
            }
        }
    }
    total.saturating_sub(test_only.len())
}

/// Counts production LOC for a `.rs`, `.ts`, `.tsx`, or `.css` source file.
#[must_use]
pub(crate) fn count_prod_loc(rel_path: &str, content: &str) -> usize {
    if Path::new(rel_path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
    {
        count_rust_prod_loc(content)
    } else {
        content.lines().count()
    }
}

/// Evaluates a single file's production LOC against the `<= 650` limit and Wave 0 ratchet table.
pub(crate) fn check_file_size(rel_path: &str, prod_loc: usize, violations: &mut Vec<Violation>) {
    if PERMANENT_EXEMPTIONS.contains(&rel_path) || is_dedicated_test_or_bench(rel_path) {
        return;
    }
    if let Some(&(_, ceiling)) = GOD_FILE_ALLOWLIST.iter().find(|&&(p, _)| p == rel_path) {
        if prod_loc > ceiling {
            err(
                violations,
                "GOD_FILE_GROWTH",
                rel_path,
                format!(
                    "Allowlisted GOD-FILE grew to {prod_loc} Prod LOC (Wave 0 ceiling: {ceiling} LOC)"
                ),
            );
        }
    } else if prod_loc > MAX_PROD_LOC {
        err(
            violations,
            "GOD_FILE_LIMIT",
            rel_path,
            format!(
                "File has {prod_loc} Prod LOC, exceeding the <= {MAX_PROD_LOC} Prod LOC ceiling"
            ),
        );
    }
}

/// Scans workspace source roots and enforces the `<= 650` Prod LOC & Wave 0 ratchet gate.
pub(crate) fn check_workspace_sizes(
    root: &Path,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let mut files = Vec::new();
    for scan_root in SCAN_ROOTS {
        let dir = root.join(scan_root);
        walk_files(&dir, IGNORED_DIRS, &["rs", "ts", "tsx", "css"], &mut files)
            .map_err(|e| format!("failed to scan {} for size gate: {e}", dir.display()))?;
    }
    for path in files {
        let rel = rel_slash(root, &path);
        if PERMANENT_EXEMPTIONS.contains(&rel.as_str()) || is_dedicated_test_or_bench(&rel) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        check_file_size(&rel, count_prod_loc(&rel, &content), violations);
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    #[test]
    fn god_file_limit_rejects_unlisted_file_over_650_prod_loc() {
        let mut violations = Vec::new();
        check_file_size("crates/vortex-domain/src/bloated.rs", 651, &mut violations);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule, "GOD_FILE_LIMIT");

        let mut ok = Vec::new();
        check_file_size("crates/vortex-domain/src/exact.rs", 650, &mut ok);
        assert_eq!(ok, [] as [Violation; 0]);
    }

    #[test]
    fn god_file_growth_rejects_allowlisted_file_exceeding_wave0_ceiling() {
        let mut violations = Vec::new();
        check_file_size("crates/vortex-error/src/codes.rs", 666, &mut violations);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule, "GOD_FILE_GROWTH");

        let mut ok = Vec::new();
        check_file_size("crates/vortex-error/src/codes.rs", 665, &mut ok);
        assert_eq!(ok, [] as [Violation; 0]);
    }

    #[test]
    fn size_gate_exempts_generated_ts_tests_and_cfg_test_lines() {
        let mut violations = Vec::new();
        check_file_size(
            "apps/desktop/ui/src/bindings/generated.ts",
            2000,
            &mut violations,
        );
        check_file_size(
            "crates/vortex-engine/tests/huge_test.rs",
            2000,
            &mut violations,
        );
        check_file_size(
            "crates/vortex-engine/src/worker/tests.rs",
            900,
            &mut violations,
        );
        check_file_size("apps/desktop/ui/src/foo.test.tsx", 900, &mut violations);
        assert_eq!(violations, [] as [Violation; 0]);

        let mut rust_with_tests = String::new();
        for _ in 0..640 {
            rust_with_tests.push_str("const X: u8 = 1;\n");
        }
        rust_with_tests.push_str("#[cfg(test)]\nmod tests {\n");
        for _ in 0..300 {
            rust_with_tests.push_str("    const T: u8 = 2;\n");
        }
        rust_with_tests.push_str("}\n");
        assert_eq!(
            count_prod_loc("crates/vortex-domain/src/ok.rs", &rust_with_tests),
            640
        );
    }
}

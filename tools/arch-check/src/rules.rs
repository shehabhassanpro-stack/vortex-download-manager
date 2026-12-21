//! Token-based Rust source rules (`#![forbid(unsafe_code)]`, narrow FFI charter, single-use
//! `// SAFETY:` comments, pure-domain `std::*` ban, zero-panic waivers) and CI workflow audit.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::lexer::{Token, TokenKind, find_attr_end, lex_rust};
use crate::{Violation, err, fail, rel_slash, walk_files};

const FORBID_CRATES: &str = "vortex-error vortex-observability vortex-domain vortex-application \
    vortex-engine vortex-ipc vortex-media vortex-proto-ftp vortex-desktop vortex-arch-check \
    vortex-test-lab";
const DOMAIN_BANNED_STD: &str = "std::fs std::net std::process std::io std::env std::thread \
    std::os std::time::SystemTime std::time::Instant";

/// Frozen Wave 0 legacy allowlists (every entry carries its owning Wave 1-5 task ID).
pub(crate) const LEGACY_MISSING_FORBID: &[(&str, &str)] = &[
    ("apps/desktop/src-tauri/src/main.rs", "R4-T01"),
    ("tools/test-lab/src/main.rs", "R5-T02"),
];
pub(crate) const LEGACY_BROAD_ALLOW: &[(&str, &str)] = &[
    ("apps/bridge/src/main.rs", "R5-T09"),
    ("crates/vortex-platform/src/clipboard.rs", "R3-T11"),
    ("crates/vortex-platform/src/lifecycle.rs", "R3-T11"),
    ("crates/vortex-platform/src/power_network.rs", "R3-T11"),
    ("crates/vortex-platform/src/windows_os.rs", "R5-T09"),
    ("tools/bench/tests/mvp_budgets.rs", "R5-T02"),
];
pub(crate) const LEGACY_CHARTER: &[(&str, &str)] = &[("apps/bridge/src/main.rs", "R5-T09")];
pub(crate) const LEGACY_CLOCK: &[(&str, &str)] = &[("crates/vortex-domain/src/clock.rs", "R1-T04")];
pub(crate) const GENERATED_PROTO: &[(&str, &str)] = &[("crates/vortex-ipc/src/lib.rs", "R3-T09")];

fn in_list(list: &[(&str, &str)], rel: &str) -> bool {
    list.iter().any(|(p, _)| *p == rel)
}

fn is_forbid_crate(name: &str) -> bool {
    FORBID_CRATES.split_whitespace().any(|w| w == name)
}

fn is_unsafe_chartered(crate_name: &str, rel: &str) -> bool {
    if is_forbid_crate(crate_name) || rel == "crates/vortex-io/src/integrity.rs" {
        return false;
    }
    in_list(LEGACY_CHARTER, rel)
        || match crate_name {
            "vortex-platform" => {
                rel.starts_with("crates/vortex-platform/src/")
                    && !matches!(
                        rel,
                        "crates/vortex-platform/src/lib.rs"
                            | "crates/vortex-platform/src/diagnostics.rs"
                    )
            }
            "vortex-io" => {
                rel.starts_with("crates/vortex-io/src/")
                    && !matches!(
                        rel,
                        "crates/vortex-io/src/lib.rs" | "crates/vortex-io/src/failpoints.rs"
                    )
            }
            "vortex-storage" => rel == "crates/vortex-storage/src/secrets.rs",
            "vortex-net" => rel == "crates/vortex-net/src/metrics.rs",
            "vortex-bridge" => rel == "apps/bridge/src/win32_pipe.rs",
            "vortex-bench" => {
                rel.starts_with("tools/bench/")
                    && (rel.ends_with("/mvp_budgets.rs") || rel.ends_with("/win32_probes.rs"))
            }
            _ => false,
        }
}

fn find_safety(tokens: &[Token], unsafe_idx: usize, used: &BTreeSet<usize>) -> Option<usize> {
    for cur in (0..unsafe_idx).rev() {
        match &tokens.get(cur)?.kind {
            TokenKind::Comment(txt) => {
                if let Some(rest) = txt.strip_prefix("// SAFETY:")
                    && rest.chars().next().is_some_and(char::is_whitespace)
                    && rest.trim().chars().count() >= 8
                    && !used.contains(&cur)
                {
                    return Some(cur);
                }
            }
            TokenKind::Punct(';' | '{' | '}') => return None,
            TokenKind::Ident(w) if w == "unsafe" => return None,
            _ => {}
        }
    }
    None
}

fn tok_str(kind: &TokenKind) -> &str {
    match kind {
        TokenKind::Ident(s) => s.as_str(),
        TokenKind::Punct('{') => "{",
        TokenKind::Punct('!') => "!",
        TokenKind::Punct(':') => ":",
        _ => "",
    }
}

fn tok_strs(tokens: &[Token], limit: usize) -> Vec<&str> {
    tokens
        .iter()
        .filter(|t| !matches!(t.kind, TokenKind::Comment(_)))
        .take(limit)
        .map(|t| tok_str(&t.kind))
        .collect()
}

fn check_attributes(rel: &str, tokens: &[Token], is_test: bool, out: &mut Vec<Violation>) -> bool {
    let (mut has_forbid, mut idx) = (false, 0_usize);
    while let Some(tok) = tokens.get(idx) {
        let Some(end) = find_attr_end(tokens, idx) else {
            idx += 1;
            continue;
        };
        let inner = tok_strs(tokens.get(idx + 2..end).unwrap_or_default(), usize::MAX);
        let is_inner = tok.kind == TokenKind::AttrHashBang;
        let has_uc = inner.contains(&"unsafe_code");
        let head = inner.first().copied().unwrap_or("");
        has_forbid |= is_inner && head == "forbid" && has_uc;
        if matches!(head, "allow" | "expect") {
            let loc = format!("{rel}:{}", tok.line);
            if is_inner && has_uc && !in_list(LEGACY_BROAD_ALLOW, rel) {
                err(out, "BROAD_UNSAFE_ALLOW", &loc, "inner unsafe allow");
            }
            let proto = in_list(GENERATED_PROTO, rel)
                && tok_strs(tokens.get(end + 1..).unwrap_or_default(), 6)
                    == ["pub", "mod", "proto", "{", "include", "!"];
            if !is_test && !tok.in_cfg_test && !proto {
                let banned = ["unwrap_used", "expect_used", "panic", "indexing_slicing"];
                for w in inner.windows(4) {
                    if let ["clippy", ":", ":", lint] = w
                        && banned.contains(lint)
                    {
                        fail!(out, "ZERO_PANIC_WAIVER", &loc, "Prod waives clippy::{lint}");
                    }
                }
            }
        }
        idx = end + 1;
    }
    has_forbid
}

fn expand_use(tokens: &[(usize, &TokenKind)], prefix: &str, out: &mut Vec<String>) {
    let (mut start, mut depth) = (0_usize, 0_usize);
    for idx in 0..=tokens.len() {
        let k = tokens.get(idx).map(|x| x.1);
        depth = match k {
            Some(TokenKind::Punct('{')) => depth + 1,
            Some(TokenKind::Punct('}')) => depth.saturating_sub(1),
            _ => depth,
        };
        if !(k.is_none() || (k == Some(&TokenKind::Punct(',')) && depth == 0)) {
            continue;
        }
        let part = tokens.get(start..idx).unwrap_or_default();
        start = idx + 1;
        let mut acc = prefix.to_owned();
        for (pos, &(_, kind)) in part.iter().enumerate() {
            match kind {
                TokenKind::Ident(w) if w == "as" => break,
                TokenKind::Ident(w) if w != "self" => {
                    if !acc.is_empty() {
                        acc.push_str("::");
                    }
                    acc.push_str(w);
                }
                TokenKind::Punct('{') => {
                    if let Some(c) = part.iter().rposition(|x| *x.1 == TokenKind::Punct('}')) {
                        expand_use(part.get(pos + 1..c).unwrap_or_default(), &acc, out);
                    }
                    acc.clear();
                    break;
                }
                _ => {}
            }
        }
        if !acc.is_empty() {
            out.push(acc);
        }
    }
}

fn is_banned_domain(rel: &str, path: &str) -> bool {
    let clock_ok = in_list(LEGACY_CLOCK, rel);
    path == "tokio"
        || path.starts_with("tokio::")
        || DOMAIN_BANNED_STD.split_whitespace().any(|b| {
            !(clock_ok && b.starts_with("std::time::"))
                && (path == b || path.starts_with(&format!("{b}::")))
        })
}

fn check_domain_std(rel: &str, tokens: &[Token], out: &mut Vec<Violation>) {
    let code: Vec<(usize, &TokenKind)> = tokens
        .iter()
        .filter(|t| !t.in_cfg_test && !matches!(t.kind, TokenKind::Comment(_)))
        .map(|t| (t.line, &t.kind))
        .collect();
    let is_c2 = |p: usize| {
        code.get(p).map(|x| x.1) == Some(&TokenKind::Punct(':'))
            && code.get(p + 1).map(|x| x.1) == Some(&TokenKind::Punct(':'))
    };
    let mut idx = 0_usize;
    while let Some(&(ln, kind)) = code.get(idx) {
        let loc = format!("{rel}:{ln}");
        if matches!(kind, TokenKind::Ident(w) if w == "use") {
            let mut end = idx + 1;
            while code.get(end).is_some_and(|x| *x.1 != TokenKind::Punct(';')) {
                end += 1;
            }
            let mut paths = Vec::new();
            expand_use(code.get(idx + 1..end).unwrap_or_default(), "", &mut paths);
            for p in paths.into_iter().filter(|p| is_banned_domain(rel, p)) {
                fail!(out, "DOMAIN_IO_BAN", &loc, "domain bans `{p}`");
            }
            idx = end + 1;
            continue;
        }
        if let TokenKind::Ident(root) = kind
            && matches!(root.as_str(), "std" | "tokio")
            && is_c2(idx + 1)
        {
            let (mut full, mut cur) = (root.clone(), idx + 3);
            while let Some(&(_, TokenKind::Ident(seg))) = code.get(cur) {
                full.push_str("::");
                full.push_str(seg);
                if is_c2(cur + 1) {
                    cur += 3;
                } else {
                    break;
                }
            }
            if is_banned_domain(rel, &full) {
                fail!(out, "DOMAIN_IO_BAN", &loc, "domain bans `{full}`");
            }
        }
        idx += 1;
    }
}

/// Audits a Rust file for unsafe policy, `#![forbid]`, `SAFETY:`, domain purity, and waivers.
pub(crate) fn check_source_file(
    crate_name: &str,
    rel: &str,
    content: &str,
    is_test: bool,
    out: &mut Vec<Violation>,
) {
    let tokens = &lex_rust(content).tokens;
    let has_forbid = check_attributes(rel, tokens, is_test, out);
    let needs_forbid = rel == "crates/vortex-io/src/integrity.rs"
        || (is_forbid_crate(crate_name)
            && (rel.ends_with("/src/lib.rs") || rel.ends_with("/src/main.rs")));
    if needs_forbid && !has_forbid && !in_list(LEGACY_MISSING_FORBID, rel) {
        fail!(out, "MISSING_FORBID_UNSAFE", rel, "`{rel}` needs forbid");
    }
    if crate_name == "vortex-domain" && !is_test {
        check_domain_std(rel, tokens, out);
    }
    let mut used = BTreeSet::new();
    for (idx, tok) in tokens.iter().enumerate() {
        if !matches!(&tok.kind, TokenKind::Ident(w) if w == "unsafe") {
            continue;
        }
        let loc = format!("{rel}:{}", tok.line);
        if !is_unsafe_chartered(crate_name, rel) {
            fail!(out, "UNSAFE_BANNED", loc, "`unsafe` banned in `{rel}`");
        } else if let Some(c) = find_safety(tokens, idx, &used) {
            used.insert(c);
        } else {
            err(out, "UNSAFE_MISSING_SAFETY_COMMENT", loc, "no // SAFETY:");
        }
    }
}

fn ci_err(out: &mut Vec<Violation>, loc: &str, msg: String) {
    err(out, "CI_UNPINNED_ACTION", loc, msg);
}

/// Audits a GitHub Actions workflow YAML file for 40-hex SHA pins, `repo-token:`, and permissions.
pub(crate) fn check_workflow_content(rel: &str, content: &str, out: &mut Vec<Violation>) {
    let (mut root_perms, mut act): (bool, Option<(usize, String)>) = (false, None);
    for (idx, raw) in content.lines().enumerate() {
        let trimmed = raw.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let loc = format!("{rel}:{}", idx + 1);
        let indent = raw.chars().take_while(|c| *c == ' ').count();
        if indent == 0 {
            (root_perms, act) = (trimmed.starts_with("permissions:"), None);
            if root_perms
                && let Some(inl) = trimmed.strip_prefix("permissions:").map(str::trim)
                && !inl.is_empty()
                && inl != "read-all"
            {
                ci_err(out, &loc, format!("Root perms not minimal (`{inl}`)"));
            }
            continue;
        }
        if root_perms && trimmed != "contents: read" {
            ci_err(out, &loc, format!("Root perms forbids `{trimmed}`"));
        }
        let body = trimmed.strip_prefix("- ").map_or(trimmed, str::trim_start);
        if let Some(raw_uses) = body.strip_prefix("uses:") {
            let tgt = raw_uses.trim().trim_matches(|c| c == '"' || c == '\'');
            act = Some((indent, tgt.to_owned()));
            let pinned = tgt.starts_with("./")
                || tgt.starts_with("docker://")
                || tgt.split_once('@').is_some_and(|(_, r)| {
                    r.len() == 40 && r.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                });
            if !pinned {
                ci_err(out, &loc, format!("`{tgt}` not 40-hex SHA pinned"));
            }
        } else if let Some((ai, ref action)) = act {
            if indent <= ai && trimmed.starts_with("- ") {
                act = None;
            } else if body.starts_with("repo-token:")
                && !action.starts_with("actions/")
                && !action.starts_with("github/")
            {
                ci_err(out, &loc, format!("3P `{action}` gets `repo-token:`"));
            }
        }
    }
}

/// Audits all `.github/workflows/*.{yml,yaml}` files under `workspace_root`.
pub(crate) fn check_ci_workflows(root: &Path, out: &mut Vec<Violation>) -> Result<(), String> {
    let mut files = Vec::new();
    let dir = root.join(".github").join("workflows");
    walk_files(&dir, &[], &["yml", "yaml"], &mut files).map_err(|e| format!("workflows: {e}"))?;
    for path in files {
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        check_workflow_content(&rel_slash(root, &path), &text, out);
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
    fn unsafe_policy_catches_lexer_bypass_vectors_and_integrity_submodule() {
        for src in [
            "/* \" */ unsafe { bad(); }",
            "const S: &str = r#\"\"\"#; unsafe { bad(); }",
            "const Q: char = '\"'; unsafe { bad(); }",
        ] {
            let mut v = Vec::new();
            check_source_file(
                "vortex-domain",
                "crates/vortex-domain/src/x.rs",
                src,
                false,
                &mut v,
            );
            assert!(
                v.iter().any(|x| x.rule == "UNSAFE_BANNED"),
                "expected UNSAFE_BANNED for: {src}"
            );
        }

        let mut integrity_v = Vec::new();
        check_source_file(
            "vortex-io",
            "crates/vortex-io/src/integrity.rs",
            "// SAFETY: forbidden in integrity\nunsafe { bad(); }",
            false,
            &mut integrity_v,
        );
        assert!(
            integrity_v
                .iter()
                .any(|x| x.rule == "MISSING_FORBID_UNSAFE")
        );
        assert!(integrity_v.iter().any(|x| x.rule == "UNSAFE_BANNED"));
    }

    #[test]
    fn unsafe_missing_safety_comment_rejects_empty_short_stale_and_reused() {
        for src in [
            "unsafe { win32(); }",
            "// SAFETY:\nunsafe { win32(); }",
            "// SAFETY: ok\nunsafe { win32(); }",
            "// SAFETY: valid handle checked above\nlet x = 1;\nunsafe { win32(); }",
            "// SAFETY: valid handle checked above\nunsafe { a(); }\nunsafe { b(); }",
        ] {
            let mut v = Vec::new();
            check_source_file(
                "vortex-io",
                "crates/vortex-io/src/sink.rs",
                src,
                false,
                &mut v,
            );
            assert!(
                v.iter().any(|x| x.rule == "UNSAFE_MISSING_SAFETY_COMMENT"),
                "expected violation for:\n{src}"
            );
        }

        let mut ok_v = Vec::new();
        check_source_file(
            "vortex-io",
            "crates/vortex-io/src/sink.rs",
            "// SAFETY: valid handle checked above\nlet ok = unsafe { win32() };",
            false,
            &mut ok_v,
        );
        assert_eq!(ok_v, [] as [Violation; 0]);
    }

    #[test]
    fn broad_unsafe_allow_and_missing_forbid_unsafe_are_detected() {
        let mut broad = Vec::new();
        check_source_file(
            "vortex-io",
            "crates/vortex-io/src/new_ffi.rs",
            "#![allow(clippy::all, unsafe_code)]\nfn f() {}",
            false,
            &mut broad,
        );
        assert!(broad.iter().any(|x| x.rule == "BROAD_UNSAFE_ALLOW"));

        let mut missing_forbid = Vec::new();
        check_source_file(
            "vortex-domain",
            "crates/vortex-domain/src/lib.rs",
            "pub fn ok() {}",
            false,
            &mut missing_forbid,
        );
        assert!(
            missing_forbid
                .iter()
                .any(|x| x.rule == "MISSING_FORBID_UNSAFE")
        );
    }

    #[test]
    fn domain_banned_std_modules_catches_grouped_imports_and_post_cfg_test_code() {
        let src = r#"
use std::collections::BTreeMap;
use std::time::Duration;
use std::{fs, net};
use std::time::{Instant, SystemTime};

#[cfg(test)]
fn t() { let _ = std::fs::read("ok"); }

fn p() {
    let _ = std::fs::read("bad");
    let _ = tokio::spawn(async {});
}
"#;
        let mut v = Vec::new();
        check_source_file(
            "vortex-domain",
            "crates/vortex-domain/src/policy.rs",
            src,
            false,
            &mut v,
        );
        let bans: Vec<&str> = v
            .iter()
            .filter(|x| x.rule == "DOMAIN_IO_BAN")
            .map(|x| x.message.as_str())
            .collect();
        assert_eq!(bans.len(), 6, "got: {bans:?}");
        assert!(bans.iter().any(|m| m.contains("std::fs")));
        assert!(bans.iter().any(|m| m.contains("std::net")));
        assert!(bans.iter().any(|m| m.contains("std::time::Instant")));
        assert!(bans.iter().any(|m| m.contains("std::time::SystemTime")));
        assert!(bans.iter().any(|m| m.contains("tokio::spawn")));
    }

    #[test]
    fn zero_panic_waiver_blocks_production_allow_but_permits_cfg_test_and_proto_include() {
        let src = r"
#[allow(clippy::unwrap_used)]
pub fn bad() {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    fn ok() {}
}
";
        let mut v = Vec::new();
        check_source_file(
            "vortex-engine",
            "crates/vortex-engine/src/x.rs",
            src,
            false,
            &mut v,
        );
        assert_eq!(
            v.iter().filter(|x| x.rule == "ZERO_PANIC_WAIVER").count(),
            1
        );

        let proto_ok = "#![forbid(unsafe_code)]\n#[allow(clippy::unwrap_used)]\npub mod proto { include!(\"p.rs\"); }\n";
        let mut ok_v = Vec::new();
        check_source_file(
            "vortex-ipc",
            "crates/vortex-ipc/src/lib.rs",
            proto_ok,
            false,
            &mut ok_v,
        );
        assert_eq!(ok_v, [] as [Violation; 0]);

        let proto_bad =
            "#![forbid(unsafe_code)]\n#[allow(clippy::unwrap_used)]\npub fn sneaky() {}\n";
        let mut bad_v = Vec::new();
        check_source_file(
            "vortex-ipc",
            "crates/vortex-ipc/src/lib.rs",
            proto_bad,
            false,
            &mut bad_v,
        );
        assert!(bad_v.iter().any(|x| x.rule == "ZERO_PANIC_WAIVER"));
    }

    #[test]
    fn ci_unpinned_action_rejects_tags_third_party_repo_token_and_root_write_perms() {
        let bad_yml = r"
permissions:
  contents: read
  security-events: write

jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: arduino/setup-protoc@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112
        with:
          repo-token: ${{ secrets.GITHUB_TOKEN }}
";
        let mut v = Vec::new();
        check_workflow_content(".github/workflows/security.yml", bad_yml, &mut v);
        assert_eq!(
            v.iter().filter(|x| x.rule == "CI_UNPINNED_ACTION").count(),
            3,
            "got: {v:?}"
        );

        let good_yml = r"
permissions:
  contents: read

jobs:
  codeql:
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - uses: github/codeql-action/init@107d1bed955603d0450c957e04541fd3660ec063 # v3.39.7
";
        let mut ok_v = Vec::new();
        check_workflow_content(".github/workflows/security.yml", good_yml, &mut ok_v);
        assert_eq!(ok_v, [] as [Violation; 0]);
    }
}

//! Cargo manifest DAG, `package = "..."` rename resolution, `vortex-ipc` feature-split,
//! pure-domain dep bans, and root lint invariants.

use std::collections::BTreeMap;

use crate::{Violation, WorkspaceMember, fail, toml_bool, toml_path, toml_strs};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layer {
    L0Error,
    L1Obs,
    L1Domain,
    L2App,
    L3Ipc,
    L3Impl,
    L4Thin,
    L4Root,
    Tool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DepKind {
    Normal,
    Build,
    Dev,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedDep {
    pub(crate) section: String,
    pub(crate) kind: DepKind,
    pub(crate) table_key: String,
    pub(crate) package_name: String,
    pub(crate) features: Vec<String>,
    pub(crate) default_features: Option<bool>,
    pub(crate) optional: bool,
    pub(crate) workspace: bool,
}

struct DepCtx<'a> {
    name: &'a str,
    from: Layer,
    rel: &'a str,
    doc: &'a toml::Value,
    map: &'a BTreeMap<String, Layer>,
    root: Option<&'a toml::Value>,
    ipc_srv: bool,
}

const DOMAIN_BANNED: &str = "tokio hyper hyper-util reqwest quinn h3 hickory-resolver \
    rusqlite sqlx rustls socket2 windows windows-sys tauri wasmtime prost axum suppaftp russh \
    librqbit async-std smol ureq libc nix winapi rayon tempfile dirs notify";
const DOMAIN_DEV_OK: &str = "proptest serde_json vortex-error";
const HEAVY_DEPS: &str = "vortex-engine vortex-storage vortex-io vortex-net \
    vortex-platform vortex-media vortex-proto-ftp rusqlite tauri wasmtime";
const IPC_SERVER_DEPS: &str = "vortex-application tokio tokio-util tracing uuid";
const DENY_CLIPPY: &str = "unwrap_used expect_used panic indexing_slicing \
    await_holding_lock todo unimplemented dbg_macro print_stdout print_stderr";

fn has(list: &str, name: &str) -> bool {
    list.split_whitespace().any(|w| w == name)
}

/// Classifies a real workspace crate into the 5-level DAG (phantom crates return `None`).
#[must_use]
pub(crate) fn classify_crate(name: &str) -> Option<Layer> {
    match name {
        "vortex-error" => Some(Layer::L0Error),
        "vortex-observability" => Some(Layer::L1Obs),
        "vortex-domain" => Some(Layer::L1Domain),
        "vortex-application" => Some(Layer::L2App),
        "vortex-ipc" => Some(Layer::L3Ipc),
        "vortex-engine" | "vortex-net" | "vortex-storage" | "vortex-io" | "vortex-platform"
        | "vortex-media" | "vortex-proto-ftp" => Some(Layer::L3Impl),
        "vortex-bridge" => Some(Layer::L4Thin),
        "vortex-desktop" => Some(Layer::L4Root),
        "vortex-arch-check" | "vortex-test-lab" | "vortex-bench" => Some(Layer::Tool),
        _ => None,
    }
}

fn is_dep_allowed(from: Layer, to: Layer, to_name: &str) -> bool {
    match from {
        Layer::L0Error => false,
        Layer::L1Obs | Layer::L1Domain => to == Layer::L0Error,
        Layer::L2App => matches!(to, Layer::L0Error | Layer::L1Obs | Layer::L1Domain),
        Layer::L3Ipc => matches!(to, Layer::L0Error | Layer::L1Obs | Layer::L2App),
        Layer::L3Impl => {
            matches!(
                to,
                Layer::L0Error | Layer::L1Obs | Layer::L1Domain | Layer::L2App
            )
        }
        Layer::L4Thin => matches!(to, Layer::L0Error | Layer::L1Obs) || to_name == "vortex-ipc",
        Layer::L4Root => !matches!(to, Layer::L4Thin | Layer::Tool),
        Layer::Tool => true,
    }
}

/// Collects dependencies across normal, build, dev, and target tables without map overwrites.
#[must_use]
pub(crate) fn collect_all_deps(doc: &toml::Value) -> Vec<ResolvedDep> {
    let mut deps = Vec::new();
    let secs = [
        ("dependencies", DepKind::Normal),
        ("build-dependencies", DepKind::Build),
        ("dev-dependencies", DepKind::Dev),
    ];
    let mut push = |sec: &str, kind: DepKind, tbl: Option<&toml::Value>| {
        for (k, s) in tbl.and_then(toml::Value::as_table).into_iter().flatten() {
            let pkg = s.get("package").and_then(toml::Value::as_str).unwrap_or(k);
            let features = toml_strs(s, &["features"])
                .into_iter()
                .map(str::to_owned)
                .collect();
            deps.push(ResolvedDep {
                section: sec.to_owned(),
                kind,
                table_key: k.clone(),
                package_name: pkg.to_owned(),
                features,
                default_features: toml_bool(s, &["default-features"]),
                optional: toml_bool(s, &["optional"]).unwrap_or(false),
                workspace: toml_bool(s, &["workspace"]).unwrap_or(false),
            });
        }
    };
    for (sec, kind) in secs {
        push(sec, kind, doc.get(sec));
    }
    for (cfg, t) in doc
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
    {
        for (sec, kind) in secs {
            push(&format!("target.{cfg}.{sec}"), kind, t.get(sec));
        }
    }
    deps
}

fn lint_lvl<'a>(root: &'a toml::Value, path: &[&str]) -> Option<&'a str> {
    toml_path(root, path).and_then(|v| v.as_str().or_else(|| toml_path(v, &["level"])?.as_str()))
}

/// Verifies root `Cargo.toml` panic=unwind and workspace Rust/Clippy lint invariants.
pub(crate) fn check_root_manifest_invariants(root: &toml::Value, v: &mut Vec<Violation>) {
    let pv = toml_path(root, &["profile", "release", "panic"]).and_then(toml::Value::as_str);
    if pv != Some("unwind") {
        fail!(v, "RELEASE_PANIC_UNWIND", "Cargo.toml", "panic={pv:?}");
    }
    for lint in DENY_CLIPPY.split_whitespace() {
        let lvl = lint_lvl(root, &["workspace", "lints", "clippy", lint]);
        if lvl != Some("deny") {
            fail!(
                v,
                "ZERO_PANIC_LINT_TAMPERED",
                "Cargo.toml",
                "clippy.{lint}={lvl:?}"
            );
        }
    }
    let compat = lint_lvl(
        root,
        &["workspace", "lints", "rust", "rust_2024_compatibility"],
    );
    if compat != Some("deny") {
        fail!(
            v,
            "WORKSPACE_RUST_LINT_TAMPERED",
            "Cargo.toml",
            "rust2024={compat:?}"
        );
    }
    let ulvl = lint_lvl(root, &["workspace", "lints", "rust", "unsafe_code"]);
    if !matches!(ulvl, Some("warn" | "deny" | "forbid")) {
        fail!(
            v,
            "WORKSPACE_RUST_LINT_TAMPERED",
            "Cargo.toml",
            "unsafe={ulvl:?}"
        );
    }
}

fn check_ipc_split(rel: &str, doc: &toml::Value, deps: &[ResolvedDep], v: &mut Vec<Violation>) {
    for d in deps.iter().filter(|d| {
        d.kind == DepKind::Normal && has(IPC_SERVER_DEPS, &d.package_name) && !d.optional
    }) {
        fail!(
            v,
            "THIN_BINARY_ISOLATION",
            rel,
            "ipc `{}` not optional",
            d.package_name
        );
    }
    for feat in ["default", "client"] {
        for val in toml_strs(doc, &["features", feat]) {
            let bad = val == "server"
                || IPC_SERVER_DEPS.split_whitespace().any(|s| {
                    val == s
                        || val == format!("dep:{s}")
                        || val.starts_with(&format!("{s}/"))
                        || val.starts_with(&format!("{s}?/"))
                });
            if bad {
                fail!(v, "THIN_BINARY_ISOLATION", rel, "ipc.{feat} has `{val}`");
            }
        }
    }
}

fn check_thin_app_ipc(ctx: &DepCtx<'_>, d: &ResolvedDep, v: &mut Vec<Violation>) {
    let ws = ctx
        .root
        .and_then(|r| toml_path(r, &["workspace", "dependencies", "vortex-ipc"]));
    let ws_srv = d.workspace && ws.is_some_and(|s| toml_strs(s, &["features"]).contains(&"server"));
    let def_on = d.default_features.unwrap_or_else(|| {
        !d.workspace
            || ws
                .and_then(|s| toml_bool(s, &["default-features"]))
                .unwrap_or(true)
    });
    let key = &d.table_key;
    let fwd = ctx
        .doc
        .get("features")
        .and_then(toml::Value::as_table)
        .is_some_and(|ft| {
            ft.values()
                .filter_map(toml::Value::as_array)
                .flatten()
                .filter_map(toml::Value::as_str)
                .any(|f| {
                    f == format!("{key}/server")
                        || f == format!("{key}?/server")
                        || f == "vortex-ipc/server"
                        || f == "vortex-ipc?/server"
                })
        });
    if d.features.iter().any(|f| f == "server") || ws_srv || (def_on && ctx.ipc_srv) || fwd {
        fail!(
            v,
            "THIN_BINARY_ISOLATION",
            ctx.rel,
            "`{}` enables ipc/server",
            ctx.name
        );
    }
}

fn check_single_dep(ctx: &DepCtx<'_>, d: &ResolvedDep, v: &mut Vec<Violation>) {
    let (pkg, sec, rel, name) = (&d.package_name, &d.section, ctx.rel, ctx.name);
    if d.kind == DepKind::Dev {
        if ctx.from == Layer::L1Domain && !has(DOMAIN_DEV_OK, pkg) {
            fail!(v, "DOMAIN_IO_BAN", rel, "domain [{sec}] bans dev `{pkg}`");
        }
        return;
    }
    if ctx.from == Layer::Tool {
        return;
    }
    if let Some(&to) = ctx.map.get(pkg)
        && !is_dep_allowed(ctx.from, to, pkg)
    {
        fail!(v, "DAG_VIOLATION", rel, "`{name}` -> `{pkg}` [{sec}]");
    }
    if ctx.from == Layer::L1Domain && has(DOMAIN_BANNED, pkg) {
        fail!(v, "DOMAIN_IO_BAN", rel, "domain bans `{pkg}` [{sec}]");
    }
    if matches!(ctx.from, Layer::L3Ipc | Layer::L4Thin) && has(HEAVY_DEPS, pkg) {
        fail!(v, "THIN_BINARY_ISOLATION", rel, "`{name}` bans `{pkg}`");
    }
    if ctx.from == Layer::L4Thin && pkg == "vortex-ipc" {
        check_thin_app_ipc(ctx, d, v);
    }
}

/// Checks a single crate manifest against workspace lints, DAG, domain purity, and thin-binary rules.
pub(crate) fn check_crate_dependencies(
    name: &str,
    rel: &str,
    doc: &toml::Value,
    map: &BTreeMap<String, Layer>,
    root: Option<&toml::Value>,
    ipc_srv: bool,
    v: &mut Vec<Violation>,
) {
    if toml_bool(doc, &["lints", "workspace"]) != Some(true) {
        fail!(v, "MISSING_WORKSPACE_LINTS", rel, "`{name}` no ws lints");
    }
    let Some(from) = classify_crate(name) else {
        fail!(v, "UNKNOWN_CRATE", rel, "Unclassified crate `{name}`");
        return;
    };
    let deps = collect_all_deps(doc);
    if from == Layer::L3Ipc {
        check_ipc_split(rel, doc, &deps, v);
    }
    let ctx = DepCtx {
        name,
        from,
        rel,
        doc,
        map,
        root,
        ipc_srv,
    };
    for d in &deps {
        check_single_dep(&ctx, d, v);
    }
}

/// Audits all loaded workspace members against the root manifest and DAG rules.
pub(crate) fn check_workspace_manifests(
    root: &toml::Value,
    members: &[WorkspaceMember],
    v: &mut Vec<Violation>,
) {
    let map: BTreeMap<String, Layer> = members
        .iter()
        .filter_map(|m| classify_crate(&m.crate_name).map(|l| (m.crate_name.clone(), l)))
        .collect();
    let ipc_srv = members
        .iter()
        .find(|m| m.crate_name == "vortex-ipc")
        .is_some_and(|m| toml_strs(&m.manifest, &["features", "default"]).contains(&"server"));
    for m in members {
        let (n, r, d) = (&m.crate_name, &m.manifest_rel, &m.manifest);
        check_crate_dependencies(n, r, d, &map, Some(root), ipc_srv, v);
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
    use super::*;
    use crate::parse_toml;

    fn sample_workspace_map() -> BTreeMap<String, Layer> {
        BTreeMap::from([
            ("vortex-error".to_owned(), Layer::L0Error),
            ("vortex-observability".to_owned(), Layer::L1Obs),
            ("vortex-domain".to_owned(), Layer::L1Domain),
            ("vortex-application".to_owned(), Layer::L2App),
            ("vortex-engine".to_owned(), Layer::L3Impl),
            ("vortex-net".to_owned(), Layer::L3Impl),
            ("vortex-proto-ftp".to_owned(), Layer::L3Impl),
            ("vortex-storage".to_owned(), Layer::L3Impl),
            ("vortex-ipc".to_owned(), Layer::L3Ipc),
            ("vortex-bridge".to_owned(), Layer::L4Thin),
            ("vortex-desktop".to_owned(), Layer::L4Root),
        ])
    }

    #[test]
    fn domain_blocks_package_rename_target_deps_and_banned_dev_deps() {
        let map = sample_workspace_map();
        let manifest = parse_toml(
            r#"
            [lints]
            workspace = true

            [dependencies]
            vortex-error = { path = "../vortex-error" }
            rt = { package = "tokio", version = "1" }
            app = { package = "vortex-application", path = "../vortex-application" }

            [target.'cfg(windows)'.dependencies]
            win = { package = "windows-sys", version = "0.61" }

            [dev-dependencies]
            proptest = "1"
            rusqlite = "0.43"
            "#,
            "domain",
        )
        .unwrap();

        let mut violations = Vec::new();
        check_crate_dependencies(
            "vortex-domain",
            "crates/vortex-domain/Cargo.toml",
            &manifest,
            &map,
            None,
            false,
            &mut violations,
        );

        assert!(violations.iter().any(|v| v.rule == "DAG_VIOLATION"));
        let io_bans: Vec<&str> = violations
            .iter()
            .filter(|v| v.rule == "DOMAIN_IO_BAN")
            .map(|v| v.message.as_str())
            .collect();
        assert_eq!(io_bans.len(), 3);
        assert!(io_bans.iter().any(|m| m.contains("tokio")));
        assert!(io_bans.iter().any(|m| m.contains("windows-sys")));
        assert!(io_bans.iter().any(|m| m.contains("rusqlite")));
    }

    #[test]
    fn cross_section_target_dependencies_cannot_overwrite_base_dependency() {
        let map = sample_workspace_map();
        let manifest = parse_toml(
            r#"
            [lints]
            workspace = true

            [dependencies]
            vortex-ipc = { path = "../../crates/vortex-ipc", features = ["server"] }

            [target.'cfg(windows)'.dependencies]
            vortex-ipc = { path = "../../crates/vortex-ipc", features = ["client"] }
            "#,
            "bridge",
        )
        .unwrap();

        let mut violations = Vec::new();
        check_crate_dependencies(
            "vortex-bridge",
            "apps/bridge/Cargo.toml",
            &manifest,
            &map,
            None,
            false,
            &mut violations,
        );
        assert!(violations.iter().any(|v| v.rule == "THIN_BINARY_ISOLATION"));
    }

    #[test]
    fn ipc_feature_split_rejects_non_optional_server_deps_and_default_server() {
        let map = sample_workspace_map();
        let manifest = parse_toml(
            r#"
            [lints]
            workspace = true

            [features]
            default = ["client", "server"]
            client = ["dep:tokio"]
            server = ["dep:vortex-application"]

            [dependencies]
            vortex-error = { path = "../vortex-error" }
            vortex-application = { path = "../vortex-application", optional = true }
            tokio = { version = "1" }
            "#,
            "ipc",
        )
        .unwrap();

        let mut violations = Vec::new();
        check_crate_dependencies(
            "vortex-ipc",
            "crates/vortex-ipc/Cargo.toml",
            &manifest,
            &map,
            None,
            true,
            &mut violations,
        );
        assert_eq!(
            violations
                .iter()
                .filter(|v| v.rule == "THIN_BINARY_ISOLATION")
                .count(),
            3
        );
    }

    #[test]
    fn bridge_cannot_enable_ipc_server_via_feature_forwarding_or_omit_lints() {
        let map = sample_workspace_map();
        let manifest = parse_toml(
            r#"
            [features]
            sneaky = ["ipc_alias/server"]

            [dependencies]
            ipc_alias = { package = "vortex-ipc", path = "../../crates/vortex-ipc", features = ["client"] }
            "#,
            "bridge",
        )
        .unwrap();

        let mut violations = Vec::new();
        check_crate_dependencies(
            "vortex-bridge",
            "apps/bridge/Cargo.toml",
            &manifest,
            &map,
            None,
            false,
            &mut violations,
        );
        assert!(
            violations
                .iter()
                .any(|v| v.rule == "MISSING_WORKSPACE_LINTS")
        );
        assert!(violations.iter().any(|v| v.rule == "THIN_BINARY_ISOLATION"));
    }

    #[test]
    fn unknown_and_phantom_crates_fail_with_unknown_crate() {
        let map = sample_workspace_map();
        let manifest = parse_toml("[lints]\nworkspace = true\n", "unknown").unwrap();
        for crate_name in ["vortex-plugin-host", "vortex-cli", "vortex-mystery"] {
            let mut violations = Vec::new();
            check_crate_dependencies(
                crate_name,
                "crates/unknown/Cargo.toml",
                &manifest,
                &map,
                None,
                false,
                &mut violations,
            );
            assert!(
                violations.iter().any(|v| v.rule == "UNKNOWN_CRATE"),
                "expected UNKNOWN_CRATE for {crate_name}"
            );
        }
    }

    #[test]
    fn root_manifest_requires_unwind_all_clippy_denies_and_rust_2024_compat() {
        let bad = parse_toml(
            r#"
            [profile.release]
            panic = "abort"

            [workspace.lints.rust]
            unsafe_code = "allow"
            rust_2024_compatibility = "warn"

            [workspace.lints.clippy]
            unwrap_used = "warn"
            "#,
            "root",
        )
        .unwrap();
        let mut violations = Vec::new();
        check_root_manifest_invariants(&bad, &mut violations);
        assert!(violations.iter().any(|v| v.rule == "RELEASE_PANIC_UNWIND"));
        assert_eq!(
            violations
                .iter()
                .filter(|v| v.rule == "ZERO_PANIC_LINT_TAMPERED")
                .count(),
            DENY_CLIPPY.split_whitespace().count()
        );
        assert_eq!(
            violations
                .iter()
                .filter(|v| v.rule == "WORKSPACE_RUST_LINT_TAMPERED")
                .count(),
            2
        );
    }

    #[test]
    fn level3_proto_ftp_cannot_depend_on_sibling_vortex_net() {
        let map = sample_workspace_map();
        let manifest = parse_toml("[lints]\nworkspace = true\n[dependencies]\nvortex-net = { path = \"../vortex-net\" }\n", "ftp").unwrap();
        let mut violations = Vec::new();
        check_crate_dependencies(
            "vortex-proto-ftp",
            "crates/vortex-proto-ftp/Cargo.toml",
            &manifest,
            &map,
            None,
            false,
            &mut violations,
        );
        assert!(violations.iter().any(|v| v.rule == "DAG_VIOLATION"));
    }
}

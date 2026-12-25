//! `C2-049` (`BP01 §2.4` / `§4.2`) Duplicate `motw.rs` Elimination Structural Guard.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

#[test]
fn vortex_io_exports_zero_motw_symbols_and_delegates_exclusively_to_platform_port() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let motw_path = manifest_dir.join("src").join("motw.rs");
    assert!(
        !motw_path.exists(),
        "C2-049: duplicate crates/vortex-io/src/motw.rs MUST be deleted"
    );

    let src_dir = manifest_dir.join("src");
    let mut stack = vec![src_dir];
    let forbidden = [
        "IAttachmentExecute",
        "CLSID_ATTACHMENT_SERVICES",
        "Zone.Identifier",
        "apply_mark_of_the_web_and_av_scan",
        "build_zone_identifier_content",
        "pub mod motw",
    ];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let content = std::fs::read_to_string(&path).unwrap();
                for sym in forbidden {
                    assert!(
                        !content.contains(sym),
                        "C2-049: forbidden MotW symbol `{sym}` still present in {}",
                        path.display()
                    );
                }
            }
        }
    }

    let cargo_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    assert!(
        !cargo_toml.contains("Win32_System_Com"),
        "C2-049: unused Win32_System_Com feature must be removed from crates/vortex-io/Cargo.toml"
    );
}

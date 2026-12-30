//! Adversarial compliance, reproducibility, and muxer-parity harness for `R3-T04` (`C5-025`, `C5-026`).
//!
//! Exercises the real `tools/ffmpeg-min-build/verify-gpl-compliance.ps1` verifier under Windows
//! PowerShell 5.1 against mutated recipe scripts, synthetic & compiled PE32+ binaries, and `dist/`
//! legal/CCS bundles, plus whole-script capability/reproducibility/CI-wiring audits (`W3-G01`, `W3-G02`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ring::digest::{SHA256, digest};
use tempfile::tempdir;

#[cfg(windows)]
const KERNEL32_SHIM_SRC: &str = r#"#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { ExitProcess(99) }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCommandLineA() -> *const u8;
    fn GetEnvironmentVariableA(name: *const u8, buf: *mut u8, size: u32) -> u32;
    fn GetStdHandle(which: u32) -> isize;
    fn WriteFile(
        handle: isize,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn ExitProcess(code: u32) -> !;
}

const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;

unsafe fn write_stdout(msg: &[u8]) {
    let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut written: u32 = 0;
    let _ = unsafe {
        WriteFile(
            h,
            msg.as_ptr(),
            msg.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn cstr_contains(haystack: *const u8, needle: &[u8]) -> bool {
    let mut hlen: usize = 0;
    while unsafe { *haystack.add(hlen) } != 0 && hlen < 4096 {
        hlen += 1;
    }
    if needle.len() > hlen {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= hlen {
        let mut ok = true;
        let mut j = 0;
        while j < needle.len() {
            if unsafe { *haystack.add(i + j) } != needle[j] {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return true;
        }
        i += 1;
    }
    false
}

fn slice_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let cmd = unsafe { GetCommandLineA() };
    let mut mode_buf = [0_u8; 64];
    let mode_len = unsafe {
        GetEnvironmentVariableA(
            b"VORTEX_SHIM_MODE\0".as_ptr(),
            mode_buf.as_mut_ptr(),
            mode_buf.len() as u32,
        )
    } as usize;
    let mode = if mode_len > 0 && mode_len < mode_buf.len() {
        &mode_buf[..mode_len]
    } else {
        b"ok"
    };

    if cstr_contains(cmd, b"-buildconf") {
        if slice_eq(mode, b"disable_gpl") {
            unsafe {
                write_stdout(
                    b"  configuration:\n    --enable-gpl\n    --enable-version3\n    --disable-gpl\n",
                );
            }
        } else {
            unsafe {
                write_stdout(
                    b"  configuration:\n    --prefix=../prefix\n    --enable-gpl\n    --enable-version3\n    --disable-everything\n    --disable-network\n    --disable-pthreads\n    --enable-w32threads\n    --enable-demuxer=mov,matroska,mpegts,mp3,ogg,flac,aac,ac3,eac3,wav,concat,ffmetadata,srt,webvtt,ass,ttml\n    --enable-muxer=mp4,mov,ipod,matroska,webm,mpegts,mp3,ogg,opus,flac,adts,wav,ffmetadata,srt,webvtt,ass\n    --enable-protocol=file,pipe\n    --enable-decoder=aac,mp3,mp3float,opus,libopus,flac,vorbis,pcm_s16le,pcm_f32le,srt,subrip,webvtt,ass,ssa,mov_text,ttml\n    --enable-encoder=aac,libmp3lame,libopus,flac,pcm_s16le,mov_text,srt,subrip,webvtt,ass,ssa\n    --enable-libmp3lame\n    --enable-libopus\n",
                );
            }
        }
    } else if cstr_contains(cmd, b" -L") {
        if slice_eq(mode, b"bad_license") {
            unsafe {
                write_stdout(b"ffmpeg is licensed under LGPL version 2.1.\n");
            }
        } else if slice_eq(mode, b"nonfree_license") {
            unsafe {
                write_stdout(
                    b"ffmpeg is GPL version 3 or later, nonfree and unredistributable.\n",
                );
            }
        } else {
            unsafe {
                write_stdout(
                    b"ffmpeg is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation; either version 3 of the License, or (at your option) any later version.\nLicense: GPL version 3 or later.\n",
                );
            }
        }
    } else if cstr_contains(cmd, b"-version") {
        unsafe {
            write_stdout(
                b"ffmpeg version 7.1.1 Copyright (c) 2000-2025 the FFmpeg developers\nconfiguration: --prefix=../prefix --enable-gpl --enable-version3 --disable-network --enable-libmp3lame --enable-libopus\n",
            );
        }
    } else {
        unsafe { ExitProcess(2) };
    }

    unsafe { ExitProcess(0) }
}
"#;

const REQUIRED_MUXER_COMPONENTS: [(&str, &[&str]); 8] = [
    (
        "demuxer",
        &[
            "mov",
            "matroska",
            "mpegts",
            "mp3",
            "ogg",
            "flac",
            "aac",
            "ac3",
            "eac3",
            "wav",
            "concat",
            "ffmetadata",
            "srt",
            "webvtt",
            "ass",
            "ttml",
        ],
    ),
    (
        "muxer",
        &[
            "mp4",
            "mov",
            "ipod",
            "matroska",
            "webm",
            "mpegts",
            "mp3",
            "ogg",
            "opus",
            "flac",
            "adts",
            "wav",
            "ffmetadata",
            "srt",
            "webvtt",
            "ass",
        ],
    ),
    (
        "parser",
        &[
            "aac",
            "aac_latm",
            "flac",
            "h264",
            "hevc",
            "mpegaudio",
            "opus",
            "vorbis",
            "vp8",
            "vp9",
            "av1",
        ],
    ),
    (
        "bsf",
        &[
            "aac_adtstoasc",
            "h264_mp4toannexb",
            "hevc_mp4toannexb",
            "vp9_superframe",
            "av1_metadata",
        ],
    ),
    ("protocol", &["file", "pipe"]),
    (
        "decoder",
        &[
            "aac",
            "mp3",
            "mp3float",
            "opus",
            "libopus",
            "flac",
            "vorbis",
            "pcm_s16le",
            "pcm_f32le",
            "srt",
            "subrip",
            "webvtt",
            "ass",
            "ssa",
            "mov_text",
            "ttml",
        ],
    ),
    (
        "encoder",
        &[
            "aac",
            "libmp3lame",
            "libopus",
            "flac",
            "pcm_s16le",
            "mov_text",
            "srt",
            "subrip",
            "webvtt",
            "ass",
            "ssa",
        ],
    ),
    ("filter", &["aresample", "anull", "aformat", "volume"]),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn recipe_dir() -> PathBuf {
    repo_root().join("tools").join("ffmpeg-min-build")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn run_verifier(extra_args: &[&str], env_overrides: &[(&str, &str)]) -> Output {
    let verifier = recipe_dir().join("verify-gpl-compliance.ps1");
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ])
    .arg(&verifier)
    .args(extra_args);
    for (k, v) in env_overrides {
        cmd.env(k, v);
    }
    cmd.output().expect("failed to execute powershell.exe")
}

fn combined_output(output: &Output) -> String {
    format!(
        "STDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn strip_shell_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            continue;
        }
        if ch == '#' && !in_single && !in_double {
            break;
        }
        out.push(ch);
    }
    out
}

fn collect_enabled_components(script: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for raw_line in script.lines() {
        let code = strip_shell_comment(raw_line);
        for token in code.split_whitespace() {
            let trimmed = token.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')'));
            if let Some(rest) = trimmed.strip_prefix("--enable-")
                && let Some((kind, csv)) = rest.split_once('=')
            {
                let entry = map.entry(kind.to_owned()).or_default();
                for item in csv.split(',').filter(|s| !s.is_empty()) {
                    entry.insert(item.to_owned());
                }
            }
        }
    }
    map
}

#[cfg(windows)]
fn compile_kernel32_only_ffmpeg_shim(out_exe: &Path) {
    let dir = out_exe.parent().expect("out_exe parent");
    let src_path = dir.join("fake_ffmpeg_kernel32.rs");
    fs::write(&src_path, KERNEL32_SHIM_SRC).unwrap();
    let status = Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=bin",
            "-C",
            "panic=abort",
            "-C",
            "opt-level=z",
            "-C",
            "link-arg=/ENTRY:mainCRTStartup",
            "-C",
            "link-arg=/SUBSYSTEM:CONSOLE",
            "-C",
            "link-arg=/NODEFAULTLIB",
            "-C",
            "link-arg=kernel32.lib",
            "-o",
        ])
        .arg(out_exe)
        .arg(&src_path)
        .output()
        .expect("failed to run rustc for kernel32-only shim");
    assert!(
        status.status.success(),
        "failed compiling kernel32-only PE64 shim:\n{}",
        combined_output(&status)
    );
    let _ = fs::remove_file(&src_path);
}

#[cfg(windows)]
fn build_synthetic_pe64_with_imports(dll_names: &[&str]) -> Vec<u8> {
    let mut pe = vec![0_u8; 0x600];
    pe[0] = b'M';
    pe[1] = b'Z';
    let pe_off: u32 = 0x80;
    pe[0x3C..0x40].copy_from_slice(&pe_off.to_le_bytes());

    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xF0_u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x0022_u16.to_le_bytes());

    pe[0x98..0x9A].copy_from_slice(&0x020B_u16.to_le_bytes());
    pe[0x104..0x108].copy_from_slice(&16_u32.to_le_bytes());
    let import_rva: u32 = 0x1000;
    let import_size: u32 = u32::try_from((dll_names.len() + 1) * 20).unwrap();
    pe[0x110..0x114].copy_from_slice(&import_rva.to_le_bytes());
    pe[0x114..0x118].copy_from_slice(&import_size.to_le_bytes());

    pe[0x188..0x190].copy_from_slice(b".rdata\0\0");
    pe[0x190..0x194].copy_from_slice(&0x400_u32.to_le_bytes());
    pe[0x194..0x198].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[0x198..0x19C].copy_from_slice(&0x400_u32.to_le_bytes());
    pe[0x19C..0x1A0].copy_from_slice(&0x200_u32.to_le_bytes());

    let mut name_rva: u32 = 0x1200;
    let mut name_off: usize = 0x400;
    for (idx, dll) in dll_names.iter().enumerate() {
        let desc_off = 0x200 + idx * 20;
        pe[desc_off..desc_off + 4].copy_from_slice(&0x1380_u32.to_le_bytes());
        pe[desc_off + 12..desc_off + 16].copy_from_slice(&name_rva.to_le_bytes());
        pe[desc_off + 16..desc_off + 20].copy_from_slice(&0x1380_u32.to_le_bytes());

        let bytes = dll.as_bytes();
        pe[name_off..name_off + bytes.len()].copy_from_slice(bytes);
        pe[name_off + bytes.len()] = 0;
        let step = bytes.len() + 1;
        name_off += step;
        name_rva += u32::try_from(step).unwrap();
    }
    pe
}

#[cfg(windows)]
fn write_complete_dist_bundle(dist: &Path, ffmpeg_bytes: &[u8], target_triple: &str) {
    let ccs = dist.join("ccs");
    fs::create_dir_all(&ccs).unwrap();

    let files: [(&str, Vec<u8>); 8] = [
        ("ffmpeg.exe", ffmpeg_bytes.to_vec()),
        ("COPYING.GPLv3", b"GNU GENERAL PUBLIC LICENSE Version 3\n".to_vec()),
        (
            "COPYING.LAME-LGPLv2.1",
            b"GNU LESSER GENERAL PUBLIC LICENSE Version 2.1 (LAME)\n".to_vec(),
        ),
        (
            "COPYING.OPUS-BSD3",
            b"Copyright 2001-2024 Xiph.Org (BSD-3-Clause Opus)\n".to_vec(),
        ),
        (
            "BUILD-PROVENANCE.txt",
            format!(
                "artifact=ffmpeg.exe\nlicense=GPL-3.0-or-later\nthird_party_licenses=LAME-LGPL-2.0-or-later,Opus-BSD-3-Clause\ntarget_triple={target_triple}\ntoolchain_mode=mingw\nsource_date_epoch=1740960000\nffmpeg_version=7.1.1\nffmpeg_tarball_sha256=733984395e0dbbe5c046abda2dc49a5544e7e0e1e2366bba849222ae9e3a03b1\nlame_version=3.100\nlame_tarball_sha256=ddfe36cab873794038ae2c1210557ad34857a4b6bdc515785d1da9e175b1da1e\nopus_version=1.5.2\nopus_tarball_sha256=65c1d2f78b9f2fb20082c38cbe47c951ad5839345876e46941612ee87f9a7ce1\n"
            )
            .into_bytes(),
        ),
        ("ccs/ffmpeg-7.1.1.tar.xz", b"mock-ccs-ffmpeg-tarball".to_vec()),
        ("ccs/lame-3.100.tar.gz", b"mock-ccs-lame-tarball".to_vec()),
        ("ccs/opus-1.5.2.tar.gz", b"mock-ccs-opus-tarball".to_vec()),
    ];

    let mut sums = String::new();
    for (rel, data) in &files {
        let full = dist.join(rel);
        fs::write(&full, data).unwrap();
        let _ = writeln!(sums, "{}  {rel}", sha256_hex(data));
    }
    fs::write(dist.join("SHA256SUMS"), sums).unwrap();
}

#[cfg(windows)]
fn run_dist_verifier(dist: &Path, env_overrides: &[(&str, &str)]) -> Output {
    let exe = dist.join("ffmpeg.exe");
    run_verifier(
        &[
            "-RequireBinary",
            "-FfmpegPath",
            exe.to_str().unwrap(),
            "-DistDir",
            dist.to_str().unwrap(),
        ],
        env_overrides,
    )
}

#[cfg(windows)]
fn assert_dist_rejection(
    parent: &Path,
    label: &str,
    ffmpeg_bytes: &[u8],
    target_triple: &str,
    mutate: impl FnOnce(&Path),
    env_overrides: &[(&str, &str)],
    expected_substr: Option<&str>,
) {
    let dist = parent.join(format!("dist_{label}"));
    write_complete_dist_bundle(&dist, ffmpeg_bytes, target_triple);
    mutate(&dist);
    let output = run_dist_verifier(&dist, env_overrides);
    let log = combined_output(&output);
    assert!(
        !output.status.success(),
        "case `{label}` MUST fail compliance verification:\n{log}"
    );
    if let Some(needle) = expected_substr {
        assert!(
            log.to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase()),
            "case `{label}` expected diagnostic containing `{needle}`, got:\n{log}"
        );
    }
}

// ============================================================================
// W3-G01 (`C5-025`): Tamper-Proof Compliance Verifier & Bypass Resistance
// ============================================================================

#[test]
fn w3_g01_c5_025_verifier_blocks_marker_window_escape_nonfree_append() {
    let dir = tempdir().unwrap();
    let base = fs::read_to_string(recipe_dir().join("build-ffmpeg-min.sh")).unwrap();
    let mutated = format!(
        "{base}\n# Appended outside BEGIN/END marker window:\nCONFIGURE_FLAGS+=(--enable-nonfree)\n"
    );
    let tmp_script = dir.path().join("build-ffmpeg-min.sh");
    fs::write(&tmp_script, mutated).unwrap();

    let out = run_verifier(&["-BuildScriptPath", tmp_script.to_str().unwrap()], &[]);
    assert!(
        !out.status.success(),
        "marker-window escape CONFIGURE_FLAGS+=(--enable-nonfree) MUST exit non-zero:\n{}",
        combined_output(&out)
    );
}

#[test]
fn w3_g01_c5_025_verifier_blocks_commented_gpl_and_disable_gpl_overrides() {
    let dir = tempdir().unwrap();
    let base = fs::read_to_string(recipe_dir().join("build-ffmpeg-min.sh")).unwrap();

    let mutations: [(&str, String); 6] = [
        (
            "commented_cfg_gpl",
            base.replacen("    --enable-gpl\n", "    # --enable-gpl\n", 1),
        ),
        (
            "commented_cfg_v3",
            base.replacen("    --enable-version3\n", "    # --enable-version3\n", 1),
        ),
        (
            "commented_guard_check",
            base.replacen(
                r#"    if [[ "${lowered}" != *"--enable-gpl"* || "${lowered}" != *"--enable-version3"* ]]; then"#,
                r#"    # if [[ "${lowered}" != *"--enable-gpl"* || "${lowered}" != *"--enable-version3"* ]]; then"#,
                1,
            ),
        ),
        (
            "host_prefix_var",
            base.replacen("--prefix=\"../prefix\"", "--prefix=\"${PREFIX_DIR}\"", 1),
        ),
        (
            "disable_gpl_append",
            format!("{base}\nCONFIGURE_FLAGS+=(--disable-gpl)\n"),
        ),
        (
            "disable_v3_append",
            format!("{base}\nCONFIGURE_FLAGS+=(--disable-version3)\n"),
        ),
    ];

    for (label, mutated) in mutations {
        assert_ne!(mutated, base, "mutation `{label}` must modify recipe text");
        let path = dir.path().join(format!("{label}.sh"));
        fs::write(&path, mutated).unwrap();
        let out = run_verifier(&["-BuildScriptPath", path.to_str().unwrap()], &[]);
        assert!(
            !out.status.success(),
            "mutation `{label}` MUST exit non-zero:\n{}",
            combined_output(&out)
        );
    }
}

#[test]
fn w3_g01_c5_025_verifier_blocks_expanded_nonfree_tokens_and_quote_obfuscation() {
    let dir = tempdir().unwrap();
    let base = fs::read_to_string(recipe_dir().join("build-ffmpeg-min.sh")).unwrap();

    let payloads = [
        ("libnpp", "CONFIGURE_FLAGS+=(--enable-libnpp)\n"),
        ("cuda_nvcc", "CONFIGURE_FLAGS+=(--enable-cuda-nvcc)\n"),
        ("decklink", "CONFIGURE_FLAGS+=(--enable-decklink)\n"),
        ("ndi", "CONFIGURE_FLAGS+=(--enable-libndi_newtek)\n"),
        ("quote_split", "CONFIGURE_FLAGS+=(--enable-\"nonfree\")\n"),
        (
            "inline_hls_demuxer",
            "CONFIGURE_FLAGS+=(--enable-demuxer=\"hls\")\n",
        ),
        (
            "inline_dash_demuxer",
            "CONFIGURE_FLAGS+=(--enable-demuxer=dash)\n",
        ),
        (
            "inline_crypto_proto",
            "CONFIGURE_FLAGS+=(--enable-protocol=crypto)\n",
        ),
    ];

    for (label, injection) in payloads {
        let p = dir.path().join(format!("{label}.sh"));
        fs::write(&p, format!("{base}\n{injection}")).unwrap();
        let out = run_verifier(&["-BuildScriptPath", p.to_str().unwrap()], &[]);
        assert!(
            !out.status.success(),
            "injection `{label}` MUST exit non-zero:\n{}",
            combined_output(&out)
        );
    }

    let smuggled = base.replacen(
        "local forbidden_patterns=(",
        "local forbidden_patterns=(\n        CONFIGURE_FLAGS+=(--enable-nonfree)",
        1,
    );
    let p_smuggle = dir.path().join("smuggled.sh");
    fs::write(&p_smuggle, smuggled).unwrap();
    let out_smuggle = run_verifier(&["-BuildScriptPath", p_smuggle.to_str().unwrap()], &[]);
    assert!(
        !out_smuggle.status.success(),
        "smuggling CONFIGURE_FLAGS+=(--enable-nonfree) inside forbidden_patterns MUST fail:\n{}",
        combined_output(&out_smuggle)
    );
}

#[test]
fn w3_g01_c5_025_verifier_enforces_require_binary_switch() {
    let out = run_verifier(&["-RequireBinary"], &[]);
    let text = combined_output(&out);
    assert!(
        !out.status.success(),
        "-RequireBinary without -FfmpegPath MUST fail:\n{text}"
    );
    assert!(
        text.contains("FATAL") && text.contains("FfmpegPath"),
        "expected explicit FATAL message requiring -FfmpegPath, got:\n{text}"
    );
}

#[cfg(windows)]
#[test]
fn w3_g01_c5_025_live_binary_pe_imports_size_license_and_ccs_dist_bundle_gate() {
    let dir = tempdir().unwrap();
    let shim_exe = dir.path().join("shim_ffmpeg.exe");
    compile_kernel32_only_ffmpeg_shim(&shim_exe);
    let shim_bytes = fs::read(&shim_exe).unwrap();

    // Positive: compliant kernel32-only PE64 binary + complete dist/ passes both explicit & inferred.
    let good_dist = dir.path().join("dist_good");
    write_complete_dist_bundle(&good_dist, &shim_bytes, "x86_64-pc-windows-gnu");
    let ok_explicit = run_dist_verifier(&good_dist, &[("VORTEX_SHIM_MODE", "ok")]);
    assert!(
        ok_explicit.status.success(),
        "compliant binary + explicit DistDir MUST pass:\n{}",
        combined_output(&ok_explicit)
    );
    let ok_inferred = run_verifier(
        &[
            "-RequireBinary",
            "-FfmpegPath",
            good_dist.join("ffmpeg.exe").to_str().unwrap(),
        ],
        &[("VORTEX_SHIM_MODE", "ok")],
    );
    assert!(
        ok_inferred.status.success(),
        "compliant binary + inferred parent DistDir MUST pass:\n{}",
        combined_output(&ok_inferred)
    );

    // Negative legal/CCS/provenance checks.
    assert_dist_legal_and_ccs_rejections(dir.path(), &shim_bytes);
    assert_dist_runtime_license_rejections(dir.path(), &shim_bytes);
}

#[cfg(windows)]
fn assert_dist_legal_and_ccs_rejections(parent: &Path, shim_bytes: &[u8]) {
    assert_dist_rejection(
        parent,
        "no_opus_notice",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |d| fs::remove_file(d.join("COPYING.OPUS-BSD3")).unwrap(),
        &[],
        Some("COPYING.OPUS-BSD3"),
    );
    assert_dist_rejection(
        parent,
        "no_lame_notice",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |d| fs::remove_file(d.join("COPYING.LAME-LGPLv2.1")).unwrap(),
        &[],
        Some("COPYING.LAME-LGPLv2.1"),
    );
    assert_dist_rejection(
        parent,
        "no_ccs_tarball",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |d| fs::remove_file(d.join("ccs").join("opus-1.5.2.tar.gz")).unwrap(),
        &[],
        Some("opus-1.5.2.tar.gz"),
    );
    assert_dist_rejection(
        parent,
        "tampered_ccs_hash",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |d| fs::write(d.join("ccs").join("lame-3.100.tar.gz"), b"tampered").unwrap(),
        &[],
        Some("SHA-256 mismatch"),
    );
    assert_dist_rejection(
        parent,
        "sums_traversal",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |d| {
            let mut sums = fs::read_to_string(d.join("SHA256SUMS")).unwrap();
            let _ = writeln!(sums, "{}  ../escape.txt", "a".repeat(64));
            fs::write(d.join("SHA256SUMS"), sums).unwrap();
        },
        &[],
        Some("traversal"),
    );
    assert_dist_rejection(
        parent,
        "falsified_msvc_prov",
        shim_bytes,
        "x86_64-pc-windows-msvc",
        |_| {},
        &[],
        Some("target_triple"),
    );
}

#[cfg(windows)]
fn assert_dist_runtime_license_rejections(parent: &Path, shim_bytes: &[u8]) {
    assert_dist_rejection(
        parent,
        "bad_license_out",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |_| {},
        &[("VORTEX_SHIM_MODE", "bad_license")],
        Some("GPL version 3 or later"),
    );
    assert_dist_rejection(
        parent,
        "nonfree_license_out",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |_| {},
        &[("VORTEX_SHIM_MODE", "nonfree_license")],
        Some("nonfree"),
    );
    assert_dist_rejection(
        parent,
        "disable_gpl_buildconf",
        shim_bytes,
        "x86_64-pc-windows-gnu",
        |_| {},
        &[("VORTEX_SHIM_MODE", "disable_gpl")],
        Some("--disable-gpl"),
    );
}

#[cfg(windows)]
#[test]
fn w3_g01_c5_025_live_binary_rejects_oversize_and_forbidden_pe_imports() {
    let dir = tempdir().unwrap();

    // Oversize >= 15 MiB (15,728,640 bytes) MUST fail strict < 15 MiB ceiling.
    let mut bloated = build_synthetic_pe64_with_imports(&["KERNEL32.dll"]);
    bloated.resize(15_728_640, 0);
    assert_dist_rejection(
        dir.path(),
        "oversize_15mib",
        &bloated,
        "x86_64-pc-windows-gnu",
        |_| {},
        &[],
        Some("15 MiB"),
    );

    // Forbidden PE32+ DLL imports (`libwinpthread-1.dll`, `libssl-3-x64.dll`, `VCRUNTIME140.dll`).
    for forbidden_dll in [
        "libwinpthread-1.dll",
        "libssl-3-x64.dll",
        "VCRUNTIME140.dll",
    ] {
        let pe = build_synthetic_pe64_with_imports(&["KERNEL32.dll", forbidden_dll]);
        let label = forbidden_dll.replace(['.', '-'], "_");
        assert_dist_rejection(
            dir.path(),
            &label,
            &pe,
            "x86_64-pc-windows-gnu",
            |_| {},
            &[],
            Some(forbidden_dll),
        );
    }

    // Non-zero PE Delay-Load Import Table (DataDirectory[13]) MUST be rejected.
    let mut pe_delay = build_synthetic_pe64_with_imports(&["KERNEL32.dll"]);
    pe_delay[0x170..0x174].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe_delay[0x174..0x178].copy_from_slice(&0x20_u32.to_le_bytes());
    assert_dist_rejection(
        dir.path(),
        "delay_load_import",
        &pe_delay,
        "x86_64-pc-windows-gnu",
        |_| {},
        &[],
        Some("Delay-Load"),
    );
}

// ============================================================================
// W3-G02 (`C5-026`): Reproducibility, Host-Path Isolation & 1:1 Muxer Parity
// ============================================================================

#[test]
fn w3_g02_c5_026_recipe_enforces_reproducibility_isolation_and_drops_msvc() {
    let versions_env = fs::read_to_string(recipe_dir().join("versions.env")).unwrap();
    let build_sh = fs::read_to_string(recipe_dir().join("build-ffmpeg-min.sh")).unwrap();

    assert!(
        versions_env.contains("MINGW_TARGET_TRIPLE=\"x86_64-pc-windows-gnu\""),
        "versions.env must define MINGW_TARGET_TRIPLE=\"x86_64-pc-windows-gnu\""
    );
    assert!(
        !versions_env.contains("x86_64-pc-windows-msvc"),
        "versions.env must not hardcode x86_64-pc-windows-msvc"
    );

    let active_script: String = build_sh
        .lines()
        .map(strip_shell_comment)
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        active_script.contains("--prefix=\"../prefix\""),
        "build-ffmpeg-min.sh must use relative --prefix=\"../prefix\""
    );
    assert!(
        !active_script.contains("--prefix=\"${PREFIX_DIR}\""),
        "build-ffmpeg-min.sh must NOT bake absolute PREFIX_DIR into configure flags"
    );
    assert!(
        active_script.contains("repro.specs")
            && active_script.contains("-specs=../repro.specs")
            && active_script.contains("-ffile-prefix-map=${BUILD_ROOT}=/build")
            && active_script.contains("-fmacro-prefix-map=${BUILD_ROOT}=/build"),
        "build-ffmpeg-min.sh must generate repro.specs with prefix maps and pass -specs=../repro.specs"
    );

    for required in [
        "unset PKG_CONFIG_PATH",
        "PKG_CONFIG_LIBDIR=\"${PREFIX_DIR}/lib/pkgconfig\"",
        "-Wl,--no-insert-timestamp",
        "SOURCE_DATE_EPOCH",
        "ZERO_AR_DATE=1",
        "--disable-pthreads",
        "--enable-w32threads",
        "COPYING.GPLv3",
        "COPYING.LAME-LGPLv2.1",
        "COPYING.OPUS-BSD3",
        "ccs/",
        "objdump",
        "-hide_banner -L",
    ] {
        assert!(
            active_script.contains(required),
            "build-ffmpeg-min.sh missing required reproducibility/compliance item `{required}`"
        );
    }

    for forbidden in [
        "msvc)",
        "--toolchain=msvc",
        "export PKG_CONFIG_PATH=",
        "|| true",
    ] {
        assert!(
            !active_script.contains(forbidden),
            "build-ffmpeg-min.sh must NOT contain legacy/broken construct `{forbidden}`"
        );
    }

    assert!(
        !build_sh.contains('\r') && !versions_env.contains('\r'),
        "build-ffmpeg-min.sh and versions.env must strictly use LF line endings"
    );
}

#[test]
fn w3_g02_c5_026_recipe_achieves_1to1_muxer_parity_and_zero_network_attack_surface() {
    let build_sh = fs::read_to_string(recipe_dir().join("build-ffmpeg-min.sh")).unwrap();
    let enabled = collect_enabled_components(&build_sh);

    for (kind, items) in REQUIRED_MUXER_COMPONENTS {
        let actual = enabled
            .get(kind)
            .unwrap_or_else(|| panic!("missing `--enable-{kind}=...` in build-ffmpeg-min.sh"));
        for item in items {
            assert!(
                actual.contains(*item),
                "missing required `--enable-{kind}` component `{item}` (got: {actual:?})"
            );
        }
    }

    for forbidden_demuxer in ["hls", "dash"] {
        assert!(
            !enabled
                .get("demuxer")
                .is_some_and(|s| s.contains(forbidden_demuxer)),
            "forbidden demuxer `{forbidden_demuxer}` must be removed from build-ffmpeg-min.sh"
        );
    }
    for forbidden_proto in [
        "crypto", "http", "https", "tcp", "tls", "udp", "rtmp", "ftp",
    ] {
        assert!(
            !enabled
                .get("protocol")
                .is_some_and(|s| s.contains(forbidden_proto)),
            "forbidden protocol `{forbidden_proto}` must be removed from build-ffmpeg-min.sh"
        );
    }

    let active_script: String = build_sh
        .lines()
        .map(strip_shell_comment)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(active_script.contains("--enable-libmp3lame"));
    assert!(active_script.contains("--enable-libopus"));
}

#[test]
fn w3_g01_c5_025_ci_justfile_and_readme_wire_compliance_gate() {
    let root = repo_root();
    let justfile = fs::read_to_string(root.join("justfile")).unwrap();
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let security_yml = fs::read_to_string(root.join(".github/workflows/security.yml")).unwrap();
    let readme = fs::read_to_string(recipe_dir().join("README.md")).unwrap();

    assert!(
        justfile.contains("verify-ffmpeg-license:")
            && justfile.contains("tools/ffmpeg-min-build/verify-gpl-compliance.ps1"),
        "justfile must define verify-ffmpeg-license calling verify-gpl-compliance.ps1"
    );
    let ci_line = justfile
        .lines()
        .find(|l| l.starts_with("ci:"))
        .expect("justfile must define ci: recipe");
    assert!(
        ci_line.contains("verify-ffmpeg-license"),
        "justfile `ci:` recipe must include `verify-ffmpeg-license`: {ci_line}"
    );

    assert!(
        ci_yml.contains("tools/ffmpeg-min-build/verify-gpl-compliance.ps1"),
        ".github/workflows/ci.yml must invoke verify-gpl-compliance.ps1"
    );
    assert!(
        security_yml.contains("tools/ffmpeg-min-build/verify-gpl-compliance.ps1"),
        ".github/workflows/security.yml must invoke verify-gpl-compliance.ps1"
    );

    assert!(
        !readme.contains("pwsh -File"),
        "README.md must use Windows PowerShell 5.1 syntax (`powershell.exe`), not `pwsh -File`"
    );
    for doc_req in [
        "powershell.exe",
        "COPYING.LAME-LGPLv2.1",
        "COPYING.OPUS-BSD3",
        "x86_64-pc-windows-gnu",
        "wine",
        "ccs/",
    ] {
        assert!(
            readme.contains(doc_req),
            "tools/ffmpeg-min-build/README.md missing required documentation item `{doc_req}`"
        );
    }
}

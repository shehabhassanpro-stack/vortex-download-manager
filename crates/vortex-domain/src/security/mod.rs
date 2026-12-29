//! Zero-I/O `4 KiB` Magic-Byte, HTML-Trap, SVG-XSS, Double-Extension (`56` Exec Exts), and
//! PSL Cross-Origin Security Inspector (`crates/vortex-domain/src/security/` — `TH-20`, `TH-21`,
//! `TH-23`, `TH-30`, `C1-062`, `C1-064`).

mod extensions;
mod magic;
mod psl;
mod text_magic;

use serde::{Deserialize, Serialize};

pub use extensions::{HIGH_RISK_EXECUTABLE_EXTENSIONS, is_high_risk_executable_extension};
pub use magic::MAGIC_SNIFF_WINDOW_BYTES;
pub use psl::{extract_url_host, is_cross_origin_host, registrable_domain};

use extensions::{
    final_lowercase_extension, has_deceptive_double_extension, is_mountable_disk_image_extension,
    is_weaponized_extension,
};
use magic::{DetectedMagic, sniff_header};

/// Overall security risk tier presented inside the Smart Capture Confirmation Dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Magic bytes positively matched the declared file extension (e.g. `PK..` for `.zip`).
    VerifiedMatch,
    /// Standard non-executable download with no anomalies detected.
    Safe,
    /// Requires user awareness (explicit executable, HTML trap, or cross-origin redirect).
    Caution,
    /// High-confidence deception/malware masquerade (`Enter` shortcut locked!).
    Danger,
}

/// Specific structured warning flags surfaced in localized Arabic/English UI banners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum SecurityWarningKind {
    /// Server returned an HTML web/ad/countdown page (`<!DOCTYPE html>` / `text/html`) for a non-HTML file.
    HtmlTrap,
    /// Executable binary (`MZ`/`MSCF`/`MSI`/`ELF`/`Mach-O`/shebang) or double-extension (`*.mp4.exe`) masquerading as media/docs.
    ExecutableMasquerade,
    /// Declared file extension is directly executable or scriptable on Windows (`.exe`, `.msi`, `.bat`, ...).
    HighRiskExecutable,
    /// Download redirected from an unrelated referrer page host onto a different origin host (common on ad sites).
    CrossOriginAdRedirect,
    /// Raw filename attempted Unicode Bidi (`RTLO U+202E`) or zero-width extension spoofing (`TH-30`).
    BidiFilenameSpoofing,
    /// Weaponized shortcut/help/ClickOnce/script smuggling vector (`.lnk`, `.chm`, `.application`, `<script` in `.svg` — `TH-30`).
    WeaponizedScriptOrShortcut,
    /// Mountable Windows virtual disk container (`.iso`, `.img`, `.vhd`, `.vhdx`) requiring extra caution (`TH-30`).
    MountableDiskImage,
}

/// Complete pre-download security assessment computed before writing a single byte to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct ContentSecurityAssessment {
    /// Overall visual risk level (`verified_match` / `safe` / `caution` / `danger`).
    pub risk_level: RiskLevel,
    /// Ordered list of specific warnings triggered.
    pub warnings: Vec<SecurityWarningKind>,
    /// Human-readable detected magic signature (`"ZIP"`, `"MP4"`, `"PE_EXE"`, `"HTML"`, etc.).
    pub detected_signature: Option<String>,
    /// Ironclad rule (`P1.5-T01`): `true` forbids silent auto-start even if user enabled global auto-start!
    pub block_auto_start: bool,
    /// `true` disables quick `Enter` confirmation on `Danger`, `WeaponizedScriptOrShortcut`, and `HtmlTrap`!
    pub block_enter_shortcut: bool,
    /// Hostname serving the actual download bytes (`final_url` host).
    pub origin_host: String,
    /// Hostname of the web page where the user clicked (`referrer` or `top_level_site` host).
    pub referrer_host: Option<String>,
    /// `true` when `referrer_host` and `origin_host` belong to different registrable sites.
    pub cross_origin_redirected: bool,
}

impl Default for ContentSecurityAssessment {
    fn default() -> Self {
        Self {
            risk_level: RiskLevel::Safe,
            warnings: Vec::new(),
            detected_signature: None,
            block_auto_start: false,
            block_enter_shortcut: false,
            origin_host: String::new(),
            referrer_host: None,
            cross_origin_redirected: false,
        }
    }
}

/// Pure domain inspector analyzing filename, MIME, referrer/origin hosts, and up to `4 KiB` header bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ContentSecurityInspector;

impl ContentSecurityInspector {
    /// Produces a [`ContentSecurityAssessment`] in `O(1)` microseconds with zero I/O.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn inspect(
        file_name: &str,
        mime_type: Option<&str>,
        final_url: &str,
        referrer_or_site: Option<&str>,
        header_bytes: &[u8],
    ) -> ContentSecurityAssessment {
        Self::inspect_with_raw_name(
            file_name,
            file_name,
            mime_type,
            final_url,
            referrer_or_site,
            header_bytes,
        )
    }

    /// Produces a [`ContentSecurityAssessment`] inspecting BOTH the pre-sanitized raw server
    /// filename (to catch `RTLO` / invisible spoofing before stripping — `TH-30`) and the
    /// sanitized filename + up to `4,096` header bytes.
    #[must_use]
    pub fn inspect_with_raw_name(
        raw_file_name: &str,
        file_name: &str,
        mime_type: Option<&str>,
        final_url: &str,
        referrer_or_site: Option<&str>,
        header_bytes: &[u8],
    ) -> ContentSecurityAssessment {
        let ext = final_lowercase_extension(file_name);
        let sniff = sniff_header(header_bytes);
        let magic = sniff.magic;
        let mime_lower = normalize_mime(mime_type);

        let origin_host = extract_url_host(final_url).unwrap_or_default();
        let referrer_host = referrer_or_site.and_then(extract_url_host);
        let cross_origin_redirected = referrer_host
            .as_deref()
            .is_some_and(|r| is_cross_origin_host(r, &origin_host));

        let flags = evaluate_flags(
            raw_file_name,
            file_name,
            &ext,
            &mime_lower,
            magic,
            sniff.polyglot_detected,
        );
        let warnings = collect_warnings(flags, cross_origin_redirected);

        let is_danger = flags.has(InspectionMask::BIDI_SPOOF)
            || flags.has(InspectionMask::DOUBLE_EXT_LURE)
            || flags.has(InspectionMask::BINARY_MASQUERADE)
            || magic == DetectedMagic::SvgWithScript
            || sniff.polyglot_detected;

        let is_html_trap = flags.has(InspectionMask::HTML_TRAP);
        let is_exec_ext = flags.has(InspectionMask::EXEC_EXT);
        let is_weaponized = flags.has(InspectionMask::WEAPONIZED_CONTAINER);

        let risk_level = if is_danger {
            RiskLevel::Danger
        } else if is_html_trap || is_exec_ext || is_weaponized {
            RiskLevel::Caution
        } else if magic != DetectedMagic::Unknown
            && !sniff.polyglot_detected
            && magic.matches_extension(&ext)
        {
            RiskLevel::VerifiedMatch
        } else {
            RiskLevel::Safe
        };

        let block_auto_start = is_danger || is_html_trap || is_exec_ext || is_weaponized;
        let block_enter_shortcut = is_danger || is_weaponized || is_html_trap;

        ContentSecurityAssessment {
            risk_level,
            warnings,
            detected_signature: magic.label().map(str::to_owned),
            block_auto_start,
            block_enter_shortcut,
            origin_host,
            referrer_host,
            cross_origin_redirected,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct InspectionMask(u8);

impl InspectionMask {
    const BIDI_SPOOF: u8 = 1 << 0;
    const HTML_TRAP: u8 = 1 << 1;
    const EXEC_EXT: u8 = 1 << 2;
    const DOUBLE_EXT_LURE: u8 = 1 << 3;
    const BINARY_MASQUERADE: u8 = 1 << 4;
    const WEAPONIZED_CONTAINER: u8 = 1 << 5;
    const MOUNTABLE_DISK: u8 = 1 << 6;

    const fn with(self, bit: u8, enabled: bool) -> Self {
        if enabled { Self(self.0 | bit) } else { self }
    }

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }
}

fn evaluate_flags(
    raw_file_name: &str,
    file_name: &str,
    ext: &str,
    mime_lower: &str,
    magic: DetectedMagic,
    polyglot_detected: bool,
) -> InspectionMask {
    let has_bidi_spoof = crate::FilenameSanitizer::contains_bidi_or_spoofing_chars(raw_file_name);
    let expects_html = matches!(ext, "html" | "htm" | "xhtml");
    let is_html_payload = magic == DetectedMagic::Html
        || matches!(mime_lower, "text/html" | "application/xhtml+xml")
        || (mime_lower == "image/svg+xml" && !matches!(ext, "svg" | "svgz"))
        || polyglot_detected;
    let is_html_trap = is_html_payload && !expects_html;

    let is_exec_ext = is_high_risk_executable_extension(file_name);
    let double_ext_lure = has_deceptive_double_extension(file_name);
    let binary_masquerade = magic.is_executable_binary()
        && !magic.matches_extension(ext)
        && (!is_exec_ext || ext.is_empty());

    let is_weaponized_container = is_weaponized_extension(ext)
        || matches!(
            magic,
            DetectedMagic::WindowsShortcut
                | DetectedMagic::ChmHelp
                | DetectedMagic::SvgWithScript
                | DetectedMagic::InternetShortcut
        );
    let is_mountable_disk = is_mountable_disk_image_extension(ext)
        || matches!(magic, DetectedMagic::VhdxImage | DetectedMagic::IsoImage);

    InspectionMask::default()
        .with(InspectionMask::BIDI_SPOOF, has_bidi_spoof)
        .with(InspectionMask::HTML_TRAP, is_html_trap)
        .with(InspectionMask::EXEC_EXT, is_exec_ext)
        .with(InspectionMask::DOUBLE_EXT_LURE, double_ext_lure)
        .with(InspectionMask::BINARY_MASQUERADE, binary_masquerade)
        .with(
            InspectionMask::WEAPONIZED_CONTAINER,
            is_weaponized_container,
        )
        .with(InspectionMask::MOUNTABLE_DISK, is_mountable_disk)
}

fn collect_warnings(
    flags: InspectionMask,
    cross_origin_redirected: bool,
) -> Vec<SecurityWarningKind> {
    let mut warnings = Vec::new();
    if flags.has(InspectionMask::BIDI_SPOOF) {
        warnings.push(SecurityWarningKind::BidiFilenameSpoofing);
    }
    if flags.has(InspectionMask::HTML_TRAP) {
        warnings.push(SecurityWarningKind::HtmlTrap);
    }
    if flags.has(InspectionMask::DOUBLE_EXT_LURE) || flags.has(InspectionMask::BINARY_MASQUERADE) {
        warnings.push(SecurityWarningKind::ExecutableMasquerade);
    }
    if flags.has(InspectionMask::WEAPONIZED_CONTAINER) {
        warnings.push(SecurityWarningKind::WeaponizedScriptOrShortcut);
    }
    if flags.has(InspectionMask::MOUNTABLE_DISK) {
        warnings.push(SecurityWarningKind::MountableDiskImage);
    }
    if flags.has(InspectionMask::EXEC_EXT) {
        warnings.push(SecurityWarningKind::HighRiskExecutable);
    }
    if cross_origin_redirected
        && (flags.has(InspectionMask::EXEC_EXT)
            || flags.has(InspectionMask::DOUBLE_EXT_LURE)
            || flags.has(InspectionMask::BINARY_MASQUERADE)
            || flags.has(InspectionMask::WEAPONIZED_CONTAINER)
            || flags.has(InspectionMask::HTML_TRAP))
    {
        warnings.push(SecurityWarningKind::CrossOriginAdRedirect);
    }
    warnings
}

fn normalize_mime(mime_type: Option<&str>) -> String {
    mime_type.map_or_else(String::new, |m| {
        m.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn detects_html_ad_trap_disguised_as_archive_or_video() {
        let html = b"  \r\n<!DOCTYPE html><html><body>Wait 30 seconds...</body></html>";
        let res = ContentSecurityInspector::inspect(
            "Movie.2026.1080p.mkv",
            Some("text/html; charset=utf-8"),
            "https://ads-cdn.bad/download",
            Some("https://stream-site.example/watch"),
            html,
        );
        assert_eq!(res.risk_level, RiskLevel::Caution);
        assert!(res.warnings.contains(&SecurityWarningKind::HtmlTrap));
        assert!(
            res.warnings
                .contains(&SecurityWarningKind::CrossOriginAdRedirect)
        );
        assert_eq!(res.detected_signature.as_deref(), Some("HTML"));
        assert!(res.block_auto_start);
        assert!(res.block_enter_shortcut);
    }

    #[test]
    fn detects_mz_executable_masquerading_as_mp4_and_locks_enter_shortcut() {
        let pe_bytes = b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode";
        let res = ContentSecurityInspector::inspect(
            "SpiderMan.2026.mp4",
            Some("video/mp4"),
            "https://sketchy-cdn.net/f/123",
            Some("https://movies-hub.example/film"),
            pe_bytes,
        );
        assert_eq!(res.risk_level, RiskLevel::Danger);
        assert!(
            res.warnings
                .contains(&SecurityWarningKind::ExecutableMasquerade)
        );
        assert_eq!(res.detected_signature.as_deref(), Some("PE_EXE"));
        assert!(res.block_auto_start);
        assert!(res.block_enter_shortcut);
        assert!(res.cross_origin_redirected);
    }

    #[test]
    fn detects_double_extension_lure_even_before_magic_bytes() {
        let res = ContentSecurityInspector::inspect(
            "Invoice_2026.pdf.exe",
            Some("application/octet-stream"),
            "https://drop.example.org/file",
            None,
            &[],
        );
        assert_eq!(res.risk_level, RiskLevel::Danger);
        assert!(
            res.warnings
                .contains(&SecurityWarningKind::ExecutableMasquerade)
        );
        assert!(
            res.warnings
                .contains(&SecurityWarningKind::HighRiskExecutable)
        );
        assert!(res.block_auto_start);
        assert!(res.block_enter_shortcut);
    }

    #[test]
    fn verifies_legitimate_magic_signatures_across_formats() {
        let cases: &[(&str, &[u8], &str)] = &[
            ("archive.zip", &[0x50, 0x4B, 0x03, 0x04, 0, 0], "ZIP"),
            ("pack.rar", b"Rar!\x1A\x07\x01\x00", "RAR"),
            ("pack.7z", &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], "7Z"),
            ("book.pdf", b"%PDF-1.7\n", "PDF"),
            ("clip.mp4", b"\x00\x00\x00\x20ftypisom\x00\x00", "MP4"),
            ("film.mkv", &[0x1A, 0x45, 0xDF, 0xA3, 0x01], "MKV"),
            ("photo.png", &[0x89, b'P', b'N', b'G', 0x0D, 0x0A], "PNG"),
            ("photo.jpg", &[0xFF, 0xD8, 0xFF, 0xE0], "JPEG"),
            ("backup.gz", &[0x1F, 0x8B, 0x08, 0x00], "GZIP"),
            ("data.zst", &[0x28, 0xB5, 0x2F, 0xFD, 0x00], "ZSTD"),
            ("song.mp3", b"ID3\x03\x00\x00", "MP3"),
            ("lossless.flac", b"fLaC\x00\x00", "FLAC"),
        ];
        for &(name, header, expected_sig) in cases {
            let res = ContentSecurityInspector::inspect(
                name,
                Some("application/octet-stream"),
                "https://cdn.example.com/dl",
                Some("https://www.example.com/page"),
                header,
            );
            assert_eq!(res.risk_level, RiskLevel::VerifiedMatch, "for {name}");
            assert_eq!(res.detected_signature.as_deref(), Some(expected_sig));
            assert!(!res.block_auto_start);
            assert!(!res.block_enter_shortcut);
            assert!(!res.cross_origin_redirected);
        }

        // Explicit `.exe` from same site -> `Caution` (`block_auto_start = true`, `Enter` allowed)
        let exe = ContentSecurityInspector::inspect(
            "VortexSetup.exe",
            Some("application/x-msdownload"),
            "https://releases.vortexdm.io/VortexSetup.exe",
            Some("https://vortexdm.io/download"),
            b"MZ\x90\x00",
        );
        assert_eq!(exe.risk_level, RiskLevel::Caution);
        assert!(exe.block_auto_start);
        assert!(!exe.block_enter_shortcut);
        assert!(!exe.cross_origin_redirected);
    }

    #[test]
    fn host_extraction_and_other_binary_magic_signatures() {
        assert_eq!(
            extract_url_host("https://user:pass@Sub.Example.COM:8443/path?q=1").as_deref(),
            Some("sub.example.com")
        );
        assert_eq!(
            extract_url_host("http://[::1]:8080/a").as_deref(),
            Some("::1")
        );
        assert_eq!(
            extract_url_host("ftp://files.example.org/a").as_deref(),
            Some("files.example.org")
        );
        assert_eq!(extract_url_host("file:///etc/passwd"), None);
        assert!(!is_cross_origin_host("sub.example.com", "example.com"));
        assert!(is_cross_origin_host("movies.site", "adnetwork.biz"));

        let cab = ContentSecurityInspector::inspect(
            "setup.cab",
            None,
            "https://cdn.example.org/setup.cab",
            None,
            b"MSCF\x00\x00",
        );
        assert_eq!(cab.detected_signature.as_deref(), Some("CAB"));
        assert_eq!(cab.risk_level, RiskLevel::Caution);

        let msi = ContentSecurityInspector::inspect(
            "app.msi",
            None,
            "https://cdn.example.org/app.msi",
            None,
            &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        );
        assert_eq!(msi.detected_signature.as_deref(), Some("MSI"));
        assert_eq!(msi.risk_level, RiskLevel::Caution);

        let elf = ContentSecurityInspector::inspect(
            "readme.pdf",
            None,
            "https://cdn.example.org/readme.pdf",
            None,
            &[0x7F, b'E', b'L', b'F', 0x02],
        );
        assert_eq!(elf.risk_level, RiskLevel::Danger);
        assert_eq!(elf.detected_signature.as_deref(), Some("ELF"));

        let def = ContentSecurityAssessment::default();
        assert_eq!(def.risk_level, RiskLevel::Safe);
    }

    #[test]
    fn detects_rtlo_lnk_chm_clickonce_svg_script_and_iso_under_th30() {
        let rtlo = ContentSecurityInspector::inspect_with_raw_name(
            "invoice_\u{202E}fdp.exe",
            "invoice_fdp.exe",
            Some("application/octet-stream"),
            "https://evil.example/a",
            None,
            b"MZ\x90\x00",
        );
        assert_eq!(rtlo.risk_level, RiskLevel::Danger);
        assert!(
            rtlo.warnings
                .contains(&SecurityWarningKind::BidiFilenameSpoofing)
        );
        assert!(rtlo.block_enter_shortcut);

        let lnk = ContentSecurityInspector::inspect(
            "document.pdf",
            Some("application/pdf"),
            "https://drop.example/f",
            None,
            &[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00],
        );
        assert_eq!(lnk.risk_level, RiskLevel::Danger);
        assert_eq!(lnk.detected_signature.as_deref(), Some("LNK"));
        assert!(
            lnk.warnings
                .contains(&SecurityWarningKind::WeaponizedScriptOrShortcut)
        );
        assert!(lnk.block_enter_shortcut);

        let chm = ContentSecurityInspector::inspect(
            "manual.chm",
            None,
            "https://files.example/manual.chm",
            None,
            b"ITSF\x03\x00\x00\x00",
        );
        assert_eq!(chm.risk_level, RiskLevel::Caution);
        assert_eq!(chm.detected_signature.as_deref(), Some("CHM"));
        assert!(chm.block_auto_start);
        assert!(chm.block_enter_shortcut);

        let svg = ContentSecurityInspector::inspect(
            "logo.svg",
            Some("image/svg+xml"),
            "https://cdn.example/logo.svg",
            None,
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
        );
        assert_eq!(svg.risk_level, RiskLevel::Danger);
        assert_eq!(svg.detected_signature.as_deref(), Some("SVG_SCRIPT"));
        assert!(svg.block_enter_shortcut);

        let iso = ContentSecurityInspector::inspect(
            "ubuntu.iso",
            Some("application/x-iso9660-image"),
            "https://releases.ubuntu.com/ubuntu.iso",
            None,
            &[],
        );
        assert!(
            iso.warnings
                .contains(&SecurityWarningKind::MountableDiskImage)
        );
        assert!(iso.block_auto_start);
    }
}

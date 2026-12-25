//! `4 KiB` binary magic-byte header sniffer (`TH-21`, `TH-30`, `C1-062`).

use crate::security::text_magic::{decode_text_window, scan_binary_polyglot, sniff_text_magic};

/// Maximum header prefix inspected by [`crate::ContentSecurityInspector`] (`4 KiB`).
pub const MAGIC_SNIFF_WINDOW_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetectedMagic {
    Html,
    PeExecutable,
    CabArchive,
    CompoundMsi,
    ElfExecutable,
    MachO,
    WindowsShortcut,
    ChmHelp,
    VhdxImage,
    IsoImage,
    RegScript,
    InternetShortcut,
    ShebangScript,
    SvgWithScript,
    Zip,
    Rar,
    SevenZip,
    Pdf,
    Mp4,
    MkvWebm,
    Png,
    Jpeg,
    Gzip,
    Zstd,
    Mp3Id3,
    Flac,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SniffOutcome {
    pub(crate) magic: DetectedMagic,
    pub(crate) polyglot_detected: bool,
}

impl DetectedMagic {
    pub(crate) const fn label(self) -> Option<&'static str> {
        match self {
            Self::Html => Some("HTML"),
            Self::PeExecutable => Some("PE_EXE"),
            Self::CabArchive => Some("CAB"),
            Self::CompoundMsi => Some("MSI"),
            Self::ElfExecutable => Some("ELF"),
            Self::MachO => Some("MACHO"),
            Self::WindowsShortcut => Some("LNK"),
            Self::ChmHelp => Some("CHM"),
            Self::VhdxImage => Some("VHDX"),
            Self::IsoImage => Some("ISO"),
            Self::RegScript => Some("REG"),
            Self::InternetShortcut => Some("URL_SHORTCUT"),
            Self::ShebangScript => Some("SCRIPT"),
            Self::SvgWithScript => Some("SVG_SCRIPT"),
            Self::Zip => Some("ZIP"),
            Self::Rar => Some("RAR"),
            Self::SevenZip => Some("7Z"),
            Self::Pdf => Some("PDF"),
            Self::Mp4 => Some("MP4"),
            Self::MkvWebm => Some("MKV"),
            Self::Png => Some("PNG"),
            Self::Jpeg => Some("JPEG"),
            Self::Gzip => Some("GZIP"),
            Self::Zstd => Some("ZSTD"),
            Self::Mp3Id3 => Some("MP3"),
            Self::Flac => Some("FLAC"),
            Self::Unknown => None,
        }
    }

    pub(crate) const fn is_executable_binary(self) -> bool {
        matches!(
            self,
            Self::PeExecutable
                | Self::ElfExecutable
                | Self::MachO
                | Self::CompoundMsi
                | Self::CabArchive
                | Self::WindowsShortcut
                | Self::ChmHelp
                | Self::VhdxImage
                | Self::RegScript
                | Self::InternetShortcut
                | Self::ShebangScript
        )
    }

    pub(crate) fn matches_extension(self, ext: &str) -> bool {
        match self {
            Self::Zip => matches!(
                ext,
                "zip"
                    | "apk"
                    | "jar"
                    | "msix"
                    | "msixbundle"
                    | "appx"
                    | "appxbundle"
                    | "docx"
                    | "xlsx"
                    | "pptx"
                    | "docm"
                    | "xlsm"
                    | "pptm"
                    | "dotm"
                    | "epub"
            ),
            Self::Rar => ext == "rar",
            Self::SevenZip => ext == "7z",
            Self::Pdf => ext == "pdf",
            Self::Mp4 => matches!(ext, "mp4" | "m4a" | "m4v" | "mov" | "3gp"),
            Self::MkvWebm => matches!(ext, "mkv" | "webm"),
            Self::Png => ext == "png",
            Self::Jpeg => matches!(ext, "jpg" | "jpeg"),
            Self::Gzip => matches!(ext, "gz" | "tgz"),
            Self::Zstd => ext == "zst",
            Self::Mp3Id3 => ext == "mp3",
            Self::Flac => ext == "flac",
            Self::PeExecutable => matches!(ext, "exe" | "dll" | "scr" | "sys" | "cpl" | "xll"),
            Self::CompoundMsi => matches!(ext, "msi" | "msp" | "doc" | "xls" | "ppt"),
            Self::CabArchive => matches!(ext, "cab" | "diagcab" | "msu" | "exe" | "msi"),
            Self::WindowsShortcut => ext == "lnk",
            Self::ChmHelp => ext == "chm",
            Self::VhdxImage => ext == "vhdx",
            Self::IsoImage => ext == "iso",
            Self::RegScript => ext == "reg",
            Self::InternetShortcut => matches!(ext, "url" | "website"),
            Self::ShebangScript => matches!(ext, "sh" | "bash" | "zsh" | "py" | "rb" | "pl"),
            Self::Html => matches!(ext, "html" | "htm" | "xhtml"),
            Self::SvgWithScript | Self::ElfExecutable | Self::MachO | Self::Unknown => false,
        }
    }
}

/// Inspects up to `4,096` header bytes (plus ISO-9660 PVD when available) without panicking.
#[must_use]
pub(crate) fn sniff_header(header: &[u8]) -> SniffOutcome {
    let window = header
        .get(..header.len().min(MAGIC_SNIFF_WINDOW_BYTES))
        .unwrap_or(header);

    if let Some(binary) = sniff_binary_magic(header) {
        let polyglot_detected = !binary.is_executable_binary() && scan_binary_polyglot(window);
        return SniffOutcome {
            magic: binary,
            polyglot_detected,
        };
    }

    let decoded = decode_text_window(window);
    let magic = sniff_text_magic(&decoded);
    SniffOutcome {
        magic,
        polyglot_detected: false,
    }
}

fn sniff_binary_magic(header: &[u8]) -> Option<DetectedMagic> {
    if header.starts_with(b"MZ") {
        return Some(DetectedMagic::PeExecutable);
    }
    if header.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return Some(DetectedMagic::WindowsShortcut);
    }
    if header.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Some(DetectedMagic::CompoundMsi);
    }
    if header.starts_with(b"vhdxfile") {
        return Some(DetectedMagic::VhdxImage);
    }
    if is_macho_magic(header) {
        return Some(DetectedMagic::MachO);
    }
    if let Some(m) = sniff_four_byte_magic(header) {
        return Some(m);
    }
    if header.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(DetectedMagic::SevenZip);
    }
    if header.len() >= 12 && header.get(4..8) == Some(b"ftyp") {
        return Some(DetectedMagic::Mp4);
    }
    if header.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(DetectedMagic::Jpeg);
    }
    if header.starts_with(b"ID3") {
        return Some(DetectedMagic::Mp3Id3);
    }
    if header.starts_with(&[0x1F, 0x8B]) {
        return Some(DetectedMagic::Gzip);
    }
    if header.get(32_769..32_774) == Some(b"CD001") {
        return Some(DetectedMagic::IsoImage);
    }
    None
}

fn sniff_four_byte_magic(header: &[u8]) -> Option<DetectedMagic> {
    if header.len() < 4 {
        return None;
    }
    if header.starts_with(b"ITSF") {
        Some(DetectedMagic::ChmHelp)
    } else if header.starts_with(b"MSCF") {
        Some(DetectedMagic::CabArchive)
    } else if header.starts_with(&[0x7F, b'E', b'L', b'F']) {
        Some(DetectedMagic::ElfExecutable)
    } else if header.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || header.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || header.starts_with(&[0x50, 0x4B, 0x07, 0x08])
    {
        Some(DetectedMagic::Zip)
    } else if header.starts_with(b"Rar!") {
        Some(DetectedMagic::Rar)
    } else if header.starts_with(b"%PDF") {
        Some(DetectedMagic::Pdf)
    } else if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        Some(DetectedMagic::MkvWebm)
    } else if header.starts_with(&[0x89, b'P', b'N', b'G']) {
        Some(DetectedMagic::Png)
    } else if header.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some(DetectedMagic::Zstd)
    } else if header.starts_with(b"fLaC") {
        Some(DetectedMagic::Flac)
    } else {
        None
    }
}

fn is_macho_magic(header: &[u8]) -> bool {
    if header.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || header.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || header.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || header.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || header.starts_with(&[0xCA, 0xFE, 0xBA, 0xBF])
        || header.starts_with(&[0xBE, 0xBA, 0xFE, 0xCA])
        || header.starts_with(&[0xBF, 0xBA, 0xFE, 0xCA])
    {
        return true;
    }
    // Universal Mach-O fat binary shares `CAFEBABE` with Java `.class`; disambiguate via `nfat_arch`.
    if header.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        && let Some(count_bytes) = header.get(4..8)
    {
        let arr = [
            count_bytes.first().copied().unwrap_or(0),
            count_bytes.get(1).copied().unwrap_or(0),
            count_bytes.get(2).copied().unwrap_or(0),
            count_bytes.get(3).copied().unwrap_or(0),
        ];
        let nfat_arch = u32::from_be_bytes(arr);
        return (1..=32).contains(&nfat_arch);
    }
    false
}

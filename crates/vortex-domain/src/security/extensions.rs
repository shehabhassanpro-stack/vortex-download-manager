//! Canonical 56-extension Windows high-risk execution registry & deceptive double-extension guard
//! (`TH-21`, `TH-23`, `TH-30`, `C1-062`).
//!
//! Single source of truth shared across `vortex-domain` (and verified for cross-language parity
//! against `@vortex/protocol` & Desktop UI).

use crate::sanitization::is_bidi_or_zero_width_spoof;

/// Canonical 56-entry sorted, deduplicated, lowercase Windows executable, installer, script,
/// macro, shortcut, and mountable disk-image extension registry (`BP01 §2.2.3`).
pub const HIGH_RISK_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "appinstaller",
    "application",
    "appref-ms",
    "appx",
    "appxbundle",
    "bat",
    "cab",
    "chm",
    "cmd",
    "com",
    "cpl",
    "deskthemepack",
    "diagcab",
    "dll",
    "docm",
    "dotm",
    "exe",
    "hta",
    "img",
    "inf",
    "iso",
    "jar",
    "js",
    "jse",
    "library-ms",
    "lnk",
    "msc",
    "msi",
    "msix",
    "msixbundle",
    "msp",
    "msu",
    "one",
    "pif",
    "pptm",
    "ps1",
    "psd1",
    "psm1",
    "reg",
    "scf",
    "scr",
    "sct",
    "search-ms",
    "settingcontent-ms",
    "sys",
    "url",
    "vbe",
    "vbs",
    "vhd",
    "vhdx",
    "website",
    "wsc",
    "wsf",
    "wsh",
    "xll",
    "xlsm",
];

/// Sorted weaponized Windows shell/ClickOnce/help/script extensions highlighted under `TH-30`.
const WEAPONIZED_SHORTCUT_OR_CONTAINER_EXTENSIONS: &[&str] = &[
    "appinstaller",
    "application",
    "appref-ms",
    "chm",
    "deskthemepack",
    "diagcab",
    "hta",
    "jse",
    "library-ms",
    "lnk",
    "one",
    "scf",
    "sct",
    "search-ms",
    "settingcontent-ms",
    "url",
    "vbe",
    "website",
    "wsc",
    "wsf",
    "wsh",
];

/// Sorted mountable Windows virtual disk images (`TH-30`).
const MOUNTABLE_DISK_IMAGE_EXTENSIONS: &[&str] = &["img", "iso", "vhd", "vhdx"];

/// Sorted non-executable bait extensions commonly abused in double/triple-extension lures.
const BAIT_INNER_EXTENSIONS: &[&str] = &[
    "7z", "apk", "avi", "csv", "doc", "docx", "epub", "flac", "gif", "gz", "iso", "jpeg", "jpg",
    "m4a", "mkv", "mov", "mp3", "mp4", "pdf", "png", "ppt", "pptx", "rar", "rtf", "svg", "tar",
    "txt", "wav", "webm", "webp", "xls", "xlsx", "xz", "zip",
];

/// Returns `true` if `file_name` ends with a Windows high-risk executable/script/disk-image
/// extension (after stripping directory prefixes, NTFS ADS `:stream` suffixes, invisible Unicode
/// spoofing chars, and trailing dots/whitespace).
#[must_use]
pub fn is_high_risk_executable_extension(file_name: &str) -> bool {
    let ext = final_lowercase_extension(file_name);
    is_high_risk_ext_normalized(&ext)
}

#[must_use]
pub(crate) fn is_high_risk_ext_normalized(ext: &str) -> bool {
    HIGH_RISK_EXECUTABLE_EXTENSIONS.binary_search(&ext).is_ok()
}

#[must_use]
pub(crate) fn is_weaponized_extension(ext: &str) -> bool {
    WEAPONIZED_SHORTCUT_OR_CONTAINER_EXTENSIONS
        .binary_search(&ext)
        .is_ok()
}

#[must_use]
pub(crate) fn is_mountable_disk_image_extension(ext: &str) -> bool {
    MOUNTABLE_DISK_IMAGE_EXTENSIONS.binary_search(&ext).is_ok()
}

#[must_use]
pub(crate) fn final_lowercase_extension(file_name: &str) -> String {
    let normalized = normalize_name_for_extension_check(file_name);
    normalized
        .rsplit_once('.')
        .map_or_default(|(_, ext)| ext.to_ascii_lowercase())
}

/// Detects deceptive double/triple/space-padded extension lures (`Invoice.pdf .exe`,
/// `Movie.mp4.2026.msc`, `archive.tar.gz.exe`, `report.pdf.exe:stream`).
#[must_use]
pub(crate) fn has_deceptive_double_extension(file_name: &str) -> bool {
    let normalized = normalize_name_for_extension_check(file_name);
    let Some((stem, outer_ext)) = normalized.rsplit_once('.') else {
        return false;
    };
    let outer = outer_ext.to_ascii_lowercase();
    if !is_high_risk_ext_normalized(&outer) {
        return false;
    }

    stem.split('.').skip(1).any(|segment| {
        let inner = segment.trim().to_ascii_lowercase();
        BAIT_INNER_EXTENSIONS.binary_search(&inner.as_str()).is_ok()
    })
}

fn normalize_name_for_extension_check(file_name: &str) -> String {
    let basename = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let without_ads = basename.split(':').next().unwrap_or(basename);
    let cleaned: String = without_ads
        .chars()
        .filter(|&ch| !is_bidi_or_zero_width_spoof(ch))
        .collect();
    cleaned
        .trim_start()
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn assert_strictly_sorted_lowercase(slice: &[&str], name: &str) {
        for &entry in slice {
            assert!(!entry.is_empty(), "{name} contains empty entry");
            assert_eq!(
                entry,
                entry.to_ascii_lowercase(),
                "{name} entry `{entry}` must be lowercase"
            );
        }
        for pair in slice.windows(2) {
            let a = pair.first().copied().unwrap();
            let b = pair.get(1).copied().unwrap();
            assert!(a < b, "{name} not strictly sorted/unique: `{a}` >= `{b}`");
        }
    }

    #[test]
    fn registries_are_exact_count_sorted_unique_and_lowercase() {
        assert_eq!(HIGH_RISK_EXECUTABLE_EXTENSIONS.len(), 56);
        assert_strictly_sorted_lowercase(
            HIGH_RISK_EXECUTABLE_EXTENSIONS,
            "HIGH_RISK_EXECUTABLE_EXTENSIONS",
        );
        assert_strictly_sorted_lowercase(
            WEAPONIZED_SHORTCUT_OR_CONTAINER_EXTENSIONS,
            "WEAPONIZED_SHORTCUT_OR_CONTAINER_EXTENSIONS",
        );
        assert_strictly_sorted_lowercase(
            MOUNTABLE_DISK_IMAGE_EXTENSIONS,
            "MOUNTABLE_DISK_IMAGE_EXTENSIONS",
        );
        assert_strictly_sorted_lowercase(BAIT_INNER_EXTENSIONS, "BAIT_INNER_EXTENSIONS");
    }
}

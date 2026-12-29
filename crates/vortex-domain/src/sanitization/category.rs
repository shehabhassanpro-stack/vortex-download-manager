//! Automatic file categorization policy (`P1-T05` / `Vortex-Architecture-Design.md` §15.3).

use crate::sanitization::naming::split_stem_and_extension;
use crate::value_objects::CategoryId;

/// Built-in category definition mapping extensions to a default subfolder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryRule {
    /// Canonical category ID.
    pub id: CategoryId,
    /// Default subfolder under user's `Downloads` directory.
    pub default_subfolder: &'static str,
}

/// Automatic categorization policy (`P1-T05` / `Vortex-Architecture-Design.md` §15.3).
#[derive(Debug, Clone, Copy, Default)]
pub struct CategorizationPolicy;

impl CategorizationPolicy {
    /// Canonical single source of truth mapping built-in [`CategoryId`]s to default download
    /// subfolders (`None` for `"other"` or custom user categories — `C1-070`).
    #[must_use]
    pub fn default_subfolder_for(category_id: &CategoryId) -> Option<&'static str> {
        match category_id.as_str() {
            CategoryId::VIDEO => Some("Video"),
            CategoryId::AUDIO => Some("Music"),
            CategoryId::COMPRESSED => Some("Compressed"),
            CategoryId::PROGRAMS => Some("Programs"),
            CategoryId::DOCUMENTS => Some("Documents"),
            CategoryId::IMAGES => Some("Images"),
            _ => None,
        }
    }

    /// Classifies a file by its extension first, falling back to `mime_type` when extension is unknown.
    #[must_use]
    pub fn classify(file_name: &str, mime_type: Option<&str>) -> CategoryRule {
        let (_, ext_raw) = split_stem_and_extension(file_name);
        let ext = ext_raw
            .rsplit('.')
            .next()
            .unwrap_or(ext_raw)
            .to_ascii_lowercase();

        match ext.as_str() {
            "mp4" | "mkv" | "webm" | "avi" | "mov" | "flv" | "wmv" | "m4v" | "ts" => {
                Self::rule(CategoryId::VIDEO)
            }
            "mp3" | "m4a" | "flac" | "wav" | "ogg" | "opus" | "aac" | "wma" => {
                Self::rule(CategoryId::AUDIO)
            }
            "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" | "iso" | "img" | "vhd"
            | "vhdx" => Self::rule(CategoryId::COMPRESSED),
            "exe" | "msi" | "msix" | "appx" | "dmg" | "pkg" | "deb" | "rpm" | "apk"
            | "appimage" => Self::rule(CategoryId::PROGRAMS),
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "epub"
            | "csv" => Self::rule(CategoryId::DOCUMENTS),
            "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" | "avif" | "bmp" | "ico" | "tiff" => {
                Self::rule(CategoryId::IMAGES)
            }
            _ => Self::classify_by_mime(mime_type),
        }
    }

    fn classify_by_mime(mime_type: Option<&str>) -> CategoryRule {
        let mime = mime_type
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if mime.starts_with("video/") {
            Self::rule(CategoryId::VIDEO)
        } else if mime.starts_with("audio/") {
            Self::rule(CategoryId::AUDIO)
        } else if mime.starts_with("image/") {
            Self::rule(CategoryId::IMAGES)
        } else if matches!(
            mime.as_str(),
            "application/zip"
                | "application/x-7z-compressed"
                | "application/vnd.rar"
                | "application/x-rar-compressed"
                | "application/gzip"
                | "application/x-iso9660-image"
        ) {
            Self::rule(CategoryId::COMPRESSED)
        } else if matches!(
            mime.as_str(),
            "application/pdf" | "text/plain" | "text/csv" | "application/epub+zip"
        ) || mime.starts_with("application/vnd.openxmlformats-officedocument.")
        {
            Self::rule(CategoryId::DOCUMENTS)
        } else if matches!(
            mime.as_str(),
            "application/x-msdownload" | "application/x-msi"
        ) {
            Self::rule(CategoryId::PROGRAMS)
        } else {
            Self::rule(CategoryId::OTHER)
        }
    }

    fn rule(id_slug: &'static str) -> CategoryRule {
        let id = CategoryId::builtin(id_slug);
        let default_subfolder = Self::default_subfolder_for(&id).unwrap_or("General");
        CategoryRule {
            id,
            default_subfolder,
        }
    }
}

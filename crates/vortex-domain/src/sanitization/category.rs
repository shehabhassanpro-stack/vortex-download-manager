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
            "mp4" | "mkv" | "webm" | "avi" | "mov" | "flv" | "wmv" | "m4v" | "ts" => CategoryRule {
                id: CategoryId::builtin(CategoryId::VIDEO),
                default_subfolder: "Video",
            },
            "mp3" | "m4a" | "flac" | "wav" | "ogg" | "opus" | "aac" | "wma" => CategoryRule {
                id: CategoryId::builtin(CategoryId::AUDIO),
                default_subfolder: "Music",
            },
            "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" | "iso" | "img" => {
                CategoryRule {
                    id: CategoryId::builtin(CategoryId::COMPRESSED),
                    default_subfolder: "Compressed",
                }
            }
            "exe" | "msi" | "msix" | "appx" | "dmg" | "pkg" | "deb" | "rpm" | "apk"
            | "appimage" => CategoryRule {
                id: CategoryId::builtin(CategoryId::PROGRAMS),
                default_subfolder: "Programs",
            },
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "epub"
            | "csv" => CategoryRule {
                id: CategoryId::builtin(CategoryId::DOCUMENTS),
                default_subfolder: "Documents",
            },
            "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" | "avif" | "bmp" | "ico" | "tiff" => {
                CategoryRule {
                    id: CategoryId::builtin(CategoryId::IMAGES),
                    default_subfolder: "Images",
                }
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
            CategoryRule {
                id: CategoryId::builtin(CategoryId::VIDEO),
                default_subfolder: "Video",
            }
        } else if mime.starts_with("audio/") {
            CategoryRule {
                id: CategoryId::builtin(CategoryId::AUDIO),
                default_subfolder: "Music",
            }
        } else if mime.starts_with("image/") {
            CategoryRule {
                id: CategoryId::builtin(CategoryId::IMAGES),
                default_subfolder: "Images",
            }
        } else if matches!(
            mime.as_str(),
            "application/zip"
                | "application/x-7z-compressed"
                | "application/vnd.rar"
                | "application/gzip"
                | "application/x-iso9660-image"
        ) {
            CategoryRule {
                id: CategoryId::builtin(CategoryId::COMPRESSED),
                default_subfolder: "Compressed",
            }
        } else if matches!(
            mime.as_str(),
            "application/pdf" | "text/plain" | "text/csv" | "application/epub+zip"
        ) {
            CategoryRule {
                id: CategoryId::builtin(CategoryId::DOCUMENTS),
                default_subfolder: "Documents",
            }
        } else if matches!(
            mime.as_str(),
            "application/x-msdownload" | "application/x-msi"
        ) {
            CategoryRule {
                id: CategoryId::builtin(CategoryId::PROGRAMS),
                default_subfolder: "Programs",
            }
        } else {
            CategoryRule {
                id: CategoryId::builtin(CategoryId::OTHER),
                default_subfolder: "General",
            }
        }
    }
}

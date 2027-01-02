/**
 * Semantic File-Type Badge with bespoke `1.5px` inline SVG primitives (`UI-02`, `C4-018`, `C4-031`).
 *
 * Delegates executable classification directly to `shared/security/executable-policy.ts` (`56`
 * canonical Windows extensions + NTFS ADS / trailing `[. ]+$` / RTLO stripping), prioritizes
 * executable risk strictly BEFORE category icons, and uses semantic Charcoal/Copper CSS classes
 * with zero inline styles.
 */

import { extractFileExtension, isExecutableFilename } from "../security/executable-policy.js";
import {
  IconFileArchive,
  IconFileAudio,
  IconFileBox,
  IconFileDoc,
  IconFileImage,
  IconFileProgram,
  IconFileVideo,
  type IconComponent,
} from "./icons.js";

const VIDEO_EXTS = new Set(["mp4", "mkv", "webm", "avi", "mov"]);
const AUDIO_EXTS = new Set(["mp3", "flac", "wav", "m4a", "opus"]);
const ARCHIVE_EXTS = new Set(["zip", "rar", "7z", "tar", "gz", "bz2", "zst", "xz", "iso", "img"]);
const DOCUMENT_EXTS = new Set(["pdf", "doc", "docx", "epub", "txt"]);
const IMAGE_EXTS = new Set(["png", "jpg", "jpeg", "webp", "svg"]);

interface FileTypeBadgeProps {
  readonly categoryId: string;
  readonly fileName: string;
  readonly size?: "sm" | "md" | "lg";
}

type BadgeKind = "default" | "video" | "audio" | "archive" | "program" | "document" | "image";

function resolveBadgeAppearance(
  categoryId: string,
  fileName: string,
): {
  readonly kind: BadgeKind;
  readonly Icon: IconComponent;
} {
  // Security-first (`C4-031`): high-risk executables ALWAYS display the program/executable badge
  // even when categorized under compressed/documents/media (e.g. renamed "installer.exe").
  if (isExecutableFilename(fileName) || categoryId === "programs") {
    return { kind: "program", Icon: IconFileProgram };
  }

  const ext = extractFileExtension(fileName);
  if (categoryId === "video" || VIDEO_EXTS.has(ext)) {
    return { kind: "video", Icon: IconFileVideo };
  }
  if (categoryId === "audio" || AUDIO_EXTS.has(ext)) {
    return { kind: "audio", Icon: IconFileAudio };
  }
  if (categoryId === "compressed" || ARCHIVE_EXTS.has(ext)) {
    return { kind: "archive", Icon: IconFileArchive };
  }
  if (categoryId === "documents" || DOCUMENT_EXTS.has(ext)) {
    return { kind: "document", Icon: IconFileDoc };
  }
  if (categoryId === "images" || IMAGE_EXTS.has(ext)) {
    return { kind: "image", Icon: IconFileImage };
  }
  return { kind: "default", Icon: IconFileBox };
}

export function FileTypeBadge({ categoryId, fileName, size = "md" }: FileTypeBadgeProps) {
  const iconPx = size === "lg" ? 22 : size === "sm" ? 15 : 18;
  const { kind, Icon } = resolveBadgeAppearance(categoryId, fileName);

  return (
    <span
      className={`vtx-file-badge vtx-file-badge-${size} vtx-file-badge-${kind}`}
      aria-hidden="true"
    >
      <Icon size={iconPx} />
    </span>
  );
}

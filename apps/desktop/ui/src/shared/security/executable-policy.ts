/**
 * Canonical 56-extension Windows high-risk executable launch policy (`TH-21`, `TH-23`, `TH-30`, `C4-018`).
 *
 * Mirrors `crates/vortex-domain/src/security/extensions.rs` and
 * `crates/vortex-domain/src/sanitization/filename.rs::is_bidi_or_zero_width_spoof` 1:1.
 * Parity is enforced deterministically in `executable-policy.test.tsx`.
 */

/** Canonical 56-entry sorted, deduplicated, lowercase Windows high-risk extension registry. */
export const HIGH_RISK_EXECUTABLE_EXTENSIONS = Object.freeze([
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
] as const);

export type HighRiskExecutableExtension = (typeof HIGH_RISK_EXECUTABLE_EXTENSIONS)[number];

/** Weaponized Windows shell, ClickOnce, compiled help, and script containers (`TH-30`). */
export const WEAPONIZED_SHORTCUT_OR_CONTAINER_EXTENSIONS = Object.freeze([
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
] as const);

/** Mountable Windows virtual disk image extensions (`TH-30`). */
export const MOUNTABLE_DISK_IMAGE_EXTENSIONS = Object.freeze([
  "img",
  "iso",
  "vhd",
  "vhdx",
] as const);

/** Non-executable bait inner extensions commonly abused in double/triple-extension lures. */
export const BAIT_INNER_EXTENSIONS = Object.freeze([
  "7z",
  "apk",
  "avi",
  "csv",
  "doc",
  "docx",
  "epub",
  "flac",
  "gif",
  "gz",
  "iso",
  "jpeg",
  "jpg",
  "m4a",
  "mkv",
  "mov",
  "mp3",
  "mp4",
  "pdf",
  "png",
  "ppt",
  "pptx",
  "rar",
  "rtf",
  "svg",
  "tar",
  "txt",
  "wav",
  "webm",
  "webp",
  "xls",
  "xlsx",
  "xz",
  "zip",
] as const);

export const HIGH_RISK_EXECUTABLE_EXTENSION_SET: ReadonlySet<string> = new Set(
  HIGH_RISK_EXECUTABLE_EXTENSIONS,
);
const WEAPONIZED_EXTENSION_SET: ReadonlySet<string> = new Set(
  WEAPONIZED_SHORTCUT_OR_CONTAINER_EXTENSIONS,
);
const DISK_IMAGE_EXTENSION_SET: ReadonlySet<string> = new Set(MOUNTABLE_DISK_IMAGE_EXTENSIONS);
const BAIT_INNER_EXTENSION_SET: ReadonlySet<string> = new Set(BAIT_INNER_EXTENSIONS);

export interface ExecutableLaunchAssessment {
  readonly isHighRisk: boolean;
  readonly extension: string;
  readonly hasDoubleExtension: boolean;
  readonly hasBidiSpoof: boolean;
  readonly isWeaponized: boolean;
  readonly isDiskImage: boolean;
}

/**
 * Exact 1:1 mirror of `crates/vortex-domain/src/sanitization/filename.rs::is_bidi_or_zero_width_spoof`.
 */
function isBidiOrZeroWidthCodePoint(cp: number): boolean {
  return (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x061c ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x2064) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f)
  );
}

function stripBidiAndZeroWidth(input: string): string {
  let out = "";
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && !isBidiOrZeroWidthCodePoint(cp)) {
      out += ch;
    }
  }
  return out;
}

/** Returns `true` if `fileName` contains hidden Bidi (RTLO) or zero-width spoofing characters. */
export function hasBidiOrZeroWidthSpoof(fileName: string): boolean {
  for (const ch of fileName) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isBidiOrZeroWidthCodePoint(cp)) {
      return true;
    }
  }
  return false;
}

/**
 * Isolates basename across `/` and `\`, strips NTFS Alternate Data Stream `:stream` suffixes,
 * removes invisible Bidi/zero-width spoof chars, trims leading whitespace, and repeatedly strips
 * Win32 trailing dots and whitespace (`[. ]+$`).
 */
export function normalizeWin32FilenameForExt(fileName: string): string {
  const lastSlash = Math.max(fileName.lastIndexOf("/"), fileName.lastIndexOf("\\"));
  const basename = lastSlash >= 0 ? fileName.slice(lastSlash + 1) : fileName;
  const colonIdx = basename.indexOf(":");
  const withoutAds = colonIdx >= 0 ? basename.slice(0, colonIdx) : basename;
  const cleaned = stripBidiAndZeroWidth(withoutAds);
  return cleaned.trimStart().replace(/[.\s]+$/u, "");
}

/** Extracts the normalized lowercase final extension (empty string if none or dotfile). */
export function extractFileExtension(fileName: string): string {
  const normalized = normalizeWin32FilenameForExt(fileName);
  const dot = normalized.lastIndexOf(".");
  if (dot <= 0 || dot === normalized.length - 1) {
    return "";
  }
  return normalized.slice(dot + 1).toLowerCase();
}

/** Returns `true` iff `fileName` resolves to one of the 56 canonical Windows high-risk extensions. */
export function isExecutableFilename(fileName: string): boolean {
  return HIGH_RISK_EXECUTABLE_EXTENSION_SET.has(extractFileExtension(fileName));
}

/**
 * Detects deceptive double/triple/space-padded extension lures (`movie.mp4.exe`,
 * `Invoice.pdf .exe`, `archive.tar.gz.exe`, `report.pdf.exe:stream`).
 */
export function hasDeceptiveDoubleExtension(fileName: string): boolean {
  const normalized = normalizeWin32FilenameForExt(fileName);
  const dot = normalized.lastIndexOf(".");
  if (dot <= 0 || dot === normalized.length - 1) {
    return false;
  }
  const outer = normalized.slice(dot + 1).toLowerCase();
  if (!HIGH_RISK_EXECUTABLE_EXTENSION_SET.has(outer)) {
    return false;
  }
  const stem = normalized.slice(0, dot);
  const parts = stem.split(".");
  for (let i = 1; i < parts.length; i += 1) {
    const inner = (parts[i] ?? "").trim().toLowerCase();
    if (BAIT_INNER_EXTENSION_SET.has(inner)) {
      return true;
    }
  }
  return false;
}

const COMPOUND_DISPLAY_EXTENSIONS = [".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2"] as const;

/**
 * Extracts a leading-dot display extension for filename stem selection & `UX-M04` restore guards,
 * supporting compound archive extensions (`.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2`) and
 * delegating single-extension resolution to [`extractFileExtension`].
 */
export function extractCompoundDisplayExtension(name: string): string {
  const lower = name.toLowerCase();
  for (const compound of COMPOUND_DISPLAY_EXTENSIONS) {
    if (lower.endsWith(compound) && name.length > compound.length) {
      return name.slice(name.length - compound.length);
    }
  }
  const simple = extractFileExtension(name);
  if (simple.length === 0 || simple.length > 11 || simple.includes(" ")) {
    return "";
  }
  const dotExt = `.${simple}`;
  return lower.endsWith(dotExt) && name.length > dotExt.length
    ? name.slice(name.length - dotExt.length)
    : dotExt;
}

/**
 * Restores `originalExt` cleanly without duplicating partial compound prefixes or replaced extensions
 * (e.g. `"archive.tar"` + `".tar.gz"` -> `"archive.tar.gz"`, `"report.txt"` + `".pdf"` -> `"report.pdf"`).
 */
export function replaceDisplayExtension(currentName: string, originalExt: string): string {
  const trimmed = currentName.trim();
  if (originalExt.length === 0) return trimmed;
  const lower = trimmed.toLowerCase();
  const origLower = originalExt.toLowerCase();
  if (lower.endsWith(origLower)) return trimmed;

  const firstPart = originalExt.slice(0, originalExt.lastIndexOf("."));
  if (
    firstPart.length > 1 &&
    firstPart.startsWith(".") &&
    lower.endsWith(firstPart.toLowerCase()) &&
    trimmed.length > firstPart.length
  ) {
    return `${trimmed.slice(0, trimmed.length - firstPart.length)}${originalExt}`;
  }

  const currentExt = extractCompoundDisplayExtension(trimmed);
  if (currentExt.length > 0 && trimmed.length > currentExt.length) {
    return `${trimmed.slice(0, trimmed.length - currentExt.length)}${originalExt}`;
  }

  return `${trimmed.replace(/\.+$/, "")}${originalExt}`;
}

/** Produces a complete `TH-23` launch-risk assessment for UI confirmation dialogs. */
export function assessExecutableLaunch(fileName: string): ExecutableLaunchAssessment {
  const extension = extractFileExtension(fileName);
  const isHighRisk = HIGH_RISK_EXECUTABLE_EXTENSION_SET.has(extension);
  return {
    isHighRisk,
    extension,
    hasDoubleExtension: isHighRisk && hasDeceptiveDoubleExtension(fileName),
    hasBidiSpoof: hasBidiOrZeroWidthSpoof(fileName),
    isWeaponized: WEAPONIZED_EXTENSION_SET.has(extension),
    isDiskImage: DISK_IMAGE_EXTENSION_SET.has(extension),
  };
}

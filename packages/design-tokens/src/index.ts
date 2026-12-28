/**
 * Vortex OKLCH Calm Design Tokens & WCAG 2.2 AA Contrast Utilities (`P0-T17`, `C4-033`).
 */

export interface ThemePalette {
  readonly brandPrimary: string;
  readonly brandHover: string;
  readonly brandCyan: string;
  readonly brandOnPrimary: string;
  readonly bgCanvas: string;
  readonly bgRail: string;
  readonly bgSurface: string;
  readonly bgElevated: string;
  readonly textPrimary: string;
  readonly textSecondary: string;
  readonly textMuted: string;
  readonly statusActive: string;
  readonly statusSuccess: string;
  readonly statusWarning: string;
  readonly statusDanger: string;
  readonly statusOnDanger: string;
  readonly statusQueued: string;
  readonly catVideo: string;
  readonly catAudio: string;
}

export const LIGHT_PALETTE: ThemePalette = {
  brandPrimary: "#4F46E5",
  brandHover: "#4338CA",
  brandCyan: "#0E7490",
  brandOnPrimary: "#FFFFFF",
  bgCanvas: "#F5F6F8",
  bgRail: "#EEF1F6",
  bgSurface: "#FFFFFF",
  bgElevated: "#F9FAFB",
  textPrimary: "#111827",
  textSecondary: "#475569",
  textMuted: "#4E5B6E",
  statusActive: "#1D4ED8",
  statusSuccess: "#146C35",
  statusWarning: "#9A4408",
  statusDanger: "#C81E1E",
  statusOnDanger: "#FFFFFF",
  statusQueued: "#7C3AED",
  catVideo: "#6D28D9",
  catAudio: "#BE185D",
};

export const DARK_PALETTE: ThemePalette = {
  brandPrimary: "#8D8CFF",
  brandHover: "#A09FFF",
  brandCyan: "#22D3EE",
  brandOnPrimary: "#0F1117",
  bgCanvas: "#13151A",
  bgRail: "#161922",
  bgSurface: "#1B1E26",
  bgElevated: "#232732",
  textPrimary: "#ECEFF4",
  textSecondary: "#A3ACB9",
  textMuted: "#8B95A5",
  statusActive: "#60A5FA",
  statusSuccess: "#4ADE80",
  statusWarning: "#FBBF24",
  statusDanger: "#F87171",
  statusOnDanger: "#0F1117",
  statusQueued: "#C084FC",
  catVideo: "#C4B5FD",
  catAudio: "#F472B6",
};

export const SPACING_PX = {
  s1: 4,
  s2: 8,
  s3: 12,
  s4: 16,
  s5: 20,
  s6: 24,
  s8: 32,
} as const;

export const RADIUS_PX = {
  control: 8,
  card: 10,
  modal: 14,
  pill: 9999,
} as const;

export const MOTION_MS = {
  micro: 120,
  ui: 180,
  modal: 220,
} as const;

export const DOWNLOAD_ROW_HEIGHT_PX = 56 as const;
export const SEGMENT_MAP_BINS = 512 as const;

export type RgbColor = readonly [number, number, number];
export type RgbaColor = readonly [number, number, number, number];

const HEX6_RE = /^[0-9a-fA-F]{6}$/;
const RGBA_RE =
  /^rgba?\(\s*([+-]?\d*\.?\d+)\s*,\s*([+-]?\d*\.?\d+)\s*,\s*([+-]?\d*\.?\d+)(?:\s*,\s*([+-]?\d*\.?\d+))?\s*\)$/i;
const OKLCH_RE =
  /^oklch\(\s*([+-]?\d*\.?\d+)(%?)\s+([+-]?\d*\.?\d+)\s+([+-]?\d*\.?\d+)(?:deg)?(?:\s*\/\s*([+-]?\d*\.?\d+)(%?))?\s*\)$/i;

function clampUnit(value: number): number {
  return Math.min(1, Math.max(0, value));
}

function linearToSrgbByte(linear: number): number {
  const clamped = clampUnit(linear);
  const srgb = clamped <= 0.0031308 ? 12.92 * clamped : 1.055 * clamped ** (1 / 2.4) - 0.055;
  return Math.round(clampUnit(srgb) * 255);
}

/** Parses a strict 6-digit `#RRGGBB` string into `[r, g, b]` bytes. */
export function parseHexRgb(hex: string): RgbColor {
  const clean = hex.trim().replace(/^#/, "");
  if (!HEX6_RE.test(clean)) {
    throw new Error(`Expected valid 6-digit hex color, got: ${hex}`);
  }
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  return [r, g, b] as const;
}

/** Converts `oklch(L C H [/ a])` to sRGB `[r, g, b, a]` via Björn Ottosson's OKLab matrix. */
function parseOklchRgba(cssColor: string): RgbaColor | null {
  const m = OKLCH_RE.exec(cssColor);
  if (m === null) {
    return null;
  }
  const rawL = Number.parseFloat(m[1] ?? "NaN");
  const L = m[2] === "%" ? rawL / 100 : rawL;
  const C = Number.parseFloat(m[3] ?? "NaN");
  const hDeg = Number.parseFloat(m[4] ?? "NaN");
  const rawA = m[5] !== undefined ? Number.parseFloat(m[5]) : 1;
  const alpha = m[6] === "%" ? rawA / 100 : rawA;
  if (
    !Number.isFinite(L) ||
    !Number.isFinite(C) ||
    !Number.isFinite(hDeg) ||
    !Number.isFinite(alpha)
  ) {
    throw new Error(`Invalid oklch() color: ${cssColor}`);
  }
  const hRad = (hDeg * Math.PI) / 180;
  const a = C * Math.cos(hRad);
  const b = C * Math.sin(hRad);

  const l_ = L + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = L - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = L - 0.0894841775 * a - 1.291485548 * b;

  const l = l_ * l_ * l_;
  const mCube = m_ * m_ * m_;
  const s = s_ * s_ * s_;

  const rLin = +4.0767416621 * l - 3.3077115913 * mCube + 0.2309699292 * s;
  const gLin = -1.2684380046 * l + 2.6097574011 * mCube - 0.3413193965 * s;
  const bLin = -0.0041960863 * l - 0.7034186147 * mCube + 1.707614701 * s;

  return [
    linearToSrgbByte(rLin),
    linearToSrgbByte(gLin),
    linearToSrgbByte(bLin),
    clampUnit(alpha),
  ] as const;
}

/** Parses CSS `#RRGGBB`, `rgb(...)`, `rgba(...)`, or `oklch(...)` into `[r, g, b, alpha]`. */
export function parseCssColor(cssColor: string): RgbaColor {
  const trimmed = cssColor.trim();
  if (trimmed.startsWith("#")) {
    const [r, g, b] = parseHexRgb(trimmed);
    return [r, g, b, 1] as const;
  }
  const rgbaMatch = RGBA_RE.exec(trimmed);
  if (rgbaMatch !== null) {
    const r = Number.parseFloat(rgbaMatch[1] ?? "NaN");
    const g = Number.parseFloat(rgbaMatch[2] ?? "NaN");
    const b = Number.parseFloat(rgbaMatch[3] ?? "NaN");
    const a = rgbaMatch[4] !== undefined ? Number.parseFloat(rgbaMatch[4]) : 1;
    if (!Number.isFinite(r) || !Number.isFinite(g) || !Number.isFinite(b) || !Number.isFinite(a)) {
      throw new Error(`Invalid rgba() color: ${cssColor}`);
    }
    return [
      Math.min(255, Math.max(0, r)),
      Math.min(255, Math.max(0, g)),
      Math.min(255, Math.max(0, b)),
      clampUnit(a),
    ] as const;
  }
  const oklch = parseOklchRgba(trimmed);
  if (oklch !== null) {
    return oklch;
  }
  throw new Error(`Unsupported or malformed CSS color: ${cssColor}`);
}

/** Composites an RGBA foreground over an opaque RGB background using Porter-Duff `source-over`. */
export function alphaBlendRgb(foreground: RgbaColor, background: RgbColor): RgbColor {
  const [fr, fg, fb, alpha] = foreground;
  const [br, bg, bb] = background;
  const a = clampUnit(alpha);
  const inv = 1 - a;
  return [fr * a + br * inv, fg * a + bg * inv, fb * a + bb * inv] as const;
}

function channelLuminance(channel8: number): number {
  const srgb = channel8 / 255;
  return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
}

/** Computes WCAG 2.2 relative luminance in `[0, 1]` for an RGB tuple. */
export function relativeLuminanceRgb(rgb: RgbColor): number {
  const [r, g, b] = rgb;
  return 0.2126 * channelLuminance(r) + 0.7152 * channelLuminance(g) + 0.0722 * channelLuminance(b);
}

/** Computes WCAG 2.2 contrast ratio in `[1, 21]` for two opaque RGB tuples. */
export function contrastRatioRgb(foreground: RgbColor, background: RgbColor): number {
  const l1 = relativeLuminanceRgb(foreground);
  const l2 = relativeLuminanceRgb(background);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

/** Computes WCAG 2.2 relative luminance in `[0, 1]` for a strict 6-digit hex color. */
export function relativeLuminance(hex: string): number {
  return relativeLuminanceRgb(parseHexRgb(hex));
}

/** Computes WCAG 2.2 contrast ratio in `[1, 21]` for two hex colors. */
export function contrastRatio(foregroundHex: string, backgroundHex: string): number {
  return contrastRatioRgb(parseHexRgb(foregroundHex), parseHexRgb(backgroundHex));
}

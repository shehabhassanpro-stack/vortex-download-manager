/**
 * Vortex OKLCH Calm Design Tokens (`P0-T17`, `C4-033`, `C4-037`).
 *
 * Exports only runtime-consumed palette and layout constants; CSS spacing/radii/motion tokens
 * live in `@vortex/design-tokens/tokens.css`, and WCAG verification helpers live in `./contrast.ts`.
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

export const DOWNLOAD_ROW_HEIGHT_PX = 56 as const;
export const SEGMENT_MAP_BINS = 512 as const;

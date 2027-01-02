/**
 * Vortex Warm-Charcoal & Burnt-Orange Design Tokens (`UI-01`, `P0-T17`, `C4-033`, `C4-037`).
 *
 * Exports only runtime-consumed palette and layout constants; CSS spacing/radii/motion tokens
 * live in `@vortex/design-tokens/tokens.css`, and WCAG verification helpers live in `./contrast.ts`.
 */

export interface ThemePalette {
  /** Non-text graphical burnt-orange (`#D95B26`, WCAG 2.2 SC 1.4.11 >= 3.0:1). */
  readonly brandAccent: string;
  /** Primary filled CTA background (`#BF4819`, 5.05:1 with `#FFFFFF`). */
  readonly ctaBg: string;
  /** Primary filled CTA hover background (`#A83E14` in BOTH themes, >= 6.24:1 with `#FFFFFF`). */
  readonly ctaHover: string;
  /** Primary filled CTA foreground ink (`#FFFFFF`). */
  readonly ctaFg: string;
  readonly brandPrimary: string;
  readonly brandHover: string;
  /** Copper accent ink replacing legacy indigo/cyan accents. */
  readonly brandCopper: string;
  readonly brandOnPrimary: string;
  readonly focusRing: string;
  readonly bgCanvas: string;
  readonly bgRail: string;
  readonly bgSurface: string;
  readonly bgElevated: string;
  readonly bgTerminal: string;
  readonly borderSubtle: string;
  readonly borderStrong: string;
  readonly textPrimary: string;
  readonly textSecondary: string;
  readonly textMuted: string;
  readonly statusActive: string;
  readonly statusSuccess: string;
  readonly statusWarning: string;
  readonly statusDanger: string;
  readonly statusOnDanger: string;
  readonly statusQueued: string;
  readonly safeNeutralBg: string;
  readonly safeNeutralFg: string;
  readonly catVideo: string;
  readonly catAudio: string;
}

export const LIGHT_PALETTE: ThemePalette = {
  brandAccent: "#D95B26",
  ctaBg: "#BF4819",
  ctaHover: "#A83E14",
  ctaFg: "#FFFFFF",
  brandPrimary: "#BF4819",
  brandHover: "#A83E14",
  brandCopper: "#B84314",
  brandOnPrimary: "#FFFFFF",
  focusRing: "#BF4819",
  bgCanvas: "#F8F8F7",
  bgRail: "#F1F1EF",
  bgSurface: "#FFFFFF",
  bgElevated: "#F4F4F2",
  bgTerminal: "#161616",
  borderSubtle: "#E4E4E2",
  borderStrong: "#CFCFCC",
  textPrimary: "#161616",
  textSecondary: "#52524E",
  textMuted: "#5C5C57",
  statusActive: "#B84314",
  statusSuccess: "#146C35",
  statusWarning: "#9A4408",
  statusDanger: "#C81E1E",
  statusOnDanger: "#FFFFFF",
  statusQueued: "#6D28D9",
  safeNeutralBg: "#161616",
  safeNeutralFg: "#FFFFFF",
  catVideo: "#6D28D9",
  catAudio: "#BE185D",
};

export const DARK_PALETTE: ThemePalette = {
  brandAccent: "#D95B26",
  ctaBg: "#BF4819",
  ctaHover: "#A83E14",
  ctaFg: "#FFFFFF",
  brandPrimary: "#F07844",
  brandHover: "#F58D5F",
  brandCopper: "#F07844",
  brandOnPrimary: "#161616",
  focusRing: "#F07844",
  bgCanvas: "#161616",
  bgRail: "#1A1A1A",
  bgSurface: "#1E1E1E",
  bgElevated: "#262626",
  bgTerminal: "#121212",
  borderSubtle: "#2E2E2E",
  borderStrong: "#3D3D3D",
  textPrimary: "#F3F3F2",
  textSecondary: "#B5B5B0",
  textMuted: "#999993",
  statusActive: "#F07844",
  statusSuccess: "#4ADE80",
  statusWarning: "#FBBF24",
  statusDanger: "#F87171",
  statusOnDanger: "#161616",
  statusQueued: "#C084FC",
  safeNeutralBg: "#F3F3F2",
  safeNeutralFg: "#161616",
  catVideo: "#C4B5FD",
  catAudio: "#F472B6",
};

export const DOWNLOAD_ROW_HEIGHT_PX = 56 as const;
export const SEGMENT_MAP_BINS = 512 as const;

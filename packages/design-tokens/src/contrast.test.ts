import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  alphaBlendRgb,
  contrastRatio,
  contrastRatioRgb,
  parseCssColor,
  relativeLuminance,
  resolveTokenValue,
  WCAG_AA_NON_TEXT_MIN,
  WCAG_AA_TEXT_MIN,
  type RgbColor,
} from "./contrast.js";
import {
  DARK_PALETTE,
  DOWNLOAD_ROW_HEIGHT_PX,
  LIGHT_PALETTE,
  SEGMENT_MAP_BINS,
  type ThemePalette,
} from "./index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const tokensCssPath = path.resolve(currentDir, "../tokens.css");

function extractVarMap(block: string): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const match of block.matchAll(/(--vtx-[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    const k = match[1];
    const v = match[2];
    if (k !== undefined && v !== undefined) {
      vars[k.trim()] = v.trim();
    }
  }
  return vars;
}

function requireToken(vars: Readonly<Record<string, string>>, tokenName: string): string {
  const value = vars[tokenName];
  if (value === undefined) {
    throw new Error(`Missing required CSS token: ${tokenName}`);
  }
  return value;
}

function toOpaqueRgb(cssColor: string, backdrop?: RgbColor): RgbColor {
  const [r, g, b, a] = parseCssColor(cssColor);
  if (a < 1) {
    if (backdrop === undefined) {
      throw new Error(`Translucent color ${cssColor} requires a backdrop for contrast check`);
    }
    return alphaBlendRgb([r, g, b, a], backdrop);
  }
  return [r, g, b] as const;
}

function parseTokensCss(): {
  light: Record<string, string>;
  lightOklch: Record<string, string>;
  dark: Record<string, string>;
  darkOklch: Record<string, string>;
  raw: string;
} {
  const raw = fs.readFileSync(tokensCssPath, "utf8");
  const lightMatch = /:root,\s*\[data-theme="light"\]\s*\{([\s\S]*?)\n\}/.exec(raw);
  const darkMatch = /\n\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/.exec(raw);
  const lightOklchMatch =
    /@supports\s*\(color:\s*oklch\([^)]+\)\)\s*\{\s*:root,\s*\[data-theme="light"\]\s*\{([\s\S]*?)\}\s*\}/.exec(
      raw,
    );
  const darkOklchMatch =
    /@supports\s*\(color:\s*oklch\([^)]+\)\)\s*\{\s*\[data-theme="dark"\]\s*\{([\s\S]*?)\}\s*\}/.exec(
      raw,
    );
  return {
    light: extractVarMap(lightMatch?.[1] ?? ""),
    lightOklch: extractVarMap(lightOklchMatch?.[1] ?? ""),
    dark: extractVarMap(darkMatch?.[1] ?? ""),
    darkOklch: extractVarMap(darkOklchMatch?.[1] ?? ""),
    raw,
  };
}

function verifyWcagAa(name: string, palette: ThemePalette, isDark: boolean): void {
  const surfaces = [palette.bgCanvas, palette.bgSurface, palette.bgElevated];
  const textChecks: ReadonlyArray<readonly [string, string, number]> = [
    ["textPrimary", palette.textPrimary, 10],
    ["textSecondary", palette.textSecondary, 5.5],
    ["textMuted", palette.textMuted, WCAG_AA_TEXT_MIN],
    ["statusActive", palette.statusActive, WCAG_AA_TEXT_MIN],
    ["statusSuccess", palette.statusSuccess, WCAG_AA_TEXT_MIN],
    ["statusWarning", palette.statusWarning, WCAG_AA_TEXT_MIN],
    ["statusDanger", palette.statusDanger, WCAG_AA_TEXT_MIN],
    ["statusQueued", palette.statusQueued, WCAG_AA_TEXT_MIN],
    ["brandPrimary", palette.brandPrimary, WCAG_AA_TEXT_MIN],
    ["brandCopper", palette.brandCopper, WCAG_AA_TEXT_MIN],
    ["focusRing", palette.focusRing, WCAG_AA_TEXT_MIN],
    ["brandAccent (non-text)", palette.brandAccent, WCAG_AA_NON_TEXT_MIN],
  ];

  for (const bg of surfaces) {
    for (const [label, fg, min] of textChecks) {
      expect(contrastRatio(fg, bg), `${name}: ${label} on ${bg}`).toBeGreaterThanOrEqual(min);
    }
  }

  // 3-role Copper/Burnt-Orange split & Reviewer Override (#A83E14 hover in BOTH themes)
  expect(palette.brandAccent.toUpperCase()).toBe("#D95B26");
  expect(palette.ctaBg.toUpperCase()).toBe("#BF4819");
  expect(palette.ctaHover.toUpperCase()).toBe("#A83E14");
  expect(palette.ctaFg.toUpperCase()).toBe("#FFFFFF");

  const directChecks: ReadonlyArray<readonly [string, string, string, number]> = [
    ["ctaFg on ctaBg", palette.ctaFg, palette.ctaBg, WCAG_AA_TEXT_MIN],
    ["ctaFg on ctaHover", palette.ctaFg, palette.ctaHover, WCAG_AA_TEXT_MIN],
    [
      "brandAccent on borderSubtle",
      palette.brandAccent,
      palette.borderSubtle,
      WCAG_AA_NON_TEXT_MIN,
    ],
    [
      "brandOnPrimary on brandPrimary",
      palette.brandOnPrimary,
      palette.brandPrimary,
      WCAG_AA_TEXT_MIN,
    ],
    ["safeNeutralFg on safeNeutralBg", palette.safeNeutralFg, palette.safeNeutralBg, 10],
    [
      "statusOnDanger on statusDanger",
      palette.statusOnDanger,
      palette.statusDanger,
      isDark ? 6.5 : WCAG_AA_TEXT_MIN,
    ],
  ];
  for (const [label, fg, bg, min] of directChecks) {
    expect(contrastRatio(fg, bg), `${name}: ${label}`).toBeGreaterThanOrEqual(min);
  }
}

describe("@vortex/design-tokens Charcoal/Burnt-Orange WCAG 2.2 AA invariants (UI-01)", () => {
  it("enforces Warm-Charcoal Dark and Crisp Off-White Light anti-halation surfaces", () => {
    expect(DARK_PALETTE.bgCanvas.toUpperCase()).toBe("#161616");
    expect(DARK_PALETTE.bgRail.toUpperCase()).toBe("#1A1A1A");
    expect(DARK_PALETTE.bgSurface.toUpperCase()).toBe("#1E1E1E");
    expect(DARK_PALETTE.bgElevated.toUpperCase()).toBe("#262626");
    expect(DARK_PALETTE.bgCanvas.toLowerCase()).not.toBe("#000000");
    expect(DARK_PALETTE.bgSurface.toLowerCase()).not.toBe("#000000");

    expect(LIGHT_PALETTE.bgCanvas.toUpperCase()).toBe("#F8F8F7");
    expect(LIGHT_PALETTE.bgRail.toUpperCase()).toBe("#F1F1EF");
    expect(LIGHT_PALETTE.bgSurface.toUpperCase()).toBe("#FFFFFF");
    expect(LIGHT_PALETTE.bgElevated.toUpperCase()).toBe("#F4F4F2");
  });

  it("satisfies WCAG 2.2 AA contrast ratios across all Light theme tokens", () => {
    verifyWcagAa("Light", LIGHT_PALETTE, false);
  });

  it("satisfies WCAG 2.2 AA contrast ratios across all Dark theme tokens", () => {
    verifyWcagAa("Dark", DARK_PALETTE, true);
  });

  it("tokens.css direct audit passes >= 34 verified pairs across light/dark/tint/oklch/non-text", () => {
    const { light, lightOklch, dark, darkOklch, raw } = parseTokensCss();

    // 1. Unified layout, radius, and motion tokens
    expect(DOWNLOAD_ROW_HEIGHT_PX).toBe(56);
    expect(SEGMENT_MAP_BINS).toBe(512);
    expect(requireToken(light, "--vtx-row-height")).toBe("56px");
    expect(requireToken(light, "--vtx-radius-control")).toBe("8px");
    expect(requireToken(light, "--vtx-radius-card")).toBe("10px");
    expect(requireToken(light, "--vtx-radius-modal")).toBe("14px");
    expect(requireToken(light, "--vtx-radius-pill")).toBe("9999px");
    expect(requireToken(light, "--vtx-duration-micro")).toBe("120ms");
    expect(requireToken(light, "--vtx-duration-ui")).toBe("160ms");
    expect(requireToken(light, "--vtx-duration-modal")).toBe("200ms");

    // 2. Reviewer Override: lock --vtx-cta-hover to #a83e14 in BOTH Light and Dark
    expect(requireToken(light, "--vtx-cta-hover").toLowerCase()).toBe("#a83e14");
    expect(requireToken(dark, "--vtx-cta-hover").toLowerCase()).toBe("#a83e14");

    // 3. Copper accent tokens are directly defined in both themes (legacy cyan alias removed in UI-02)
    expect(requireToken(light, "--vtx-brand-copper").toLowerCase()).toBe("#b84314");
    expect(requireToken(dark, "--vtx-brand-copper").toLowerCase()).toBe("#f07844");

    // 4. color-scheme, prefers-color-scheme, and prefers-reduced-motion hygiene
    expect(raw).toMatch(/color-scheme\s*:\s*light/);
    expect(raw).toMatch(/color-scheme\s*:\s*dark/);
    expect(raw).toMatch(/@media\s*\(prefers-color-scheme:\s*dark\)/);
    expect(raw).toMatch(/@media\s*\(prefers-reduced-motion:\s*reduce\)/);

    // 5. Malformed hex/color MUST throw explicit Error (never silently produce NaN)
    expect(() => relativeLuminance("#GGGGGG")).toThrow(Error);
    expect(() => relativeLuminance("#123")).toThrow(Error);
    expect(() => relativeLuminance("not-a-color")).toThrow(Error);
    expect(() => parseCssColor("invalid(1,2,3)")).toThrow(Error);

    // 6. Exhaustive 51-pair direct tokens.css WCAG 2.2 AA audit (hex + rgba + oklch + SC 1.4.11)
    const l = (n: string, bg?: RgbColor): RgbColor => toOpaqueRgb(resolveTokenValue(light, n), bg);
    const d = (n: string, bg?: RgbColor): RgbColor => toOpaqueRgb(resolveTokenValue(dark, n), bg);

    const lSurf = l("--vtx-bg-surface");
    const lElev = l("--vtx-bg-elevated");
    const lCanv = l("--vtx-bg-canvas");
    const lSubRail = l("--vtx-brand-subtle", l("--vtx-bg-rail"));

    const dSurf = d("--vtx-bg-surface");
    const dElev = d("--vtx-bg-elevated");
    const dCanv = d("--vtx-bg-canvas");
    const dSubRail = d("--vtx-brand-subtle", d("--vtx-bg-rail"));
    const termInk = toOpaqueRgb("#f3f3f2");

    const lPriOklch = toOpaqueRgb(requireToken(lightOklch, "--vtx-brand-primary"));
    const lHovOklch = toOpaqueRgb(requireToken(lightOklch, "--vtx-brand-hover"));
    const dPriOklch = toOpaqueRgb(requireToken(darkOklch, "--vtx-brand-primary"));
    const dHovOklch = toOpaqueRgb(requireToken(darkOklch, "--vtx-brand-hover"));

    const pairs: ReadonlyArray<readonly [string, RgbColor, RgbColor, number]> = [
      // Light theme (25 pairs)
      ["L text-primary / bg-canvas", l("--vtx-text-primary"), lCanv, 10],
      ["L text-secondary / bg-elevated", l("--vtx-text-secondary"), lElev, 5.5],
      ["L text-muted / bg-elevated", l("--vtx-text-muted"), lElev, 4.5],
      ["L text-muted / brand-subtle@rail", l("--vtx-text-muted"), lSubRail, 4.5],
      ["L cta-fg / cta-bg", l("--vtx-cta-fg"), l("--vtx-cta-bg"), 4.5],
      ["L cta-fg / cta-hover", l("--vtx-cta-fg"), l("--vtx-cta-hover"), 4.5],
      ["L brand-accent / bg-surface (1.4.11)", l("--vtx-brand-accent"), lSurf, 3],
      ["L brand-accent / bg-canvas (1.4.11)", l("--vtx-brand-accent"), lCanv, 3],
      [
        "L brand-accent / border-subtle (1.4.11)",
        l("--vtx-brand-accent"),
        l("--vtx-border-subtle"),
        3,
      ],
      ["L brand-copper / bg-elevated", l("--vtx-brand-copper"), lElev, 4.5],
      ["L brand-copper / bg-surface", l("--vtx-brand-copper"), lSurf, 4.5],
      [
        "L brand-copper / tint-program@surf",
        l("--vtx-brand-copper"),
        l("--vtx-tint-program", lSurf),
        4.5,
      ],
      [
        "L brand-on-primary / primary (hex)",
        l("--vtx-brand-on-primary"),
        l("--vtx-brand-primary"),
        4.5,
      ],
      ["L brand-on-primary / primary (oklch)", l("--vtx-brand-on-primary"), lPriOklch, 4.5],
      ["L brand-on-primary / hover (oklch)", l("--vtx-brand-on-primary"), lHovOklch, 4.5],
      ["L focus-ring / bg-canvas", l("--vtx-focus-ring"), lCanv, 4.5],
      [
        "L safe-neutral-fg / safe-neutral-bg",
        l("--vtx-safe-neutral-fg"),
        l("--vtx-safe-neutral-bg"),
        10,
      ],
      ["L terminal-ink / bg-terminal", termInk, l("--vtx-bg-terminal"), 10],
      [
        "L status-active / tint-active@surf",
        l("--vtx-status-active"),
        l("--vtx-tint-active", lSurf),
        4.5,
      ],
      [
        "L status-success / tint-success@surf",
        l("--vtx-status-success"),
        l("--vtx-tint-success", lSurf),
        4.5,
      ],
      [
        "L status-warning / tint-warning@surf",
        l("--vtx-status-warning"),
        l("--vtx-tint-warning", lSurf),
        4.5,
      ],
      [
        "L status-danger / tint-danger@surf",
        l("--vtx-status-danger"),
        l("--vtx-tint-danger", lSurf),
        4.5,
      ],
      [
        "L status-on-danger / status-danger",
        l("--vtx-status-on-danger"),
        l("--vtx-status-danger"),
        4.5,
      ],
      ["L cat-video / tint-video@surf", l("--vtx-cat-video"), l("--vtx-tint-video", lSurf), 4.5],
      ["L cat-audio / tint-audio@surf", l("--vtx-cat-audio"), l("--vtx-tint-audio", lSurf), 4.5],
      // Dark theme (26 pairs)
      ["D text-primary / bg-canvas", d("--vtx-text-primary"), dCanv, 10],
      ["D text-secondary / bg-elevated", d("--vtx-text-secondary"), dElev, 5.5],
      ["D text-muted / bg-elevated", d("--vtx-text-muted"), dElev, 4.5],
      ["D text-muted / brand-subtle@rail", d("--vtx-text-muted"), dSubRail, 4.5],
      ["D cta-fg / cta-bg", d("--vtx-cta-fg"), d("--vtx-cta-bg"), 4.5],
      ["D cta-fg / cta-hover", d("--vtx-cta-fg"), d("--vtx-cta-hover"), 4.5],
      [
        "D brand-accent / border-subtle (1.4.11)",
        d("--vtx-brand-accent"),
        d("--vtx-border-subtle"),
        3,
      ],
      ["D brand-accent / bg-surface (1.4.11)", d("--vtx-brand-accent"), dSurf, 3],
      ["D brand-accent / bg-canvas (1.4.11)", d("--vtx-brand-accent"), dCanv, 3],
      ["D brand-primary (hex) / bg-elevated", d("--vtx-brand-primary"), dElev, 4.5],
      ["D brand-primary (hex) / subtle@rail", d("--vtx-brand-primary"), dSubRail, 4.5],
      ["D brand-primary (oklch) / bg-elevated", dPriOklch, dElev, 4.5],
      [
        "D brand-on-primary / primary (hex)",
        d("--vtx-brand-on-primary"),
        d("--vtx-brand-primary"),
        4.5,
      ],
      ["D brand-on-primary / primary (oklch)", d("--vtx-brand-on-primary"), dPriOklch, 4.5],
      ["D brand-on-primary / hover (oklch)", d("--vtx-brand-on-primary"), dHovOklch, 4.5],
      [
        "D brand-copper / tint-program",
        d("--vtx-brand-copper"),
        d("--vtx-tint-program", dSurf),
        4.5,
      ],
      ["D focus-ring / bg-elevated", d("--vtx-focus-ring"), dElev, 4.5],
      [
        "D safe-neutral-fg / safe-neutral-bg",
        d("--vtx-safe-neutral-fg"),
        d("--vtx-safe-neutral-bg"),
        10,
      ],
      ["D terminal-ink / bg-terminal", termInk, d("--vtx-bg-terminal"), 10],
      [
        "D status-on-danger / status-danger",
        d("--vtx-status-on-danger"),
        d("--vtx-status-danger"),
        6.5,
      ],
      [
        "D status-active / tint-active@surf",
        d("--vtx-status-active"),
        d("--vtx-tint-active", dSurf),
        4.5,
      ],
      [
        "D status-success / tint-success@surf",
        d("--vtx-status-success"),
        d("--vtx-tint-success", dSurf),
        4.5,
      ],
      [
        "D status-warning / tint-warning@surf",
        d("--vtx-status-warning"),
        d("--vtx-tint-warning", dSurf),
        4.5,
      ],
      [
        "D status-danger / tint-danger@surf",
        d("--vtx-status-danger"),
        d("--vtx-tint-danger", dSurf),
        4.5,
      ],
      ["D cat-video / tint-video@surf", d("--vtx-cat-video"), d("--vtx-tint-video", dSurf), 4.5],
      ["D cat-audio / tint-audio@surf", d("--vtx-cat-audio"), d("--vtx-tint-audio", dSurf), 4.5],
    ];

    expect(pairs.length).toBeGreaterThanOrEqual(34);
    for (const [label, fg, bg, minRatio] of pairs) {
      expect(contrastRatioRgb(fg, bg), label).toBeGreaterThanOrEqual(minRatio);
    }
  });
});

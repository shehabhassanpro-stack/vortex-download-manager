import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DARK_PALETTE,
  DOWNLOAD_ROW_HEIGHT_PX,
  LIGHT_PALETTE,
  RADIUS_PX,
  alphaBlendRgb,
  contrastRatio,
  contrastRatioRgb,
  parseCssColor,
  relativeLuminance,
  type RgbColor,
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

function verifyWcagAa(name: string, palette: ThemePalette): void {
  const surfaces = [palette.bgCanvas, palette.bgSurface, palette.bgElevated];

  for (const bg of surfaces) {
    expect(
      contrastRatio(palette.textPrimary, bg),
      `${name}: textPrimary on ${bg}`,
    ).toBeGreaterThanOrEqual(10);

    expect(
      contrastRatio(palette.textSecondary, bg),
      `${name}: textSecondary on ${bg}`,
    ).toBeGreaterThanOrEqual(5.5);

    expect(
      contrastRatio(palette.textMuted, bg),
      `${name}: textMuted on ${bg}`,
    ).toBeGreaterThanOrEqual(4.5);

    expect(
      contrastRatio(palette.statusActive, bg),
      `${name}: statusActive on ${bg}`,
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(palette.statusSuccess, bg),
      `${name}: statusSuccess on ${bg}`,
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(palette.statusWarning, bg),
      `${name}: statusWarning on ${bg}`,
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(palette.statusDanger, bg),
      `${name}: statusDanger on ${bg}`,
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(palette.statusQueued, bg),
      `${name}: statusQueued on ${bg}`,
    ).toBeGreaterThanOrEqual(4.5);
  }

  expect(
    contrastRatio(palette.brandOnPrimary, palette.brandPrimary),
    `${name}: brandOnPrimary on brandPrimary`,
  ).toBeGreaterThanOrEqual(4.5);
  expect(
    contrastRatio(palette.statusOnDanger, palette.statusDanger),
    `${name}: statusOnDanger on statusDanger`,
  ).toBeGreaterThanOrEqual(4.5);
}

describe("@vortex/design-tokens WCAG 2.2 AA & Anti-Halation invariants (C4-033 / W4-R4-20)", () => {
  it("avoids pure black #000000 in Dark Mode (anti-halation OLED rule)", () => {
    expect(DARK_PALETTE.bgCanvas.toLowerCase()).not.toBe("#000000");
    expect(DARK_PALETTE.bgSurface.toLowerCase()).not.toBe("#000000");
  });

  it("satisfies WCAG 2.2 AA contrast ratios across all Light theme tokens", () => {
    verifyWcagAa("Light", LIGHT_PALETTE);
  });

  it("satisfies WCAG 2.2 AA contrast ratios across all Dark theme tokens", () => {
    verifyWcagAa("Dark", DARK_PALETTE);
  });

  it("tokens.css direct audit passes >= 4.5:1 across all light/dark/tint/oklch pairs and rejects malformed hex", () => {
    const { light, lightOklch, dark, darkOklch, raw } = parseTokensCss();

    // 1. Unified row height & radius tokens matching tokens.css 1:1
    expect(DOWNLOAD_ROW_HEIGHT_PX).toBe(56);
    expect(requireToken(light, "--vtx-row-height")).toBe("56px");
    expect(RADIUS_PX).toEqual({ control: 8, card: 10, modal: 14, pill: 9999 });
    expect(requireToken(light, "--vtx-radius-control")).toBe("8px");
    expect(requireToken(light, "--vtx-radius-card")).toBe("10px");
    expect(requireToken(light, "--vtx-radius-modal")).toBe("14px");
    expect(requireToken(light, "--vtx-radius-pill")).toBe("9999px");

    // 2. color-scheme & prefers-color-scheme fallback present
    expect(raw).toMatch(/color-scheme\s*:\s*light/);
    expect(raw).toMatch(/color-scheme\s*:\s*dark/);
    expect(raw).toMatch(/@media\s*\(prefers-color-scheme:\s*dark\)/);

    // 3. Malformed hex/color MUST throw explicit Error (never silently produce NaN)
    expect(() => relativeLuminance("#GGGGGG")).toThrow(Error);
    expect(() => relativeLuminance("#123")).toThrow(Error);
    expect(() => relativeLuminance("not-a-color")).toThrow(Error);
    expect(() => parseCssColor("invalid(1,2,3)")).toThrow(Error);

    // 4. Exhaustive 29-pair direct tokens.css WCAG 2.2 AA audit (hex + rgba alpha-blending + oklch)
    const lightRgb = (name: string, bg?: RgbColor): RgbColor =>
      toOpaqueRgb(requireToken(light, name), bg);
    const darkRgb = (name: string, bg?: RgbColor): RgbColor =>
      toOpaqueRgb(requireToken(dark, name), bg);

    const lightSurface = lightRgb("--vtx-bg-surface");
    const lightElevated = lightRgb("--vtx-bg-elevated");
    const lightCanvas = lightRgb("--vtx-bg-canvas");
    const lightRail = lightRgb("--vtx-bg-rail");
    const lightSubtleOnRail = lightRgb("--vtx-brand-subtle", lightRail);

    const darkSurface = darkRgb("--vtx-bg-surface");
    const darkElevated = darkRgb("--vtx-bg-elevated");
    const darkCanvas = darkRgb("--vtx-bg-canvas");
    const darkRail = darkRgb("--vtx-bg-rail");
    const darkSubtleOnRail = darkRgb("--vtx-brand-subtle", darkRail);

    const lightPrimaryOklch = toOpaqueRgb(requireToken(lightOklch, "--vtx-brand-primary"));
    const darkPrimaryOklch = toOpaqueRgb(requireToken(darkOklch, "--vtx-brand-primary"));

    const pairs: ReadonlyArray<readonly [string, RgbColor, RgbColor, number]> = [
      // Light theme (15 pairs)
      ["Light text-primary / bg-canvas", lightRgb("--vtx-text-primary"), lightCanvas, 10],
      ["Light text-muted / bg-canvas", lightRgb("--vtx-text-muted"), lightCanvas, 4.5],
      [
        "Light text-muted / brand-subtle@rail",
        lightRgb("--vtx-text-muted"),
        lightSubtleOnRail,
        4.5,
      ],
      ["Light brand-cyan / bg-elevated", lightRgb("--vtx-brand-cyan"), lightElevated, 4.5],
      ["Light brand-cyan / bg-surface", lightRgb("--vtx-brand-cyan"), lightSurface, 4.5],
      [
        "Light brand-cyan / tint-program@surface",
        lightRgb("--vtx-brand-cyan"),
        lightRgb("--vtx-tint-program", lightSurface),
        4.5,
      ],
      [
        "Light brand-on-primary / brand-primary (hex)",
        lightRgb("--vtx-brand-on-primary"),
        lightRgb("--vtx-brand-primary"),
        4.5,
      ],
      [
        "Light brand-on-primary / brand-primary (oklch)",
        lightRgb("--vtx-brand-on-primary"),
        lightPrimaryOklch,
        4.5,
      ],
      [
        "Light status-active / tint-active@surface",
        lightRgb("--vtx-status-active"),
        lightRgb("--vtx-tint-active", lightSurface),
        4.5,
      ],
      [
        "Light status-success / tint-success@surface",
        lightRgb("--vtx-status-success"),
        lightRgb("--vtx-tint-success", lightSurface),
        4.5,
      ],
      [
        "Light status-warning / tint-warning@surface",
        lightRgb("--vtx-status-warning"),
        lightRgb("--vtx-tint-warning", lightSurface),
        4.5,
      ],
      [
        "Light status-danger / tint-danger@surface",
        lightRgb("--vtx-status-danger"),
        lightRgb("--vtx-tint-danger", lightSurface),
        4.5,
      ],
      [
        "Light status-on-danger / status-danger",
        lightRgb("--vtx-status-on-danger"),
        lightRgb("--vtx-status-danger"),
        4.5,
      ],
      [
        "Light cat-video / tint-video@surface",
        lightRgb("--vtx-cat-video"),
        lightRgb("--vtx-tint-video", lightSurface),
        4.5,
      ],
      [
        "Light cat-audio / tint-audio@surface",
        lightRgb("--vtx-cat-audio"),
        lightRgb("--vtx-tint-audio", lightSurface),
        4.5,
      ],
      // Dark theme (14 pairs)
      ["Dark text-primary / bg-canvas", darkRgb("--vtx-text-primary"), darkCanvas, 10],
      ["Dark text-muted / bg-elevated", darkRgb("--vtx-text-muted"), darkElevated, 4.5],
      ["Dark brand-primary (hex) / bg-elevated", darkRgb("--vtx-brand-primary"), darkElevated, 4.5],
      [
        "Dark brand-primary (hex) / brand-subtle@rail",
        darkRgb("--vtx-brand-primary"),
        darkSubtleOnRail,
        4.5,
      ],
      ["Dark brand-primary (oklch) / bg-elevated", darkPrimaryOklch, darkElevated, 4.5],
      [
        "Dark brand-on-primary / brand-primary (hex)",
        darkRgb("--vtx-brand-on-primary"),
        darkRgb("--vtx-brand-primary"),
        4.5,
      ],
      [
        "Dark brand-on-primary / brand-primary (oklch)",
        darkRgb("--vtx-brand-on-primary"),
        darkPrimaryOklch,
        4.5,
      ],
      [
        "Dark status-on-danger / status-danger",
        darkRgb("--vtx-status-on-danger"),
        darkRgb("--vtx-status-danger"),
        6.5,
      ],
      [
        "Dark status-active / tint-active@surface",
        darkRgb("--vtx-status-active"),
        darkRgb("--vtx-tint-active", darkSurface),
        4.5,
      ],
      [
        "Dark status-success / tint-success@surface",
        darkRgb("--vtx-status-success"),
        darkRgb("--vtx-tint-success", darkSurface),
        4.5,
      ],
      [
        "Dark status-warning / tint-warning@surface",
        darkRgb("--vtx-status-warning"),
        darkRgb("--vtx-tint-warning", darkSurface),
        4.5,
      ],
      [
        "Dark status-danger / tint-danger@surface",
        darkRgb("--vtx-status-danger"),
        darkRgb("--vtx-tint-danger", darkSurface),
        4.5,
      ],
      [
        "Dark cat-video / tint-video@surface",
        darkRgb("--vtx-cat-video"),
        darkRgb("--vtx-tint-video", darkSurface),
        4.5,
      ],
      [
        "Dark cat-audio / tint-audio@surface",
        darkRgb("--vtx-cat-audio"),
        darkRgb("--vtx-tint-audio", darkSurface),
        4.5,
      ],
    ];

    expect(pairs.length).toBeGreaterThanOrEqual(23);
    for (const [label, fg, bg, minRatio] of pairs) {
      expect(contrastRatioRgb(fg, bg), label).toBeGreaterThanOrEqual(minRatio);
    }
  });
});

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkCssText } from "../../../../../../scripts/check-css-logical.mjs";
import { ensureI18n } from "../i18n/index.js";
import { VortexErrorBoundary } from "./ErrorBoundaries.js";
import { FileTypeBadge } from "./FileTypeBadge.js";
import { SpeedChartCanvas } from "./SpeedChartCanvas.js";
import { SpeedSparkline } from "./SpeedSparkline.js";
import { VortexLogo } from "./VortexLogo.js";
import { DegradedModeBanner, VtxErrorCard } from "./VtxErrorCard.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const uiRoot = path.resolve(currentDir, "../../..");

describe("Shared UI Hardening, CSP, WCAG 2.2 AA & Boot Hydration (C4-016, C4-030, C4-031)", () => {
  afterEach(async () => {
    await ensureI18n().changeLanguage("en");
    vi.restoreAllMocks();
  });

  it("dark danger button, focus-visible outlines, 24px chip targets, logical CSS and pre-paint hydration pass WCAG 2.2 AA (C4-016 / W4-R4-08)", () => {
    const modularCssFiles = [
      "src/styles/index.css",
      "src/styles/base.css",
      "src/styles/layout.css",
      "src/styles/controls.css",
      "src/styles/badges.css",
      "src/styles/overlays.css",
      "src/features/downloads/downloads.css",
      "src/features/capture/capture.css",
      "src/features/progress/progress.css",
      "src/features/settings/settings.css",
      "src/features/diagnostics/diagnostics.css",
    ];
    const stylesCss = modularCssFiles
      .map((rel) => fs.readFileSync(path.resolve(uiRoot, rel), "utf8"))
      .join("\n");
    const sharedUiCss = fs.readFileSync(
      path.resolve(uiRoot, "src/shared/ui/shared-ui.css"),
      "utf8",
    );
    const indexHtml = fs.readFileSync(path.resolve(uiRoot, "index.html"), "utf8");
    const bootScriptPath = path.resolve(uiRoot, "public/boot-theme.js");

    // 1. Dark .vtx-btn-danger uses --vtx-status-on-danger (not hardcoded #ffffff)
    const dangerRule = /\.vtx-btn-danger\s*\{[^}]*\}/.exec(stylesCss)?.[0] ?? "";
    expect(dangerRule).toContain("var(--vtx-status-on-danger)");
    expect(dangerRule).not.toContain("#ffffff");

    // 2. Zero outline: none on inputs (High-Contrast safe) + focus-visible coverage + 100% logical CSS
    expect(stylesCss).not.toMatch(/outline\s*:\s*none\b/i);
    expect(stylesCss).toContain(".vtx-row:focus-visible");
    expect(stylesCss).toContain(".vtx-chip-remove:focus-visible");
    expect(stylesCss).toContain(".vtx-input:focus-visible");
    expect(stylesCss).toContain(".vtx-search-input:focus-visible");
    for (const rel of modularCssFiles) {
      const content = fs.readFileSync(path.resolve(uiRoot, rel), "utf8");
      expect(checkCssText(content, `apps/desktop/ui/${rel}`)).toEqual([]);
    }
    expect(checkCssText(sharedUiCss, "apps/desktop/ui/src/shared/ui/shared-ui.css")).toEqual([]);

    // 2b. C4-017 token hygiene: DEBUG/TRACE log badges, valid .vtx-pill-danger border, --vtx-font-mono & radii tokens
    expect(stylesCss).toContain(".vtx-log-level-debug");
    expect(stylesCss).toContain(".vtx-log-level-trace");
    const pillDangerRule = /\.vtx-pill-danger\s*\{[^}]*\}/.exec(stylesCss)?.[0] ?? "";
    expect(pillDangerRule).toContain("border: 1px solid var(--vtx-status-danger)");
    expect(pillDangerRule).toContain("var(--vtx-tint-danger)");
    const digestCodeRule = /\.vtx-digest-code\s*\{[^}]*\}/.exec(stylesCss)?.[0] ?? "";
    expect(digestCodeRule).toContain("var(--vtx-font-mono)");
    expect(digestCodeRule).not.toContain("ui-monospace");

    // 3. .vtx-chip-remove meets WCAG 2.2 SC 2.5.8 (>= 24x24px)
    const chipRemoveRule = /\.vtx-chip-remove\s*\{[^}]*\}/.exec(stylesCss)?.[0] ?? "";
    expect(chipRemoveRule).toMatch(/min-inline-size\s*:\s*24px/);
    expect(chipRemoveRule).toMatch(/min-block-size\s*:\s*24px/);

    // 4. CSP-safe external /boot-theme.js referenced in index.html & hydrates lang/dir/theme synchronously
    expect(indexHtml).toContain('<script src="/boot-theme.js"></script>');
    expect(indexHtml).not.toContain("Wireframe Preview");
    expect(fs.existsSync(bootScriptPath)).toBe(true);

    const bootCode = fs.readFileSync(bootScriptPath, "utf8");
    const dom = new JSDOM(
      `<!doctype html><html lang="en" dir="ltr" data-theme="dark"><head></head><body></body></html>`,
      { url: "http://tauri.localhost/", runScripts: "outside-only" },
    );
    dom.window.localStorage.setItem(
      "vtx-boot-prefs",
      JSON.stringify({ theme: "light", language: "ar" }),
    );
    dom.window.eval(bootCode);
    expect(dom.window.document.documentElement.lang).toBe("ar");
    expect(dom.window.document.documentElement.dir).toBe("rtl");
    expect(dom.window.document.documentElement.getAttribute("data-theme")).toBe("light");

    // 5. Strict R4-T01 style-src 'self' CSP: zero inline style= attributes across all R4-T03 TSX/HTML files
    const cspAuditedFiles = [
      path.resolve(uiRoot, "index.html"),
      path.resolve(uiRoot, "src/shared/ui/ErrorBoundaries.tsx"),
      path.resolve(uiRoot, "src/shared/ui/VtxErrorCard.tsx"),
      path.resolve(uiRoot, "src/shared/ui/FileTypeBadge.tsx"),
      path.resolve(uiRoot, "src/shared/ui/SpeedChartCanvas.tsx"),
      path.resolve(uiRoot, "src/shared/ui/SpeedSparkline.tsx"),
      path.resolve(uiRoot, "src/shared/ui/VortexLogo.tsx"),
      path.resolve(uiRoot, "src/shared/security/ExecutableLaunchDialog.tsx"),
    ];
    for (const file of cspAuditedFiles) {
      const content = fs
        .readFileSync(file, "utf8")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/<!--[\s\S]*?-->/g, "")
        .replace(/\/\/[^\n]*/g, "");
      expect(content, `Inline style= attribute forbidden by R4-T01 CSP in ${file}`).not.toMatch(
        /\bstyle\s*=/,
      );
    }
  });

  it("VortexErrorBoundary localizes and redacts errors; VtxErrorCard awaits clipboard and blocks i18next option injection (C4-030 / W4-R4-17)", async () => {
    const i18n = ensureI18n();
    await i18n.changeLanguage("en");

    const dom = new JSDOM(
      `<!doctype html><html lang="en" dir="ltr"><body><div id="root"></div></body></html>`,
      { url: "http://tauri.localhost/" },
    );
    const actGlobal = globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean | undefined };
    const prevAct = actGlobal.IS_REACT_ACT_ENVIRONMENT;
    const prevWin = globalThis.window;
    const prevDoc = globalThis.document;
    const prevNav = globalThis.navigator;
    actGlobal.IS_REACT_ACT_ENVIRONMENT = true;
    Object.defineProperty(globalThis, "window", { value: dom.window, configurable: true });
    Object.defineProperty(globalThis, "document", {
      value: dom.window.document,
      configurable: true,
    });
    Object.defineProperty(globalThis, "navigator", {
      value: dom.window.navigator,
      configurable: true,
    });

    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);

    try {
      const container = dom.window.document.getElementById("root");
      if (container === null) {
        throw new Error("Missing #root mount container");
      }
      const root = createRoot(container);

      const Boom = (): never => {
        throw new Error(
          "Auth Bearer SECRET_JWT_TOKEN_12345 at C:\\Users\\Alice\\Downloads\\file.exe",
        );
      };
      const reportSpy = vi.fn().mockResolvedValue("0192f3a4-0000-7000-8000-000000000111");

      await act(async () => {
        root.render(
          createElement(
            VortexErrorBoundary,
            { featureName: "DownloadsPanel", isRoot: true, onReportError: reportSpy },
            createElement(Boom),
          ),
        );
      });

      const boundaryHtml = container.innerHTML;
      expect(boundaryHtml).not.toContain("SECRET_JWT_TOKEN_12345");
      expect(boundaryHtml).not.toContain("Alice");
      expect(boundaryHtml).toContain("[REDACTED]");
      expect(boundaryHtml).not.toContain("حدث خطأ");
      expect(boundaryHtml).toContain('dir="ltr"');
      expect(reportSpy).toHaveBeenCalledTimes(1);
      expect(reportSpy.mock.calls[0]?.[1]).not.toContain("SECRET_JWT_TOKEN_12345");

      // Test VtxErrorCard in Arabic with adversarial i18next option injection + rejecting clipboard
      await i18n.changeLanguage("ar");
      const writeTextReject = vi.fn().mockRejectedValue(new Error("Clipboard denied"));
      Object.defineProperty(dom.window.navigator, "clipboard", {
        value: { writeText: writeTextReject },
        configurable: true,
      });

      await act(async () => {
        root.render(
          createElement(VtxErrorCard, {
            error: {
              code: "VTX-SEC-001",
              category: "Security",
              recoverability: { kind: "Permanent" },
              userMessageKey: "errors.VTX-SEC-001",
              messageParams: { lng: "en", ns: "bogus", defaultValue: "HIJACKED" },
              suggestedActions: ["Retry", "CopyDiagnostics"],
              technicalDetail: "Path traversal blocked",
              traceId: "0192f3a4-0000-7000-8000-000000000999",
            },
          }),
        );
      });

      const cardEl = container.querySelector('[role="region"]');
      expect(cardEl).not.toBeNull();
      expect(cardEl?.getAttribute("aria-live")).toBe("assertive");
      expect(container.textContent).toContain("تم حجب");
      expect(container.textContent).not.toContain("HIJACKED");
      expect(container.textContent).not.toContain("Blocked by Vortex security policy");

      // Non-CopyDiagnostics buttons are disabled when onAction is omitted
      const retryBtn = container.querySelector<HTMLButtonElement>('[data-action="Retry"]');
      expect(retryBtn?.disabled).toBe(true);

      const copyBtn = container.querySelector<HTMLButtonElement>('[data-action="CopyDiagnostics"]');
      expect(copyBtn).not.toBeNull();
      await act(async () => {
        copyBtn?.click();
        await Promise.resolve();
      });
      expect(writeTextReject).toHaveBeenCalledTimes(1);
      expect(copyBtn?.textContent).not.toContain("تم النسخ");

      // Successful clipboard write transitions to "Copied"
      const writeTextOk = vi.fn().mockResolvedValue(undefined);
      Object.defineProperty(dom.window.navigator, "clipboard", {
        value: { writeText: writeTextOk },
        configurable: true,
      });
      await act(async () => {
        copyBtn?.click();
        await Promise.resolve();
      });
      expect(writeTextOk).toHaveBeenCalledTimes(1);
      expect(copyBtn?.textContent).toContain("تم النسخ");

      // Expand Tier-3 details and check dir="ltr" on .vtx-ltr-isolate
      const toggleBtn = container.querySelector<HTMLButtonElement>("[aria-expanded]");
      await act(async () => {
        toggleBtn?.click();
      });
      expect(toggleBtn?.getAttribute("aria-controls")).toBeTruthy();
      const ltrNodes = container.querySelectorAll(".vtx-ltr-isolate");
      expect(ltrNodes.length).toBeGreaterThan(0);
      for (const node of ltrNodes) {
        expect(node.getAttribute("dir")).toBe("ltr");
      }

      // Direct mounted coverage for DegradedModeBanner (C4-036)
      const onRetry = vi.fn();
      await act(async () => {
        root.render(createElement(DegradedModeBanner, { visible: false, onRetry }));
      });
      expect(container.querySelector(".vtx-degraded-banner")).toBeNull();

      await act(async () => {
        root.render(createElement(DegradedModeBanner, { visible: true, onRetry }));
      });
      const degradedBanner = container.querySelector('[role="status"]');
      expect(degradedBanner).not.toBeNull();
      expect(degradedBanner?.getAttribute("aria-live")).toBe("polite");
      const retryBannerBtn = degradedBanner?.querySelector<HTMLButtonElement>("button");
      expect(retryBannerBtn).not.toBeNull();
      await act(async () => {
        retryBannerBtn?.click();
      });
      expect(onRetry).toHaveBeenCalledTimes(1);

      await act(async () => {
        root.unmount();
      });
    } finally {
      consoleErrorSpy.mockRestore();
      actGlobal.IS_REACT_ACT_ENVIRONMENT = prevAct;
      Object.defineProperty(globalThis, "window", { value: prevWin, configurable: true });
      Object.defineProperty(globalThis, "document", { value: prevDoc, configurable: true });
      Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
    }
  });

  it("FileTypeBadge prioritizes executable risk; charts plot finite points on NaN/Infinity; SpeedSparkline uses canvas; VortexLogo uses tokens (C4-031 / W4-R4-18)", async () => {
    // 1. Renamed executable inside compressed category MUST render executable badge, not archive
    const badgeHtml = renderToStaticMarkup(
      createElement(FileTypeBadge, {
        categoryId: "compressed",
        fileName: "installer.exe",
        size: "md",
      }),
    );
    expect(badgeHtml).toContain("vtx-file-badge-program");
    expect(badgeHtml).not.toContain("vtx-file-badge-archive");
    expect(badgeHtml).toContain('stroke-width="1.75"');
    expect(badgeHtml).not.toContain("style=");

    // 2. Video badge uses CSS class (no hardcoded #a78bfa or inline style); bz2 recognized as archive
    const videoHtml = renderToStaticMarkup(
      createElement(FileTypeBadge, { categoryId: "video", fileName: "clip.mp4" }),
    );
    expect(videoHtml).toContain("vtx-file-badge-video");
    expect(videoHtml).not.toContain("#a78bfa");
    expect(videoHtml).not.toContain("style=");

    const bz2Html = renderToStaticMarkup(
      createElement(FileTypeBadge, { categoryId: "other", fileName: "source.tar.bz2" }),
    );
    expect(bz2Html).toContain("vtx-file-badge-archive");

    // 3. SpeedSparkline renders on <canvas> (0 SVG DOM mutation at 10 Hz) with finite plotted points
    const sparkHtml = renderToStaticMarkup(
      createElement(SpeedSparkline, { samples: [Number.NaN, Number.POSITIVE_INFINITY, 5_000_000] }),
    );
    expect(sparkHtml).toContain("<canvas");
    expect(sparkHtml).not.toContain("<svg");
    expect(sparkHtml).not.toContain("style=");

    // 4. Mounted canvas draw test proving zero NaN/Infinity coordinates on SpeedChartCanvas & SpeedSparkline
    const dom = new JSDOM(`<!doctype html><html><body><div id="root"></div></body></html>`, {
      url: "http://tauri.localhost/",
    });
    const actGlobal = globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean | undefined };
    const prevAct = actGlobal.IS_REACT_ACT_ENVIRONMENT;
    const prevWin = globalThis.window;
    const prevDoc = globalThis.document;
    actGlobal.IS_REACT_ACT_ENVIRONMENT = true;
    Object.defineProperty(globalThis, "window", { value: dom.window, configurable: true });
    Object.defineProperty(globalThis, "document", {
      value: dom.window.document,
      configurable: true,
    });

    const plottedCoords: Array<readonly [number, number]> = [];
    const fakeCtx = {
      setTransform: vi.fn(),
      clearRect: vi.fn(),
      fillRect: vi.fn(),
      beginPath: vi.fn(),
      moveTo: vi.fn((x: number, y: number) => plottedCoords.push([x, y])),
      lineTo: vi.fn((x: number, y: number) => plottedCoords.push([x, y])),
      closePath: vi.fn(),
      stroke: vi.fn(),
      fill: vi.fn(),
      save: vi.fn(),
      restore: vi.fn(),
      createLinearGradient: vi.fn(() => ({ addColorStop: vi.fn() })),
    };

    Object.defineProperty(dom.window.HTMLCanvasElement.prototype, "getContext", {
      value: () => fakeCtx,
      configurable: true,
    });
    Object.defineProperty(dom.window, "requestAnimationFrame", {
      value: (cb: FrameRequestCallback) => {
        cb(0);
        return 1;
      },
      configurable: true,
    });

    try {
      const container = dom.window.document.getElementById("root");
      if (container === null) throw new Error("Missing #root");
      const root = createRoot(container);

      await act(async () => {
        root.render(
          createElement(
            "div",
            null,
            createElement(SpeedChartCanvas, {
              samplesBps: [Number.NaN, Number.POSITIVE_INFINITY, -100, 5_000_000],
              theme: "dark",
              ariaLabel: "Speed chart",
            }),
            createElement(SpeedSparkline, {
              samples: [4_000_000],
            }),
          ),
        );
      });

      expect(plottedCoords.length).toBeGreaterThanOrEqual(4);
      for (const [x, y] of plottedCoords) {
        expect(Number.isFinite(x), `Non-finite canvas X: ${x}`).toBe(true);
        expect(Number.isFinite(y), `Non-finite canvas Y: ${y}`).toBe(true);
      }

      await act(async () => {
        root.unmount();
      });
    } finally {
      actGlobal.IS_REACT_ACT_ENVIRONMENT = prevAct;
      Object.defineProperty(globalThis, "window", { value: prevWin, configurable: true });
      Object.defineProperty(globalThis, "document", { value: prevDoc, configurable: true });
    }

    // 5. VortexLogo binds fills to CSS custom properties and preserves aria-hidden
    const logoHtml = renderToStaticMarkup(createElement(VortexLogo, { size: 32 }));
    expect(logoHtml).toContain('aria-hidden="true"');
    expect(logoHtml).toContain("var(--vtx-");
  });
});

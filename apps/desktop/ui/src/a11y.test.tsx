import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import axe from "axe-core";
import { Linter } from "eslint";
import { JSDOM } from "jsdom";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import eslintConfig from "../../../../eslint.config.mjs";
import {
  checkCssText,
  checkEmbeddedTsCss,
  runWorkspaceCssLogicalCheck,
} from "../../../../scripts/check-css-logical.mjs";
import { App } from "./App.js";
import type { StagedDownloadDto } from "./bindings/client.js";
import { SmartConfirmModal } from "./features/capture/SmartConfirmModal.js";
import { DiagnosticsPanel } from "./features/diagnostics/DiagnosticsPanel.js";
import { SettingsModal } from "./features/settings/SettingsModal.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));

async function assertZeroAxeViolations(markup: string, wrapInMain = false): Promise<void> {
  const bodyContent = wrapInMain ? `<main>${markup}</main>` : markup;
  const dom = new JSDOM(
    `<!doctype html><html lang="ar" dir="rtl" data-theme="dark"><head><title>Vortex</title></head><body>${bodyContent}</body></html>`,
    { pretendToBeVisual: true },
  );

  const results = await axe.run(dom.window.document.documentElement, {
    rules: {
      // Color contrast is verified mathematically in @vortex/design-tokens contrast.test.ts
      "color-contrast": { enabled: false },
    },
  });

  expect(results.violations).toEqual([]);
}

const SAMPLE_DANGER_STAGED: StagedDownloadDto = {
  staged_id: "0192f3a4-0000-7000-8000-000000000888",
  url: "https://sketchy-cdn.example/video.mp4",
  display_url: "https://sketchy-cdn.example/video.mp4",
  suggested_file_name: "Movie.2026.mp4.exe",
  category_id: "programs",
  suggested_save_dir: "D:/Downloads/Programs",
  total_size: 4_194_304,
  supports_range: true,
  free_disk_bytes: 200_000_000_000,
  security: {
    risk_level: "danger",
    warnings: ["executable_masquerade", "high_risk_executable", "cross_origin_ad_redirect"],
    detected_signature: "PE_EXE",
    block_auto_start: true,
    block_enter_shortcut: true,
    origin_host: "sketchy-cdn.example",
    referrer_host: "free-movies.example",
    cross_origin_redirected: true,
  },
  duplicate: null,
  source: "determining-filename",
  burst_quarantined: true,
  created_at_ms: 1_764_000_000_000,
  expires_at_ms: 1_764_000_120_000,
};

describe("WCAG 2.2 AA (axe-core) & RTL CSS Logical Properties guard", () => {
  it("passes axe-core WCAG 2.2 AA audit with 0 violations on Main Edge-to-Edge UI", async () => {
    const markup = renderToStaticMarkup(createElement(App));
    await assertZeroAxeViolations(markup);
  });

  it("passes axe-core WCAG 2.2 AA audit on SmartConfirmModal (Danger Masquerade + Burst Quarantine)", async () => {
    const markup = renderToStaticMarkup(
      createElement(SmartConfirmModal, {
        stagedQueue: [SAMPLE_DANGER_STAGED, { ...SAMPLE_DANGER_STAGED, staged_id: "second-id" }],
        manualMode: false,
        standaloneWindow: true,
        onConfirmed: () => undefined,
        onDiscardStaged: async () => undefined,
        onDiscardAllStaged: async () => undefined,
        onBlockHost: async () => undefined,
        onCloseManual: () => undefined,
      }),
    );
    expect(markup).toContain("sketchy-cdn.example");
    await assertZeroAxeViolations(markup);
  });

  it("passes axe-core WCAG 2.2 AA audit on SettingsModal and DiagnosticsPanel", async () => {
    const settingsMarkup = renderToStaticMarkup(
      createElement(SettingsModal, {
        config: {
          schema_version: 1,
          max_connections_per_download: 8,
          max_concurrent_downloads: 3,
          checkpoint_interval_secs: 20,
          idle_timeout_secs: 30,
          max_retries: 10,
          min_free_disk_bytes: 268_435_456,
          default_download_dir: "D:/Downloads",
          auto_start_handoff: false,
          warm_instant_webview: false,
          prevent_sleep_while_active: true,
          clipboard_monitor_enabled: true,
          theme: "dark",
          language: "ar",
          global_speed_limit_bps: null,
          capture_rules: {
            enabled: true,
            min_file_size_bytes: 1_048_576,
            extensions: ["zip"],
            mime_types: ["application/zip"],
            excluded_hosts: ["localhost"],
            capture_in_incognito: false,
          },
          feature_flags: {
            enable_http3: false,
            enable_ledbat: false,
            enable_wasm_plugins: false,
            enable_youtube_hybrid: false,
          },
        },
        theme: "dark",
        onChangeTheme: () => undefined,
        onChangeLanguage: () => undefined,
        onSave: async () => undefined,
        onClose: () => undefined,
      }),
    );
    await assertZeroAxeViolations(settingsMarkup, true);

    const diagMarkup = renderToStaticMarkup(createElement(DiagnosticsPanel));
    await assertZeroAxeViolations(diagMarkup, true);
  });

  it("enforces zero physical left/right declarations across CSS files", () => {
    const cssFiles = [
      path.resolve(currentDir, "styles.css"),
      path.resolve(currentDir, "../../../../packages/design-tokens/tokens.css"),
      path.resolve(currentDir, "../../../../extension/src/entrypoints/popup/style.css"),
      path.resolve(currentDir, "../../../../extension/src/entrypoints/options/style.css"),
    ];

    const bannedPhysicalCss =
      /(?:margin|padding|border)-(?:left|right)\s*:|text-align\s*:\s*(?:left|right)|float\s*:\s*(?:left|right)/i;

    for (const file of cssFiles) {
      if (!fs.existsSync(file)) continue;
      const text = fs.readFileSync(file, "utf8");
      expect(
        bannedPhysicalCss.test(text),
        `Found banned physical left/right CSS property in ${file}`,
      ).toBe(false);
    }
  });

  it("ESLint vortex-rtl/no-physical-directions blocks physical classes, extracted styles, dynamic className & vanilla DOM (W0-G06)", () => {
    const repoRoot = path.resolve(currentDir, "../../../..");
    const linter = new Linter({ configType: "flat", cwd: repoRoot });

    const rtlErrors = (code: string, filename = "apps/desktop/ui/src/Sample.tsx") =>
      linter
        .verify(code, eslintConfig, { filename })
        .filter((m) => m.ruleId === "vortex-rtl/no-physical-directions");

    // 1. Inline physical className & inline style
    expect(
      rtlErrors(
        `export const Bad = () => <div className="ml-4 text-left" style={{ marginLeft: 8 }} />;`,
      ).length,
    ).toBeGreaterThanOrEqual(3);

    // 2. Extracted React.CSSProperties object & string-literal keys + physical textAlign value
    expect(
      rtlErrors(
        `import type { CSSProperties } from "react";\nexport const s: CSSProperties = { marginLeft: 8, left: 0, "padding-right": "4px", textAlign: "left" };`,
      ).length,
    ).toBeGreaterThanOrEqual(4);

    // 3. Dynamic className (ternary, logical &&, helper calls)
    expect(
      rtlErrors(
        `export const Dyn = ({ ok }: { ok: boolean }) => <div className={ok ? "ml-4" : ["p-2", ok && "text-right"].join(" ")} />;`,
      ).length,
    ).toBeGreaterThanOrEqual(2);

    // 4. Vanilla DOM mutations (extension/ style.*, setProperty, classList, className)
    expect(
      rtlErrors(
        [
          `export function mutate(el: HTMLElement): void {`,
          `  el.style.left = "0";`,
          `  el.style.marginRight = "8px";`,
          `  el.style.textAlign = "right";`,
          `  el.style.setProperty("padding-left", "12px");`,
          `  el.classList.add("pl-4");`,
          `  el.className = "border-l";`,
          `}`,
        ].join("\n"),
        "extension/src/lib/sample.ts",
      ).length,
    ).toBeGreaterThanOrEqual(6);

    // 5. Positive: logical properties, CSS custom properties, and non-style geometry rects pass cleanly
    expect(
      rtlErrors(
        [
          `export const Good = () => <div className="ms-4 text-start" style={{ marginInlineStart: 8, textAlign: "start" }} />;`,
          `export const rect = { top: 0, bottom: 100, left: 10, right: 200, width: 190, height: 100 };`,
          `export function okDom(el: HTMLElement): void { el.style.setProperty("--vtx-anchor-block", "12px"); }`,
        ].join("\n"),
      ),
    ).toEqual([]);
  });

  it("scripts/check-css-logical.mjs catches physical CSS & Shadow CSS while honoring viewport-anchor ignore (W0-G06)", () => {
    const repoRoot = path.resolve(currentDir, "../../../..");

    // Workspace passes cleanly
    const live = runWorkspaceCssLogicalCheck(repoRoot);
    expect(live.scannedFiles).toBeGreaterThanOrEqual(6);
    expect(live.violations).toEqual([]);

    // Adversarial CSS stylesheet
    const cssViolations = checkCssText(
      [
        `/* margin-left: 8px; commented out must not trigger */`,
        `.card {`,
        `  margin-left: 8px;`,
        `  text-align: right;`,
        `  border-top-left-radius: 4px;`,
        `  /* rtl-ignore: viewport-anchor */`,
        `  left: 12px;`,
        `}`,
      ].join("\n"),
      "test.css",
    );
    expect(cssViolations.map((v) => `${v.line}:${v.property}`)).toEqual([
      "3:margin-left",
      "4:text-align",
      "5:border-top-left-radius",
    ]);

    // Adversarial embedded Shadow CSS in pill-styles.ts
    const shadowViolations = checkEmbeddedTsCss(
      [
        `export const HOST = "position: fixed; right: 0;";`,
        `export const SHADOW = \``,
        `  .pill { padding-right: 6px; float: left; }`,
        `\`;`,
      ].join("\n"),
      "extension/src/lib/video-pill/pill-styles.ts",
    );
    expect(shadowViolations.map((v) => `${v.line}:${v.property}`)).toEqual([
      "1:right",
      "3:padding-right",
      "3:float",
    ]);
  });

  it("ESLint no-restricted-imports enforces Tauri invoke() ban & FSD boundaries in shared/** and features/** (W0-G05)", () => {
    const repoRoot = path.resolve(currentDir, "../../../..");
    const linter = new Linter({ configType: "flat", cwd: repoRoot });

    const restrictedErrors = (code: string, filename: string) =>
      linter
        .verify(code, eslintConfig, { filename })
        .filter((m) => m.ruleId === "no-restricted-imports");

    // 1. invoke() MUST remain banned in shared/** (non-clobbered flat-config merge)
    expect(
      restrictedErrors(
        `import { invoke } from "@tauri-apps/api/core";\nexport const x = invoke;`,
        "apps/desktop/ui/src/shared/ui/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);

    // 2. invoke() MUST remain banned in features/**
    expect(
      restrictedErrors(
        `import { invoke } from "@tauri-apps/api/core";\nexport const x = invoke;`,
        "apps/desktop/ui/src/features/downloads/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);

    // 3. shared/ MUST NOT import upward from ../../App or from features/
    expect(
      restrictedErrors(
        `import { App } from "../../App";\nexport const x = App;`,
        "apps/desktop/ui/src/shared/ui/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);
    expect(
      restrictedErrors(
        `import { SmartConfirmModal } from "../../features/capture/SmartConfirmModal.js";\nexport const x = SmartConfirmModal;`,
        "apps/desktop/ui/src/shared/ui/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);

    // 4. features/<slice> MUST NOT import upward from ../../App or deep into another feature
    expect(
      restrictedErrors(
        `import { App } from "../../App.js";\nexport const x = App;`,
        "apps/desktop/ui/src/features/downloads/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);
    expect(
      restrictedErrors(
        `import { SmartConfirmModal } from "../capture/SmartConfirmModal.js";\nexport const x = SmartConfirmModal;`,
        "apps/desktop/ui/src/features/downloads/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);

    // 5. Cross-feature public barrel import & bindings/ invoke() remain allowed
    expect(
      restrictedErrors(
        `import { captureApi } from "../capture/index.js";\nexport const x = captureApi;`,
        "apps/desktop/ui/src/features/downloads/foo.ts",
      ),
    ).toEqual([]);
    expect(
      restrictedErrors(
        `import { invoke } from "@tauri-apps/api/core";\nexport const x = invoke;`,
        "apps/desktop/ui/src/bindings/client.ts",
      ),
    ).toEqual([]);
  });
});

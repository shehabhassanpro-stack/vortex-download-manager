import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Linter } from "eslint";
import { act, createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import eslintConfig from "../../../../eslint.config.mjs";
import {
  checkCssText,
  checkEmbeddedTsCss,
  runWorkspaceCssLogicalCheck,
} from "../../../../scripts/check-css-logical.mjs";
import { App } from "./App.js";
import { createDomHarness, runMountedAxe } from "./__tests__/domHarness.js";
import {
  vortexApi,
  type AppConfigDto,
  type DownloadSummaryDto,
  type StagedDownloadDto,
} from "./bindings/client.js";
import { resetDevMockState } from "./bindings/devMock.js";
import { SmartConfirmModal, useCaptureStore } from "./features/capture/index.js";
import { DiagnosticsPanel } from "./features/diagnostics/index.js";
import { VirtualizedDownloadsTable, useDownloadsStore } from "./features/downloads/index.js";
import { SettingsModal, useSettingsStore } from "./features/settings/index.js";
import { ensureI18n } from "./shared/i18n/index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(currentDir, "../../../..");

const SAMPLE_DANGER_STAGED: StagedDownloadDto = {
  staged_id: "0192f3a4-0000-7000-8000-000000000888",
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
  server_checksum: null,
};

const SAMPLE_SETTINGS_CONFIG: AppConfigDto = {
  schema_version: 1,
  max_connections_per_download: 8,
  auto_scale_connections: true,
  enable_http2: true,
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
  allow_private_network: false,
  pause_on_metered_network: false,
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
};

function makeGridRows(count: number): DownloadSummaryDto[] {
  return Array.from({ length: count }, (_, idx) => ({
    id: `0192f3a4-0000-7000-8000-${String(idx + 1).padStart(12, "0")}`,
    file_name: idx === 0 ? "completed-guide.pdf" : `archive-${idx + 1}.zip`,
    save_dir: "D:/Downloads",
    display_url: `https://mirror.example.org/file-${idx + 1}.zip`,
    total_size: 10_485_760,
    downloaded_bytes: idx === 0 ? 10_485_760 : 5_242_880,
    state_slug: idx === 0 ? "completed" : "downloading",
    speed_bps: idx === 0 ? 0 : 8_388_608,
    eta_secs: idx === 0 ? null : 2,
    active_workers: idx === 0 ? 0 : 4,
    supports_range: true,
    category_id: idx === 0 ? "documents" : "compressed",
    queue_id: "main",
    priority: "normal",
    created_at_ms: 1_764_000_000_000 + idx,
    completed_at_ms: idx === 0 ? 1_764_000_050_000 : null,
    error: null,
  }));
}

function collectTsxFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== "__tests__") collectTsxFiles(full, out);
    } else if (entry.name.endsWith(".tsx") && !entry.name.endsWith(".test.tsx")) {
      out.push(full);
    }
  }
  return out;
}

describe("Mounted WCAG 2.2 AA (axe-core), WAI-ARIA role=grid & RTL CSS Guards (C4-021, C4-032)", () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    resetDevMockState();
    useDownloadsStore.setState({
      items: [],
      allItems: [],
      selectedId: null,
      activeStateFilter: null,
      activeCategoryFilter: null,
      searchQuery: "",
      inspectorOpen: false,
      degradedMode: false,
    });
    useCaptureStore.setState({ stagedQueue: [] });
    useSettingsStore.setState({ settings: null, freeDiskBytes: null });
    await ensureI18n().changeLanguage("en");
  });

  it("passes mounted CSS-loaded axe-core WCAG 2.2 AA audit with 0 violations on Main UI in EN (LTR) and AR (RTL)", async () => {
    const sampleRows = makeGridRows(3);
    vi.spyOn(vortexApi, "listDownloads").mockResolvedValue(sampleRows);
    vi.spyOn(vortexApi, "listStagedDownloads").mockResolvedValue([]);
    vi.spyOn(vortexApi, "takePendingOpenUrls").mockResolvedValue([]);

    for (const lng of ["en", "ar"] as const) {
      await ensureI18n().changeLanguage(lng);
      const harness = createDomHarness({ lang: lng, theme: "dark", injectStyles: true });
      try {
        await harness.render(createElement(App));
        await act(async () => {
          await Promise.resolve();
          await Promise.resolve();
        });
        const results = await runMountedAxe(harness.dom);
        expect(results.violations, `axe violations in App (${lng})`).toEqual([]);
      } finally {
        await harness.cleanup();
      }
    }
  });

  it('VirtualizedDownloadsTable uses WAI-ARIA role="grid", roving tabIndex, arrow keys and multi-selection with 0 nested-interactive violations (C4-021 / W4-R4-11)', async () => {
    await ensureI18n().changeLanguage("en");
    const rows = makeGridRows(50);
    const onSelect = vi.fn();
    const onInspect = vi.fn();
    const onOpenFile = vi.fn();
    const onDelete = vi.fn();

    const harness = createDomHarness({ lang: "en", theme: "dark", injectStyles: true });
    try {
      await harness.render(
        createElement(
          "main",
          null,
          createElement(VirtualizedDownloadsTable, {
            items: rows,
            selectedId: rows[0]?.id ?? null,
            onSelect,
            onInspectProgress: onInspect,
            onTogglePauseResume: () => undefined,
            onOpenFile,
            onDelete,
          }),
        ),
      );

      // 1. WAI-ARIA 1.2 grid / row / gridcell hierarchy + 0 axe-core nested-interactive / color-contrast violations
      const grid = harness.container.querySelector('[role="grid"]');
      expect(grid).not.toBeNull();
      expect(grid?.getAttribute("aria-multiselectable")).toBe("true");
      expect(grid?.getAttribute("aria-rowcount")).toBe("50");

      const domRows = Array.from(harness.container.querySelectorAll<HTMLElement>('[role="row"]'));
      expect(domRows.length).toBeGreaterThan(0);
      expect(domRows[0]?.querySelectorAll('[role="gridcell"]').length).toBe(5);

      // Exact 1 roving tabIndex="0" across all rendered rows
      const tabbableRows = domRows.filter((r) => r.getAttribute("tabindex") === "0");
      expect(tabbableRows.length).toBe(1);

      const results = await runMountedAxe(harness.dom);
      expect(results.violations).toEqual([]);

      // 2. Pressing Enter on a nested [Delete] button MUST NOT open inspector!
      const firstRowDeleteBtn = domRows[0]?.querySelector<HTMLButtonElement>(
        'button[aria-label="Delete"]',
      );
      expect(firstRowDeleteBtn).not.toBeNull();
      firstRowDeleteBtn?.focus();
      await act(async () => {
        firstRowDeleteBtn?.dispatchEvent(
          new harness.dom.window.KeyboardEvent("keydown", {
            key: "Enter",
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      expect(onInspect).not.toHaveBeenCalled();

      // 3. Pressing Enter directly on completed row 0 invokes onOpenFile (Design-System §5.2)
      domRows[0]?.focus();
      await act(async () => {
        domRows[0]?.dispatchEvent(
          new harness.dom.window.KeyboardEvent("keydown", {
            key: "Enter",
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      expect(onOpenFile).toHaveBeenCalledWith(rows[0]);

      // 4. ArrowDown / End / Home move roving focus
      await act(async () => {
        domRows[0]?.dispatchEvent(
          new harness.dom.window.KeyboardEvent("keydown", {
            key: "ArrowDown",
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      expect(domRows[1]?.getAttribute("tabindex")).toBe("0");
      expect(domRows[0]?.getAttribute("tabindex")).toBe("-1");

      // 5. Ctrl+Click & Shift+Click multi-selection tracks multiple selected rows
      await act(async () => {
        domRows[2]?.dispatchEvent(
          new harness.dom.window.MouseEvent("click", { bubbles: true, ctrlKey: true }),
        );
      });
      expect(domRows[1]?.getAttribute("aria-selected")).toBe("true");
      expect(domRows[2]?.getAttribute("aria-selected")).toBe("true");

      await act(async () => {
        domRows[4]?.dispatchEvent(
          new harness.dom.window.MouseEvent("click", { bubbles: true, shiftKey: true }),
        );
      });
      expect(domRows[3]?.getAttribute("aria-selected")).toBe("true");
      expect(domRows[4]?.getAttribute("aria-selected")).toBe("true");
    } finally {
      await harness.cleanup();
    }
  });

  it("passes mounted axe-core WCAG 2.2 AA audit on SmartConfirmModal, SettingsModal and DiagnosticsPanel in EN and AR", async () => {
    for (const lng of ["en", "ar"] as const) {
      await ensureI18n().changeLanguage(lng);

      // SmartConfirmModal
      const confirmHarness = createDomHarness({ lang: lng, theme: "dark", injectStyles: true });
      try {
        await confirmHarness.render(
          createElement(SmartConfirmModal, {
            stagedQueue: [
              SAMPLE_DANGER_STAGED,
              { ...SAMPLE_DANGER_STAGED, staged_id: "second-id" },
            ],
            manualMode: false,
            standaloneWindow: true,
            onConfirmed: () => undefined,
            onDiscardStaged: async () => undefined,
            onDiscardAllStaged: async () => undefined,
            onBlockHost: async () => undefined,
            onCloseManual: () => undefined,
          }),
        );
        expect(confirmHarness.container.textContent).toContain("sketchy-cdn.example");
        const results = await runMountedAxe(confirmHarness.dom);
        expect(results.violations, `SmartConfirmModal violations (${lng})`).toEqual([]);
      } finally {
        await confirmHarness.cleanup();
      }

      // SettingsModal
      const settingsHarness = createDomHarness({ lang: lng, theme: "dark", injectStyles: true });
      try {
        await settingsHarness.render(
          createElement(
            "main",
            null,
            createElement(SettingsModal, {
              config: SAMPLE_SETTINGS_CONFIG,
              theme: "dark",
              onChangeTheme: () => undefined,
              onChangeLanguage: () => undefined,
              onSave: async () => undefined,
              onClose: () => undefined,
            }),
          ),
        );
        const results = await runMountedAxe(settingsHarness.dom);
        expect(results.violations, `SettingsModal violations (${lng})`).toEqual([]);
      } finally {
        await settingsHarness.cleanup();
      }

      // DiagnosticsPanel
      const diagHarness = createDomHarness({ lang: lng, theme: "dark", injectStyles: true });
      try {
        await diagHarness.render(
          createElement(
            "main",
            null,
            createElement(DiagnosticsPanel, { onClose: () => undefined }),
          ),
        );
        await act(async () => {
          await Promise.resolve();
        });
        const results = await runMountedAxe(diagHarness.dom);
        expect(results.violations, `DiagnosticsPanel violations (${lng})`).toEqual([]);
      } finally {
        await diagHarness.cleanup();
      }
    }
  });

  it("enforces zero physical left/right declarations across all CSS files and pill-styles.ts (fail if missing)", () => {
    const cssFiles = [
      path.resolve(currentDir, "styles/index.css"),
      path.resolve(currentDir, "styles/base.css"),
      path.resolve(currentDir, "styles/layout.css"),
      path.resolve(currentDir, "styles/controls.css"),
      path.resolve(currentDir, "styles/badges.css"),
      path.resolve(currentDir, "styles/overlays.css"),
      path.resolve(currentDir, "features/downloads/downloads.css"),
      path.resolve(currentDir, "features/capture/capture.css"),
      path.resolve(currentDir, "features/progress/progress.css"),
      path.resolve(currentDir, "features/settings/settings.css"),
      path.resolve(currentDir, "features/diagnostics/diagnostics.css"),
      path.resolve(currentDir, "shared/ui/shared-ui.css"),
      path.resolve(repoRoot, "packages/design-tokens/tokens.css"),
      path.resolve(repoRoot, "extension/src/entrypoints/popup/style.css"),
      path.resolve(repoRoot, "extension/src/entrypoints/options/style.css"),
    ];

    const bannedPhysicalCss =
      /(?:^|[;{\s])(?:(?:margin|padding|border|scroll-margin|scroll-padding)-(?:left|right)(?:-(?:width|style|color))?|border-(?:top|bottom)-(?:left|right)-radius|left|right)\s*:|(?:text-align|float|clear)\s*:\s*(?:left|right)\b/i;

    // Prove regex itself catches bare left:, border-left-color:, border-top-left-radius:, clear: left, scroll-padding-left:
    expect(bannedPhysicalCss.test(".x { left: 4px; }")).toBe(true);
    expect(bannedPhysicalCss.test(".x { border-left-color: red; }")).toBe(true);
    expect(bannedPhysicalCss.test(".x { border-top-left-radius: 4px; }")).toBe(true);
    expect(bannedPhysicalCss.test(".x { clear: left; }")).toBe(true);
    expect(bannedPhysicalCss.test(".x { scroll-padding-left: 8px; }")).toBe(true);

    for (const file of cssFiles) {
      expect(fs.existsSync(file), `Required CSS file missing: ${file}`).toBe(true);
      const text = fs.readFileSync(file, "utf8");
      expect(checkCssText(text, file), `Physical CSS violation in ${file}`).toEqual([]);
    }

    const pillStylesPath = path.resolve(repoRoot, "extension/src/lib/video-pill/pill-styles.ts");
    expect(fs.existsSync(pillStylesPath), `Required file missing: ${pillStylesPath}`).toBe(true);
    expect(checkEmbeddedTsCss(fs.readFileSync(pillStylesPath, "utf8"), pillStylesPath)).toEqual([]);
  });

  it("ESLint vortex-rtl/no-physical-directions and no-restricted-imports pass across real apps/desktop/ui/src/**/*.tsx files (C4-032)", () => {
    const linter = new Linter({ configType: "flat", cwd: repoRoot });

    const tsxFiles = collectTsxFiles(currentDir);
    expect(tsxFiles.length).toBeGreaterThanOrEqual(8);
    for (const file of tsxFiles) {
      const code = fs.readFileSync(file, "utf8");
      const rel = path.relative(repoRoot, file).replace(/\\/g, "/");
      const errs = linter
        .verify(code, eslintConfig, { filename: rel })
        .filter(
          (m) =>
            m.ruleId === "vortex-rtl/no-physical-directions" ||
            m.ruleId === "no-restricted-imports",
        );
      expect(errs, `ESLint violations in ${rel}`).toEqual([]);
    }
  });

  it("ESLint vortex-rtl/no-physical-directions blocks physical classes, extracted styles, dynamic className & vanilla DOM (W0-G06)", () => {
    const linter = new Linter({ configType: "flat", cwd: repoRoot });

    const rtlErrors = (code: string, filename = "apps/desktop/ui/src/Sample.tsx") =>
      linter
        .verify(code, eslintConfig, { filename })
        .filter((m) => m.ruleId === "vortex-rtl/no-physical-directions");

    expect(
      rtlErrors(
        `export const Bad = () => <div className="ml-4 text-left" style={{ marginLeft: 8 }} />;`,
      ).length,
    ).toBeGreaterThanOrEqual(3);

    expect(
      rtlErrors(
        `import type { CSSProperties } from "react";\nexport const s: CSSProperties = { marginLeft: 8, left: 0, "padding-right": "4px", textAlign: "left" };`,
      ).length,
    ).toBeGreaterThanOrEqual(4);

    expect(
      rtlErrors(
        `export const Dyn = ({ ok }: { ok: boolean }) => <div className={ok ? "ml-4" : ["p-2", ok && "text-right"].join(" ")} />;`,
      ).length,
    ).toBeGreaterThanOrEqual(2);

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
    const live = runWorkspaceCssLogicalCheck(repoRoot);
    expect(live.scannedFiles).toBeGreaterThanOrEqual(6);
    expect(live.violations).toEqual([]);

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
    const linter = new Linter({ configType: "flat", cwd: repoRoot });

    const restrictedErrors = (code: string, filename: string) =>
      linter
        .verify(code, eslintConfig, { filename })
        .filter((m) => m.ruleId === "no-restricted-imports");

    expect(
      restrictedErrors(
        `import { invoke } from "@tauri-apps/api/core";\nexport const x = invoke;`,
        "apps/desktop/ui/src/shared/ui/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);

    expect(
      restrictedErrors(
        `import { invoke } from "@tauri-apps/api/core";\nexport const x = invoke;`,
        "apps/desktop/ui/src/features/downloads/foo.ts",
      ).length,
    ).toBeGreaterThanOrEqual(1);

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

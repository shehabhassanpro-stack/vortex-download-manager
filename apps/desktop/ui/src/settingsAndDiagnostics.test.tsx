// @vitest-environment jsdom
import { act, createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createDomHarness, setInputValue } from "./__tests__/domHarness.js";
import { vortexApi, type AppConfigDto } from "./bindings/client.js";
import { resetDevMockState } from "./bindings/devMock.js";
import { DiagnosticsPanel } from "./features/diagnostics/index.js";
import { SettingsModal } from "./features/settings/index.js";
import { ensureI18n } from "./shared/i18n/index.js";

const SAMPLE_CONFIG: AppConfigDto = {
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
  language: "en",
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
    enable_youtube_hybrid: true,
  },
};

describe("SettingsModal Rollback/Controls & DiagnosticsPanel Localization/Polling (C4-025 / W4-R4-14)", () => {
  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    resetDevMockState();
    await ensureI18n().changeLanguage("en");
  });

  it("SettingsModal rolls back preview on cancel with system theme and 9 controls; DiagnosticsPanel polls logs and localizes RTL", async () => {
    await ensureI18n().changeLanguage("en");

    // 1. SettingsModal: preview rollback on Escape + system theme + tablist + host validation + 9 controls
    const onChangeTheme = vi.fn();
    const onChangeLanguage = vi.fn();
    const onSave = vi.fn().mockResolvedValue(undefined);
    const onClose = vi.fn();

    const settingsHarness = createDomHarness();
    try {
      await settingsHarness.render(
        createElement(SettingsModal, {
          config: SAMPLE_CONFIG,
          theme: "dark",
          onChangeTheme,
          onChangeLanguage,
          onSave,
          onClose,
        }),
      );

      // Accessible tablist / tab / tabpanel
      expect(settingsHarness.container.querySelector('[role="tablist"]')).not.toBeNull();
      expect(settingsHarness.container.querySelectorAll('[role="tab"]').length).toBe(3);
      expect(settingsHarness.container.querySelector('[role="tabpanel"]')).not.toBeNull();

      // Supports "system" theme alongside dark/light
      const systemBtn = Array.from(
        settingsHarness.container.querySelectorAll<HTMLButtonElement>("button"),
      ).find((b) => b.getAttribute("data-theme-choice") === "system");
      expect(systemBtn).not.toBeUndefined();

      // Preview Light + Arabic, then press Escape -> MUST roll back to ("dark", "en")!
      const lightBtn = Array.from(
        settingsHarness.container.querySelectorAll<HTMLButtonElement>("button"),
      ).find((b) => b.textContent?.includes("Clean Light"));
      const arBtn = Array.from(
        settingsHarness.container.querySelectorAll<HTMLButtonElement>("button"),
      ).find((b) => b.textContent?.includes("العربية"));

      await act(async () => {
        lightBtn?.click();
        arBtn?.click();
      });
      expect(onChangeTheme).toHaveBeenCalledWith("light");
      expect(onChangeLanguage).toHaveBeenCalledWith("ar");

      await act(async () => {
        settingsHarness.dom.window.dispatchEvent(
          new settingsHarness.dom.window.KeyboardEvent("keydown", {
            key: "Escape",
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      expect(onClose).toHaveBeenCalledTimes(1);
      expect(onChangeTheme).toHaveBeenLastCalledWith("dark");
      expect(onChangeLanguage).toHaveBeenLastCalledWith("en");

      // Verify all 9 missing AppConfig fields across General / Performance / Capture tabs + host normalization
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-warm-webview"]'),
      ).not.toBeNull();

      const tabs = Array.from(
        settingsHarness.container.querySelectorAll<HTMLButtonElement>('[role="tab"]'),
      );
      // Performance tab: global_speed_limit_bps, pause_on_metered_network, checkpoint_interval_secs, idle_timeout_secs, max_retries, min_free_disk_bytes
      await act(async () => {
        tabs[1]?.click();
      });
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-global-speed-limit"]'),
      ).not.toBeNull();
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-pause-metered"]'),
      ).not.toBeNull();
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-checkpoint-secs"]'),
      ).not.toBeNull();
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-idle-timeout"]'),
      ).not.toBeNull();
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-max-retries"]'),
      ).not.toBeNull();
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-min-free-disk"]'),
      ).not.toBeNull();

      // Capture tab: capture_rules.enabled, capture_rules.min_file_size_bytes, allow_private_network, host normalization
      await act(async () => {
        tabs[2]?.click();
      });
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-capture-enabled"]'),
      ).not.toBeNull();
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-capture-min-size"]'),
      ).not.toBeNull();
      expect(
        settingsHarness.container.querySelector('[data-testid="setting-allow-private-net"]'),
      ).not.toBeNull();

      // Host input normalizes URL "https://ads.test/p" -> "ads.test" and uses dynamic useId() (C4-027)
      const hostInput = settingsHarness.container.querySelector<HTMLInputElement>(
        '[data-testid="input-add-host"]',
      );
      expect(hostInput).not.toBeNull();
      expect(hostInput?.id).not.toBe("vtx-add-host");
      if (hostInput !== null) {
        await setInputValue(settingsHarness.dom, hostInput, "https://ads.test/p");
      }
      const addHostBtn = Array.from(
        settingsHarness.container.querySelectorAll<HTMLButtonElement>("button"),
      ).find((b) => b.textContent?.includes("Add Host"));
      await act(async () => {
        addHostBtn?.click();
      });
      expect(settingsHarness.container.textContent).toContain("ads.test");
      expect(settingsHarness.container.textContent).not.toContain("https://ads.test/p");
    } finally {
      await settingsHarness.cleanup();
    }

    // 2. DiagnosticsPanel in AR: localized labels, core_ok=false danger, quarantined_records=3, 2s poll, pickFolder export, 0 nested role="dialog"
    vi.useFakeTimers();
    await ensureI18n().changeLanguage("ar");

    vi.spyOn(vortexApi, "getHealthStatus").mockResolvedValue({
      core_ok: false,
      db_ok: true,
      pipe_ok: true,
      free_disk_bytes: 100_000_000_000,
      quarantined_records: 3,
      debug_mode_active: false,
      browsers: [{ browser: "Brave", registered: true, manifest_path: "<USERPROFILE>/m.json" }],
    });
    const logsSpy = vi.spyOn(vortexApi, "getRecentLogs").mockResolvedValue([
      {
        timestamp: "2026-12-29T00:00:00Z",
        level: "INFO",
        target: "vortex_core",
        message: "boot ok",
        trace_id: "0192f3a4-0000-7000-8000-000000000111",
      },
    ]);
    vi.spyOn(vortexApi, "previewDiagnosticBundle").mockResolvedValue({
      bundle_path: "vortex-diagnostics.zip",
      total_zip_bytes: 2048,
      files: [{ name: "system.json", size_bytes: 256, preview_excerpt: '{"ok":true}' }],
    });
    const pickSpy = vi.spyOn(vortexApi, "pickFolder").mockResolvedValue("D:/DiagOut");
    const exportSpy = vi.spyOn(vortexApi, "exportDiagnosticBundle").mockResolvedValue({
      bundle_path: "D:/DiagOut/vortex-diagnostics.zip",
      total_zip_bytes: 2048,
      files: [],
    });

    const diagHarness = createDomHarness({ lang: "ar", theme: "dark" });
    try {
      await diagHarness.render(createElement(DiagnosticsPanel, { onClose: () => undefined }));
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      const text = diagHarness.container.textContent ?? "";
      // Zero hardcoded English card headers/status strings in Arabic!
      for (const banned of [
        "Core & SQLite",
        "Healthy (WAL)",
        "Named Pipe IPC",
        "Active (Owner SID)",
        "Free Disk",
        "Browsers (HKCU)",
      ]) {
        expect(text, `Hardcoded English label leaked in AR: ${banned}`).not.toContain(banned);
      }

      // core_ok=false with db_ok=true MUST render danger class (NOT green success!)
      const coreStatus = diagHarness.container.querySelector('[data-testid="diag-core-status"]');
      expect(coreStatus?.className).toContain("vtx-status-text-danger");

      // quarantined_records=3 surfaced explicitly
      const quarantineEl = diagHarness.container.querySelector(
        '[data-testid="diag-quarantined-records"]',
      );
      expect(quarantineEl?.textContent).toContain("3");

      // Live 2s polling calls getRecentLogs again
      const callsBeforeTick = logsSpy.mock.calls.length;
      await act(async () => {
        vi.advanceTimersByTime(2_100);
        await Promise.resolve();
      });
      expect(logsSpy.mock.calls.length).toBeGreaterThan(callsBeforeTick);

      // Open bundle preview -> 0 nested role="dialog" inside the outer dialog!
      const previewBtn = Array.from(
        diagHarness.container.querySelectorAll<HTMLButtonElement>("button"),
      ).find((b) => b.textContent?.includes("معاينة"));
      await act(async () => {
        previewBtn?.click();
        await Promise.resolve();
      });
      const dialogs = diagHarness.container.querySelectorAll('[role="dialog"]');
      expect(dialogs.length).toBe(1);

      // Confirm export calls pickFolder then exportDiagnosticBundle with chosen folder .zip path
      const confirmExportBtn = Array.from(
        diagHarness.container.querySelectorAll<HTMLButtonElement>("button"),
      ).find((b) => b.textContent?.includes("تأكيد حفظ"));
      await act(async () => {
        confirmExportBtn?.click();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(pickSpy).toHaveBeenCalledTimes(1);
      expect(exportSpy).toHaveBeenCalledWith("D:/DiagOut/vortex-diagnostics.zip", undefined);
    } finally {
      await diagHarness.cleanup();
    }
  });
});

// @vitest-environment jsdom
import { act, createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App.js";
import { createDomHarness } from "./__tests__/domHarness.js";
import { vortexApi, type DownloadSummaryDto, type ProgressSnapshotDto } from "./bindings/client.js";
import { resetDevMockState } from "./bindings/devMock.js";
import { useCaptureStore } from "./features/capture/index.js";
import { useDownloadsStore } from "./features/downloads/index.js";
import { useSettingsStore } from "./features/settings/index.js";
import { ensureI18n } from "./shared/i18n/index.js";
import { SegmentBarCanvas } from "./shared/ui/SegmentBarCanvas.js";

const ACTIVE_ROW: DownloadSummaryDto = {
  id: "0192f3a4-0000-7000-8000-000000000201",
  file_name: "ubuntu-26.04.iso",
  save_dir: "D:/Downloads",
  display_url: "https://releases.ubuntu.com/ubuntu-26.04.iso",
  total_size: 1_000_000_000,
  downloaded_bytes: 100_000_000,
  state_slug: "downloading",
  speed_bps: 20_000_000,
  eta_secs: 45,
  active_workers: 8,
  supports_range: true,
  category_id: "compressed",
  queue_id: "main",
  priority: "normal",
  created_at_ms: 1_764_000_000_000,
  completed_at_ms: null,
  error: null,
};

const IDLE_ROW: DownloadSummaryDto = {
  ...ACTIVE_ROW,
  id: "0192f3a4-0000-7000-8000-000000000202",
  file_name: "manual.pdf",
  display_url: "https://docs.example.com/manual.pdf",
  downloaded_bytes: 1_000_000_000,
  state_slug: "completed",
  speed_bps: 0,
  eta_secs: null,
  active_workers: 0,
  category_id: "documents",
  completed_at_ms: 1_764_000_050_000,
};

describe("10Hz Zustand Telemetry Isolation, Shortcuts & RTL SegmentBarCanvas (C4-020 / W4-R4-10)", () => {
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

  it("10Hz progress batches trigger 0 root App re-renders, Space activates buttons and Shift+Delete opens permanent dialog", async () => {
    vi.spyOn(vortexApi, "listDownloads").mockResolvedValue([ACTIVE_ROW, IDLE_ROW]);
    vi.spyOn(vortexApi, "listStagedDownloads").mockResolvedValue([]);
    vi.spyOn(vortexApi, "takePendingOpenUrls").mockResolvedValue([]);
    const pauseSpy = vi.spyOn(vortexApi, "pauseDownload").mockResolvedValue(undefined);
    const removeSpy = vi.spyOn(vortexApi, "removeDownload").mockResolvedValue(undefined);

    let appRenderCount = 0;
    function TrackedApp() {
      appRenderCount += 1;
      return App();
    }

    const harness = createDomHarness();
    try {
      await harness.render(createElement(TrackedApp));
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      const rendersBeforeBurst = appRenderCount;

      // 1. Dispatch 50 consecutive 10Hz progress ticks -> 0 root <App /> re-renders, while leaf row updates!
      const bins = Array.from({ length: 512 }, (_, idx) => (idx < 200 ? 1 : 0));
      for (let tick = 1; tick <= 50; tick += 1) {
        const snap: ProgressSnapshotDto = {
          download_id: ACTIVE_ROW.id,
          state_slug: "downloading",
          downloaded_bytes: 100_000_000 + tick * 2_000_000,
          total_size: 1_000_000_000,
          speed_fast_bps: 20_971_520 + tick * 1_048_576,
          speed_slow_bps: 19_500_000,
          eta_secs: Math.max(1, 45 - Math.floor(tick / 2)),
          active_workers: 8,
          protocol: "HTTP/2",
          concurrency_mode: "auto",
          bins,
        };
        await act(async () => {
          useDownloadsStore.getState().applyProgressBatch([snap]);
        });
      }

      expect(appRenderCount - rendersBeforeBurst).toBe(0);
      // Prove the leaf row and top-bar pill DID update to tick 50 speed (70.00 MiB/s)
      expect(harness.container.textContent).toContain("70.00 MiB/s");

      // 2. Completing an item evicts its ID from telemetryById & speedHistoryById
      await act(async () => {
        useDownloadsStore.getState().applyProgressBatch([
          {
            download_id: ACTIVE_ROW.id,
            state_slug: "completed",
            downloaded_bytes: 1_000_000_000,
            total_size: 1_000_000_000,
            speed_fast_bps: 0,
            speed_slow_bps: 0,
            eta_secs: null,
            active_workers: 0,
            protocol: "HTTP/2",
            concurrency_mode: "auto",
            bins: Array.from({ length: 512 }, () => 1),
          },
        ]);
      });

      const stateAfterComplete = useDownloadsStore.getState() as unknown as {
        telemetryById?: Record<string, unknown>;
        speedHistoryById?: Record<string, unknown>;
      };
      expect(stateAfterComplete.telemetryById).toBeDefined();
      expect(stateAfterComplete.telemetryById?.[ACTIVE_ROW.id]).toBeUndefined();
      expect(stateAfterComplete.speedHistoryById?.[ACTIVE_ROW.id]).toBeUndefined();

      // 3. Focusing [Settings] button and pressing Space MUST NOT pause the selected download
      const settingsBtn = harness.container.querySelector<HTMLButtonElement>(
        'button[aria-label="Settings"]',
      );
      expect(settingsBtn).not.toBeNull();
      settingsBtn?.focus();
      await act(async () => {
        settingsBtn?.dispatchEvent(
          new harness.dom.window.KeyboardEvent("keydown", {
            key: " ",
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      expect(pauseSpy).not.toHaveBeenCalled();

      // 4. Shift+Delete opens a red alertdialog calling removeDownload(id, true)
      await act(async () => {
        harness.dom.window.dispatchEvent(
          new harness.dom.window.KeyboardEvent("keydown", {
            key: "Delete",
            shiftKey: true,
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      const permDialog = harness.container.querySelector('[role="alertdialog"]');
      expect(permDialog).not.toBeNull();
      const confirmDeleteBtn = permDialog?.querySelector<HTMLButtonElement>(
        '[data-testid="btn-confirm-permanent-delete"]',
      );
      expect(confirmDeleteBtn).not.toBeNull();
      expect(confirmDeleteBtn?.className).toContain("vtx-btn-danger");
      await act(async () => {
        confirmDeleteBtn?.click();
        await Promise.resolve();
      });
      expect(removeSpy).toHaveBeenCalledWith(ACTIVE_ROW.id, true);
    } finally {
      await harness.cleanup();
    }

    // 5. SegmentBarCanvas under dir="rtl": draws from right edge without Math.ceil bleed & 0 backing-store reallocs at 10Hz
    const rtlHarness = createDomHarness({ lang: "ar", theme: "dark" });
    try {
      const fillRectCalls: Array<readonly [number, number, number, number]> = [];
      let widthSets = 0;
      const canvasProto = rtlHarness.dom.window.HTMLCanvasElement.prototype;
      const origWidthDesc = Object.getOwnPropertyDescriptor(canvasProto, "width");
      let backingW = 0;
      Object.defineProperty(canvasProto, "width", {
        get() {
          return backingW;
        },
        set(v: number) {
          widthSets += 1;
          backingW = v;
        },
        configurable: true,
      });
      Object.defineProperty(canvasProto, "getContext", {
        value: () => ({
          setTransform: vi.fn(),
          fillRect: vi.fn((x: number, y: number, w: number, h: number) => {
            fillRectCalls.push([x, y, w, h]);
          }),
          fillStyle: "",
        }),
        configurable: true,
      });

      const bins1 = new Uint8Array(512);
      bins1[0] = 1; // Only bin 0 active; bin 1 is 0 (must not bleed!)
      await rtlHarness.render(
        createElement(SegmentBarCanvas, {
          bins: bins1,
          theme: "dark",
          ariaLabel: "Segment bar RTL",
        }),
      );

      // First call is background fillRect(0, 0, 512, 14); second call is bin 0 mirrored to right edge (x = 511, w = 1)!
      expect(fillRectCalls.length).toBeGreaterThanOrEqual(2);
      const binDraw = fillRectCalls[1];
      expect(binDraw?.[0]).toBe(511);
      expect(binDraw?.[2]).toBe(1);

      const widthSetsAfterFirst = widthSets;
      for (let i = 1; i <= 10; i += 1) {
        const nextBins = new Uint8Array(512);
        nextBins[i] = 1;
        await rtlHarness.render(
          createElement(SegmentBarCanvas, {
            bins: nextBins,
            theme: "dark",
            ariaLabel: "Segment bar RTL",
          }),
        );
      }
      // Zero GPU backing-store reallocations when (w, h, dpr) are unchanged!
      expect(widthSets).toBe(widthSetsAfterFirst);

      if (origWidthDesc !== undefined) {
        Object.defineProperty(canvasProto, "width", origWidthDesc);
      }
    } finally {
      await rtlHarness.cleanup();
    }
  });
});

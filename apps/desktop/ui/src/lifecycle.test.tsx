// @vitest-environment jsdom
import { StrictMode, act, createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App.js";
import { createDomHarness } from "./__tests__/domHarness.js";
import { vortexApi, type DownloadSummaryDto } from "./bindings/client.js";
import { resetDevMockState } from "./bindings/devMock.js";
import { useCaptureStore } from "./features/capture/index.js";
import { useDownloadsStore } from "./features/downloads/index.js";
import { useSettingsStore } from "./features/settings/index.js";
import { ensureI18n } from "./shared/i18n/index.js";

function makeRow(id: string, fileName: string, stateSlug = "completed"): DownloadSummaryDto {
  return {
    id,
    file_name: fileName,
    save_dir: "D:/Downloads",
    display_url: `https://cdn.example.com/${fileName}`,
    total_size: 10_485_760,
    downloaded_bytes: stateSlug === "completed" ? 10_485_760 : 5_242_880,
    state_slug: stateSlug,
    speed_bps: stateSlug === "downloading" ? 2_097_152 : 0,
    eta_secs: stateSlug === "downloading" ? 3 : null,
    active_workers: stateSlug === "downloading" ? 4 : 0,
    supports_range: true,
    category_id: fileName.endsWith(".exe") ? "programs" : "compressed",
    queue_id: "main",
    priority: "normal",
    created_at_ms: 1_764_000_000_000,
    completed_at_ms: stateSlug === "completed" ? 1_764_000_010_000 : null,
    error: null,
  };
}

describe("React 19 Lifecycle Hygiene, Cold-Boot Handshake & Sequenced Refresh (C4-019 / W4-R4-09)", () => {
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

  it("StrictMode cleans pending listeners, refresh drops stale out-of-order responses and confirm cold-boot never flashes manual form", async () => {
    // 1. StrictMode delayed listen() promises: first-mount unlisten MUST run on resolve so exactly 1 listener remains per event
    const activeCount = new Map<string, number>();
    const pendingResolvers: Array<() => void> = [];
    let resyncHandler: ((p: { skipped: number }) => void) | null = null;

    const mockDelayedSub = (name: string) => {
      return vi
        .spyOn(
          vortexApi,
          name as
            | "onStagedDownloadsChanged"
            | "onProgressBatch"
            | "onDomainEvent"
            | "onOpenUrl"
            | "onClipboardUrlDetected"
            | "onStateResyncRequired",
        )
        .mockImplementation(((cb: unknown) => {
          return new Promise<() => void>((resolve) => {
            pendingResolvers.push(() => {
              activeCount.set(name, (activeCount.get(name) ?? 0) + 1);
              if (name === "onStateResyncRequired") {
                resyncHandler = cb as (p: { skipped: number }) => void;
              }
              resolve(() => {
                activeCount.set(name, (activeCount.get(name) ?? 1) - 1);
              });
            });
          });
        }) as never);
    };

    mockDelayedSub("onStagedDownloadsChanged");
    mockDelayedSub("onProgressBatch");
    mockDelayedSub("onDomainEvent");
    mockDelayedSub("onOpenUrl");
    mockDelayedSub("onClipboardUrlDetected");
    mockDelayedSub("onStateResyncRequired");

    const takePendingSpy = vi
      .spyOn(vortexApi, "takePendingOpenUrls")
      .mockResolvedValue(["https://cold-boot.example/installer.zip"]);
    const listSpy = vi
      .spyOn(vortexApi, "listDownloads")
      .mockResolvedValue([makeRow("row-exe-1", "setup.exe", "completed")]);
    const openFileSpy = vi.spyOn(vortexApi, "openDownloadedFile").mockResolvedValue(undefined);

    const harness = createDomHarness({ url: "http://tauri.localhost/" });
    try {
      await harness.render(createElement(StrictMode, null, createElement(App)));

      // Resolve all delayed listen() promises AFTER StrictMode mount/unmount/remount settled
      await act(async () => {
        for (const fn of pendingResolvers) {
          fn();
        }
        await Promise.resolve();
        await Promise.resolve();
      });

      // Exact 1 active listener per subscribed event (zero StrictMode leak!)
      for (const name of [
        "onStagedDownloadsChanged",
        "onProgressBatch",
        "onDomainEvent",
        "onOpenUrl",
        "onClipboardUrlDetected",
        "onStateResyncRequired",
      ]) {
        expect(activeCount.get(name), `Listener leak detected on ${name}`).toBe(1);
      }

      // Cold-boot pending URLs drained & modal prefilled
      expect(takePendingSpy).toHaveBeenCalled();

      // StateResyncRequiredEvent triggers a full refresh()
      const callsBeforeResync = listSpy.mock.calls.length;
      await act(async () => {
        resyncHandler?.({ skipped: 4 });
        await Promise.resolve();
      });
      expect(listSpy.mock.calls.length).toBeGreaterThan(callsBeforeResync);

      // Close cold-boot modal cleanly so we can test sidebar click & ExecutableLaunchDialog
      const cancelBtn = harness.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-discard-staged"]',
      );
      await act(async () => {
        cancelBtn?.click();
      });

      // Clicking a sidebar status filter executes 1 atomic listDownloads call (not 2x-4x)
      listSpy.mockClear();
      const completedNavBtn = Array.from(
        harness.container.querySelectorAll<HTMLButtonElement>(".vtx-nav-item"),
      ).find((b) => b.textContent?.includes("Completed"));
      expect(completedNavBtn).not.toBeUndefined();
      await act(async () => {
        completedNavBtn?.click();
        await Promise.resolve();
      });
      // Only 1 filtered list call + 1 all-items call (single refresh, never 2 consecutive refreshes!)
      expect(listSpy.mock.calls.length).toBeLessThanOrEqual(2);
      const filteredCalls = listSpy.mock.calls.filter((c) => c[0]?.state_slug === "completed");
      expect(filteredCalls.length).toBe(1);

      // Opening completed .exe mounts ExecutableLaunchDialog (TH-23) and passes confirmHighRisk=true
      const openBtn = harness.container.querySelector<HTMLButtonElement>(
        'button[aria-label="Open File"]',
      );
      expect(openBtn).not.toBeNull();
      await act(async () => {
        openBtn?.click();
      });
      const launchAnywayBtn = harness.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-exec-launch"]',
      );
      expect(launchAnywayBtn).not.toBeNull();
      await act(async () => {
        launchAnywayBtn?.click();
        await Promise.resolve();
      });
      expect(openFileSpy).toHaveBeenCalledWith("row-exe-1", true);
    } finally {
      await harness.cleanup();
    }

    // 2. Out-of-order search Promise race: resolving "u" AFTER "ubuntu" must keep "ubuntu"
    const createDeferred = <T,>() => {
      let resolve!: (val: T) => void;
      const promise = new Promise<T>((r) => {
        resolve = r;
      });
      return { promise, resolve };
    };
    const slowU = createDeferred<DownloadSummaryDto[]>();
    const fastUbuntu = createDeferred<DownloadSummaryDto[]>();
    const rowU = makeRow("row-u", "unwanted-u.zip");
    const rowUbuntu = makeRow("row-ubuntu", "ubuntu-26.04.iso");
    vi.spyOn(vortexApi, "listDownloads").mockResolvedValue([rowU, rowUbuntu]);
    vi.spyOn(vortexApi, "searchDownloads").mockImplementation((q) =>
      q === "u" ? slowU.promise : fastUbuntu.promise,
    );

    const pSlow = useDownloadsStore.getState().setSearchQuery("u");
    const pFast = useDownloadsStore.getState().setSearchQuery("ubuntu");
    fastUbuntu.resolve([rowUbuntu]);
    await pFast;
    slowU.resolve([rowU]);
    await pSlow;

    expect(useDownloadsStore.getState().items.map((r) => r.file_name)).toEqual([
      "ubuntu-26.04.iso",
    ]);

    // 3. ?mode=confirm cold-boot skeleton: never flashes manual form before closing on empty queue
    const stagedDeferred = createDeferred<[]>();
    vi.spyOn(vortexApi, "listStagedDownloads").mockImplementation(() => stagedDeferred.promise);
    const closeWinSpy = vi.spyOn(vortexApi, "closeCurrentWindow").mockResolvedValue(undefined);

    const confirmHarness = createDomHarness({ url: "http://tauri.localhost/?mode=confirm" });
    try {
      await confirmHarness.render(createElement(App));
      // While loading: aria-busy skeleton shown, NO manual URL input flashed!
      expect(confirmHarness.container.querySelector('[aria-busy="true"]')).not.toBeNull();
      expect(confirmHarness.container.querySelector('input[type="url"]')).toBeNull();

      await act(async () => {
        stagedDeferred.resolve([]);
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(closeWinSpy).toHaveBeenCalledTimes(1);
      expect(confirmHarness.container.querySelector('input[type="url"]')).toBeNull();
    } finally {
      await confirmHarness.cleanup();
    }
  });
});

// @vitest-environment jsdom
import { act, createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createDomHarness, setInputValue } from "../../../__tests__/domHarness.js";
import {
  vortexApi,
  type AddDownloadPreviewDto,
  type StagedDownloadDto,
} from "../../../bindings/client.js";
import { resetDevMockState } from "../../../bindings/devMock.js";
import { ensureI18n } from "../../../shared/i18n/index.js";
import { SmartConfirmModal } from "../SmartConfirmModal.js";

function makeStaged(overrides: Partial<StagedDownloadDto>): StagedDownloadDto {
  return {
    staged_id: "0192f3a4-0000-7000-8000-000000000801",
    display_url: "https://cdn.example.com/archive.zip",
    suggested_file_name: "archive.zip",
    category_id: "compressed",
    suggested_save_dir: "D:/Downloads",
    total_size: 4_194_304,
    supports_range: true,
    free_disk_bytes: 200_000_000_000,
    security: {
      risk_level: "safe",
      warnings: [],
      detected_signature: "ZIP",
      block_auto_start: false,
      block_enter_shortcut: false,
      origin_host: "cdn.example.com",
      referrer_host: null,
      cross_origin_redirected: false,
    },
    duplicate: null,
    source: "determining-filename",
    burst_quarantined: false,
    created_at_ms: 1_764_000_000_000,
    expires_at_ms: 1_764_000_120_000,
    server_checksum: null,
    ...overrides,
  };
}

describe("SmartConfirmModal TH-20 & Weaponized/HtmlTrap Security Hardening (C4-022 / BP01 §4.4)", () => {
  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    resetDevMockState();
    await ensureI18n().changeLanguage("en");
  });

  it("smart_confirm_blocks_enter_on_weaponized_and_html_trap_enforces_sync_350ms_grace_and_clears_stale_manual_probe", async () => {
    vi.useFakeTimers();
    await ensureI18n().changeLanguage("en");

    const addSpy = vi.spyOn(vortexApi, "addDownload").mockResolvedValue({
      id: "0192f3a4-0000-7000-8000-000000000999",
      file_name: "b.zip",
      save_dir: "D:/Downloads",
      display_url: "https://new.test/b.zip",
      total_size: 1024,
      downloaded_bytes: 0,
      state_slug: "downloading",
      speed_bps: 0,
      eta_secs: null,
      active_workers: 1,
      supports_range: true,
      category_id: "compressed",
      queue_id: "main",
      priority: "normal",
      created_at_ms: 1_764_000_000_000,
      completed_at_ms: null,
      error: null,
    });
    const discardSpy = vi.spyOn(vortexApi, "discardStagedDownload").mockResolvedValue(true);

    const harness = createDomHarness();
    try {
      // (1a) Weaponized `.lnk` shortcut (even with backend block_enter_shortcut=false): Enter blocked, [Discard] auto-focused & primary!
      const lnkItem = makeStaged({
        staged_id: "0192f3a4-0000-7000-8000-000000000811",
        suggested_file_name: "invoice.pdf.lnk",
        security: {
          risk_level: "caution",
          warnings: ["weaponized_script_or_shortcut"],
          detected_signature: "LNK",
          block_auto_start: true,
          block_enter_shortcut: false,
          origin_host: "evil-ads.test",
          referrer_host: "news.test",
          cross_origin_redirected: true,
        },
      });

      await harness.render(
        createElement(SmartConfirmModal, {
          stagedQueue: [lnkItem],
          manualMode: false,
          defaultSaveDir: "D:/Downloads",
          onConfirmed: () => undefined,
          onDiscardStaged: async () => undefined,
          onDiscardAllStaged: async () => undefined,
          onBlockHost: async () => undefined,
          onCloseManual: () => undefined,
        }),
      );

      await act(async () => {
        vi.advanceTimersByTime(400);
      });

      const discardBtnLnk = harness.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-discard-staged"]',
      );
      const startBtnLnk = harness.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-confirm-start"]',
      );
      expect(harness.dom.window.document.activeElement).toBe(discardBtnLnk);
      expect(discardBtnLnk?.className).toContain("vtx-btn-primary");
      expect(startBtnLnk?.getAttribute("type")).toBe("button");
      expect(startBtnLnk?.className).not.toContain("vtx-btn-primary");

      const formLnk = harness.container.querySelector("form");
      await act(async () => {
        formLnk?.dispatchEvent(
          new harness.dom.window.Event("submit", { bubbles: true, cancelable: true }),
        );
      });
      expect(addSpy).not.toHaveBeenCalled();

      // (1b) HtmlTrap item (even with risk_level="caution" & block_enter_shortcut=false): Enter blocked & [Discard] auto-focused!
      const htmlTrapItem = makeStaged({
        staged_id: "0192f3a4-0000-7000-8000-000000000812",
        suggested_file_name: "movie.mp4",
        security: {
          risk_level: "caution",
          warnings: ["html_trap"],
          detected_signature: "HTML",
          block_auto_start: true,
          block_enter_shortcut: false,
          origin_host: "ad-trap.test",
          referrer_host: "streaming.test",
          cross_origin_redirected: true,
        },
      });

      await harness.render(
        createElement(SmartConfirmModal, {
          stagedQueue: [htmlTrapItem],
          manualMode: false,
          defaultSaveDir: "D:/Downloads",
          onConfirmed: () => undefined,
          onDiscardStaged: async () => undefined,
          onDiscardAllStaged: async () => undefined,
          onBlockHost: async () => undefined,
          onCloseManual: () => undefined,
        }),
      );

      await act(async () => {
        vi.advanceTimersByTime(400);
      });

      const discardBtnTrap = harness.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-discard-staged"]',
      );
      expect(harness.dom.window.document.activeElement).toBe(discardBtnTrap);
      const formTrap = harness.container.querySelector("form");
      await act(async () => {
        formTrap?.dispatchEvent(
          new harness.dom.window.Event("submit", { bubbles: true, cancelable: true }),
        );
      });
      expect(addSpy).not.toHaveBeenCalled();

      // (2) Render-synchronous 350ms TH-20 grace lock across burst transition [Item1, Item2] -> [Item2] at t + 0ms!
      const item1 = makeStaged({ staged_id: "staged-item-1", suggested_file_name: "first.zip" });
      const item2 = makeStaged({ staged_id: "staged-item-2", suggested_file_name: "second.zip" });

      await harness.render(
        createElement(SmartConfirmModal, {
          stagedQueue: [item1, item2],
          manualMode: false,
          defaultSaveDir: "D:/Downloads",
          onConfirmed: () => undefined,
          onDiscardStaged: async () => undefined,
          onDiscardAllStaged: async () => undefined,
          onBlockHost: async () => undefined,
          onCloseManual: () => undefined,
        }),
      );
      await act(async () => {
        vi.advanceTimersByTime(400);
      });
      // Item1 is unlocked after 400ms
      const startBeforeTransition = harness.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-confirm-start"]',
      );
      expect(startBeforeTransition?.disabled).toBe(false);

      // Immediately advance stagedQueue to [item2] and inspect at t + 0ms (same render commit!)
      await harness.render(
        createElement(SmartConfirmModal, {
          stagedQueue: [item2],
          manualMode: false,
          defaultSaveDir: "D:/Downloads",
          onConfirmed: () => undefined,
          onDiscardStaged: async () => undefined,
          onDiscardAllStaged: async () => undefined,
          onBlockHost: async () => undefined,
          onCloseManual: () => undefined,
        }),
      );

      const startAtT0 = harness.container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-confirm-start"]',
      );
      expect(startAtT0?.disabled).toBe(true);
      await act(async () => {
        startAtT0?.click();
        harness.container
          .querySelector("form")
          ?.dispatchEvent(
            new harness.dom.window.Event("submit", { bubbles: true, cancelable: true }),
          );
      });
      expect(addSpy).not.toHaveBeenCalled();

      // After 360ms monotonic elapsed time, Item2 unlocks
      await act(async () => {
        vi.advanceTimersByTime(360);
      });
      expect(
        harness.container.querySelector<HTMLButtonElement>('[data-testid="btn-confirm-start"]')
          ?.disabled,
      ).toBe(false);

      // (3) Manual Mode: synchronously clear stale manualPreview on URL edit & discard prior/late probes!
      let probeCount = 0;
      let resolveLateProbe: ((p: AddDownloadPreviewDto) => void) | null = null;
      vi.spyOn(vortexApi, "prepareAddDownload").mockImplementation((targetUrl) => {
        probeCount += 1;
        const idx = probeCount;
        const makePreview = (id: string, u: string, name: string): AddDownloadPreviewDto => ({
          staged_id: id,
          display_url: u,
          suggested_file_name: name,
          category_id: "compressed",
          suggested_save_dir: "D:/Downloads",
          total_size: 2_097_152,
          supports_range: true,
          free_disk_bytes: 100_000_000_000,
          security: {
            risk_level: "safe",
            warnings: [],
            detected_signature: "ZIP",
            block_auto_start: false,
            block_enter_shortcut: false,
            origin_host: new URL(u).hostname,
            referrer_host: null,
            cross_origin_redirected: false,
          },
          duplicate: null,
          canonical_url_transformed: false,
          url_provider_hint: null,
          server_checksum: null,
        });
        if (idx === 1) {
          return Promise.resolve(makePreview("probe-old", targetUrl, "a.zip"));
        }
        return new Promise<AddDownloadPreviewDto>((resolve) => {
          resolveLateProbe = resolve;
        });
      });

      await harness.render(
        createElement(SmartConfirmModal, {
          stagedQueue: [],
          manualMode: true,
          initialUrl: "https://old.test/a.zip",
          defaultSaveDir: "D:/Downloads",
          onConfirmed: () => undefined,
          onDiscardStaged: async () => undefined,
          onDiscardAllStaged: async () => undefined,
          onBlockHost: async () => undefined,
          onCloseManual: () => undefined,
        }),
      );

      // Let first probe resolve
      await act(async () => {
        vi.advanceTimersByTime(220);
        await Promise.resolve();
      });

      const urlInput = harness.container.querySelector<HTMLInputElement>('input[type="url"]');
      expect(urlInput).not.toBeNull();

      // Edit URL to new.test/b.zip and submit within 50ms (before debounce fires!)
      if (urlInput !== null) {
        await setInputValue(harness.dom, urlInput, "https://new.test/b.zip");
      }
      expect(discardSpy).toHaveBeenCalledWith("probe-old");

      await act(async () => {
        vi.advanceTimersByTime(50);
      });
      await act(async () => {
        harness.container
          .querySelector("form")
          ?.dispatchEvent(
            new harness.dom.window.Event("submit", { bubbles: true, cancelable: true }),
          );
        await Promise.resolve();
      });

      expect(addSpy).toHaveBeenCalledTimes(1);
      expect(addSpy.mock.calls[0]?.[0].url).toBe("https://new.test/b.zip");
      expect(addSpy.mock.calls[0]?.[0].stagedId).toBeUndefined();

      // Trigger a slow probe then edit URL away before it settles -> late probe MUST be discarded!
      if (urlInput !== null) {
        await setInputValue(harness.dom, urlInput, "https://slow.test/c.zip");
      }
      await act(async () => {
        vi.advanceTimersByTime(200);
      });
      if (urlInput !== null) {
        await setInputValue(harness.dom, urlInput, "https://final.test/d.zip");
      }
      await act(async () => {
        resolveLateProbe?.({
          staged_id: "probe-late-orphan",
          display_url: "https://slow.test/c.zip",
          suggested_file_name: "c.zip",
          category_id: "compressed",
          suggested_save_dir: "D:/Downloads",
          total_size: 1024,
          supports_range: true,
          free_disk_bytes: 100_000_000_000,
          security: {
            risk_level: "safe",
            warnings: [],
            detected_signature: "ZIP",
            block_auto_start: false,
            block_enter_shortcut: false,
            origin_host: "slow.test",
            referrer_host: null,
            cross_origin_redirected: false,
          },
          duplicate: null,
          canonical_url_transformed: false,
          url_provider_hint: null,
          server_checksum: null,
        });
        await Promise.resolve();
      });
      expect(discardSpy).toHaveBeenCalledWith("probe-late-orphan");
    } finally {
      await harness.cleanup();
    }
  });
});

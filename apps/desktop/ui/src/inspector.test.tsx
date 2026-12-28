import { StrictMode, act, createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createDomHarness } from "./__tests__/domHarness.js";
import { vortexApi, type DownloadDetailsDto, type DownloadSummaryDto } from "./bindings/client.js";
import { resetDevMockState } from "./bindings/devMock.js";
import { LinkRefreshPanel } from "./features/progress/LinkRefreshPanel.js";
import { LiveInspectorDrawer } from "./features/progress/LiveInspectorDrawer.js";
import { ensureI18n } from "./shared/i18n/index.js";

const DOWNLOAD_A: DownloadSummaryDto = {
  id: "0192f3a4-0000-7000-8000-000000000301",
  file_name: "installer-a.exe",
  save_dir: "D:/Downloads/Programs",
  display_url: "https://cdn.example.com/installer-a.exe",
  total_size: 4_194_304,
  downloaded_bytes: 4_194_304,
  state_slug: "completed",
  speed_bps: 0,
  eta_secs: null,
  active_workers: 0,
  supports_range: true,
  category_id: "programs",
  queue_id: "main",
  priority: "normal",
  created_at_ms: 1_764_000_000_000,
  completed_at_ms: 1_764_000_010_000,
  error: null,
};

const DOWNLOAD_B: DownloadSummaryDto = {
  id: "0192f3a4-0000-7000-8000-000000000302",
  file_name: "archive-b.zip",
  save_dir: "D:/Downloads/Compressed",
  display_url: "https://cdn.example.com/archive-b.zip",
  total_size: 8_388_608,
  downloaded_bytes: 2_097_152,
  state_slug: "needs_attention",
  speed_bps: 0,
  eta_secs: null,
  active_workers: 0,
  supports_range: true,
  category_id: "compressed",
  queue_id: "main",
  priority: "normal",
  created_at_ms: 1_764_000_020_000,
  completed_at_ms: null,
  error: {
    code: "VTX-DISK-001",
    category: "Disk",
    recoverability: { kind: "UserActionRequired" },
    userMessageKey: "errors.VTX-DISK-001",
    messageParams: { drive: "D:", needed: "8 MiB" },
    suggestedActions: ["RestartFromBeginning", "ChangeFolder"],
    technicalDetail: "Insufficient space",
    traceId: "0192f3a4-0000-7000-8000-000000000399",
  },
};

describe("LiveInspectorDrawer & LinkRefreshPanel Lifecycle Hardening (C4-024 / W4-R4-13)", () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    resetDevMockState();
    await ensureI18n().changeLanguage("en");
  });

  it("LiveInspectorDrawer clears stale details on switch, executes byte-0 RestartFromBeginning and disarms LinkRefresh on close", async () => {
    await ensureI18n().changeLanguage("en");

    const detailsA: DownloadDetailsDto = {
      summary: DOWNLOAD_A,
      referrer: null,
      mime_type: "application/octet-stream",
      checksum: { algorithm: "blake3", hex_digest: "a".repeat(64) },
      checksum_verified: true,
      bins: Array.from({ length: 512 }, () => 1),
    };

    let resolveB: ((d: DownloadDetailsDto) => void) | null = null;
    vi.spyOn(vortexApi, "getDownloadDetails").mockImplementation((id) => {
      if (id === DOWNLOAD_A.id) {
        return Promise.resolve(detailsA);
      }
      return new Promise((resolve) => {
        resolveB = resolve;
      });
    });

    const cancelSpy = vi.spyOn(vortexApi, "cancelDownload").mockResolvedValue(undefined);
    const addSpy = vi.spyOn(vortexApi, "addDownload").mockResolvedValue(DOWNLOAD_B);
    const pickFolderSpy = vi.spyOn(vortexApi, "pickFolder").mockResolvedValue("E:/NewDownloads");

    const harness = createDomHarness();
    try {
      // 1. Mount on completed executable Download A -> displays checksum AND promotes [Reveal in Folder] as primary CTA (TH-23!)
      await harness.render(
        createElement(LiveInspectorDrawer, {
          item: DOWNLOAD_A,
          theme: "dark",
          onTogglePauseResume: () => undefined,
          onRevealInFolder: () => undefined,
          onOpenFile: () => undefined,
          onClose: () => undefined,
        }),
      );
      await act(async () => {
        await Promise.resolve();
      });

      expect(harness.container.textContent).toContain(`blake3:${"a".repeat(64)}`);

      const headerButtons = Array.from(
        harness.container.querySelectorAll<HTMLButtonElement>(".vtx-inspector-actions button"),
      );
      const revealBtn = headerButtons.find((b) => b.textContent?.includes("Open Folder"));
      const openBtn = headerButtons.find((b) => b.textContent?.includes("Open File"));
      expect(revealBtn?.className).toContain("vtx-btn-primary");
      expect(openBtn?.className).not.toContain("vtx-btn-primary");

      // 2. Switch to Download B (details pending) -> Download A checksum MUST clear immediately (0 stale flash!)
      await harness.render(
        createElement(LiveInspectorDrawer, {
          item: DOWNLOAD_B,
          theme: "dark",
          onTogglePauseResume: () => undefined,
          onRevealInFolder: () => undefined,
          onOpenFile: () => undefined,
          onClose: () => undefined,
        }),
      );
      expect(harness.container.textContent).not.toContain(`blake3:${"a".repeat(64)}`);

      // Resolve B cleanly so no dangling promise
      await act(async () => {
        resolveB?.({
          summary: DOWNLOAD_B,
          referrer: null,
          mime_type: "application/zip",
          checksum: null,
          checksum_verified: false,
          bins: Array.from({ length: 512 }, () => 0),
        });
        await Promise.resolve();
      });

      // 3. Click RestartFromBeginning -> cancelDownload(id, true) + byte-0 addDownload(..., overwriteExisting: true)
      const restartBtn = harness.container.querySelector<HTMLButtonElement>(
        '[data-action="RestartFromBeginning"]',
      );
      expect(restartBtn).not.toBeNull();
      await act(async () => {
        restartBtn?.click();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(cancelSpy).toHaveBeenCalledWith(DOWNLOAD_B.id, true);
      expect(addSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          url: DOWNLOAD_B.display_url,
          overwriteExisting: true,
          autoStart: true,
        }),
      );

      // 4. Click ChangeFolder -> invokes pickFolder
      const changeFolderBtn = harness.container.querySelector<HTMLButtonElement>(
        '[data-action="ChangeFolder"]',
      );
      expect(changeFolderBtn).not.toBeNull();
      await act(async () => {
        changeFolderBtn?.click();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(pickFolderSpy).toHaveBeenCalledWith(DOWNLOAD_B.save_dir);
    } finally {
      await harness.cleanup();
    }

    // 5. LinkRefreshPanel under <StrictMode>: deduplicates triggerNonce=1 (exact 1 beginLinkRefresh) & disarms on unmount!
    const beginSpy = vi.spyOn(vortexApi, "beginLinkRefresh").mockResolvedValue({
      download_id: DOWNLOAD_B.id,
      mode: "referrer_opened",
      referrer_url: "https://cdn.example.com/page",
      expires_at_ms: Date.now() + 600_000,
    });
    const cancelRefreshSpy = vi.spyOn(vortexApi, "cancelLinkRefresh").mockResolvedValue(true);

    const lrHarness = createDomHarness();
    try {
      await lrHarness.render(
        createElement(
          StrictMode,
          null,
          createElement(LinkRefreshPanel, {
            downloadId: DOWNLOAD_B.id,
            triggerNonce: 1,
          }),
        ),
      );
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(beginSpy).toHaveBeenCalledTimes(1);
      expect(beginSpy).toHaveBeenCalledWith(DOWNLOAD_B.id);
    } finally {
      await lrHarness.cleanup();
    }

    expect(cancelRefreshSpy).toHaveBeenCalledWith(DOWNLOAD_B.id);
  });
});

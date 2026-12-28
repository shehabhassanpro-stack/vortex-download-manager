// @vitest-environment jsdom
import { act, createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App.js";
import { createDomHarness, runMountedAxe, setInputValue } from "./__tests__/domHarness.js";
import {
  vortexApi,
  type AddDownloadPreviewDto,
  type ClipboardUrlDetectedDto,
  type StagedDownloadDto,
} from "./bindings/client.js";
import { resetDevMockState } from "./bindings/devMock.js";
import { ClipboardBanner } from "./features/capture/ClipboardBanner.js";
import { SmartConfirmModal } from "./features/capture/SmartConfirmModal.js";
import { ensureI18n } from "./shared/i18n/index.js";

const SAMPLE_FILE_DETECTION: ClipboardUrlDetectedDto = {
  display_url: "https://cdn.example.com/releases/vortex-1.0.zip?token=[REDACTED]",
  kind: "direct_file",
  suggested_filename: "vortex-1.0.zip",
  extension: "zip",
  media_kind: null,
  auto_start: false,
  detected_at_ms: 1_765_000_000_000,
};

const SAMPLE_YOUTUBE_DETECTION: ClipboardUrlDetectedDto = {
  display_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
  kind: "media_url",
  suggested_filename: null,
  extension: null,
  media_kind: "youtube_video",
  auto_start: false,
  detected_at_ms: 1_765_000_001_000,
};

describe("ClipboardBanner & SmartConfirmModal Hardening (P2-T15, C4-023 / W4-R4-12)", () => {
  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    resetDevMockState();
    await ensureI18n().changeLanguage("en");
  });

  it("renders mounted EN (LTR) direct-file banner with redacted URL, Add Download & Dismiss, and 0 axe-core violations", async () => {
    await ensureI18n().changeLanguage("en");
    const harness = createDomHarness({ lang: "en", theme: "dark", injectStyles: true });
    try {
      await harness.render(
        createElement(
          "main",
          null,
          createElement(ClipboardBanner, {
            item: SAMPLE_FILE_DETECTION,
            onAddDownload: () => undefined,
            onDismiss: () => undefined,
          }),
        ),
      );

      const text = harness.container.textContent ?? "";
      expect(text).toContain("Downloadable link detected in clipboard");
      expect(text).toContain("Direct File");
      expect(text).toContain("vortex-1.0.zip");
      expect(text).toContain("token=[REDACTED]");
      expect(text).not.toContain("TOP_SECRET_QUERY_TOKEN");
      expect(text).toContain("Add Download");
      expect(text).toContain("Dismiss");

      const urlEl = harness.container.querySelector(".vtx-clipboard-banner-url");
      expect(urlEl?.getAttribute("dir")).toBe("ltr");

      const results = await runMountedAxe(harness.dom);
      expect(results.violations).toEqual([]);
    } finally {
      await harness.cleanup();
    }
  });

  it("renders mounted AR (RTL) media URL banner with YouTube badge, LTR URL isolation, and 0 axe-core violations", async () => {
    await ensureI18n().changeLanguage("ar");
    const harness = createDomHarness({ lang: "ar", theme: "dark", injectStyles: true });
    try {
      await harness.render(
        createElement(
          "main",
          null,
          createElement(ClipboardBanner, {
            item: SAMPLE_YOUTUBE_DETECTION,
            onAddDownload: () => undefined,
            onDismiss: () => undefined,
          }),
        ),
      );

      const text = harness.container.textContent ?? "";
      expect(text).toContain("تم رصد رابط فيديو أو بث في الحافظة");
      expect(text).toContain("YouTube");
      expect(text).toContain("إضافة تحميل");
      expect(text).toContain("تجاهل");
      expect(harness.container.innerHTML).toContain("vtx-ltr-isolate");

      const results = await runMountedAxe(harness.dom);
      expect(results.violations).toEqual([]);
    } finally {
      await harness.cleanup();
    }
  });

  it("SmartConfirmModal localizes ApiError, avoids HtmlTrap on media clipboard links, preserves edits and restores .tar.gz (C4-023 / W4-R4-12)", async () => {
    vi.useFakeTimers();
    await ensureI18n().changeLanguage("en");

    // 1. Reject addDownload with VTX-DISK-005 ApiError -> renders localized message (never "[object Object]")
    vi.spyOn(vortexApi, "addDownload").mockRejectedValue({
      code: "VTX-DISK-005",
      category: "Disk",
      recoverability: { kind: "UserActionRequired" },
      userMessageKey: "errors.VTX-DISK-005",
      messageParams: { filesystem: "FAT32", size: "5 GiB" },
      suggestedActions: ["ChangeFolder"],
      technicalDetail: "FAT32 4 GiB limit",
      traceId: "0192f3a4-0000-7000-8000-000000000555",
    });

    // 2. Slow prepareAddDownload that settles AFTER user types a custom filename
    let resolveSlowProbe: ((p: AddDownloadPreviewDto) => void) | null = null;
    vi.spyOn(vortexApi, "prepareAddDownload").mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveSlowProbe = resolve;
        }),
    );

    const harness = createDomHarness();
    try {
      await harness.render(
        createElement(SmartConfirmModal, {
          stagedQueue: [],
          manualMode: true,
          initialUrl: "https://cdn.example.com/big-image.iso",
          defaultSaveDir: "D:/Downloads",
          onConfirmed: () => undefined,
          onDiscardStaged: async () => undefined,
          onDiscardAllStaged: async () => undefined,
          onBlockHost: async () => undefined,
          onCloseManual: () => undefined,
        }),
      );

      // Type custom filename BEFORE slow probe settles
      const textInputs = Array.from(
        harness.container.querySelectorAll<HTMLInputElement>('input[type="text"]'),
      );
      const nameInput = textInputs[0];
      expect(nameInput).not.toBeUndefined();
      if (nameInput !== undefined) {
        await setInputValue(harness.dom, nameInput, "my-custom-name.iso");
      }

      // Advance debounce and resolve probe with a different suggested_file_name -> user edit MUST survive!
      await act(async () => {
        vi.advanceTimersByTime(220);
      });
      await act(async () => {
        resolveSlowProbe?.({
          staged_id: "probe-slow-1",
          display_url: "https://cdn.example.com/big-image.iso",
          suggested_file_name: "server-suggested.iso",
          category_id: "compressed",
          suggested_save_dir: "D:/Downloads",
          total_size: 5_368_709_120,
          supports_range: true,
          free_disk_bytes: 500_000_000_000,
          security: {
            risk_level: "safe",
            warnings: [],
            detected_signature: "ISO",
            block_auto_start: false,
            block_enter_shortcut: false,
            origin_host: "cdn.example.com",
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

      expect(nameInput?.value).toBe("my-custom-name.iso");

      // Submit form -> localized VTX-DISK-005 error shown (NOT "[object Object]")
      await act(async () => {
        harness.container
          .querySelector("form")
          ?.dispatchEvent(
            new harness.dom.window.Event("submit", { bubbles: true, cancelable: true }),
          );
        await Promise.resolve();
      });
      const errBanner = harness.container.querySelector(".vtx-inline-error");
      expect(errBanner?.textContent).toContain("FAT32");
      expect(errBanner?.textContent).not.toContain("[object Object]");

      // 3. Compound .tar.gz restore (UX-M04): "archive.tar.gz" -> edit to "archive.tar" -> Restore -> "archive.tar.gz" (not ".tar.tar.gz"!)
      const tarStaged: StagedDownloadDto = {
        staged_id: "staged-tar-1",
        display_url: "https://mirror.example.org/archive.tar.gz",
        suggested_file_name: "archive.tar.gz",
        category_id: "compressed",
        suggested_save_dir: "D:/Downloads",
        total_size: 1_048_576,
        supports_range: true,
        free_disk_bytes: 500_000_000_000,
        security: {
          risk_level: "safe",
          warnings: [],
          detected_signature: "GZIP",
          block_auto_start: false,
          block_enter_shortcut: false,
          origin_host: "cdn.mirror.example.org",
          referrer_host: "blog.example.org",
          cross_origin_redirected: true,
        },
        duplicate: null,
        source: "determining-filename",
        burst_quarantined: false,
        created_at_ms: 1_764_000_000_000,
        expires_at_ms: 1_764_000_120_000,
        server_checksum: null,
      };

      await harness.render(
        createElement(SmartConfirmModal, {
          stagedQueue: [tarStaged],
          manualMode: false,
          defaultSaveDir: "D:/Downloads",
          onConfirmed: () => undefined,
          onDiscardStaged: async () => undefined,
          onDiscardAllStaged: async () => undefined,
          onBlockHost: async () => undefined,
          onCloseManual: () => undefined,
        }),
      );

      // blockableHost must target origin_host (cdn.mirror.example.org), NOT referrer_host (blog.example.org)!
      expect(harness.container.textContent).toContain("Block capture on cdn.mirror.example.org");

      const stagedNameInput =
        harness.container.querySelector<HTMLInputElement>('input[type="text"]');
      expect(stagedNameInput?.value).toBe("archive.tar.gz");
      if (stagedNameInput !== null) {
        await setInputValue(harness.dom, stagedNameInput, "archive.tar");
      }
      const restoreBtn = Array.from(
        harness.container.querySelectorAll<HTMLButtonElement>("button"),
      ).find((b) => b.textContent?.includes("Restore .tar.gz"));
      expect(restoreBtn).not.toBeUndefined();
      await act(async () => {
        restoreBtn?.click();
      });
      expect(stagedNameInput?.value).toBe("archive.tar.gz");
    } finally {
      await harness.cleanup();
    }

    // 4. Clicking [Add Download] on a YouTube media_url ClipboardBanner avoids HTTP prepareAddDownload & HtmlTrap!
    let emitClipboard: ((p: ClipboardUrlDetectedDto) => void) | null = null;
    vi.spyOn(vortexApi, "onClipboardUrlDetected").mockImplementation(async (cb) => {
      emitClipboard = cb;
      return () => undefined;
    });
    vi.spyOn(vortexApi, "listDownloads").mockResolvedValue([]);
    vi.spyOn(vortexApi, "listStagedDownloads").mockResolvedValue([]);
    vi.spyOn(vortexApi, "takePendingOpenUrls").mockResolvedValue([]);
    const prepareSpy = vi
      .spyOn(vortexApi, "prepareAddDownload")
      .mockClear()
      .mockResolvedValue({
        staged_id: "should-not-run",
        display_url: SAMPLE_YOUTUBE_DETECTION.display_url,
        suggested_file_name: "watch.html",
        category_id: "others",
        suggested_save_dir: "D:/Downloads",
        total_size: 4096,
        supports_range: false,
        free_disk_bytes: 500_000_000_000,
        security: {
          risk_level: "caution",
          warnings: ["html_trap"],
          detected_signature: "HTML",
          block_auto_start: true,
          block_enter_shortcut: true,
          origin_host: "www.youtube.com",
          referrer_host: null,
          cross_origin_redirected: false,
        },
        duplicate: null,
        canonical_url_transformed: false,
        url_provider_hint: "interactive_viewer",
        server_checksum: null,
      });

    const appHarness = createDomHarness();
    try {
      await appHarness.render(createElement(App));
      await act(async () => {
        await Promise.resolve();
        emitClipboard?.(SAMPLE_YOUTUBE_DETECTION);
      });

      const addClipBtn = appHarness.container.querySelector<HTMLButtonElement>(
        '[data-testid="clipboard-add-download"]',
      );
      expect(addClipBtn).not.toBeNull();
      await act(async () => {
        addClipBtn?.click();
      });
      await act(async () => {
        vi.advanceTimersByTime(300);
        await Promise.resolve();
      });

      expect(prepareSpy).not.toHaveBeenCalled();
      expect(appHarness.container.textContent).not.toContain("HTML / Ad Trap");
    } finally {
      await appHarness.cleanup();
    }
  });
});

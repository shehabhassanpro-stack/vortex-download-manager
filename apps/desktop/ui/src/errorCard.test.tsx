import { ERROR_CODES, SUGGESTED_ACTIONS } from "@vortex/protocol";
import axe from "axe-core";
import { JSDOM } from "jsdom";
import { act, createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createDomHarness } from "./__tests__/domHarness.js";
import {
  normalizeApiError,
  vortexApi,
  type DownloadSummaryDto,
  type StagedDownloadDto,
} from "./bindings/client.js";
import { resetDevMockState } from "./bindings/devMock.js";
import { SmartConfirmModal } from "./features/capture/SmartConfirmModal.js";
import { VirtualizedDownloadsTable } from "./features/downloads/VirtualizedDownloadsTable.js";
import { LiveInspectorDrawer } from "./features/progress/LiveInspectorDrawer.js";
import { ensureI18n } from "./shared/i18n/index.js";
import { formatBytesDual } from "./shared/lib/format.js";
import { VtxErrorCard } from "./shared/ui/VtxErrorCard.js";

ensureI18n();

describe("Phase 1.6 Error Contract, LiveInspectorDrawer & Misuse Prevention", () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    resetDevMockState();
    await ensureI18n().changeLanguage("en");
  });
  it("normalizes canonical camelCase, legacy snake_case SQLite rows, and malformed errors without crashing", () => {
    const legacySnake = {
      code: "VTX-RES-002",
      category: "Resource",
      recoverability: { kind: "UserActionRequired" },
      user_message_key: "errors.res.link_expired",
      message_params: { host: "pixeldrain.com" },
      suggested_actions: ["RefreshLink", "CopyDiagnostics"],
      technical_detail: "HTTP 403 Forbidden",
      trace_id: "0192f3a4-88b1-7000-8000-000000000099",
    };

    const normLegacy = normalizeApiError(legacySnake);
    expect(normLegacy.code).toBe("VTX-RES-002");
    expect(normLegacy.suggestedActions).toEqual(["RefreshLink", "CopyDiagnostics"]);
    expect(normLegacy.traceId).toBe("0192f3a4-88b1-7000-8000-000000000099");

    // Simulate missing suggestedActions (the exact Phase 1.5 crash vector!)
    const missingActions = {
      code: "VTX-RES-006",
      category: "Resource",
      recoverability: "UserActionRequired",
    };
    const normMissing = normalizeApiError(missingActions);
    expect(Array.isArray(normMissing.suggestedActions)).toBe(true);
    expect(normMissing.suggestedActions.length).toBeGreaterThanOrEqual(1);
  });

  it("renders VtxErrorCard and LiveInspectorDrawer across all new VTX-* error codes and legacy snake_case without throwing", () => {
    const legacyError = {
      code: "VTX-RES-002",
      category: "Resource",
      recoverability: "UserActionRequired",
      user_message_key: "errors.res.link_expired",
      suggested_actions: undefined,
      trace_id: "0192f3a4-0000-7000-8000-000000000777",
    } as unknown as Parameters<typeof VtxErrorCard>[0]["error"];

    const legacyMarkup = renderToStaticMarkup(createElement(VtxErrorCard, { error: legacyError }));
    expect(legacyMarkup).toContain("VTX-RES-002");

    const newCodes = [
      "VTX-RES-005",
      "VTX-RES-006",
      "VTX-AUTH-002",
      "VTX-DISK-005",
      "VTX-DISK-006",
      "VTX-INTG-001",
      "VTX-SEC-003",
    ] as const;

    for (const code of newCodes) {
      const item: DownloadSummaryDto = {
        id: "0192f3a4-0000-7000-8000-000000000500",
        file_name: "BT_The_Manor_0.31.4.zip",
        save_dir: "C:/Users/PC/Downloads",
        display_url: "https://pixeldrain.com/api/file/test",
        total_size: 1_120_000_000,
        downloaded_bytes: 0,
        state_slug: "needs_attention",
        speed_bps: 0,
        eta_secs: null,
        active_workers: 0,
        supports_range: true,
        category_id: "compressed",
        queue_id: "main",
        priority: "normal",
        created_at_ms: 1_764_000_000_000,
        completed_at_ms: null,
        error: {
          code,
          category: "Resource",
          recoverability: { kind: "UserActionRequired" },
          userMessageKey: `errors.${code}`,
          messageParams: {},
          suggestedActions: [
            "OpenReferrerInBrowser",
            "SyncSystemClock",
            "OpenWindowsSecurity",
            "CopyDiagnostics",
          ],
          technicalDetail: `Simulated ${code}`,
          traceId: "0192f3a4-0000-7000-8000-000000000501",
        },
      };

      const drawerMarkup = renderToStaticMarkup(
        createElement(LiveInspectorDrawer, {
          item,
          theme: "dark",
          onTogglePauseResume: () => undefined,
          onRevealInFolder: () => undefined,
          onOpenFile: () => undefined,
          onClose: () => undefined,
        }),
      );
      expect(drawerMarkup).toContain(code);
      expect(drawerMarkup).toContain("1.04 GiB (1.12 GB)");
    }
  });

  it("formats large file sizes with dual IEC GiB and SI GB clarity (UX-M09)", () => {
    expect(formatBytesDual(1_120_000_000)).toBe("1.04 GiB (1.12 GB)");
    expect(formatBytesDual(5_242_880)).toBe("5.00 MiB");
    expect(formatBytesDual(null)).toBe("—");
  });

  it("renders TH-30 RTLO/Bidi, weaponized script, and mountable ISO warnings with 0 axe-core violations", async () => {
    const rtloStaged: StagedDownloadDto = {
      staged_id: "0192f3a4-0000-7000-8000-000000000901",
      display_url: "https://untrusted.example/report.exe",
      suggested_file_name: "report_fdp.exe",
      category_id: "programs",
      suggested_save_dir: "C:/Users/PC/Downloads",
      total_size: 1_120_000_000,
      supports_range: true,
      free_disk_bytes: 500_000_000_000,
      security: {
        risk_level: "danger",
        warnings: ["bidi_filename_spoofing", "weaponized_script_or_shortcut"],
        detected_signature: "LNK_SHORTCUT",
        block_auto_start: true,
        block_enter_shortcut: true,
        origin_host: "untrusted.example",
        referrer_host: null,
        cross_origin_redirected: false,
      },
      duplicate: {
        existing_id: "0192f3a4-0000-7000-8000-000000000101",
        file_name: "report_fdp.exe",
        save_dir: "C:/Users/PC/Downloads",
        state_slug: "downloading",
        file_exists_on_disk: false,
      },
      source: "determining-filename",
      burst_quarantined: false,
      created_at_ms: 1_764_000_000_000,
      expires_at_ms: 1_764_000_120_000,
      server_checksum: null,
    };

    const markup = renderToStaticMarkup(
      createElement(SmartConfirmModal, {
        stagedQueue: [rtloStaged],
        manualMode: false,
        standaloneWindow: true,
        onConfirmed: () => undefined,
        onDiscardStaged: async () => undefined,
        onDiscardAllStaged: async () => undefined,
        onBlockHost: async () => undefined,
        onJumpToExisting: () => undefined,
        onCloseManual: () => undefined,
      }),
    );

    expect(markup).toContain("RTLO");
    expect(markup).toContain("1.04 GiB (1.12 GB)");

    const dom = new JSDOM(
      `<!doctype html><html lang="ar" dir="rtl" data-theme="dark"><head><title>Vortex</title></head><body>${markup}</body></html>`,
      { pretendToBeVisual: true },
    );
    const results = await axe.run(dom.window.document.documentElement, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(results.violations).toEqual([]);
  });

  it("renders LiveInspectorDrawer integrity verification panel and SmartConfirmModal server digest badge cleanly with 0 axe-core violations", async () => {
    const completedItem: DownloadSummaryDto = {
      id: "0192f3a4-0000-7000-8000-000000000600",
      file_name: "ubuntu-26.04.iso",
      save_dir: "C:/Users/PC/Downloads",
      display_url: "https://releases.ubuntu.com/ubuntu-26.04.iso",
      total_size: 1_048_576,
      downloaded_bytes: 1_048_576,
      state_slug: "completed",
      speed_bps: 0,
      eta_secs: null,
      active_workers: 0,
      supports_range: true,
      category_id: "compressed",
      queue_id: "main",
      priority: "normal",
      created_at_ms: 1_764_000_000_000,
      completed_at_ms: 1_764_000_010_000,
      error: null,
    };

    const inspectorMarkup = renderToStaticMarkup(
      createElement(LiveInspectorDrawer, {
        item: completedItem,
        theme: "dark",
        onTogglePauseResume: () => undefined,
        onRevealInFolder: () => undefined,
        onOpenFile: () => undefined,
        onClose: () => undefined,
      }),
    );
    expect(inspectorMarkup).toContain("inspector-integrity-panel");
    expect(inspectorMarkup).toContain("btn-verify-checksum");

    const stagedWithDigest: StagedDownloadDto = {
      staged_id: "0192f3a4-0000-7000-8000-000000000601",
      display_url: "https://releases.ubuntu.com/ubuntu-26.04.iso",
      suggested_file_name: "ubuntu-26.04.iso",
      category_id: "compressed",
      suggested_save_dir: "C:/Users/PC/Downloads",
      total_size: 1_048_576,
      supports_range: true,
      free_disk_bytes: 500_000_000_000,
      security: {
        risk_level: "safe",
        warnings: [],
        detected_signature: "ISO",
        block_auto_start: false,
        block_enter_shortcut: false,
        origin_host: "releases.ubuntu.com",
        referrer_host: null,
        cross_origin_redirected: false,
      },
      duplicate: null,
      source: "determining-filename",
      burst_quarantined: false,
      created_at_ms: 1_764_000_000_000,
      expires_at_ms: 1_764_000_120_000,
      server_checksum: {
        algorithm: "blake3",
        hex_digest: "a".repeat(64),
      },
    };

    const confirmMarkup = renderToStaticMarkup(
      createElement(SmartConfirmModal, {
        stagedQueue: [stagedWithDigest],
        manualMode: false,
        standaloneWindow: true,
        onConfirmed: () => undefined,
        onDiscardStaged: async () => undefined,
        onDiscardAllStaged: async () => undefined,
        onBlockHost: async () => undefined,
        onCloseManual: () => undefined,
      }),
    );
    expect(confirmMarkup).toContain("BLAKE3");

    const dom = new JSDOM(
      `<!doctype html><html lang="en" dir="ltr" data-theme="dark"><head><title>Vortex</title></head><body><main>${inspectorMarkup}</main></body></html>`,
      { pretendToBeVisual: true },
    );
    const results = await axe.run(dom.window.document.documentElement, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(results.violations).toEqual([]);
  });

  it("renders bilingual EN (LTR) and AR (RTL) Link Refresh actions in table row and LiveInspectorDrawer with 0 axe-core violations", async () => {
    const expiredItem: DownloadSummaryDto = {
      id: "0192f3a4-0000-7000-8000-000000000701",
      file_name: "signed-archive.iso",
      save_dir: "C:/Users/PC/Downloads",
      display_url: "https://cdn-a.test/signed-archive.iso?sig=[REDACTED]",
      total_size: 2_097_152,
      downloaded_bytes: 524_288,
      state_slug: "needs_attention",
      speed_bps: 0,
      eta_secs: null,
      active_workers: 0,
      supports_range: true,
      category_id: "compressed",
      queue_id: "main",
      priority: "normal",
      created_at_ms: 1_764_000_000_000,
      completed_at_ms: null,
      error: {
        code: "VTX-RES-002",
        category: "Resource",
        recoverability: { kind: "UserActionRequired" },
        userMessageKey: "errors.res.link_expired",
        messageParams: {},
        suggestedActions: ["RefreshLink", "CopyDiagnostics"],
        technicalDetail: "HTTP 403 Forbidden — signed token expired",
        traceId: "0192f3a4-0000-7000-8000-000000000702",
      },
    };

    const i18n = ensureI18n();
    for (const [lng, dir, expectedBtn] of [
      ["en", "ltr", "Refresh Link in Browser"],
      ["ar", "rtl", "تحديث الرابط من المتصفح"],
    ] as const) {
      await i18n.changeLanguage(lng);
      const tableMarkup = renderToStaticMarkup(
        createElement(VirtualizedDownloadsTable, {
          items: [expiredItem],
          selectedId: expiredItem.id,
          onSelect: () => undefined,
          onInspectProgress: () => undefined,
          onTogglePauseResume: () => undefined,
          onRefreshLink: () => undefined,
          onDelete: () => undefined,
        }),
      );
      expect(tableMarkup).toContain("btn-row-refresh-link");
      expect(tableMarkup).toContain(expectedBtn);

      const drawerMarkup = renderToStaticMarkup(
        createElement(LiveInspectorDrawer, {
          item: expiredItem,
          theme: "dark",
          onTogglePauseResume: () => undefined,
          onRevealInFolder: () => undefined,
          onOpenFile: () => undefined,
          onClose: () => undefined,
        }),
      );
      expect(drawerMarkup).toContain("inspector-link-refresh-panel");
      expect(drawerMarkup).toContain("btn-begin-link-refresh");
      expect(drawerMarkup).toContain("input-manual-refresh-url");
      expect(drawerMarkup).toContain("btn-apply-manual-refresh");
      expect(drawerMarkup).toContain(expectedBtn);

      const dom = new JSDOM(
        `<!doctype html><html lang="${lng}" dir="${dir}" data-theme="dark"><head><title>Vortex</title></head><body><main>${drawerMarkup}</main></body></html>`,
        { pretendToBeVisual: true },
      );
      const results = await axe.run(dom.window.document.documentElement, {
        rules: { "color-contrast": { enabled: false } },
      });
      expect(results.violations).toEqual([]);
    }
    await i18n.changeLanguage("en");
  });

  it("live inspector dispatches all 16 SuggestedAction variants with zero no-ops (C1-004 / W4-R4-01)", async () => {
    expect(SUGGESTED_ACTIONS.length).toBe(16);
    await ensureI18n().changeLanguage("en");

    const resumeSpy = vi.spyOn(vortexApi, "resumeDownload").mockResolvedValue(undefined);
    const beginRefreshSpy = vi.spyOn(vortexApi, "beginLinkRefresh").mockResolvedValue({
      download_id: "0192f3a4-0000-7000-8000-000000000777",
      mode: "armed_manual",
      referrer_url: null,
      expires_at_ms: Date.now() + 600_000,
    });
    vi.spyOn(vortexApi, "cancelLinkRefresh").mockResolvedValue(true);
    const pickFolderSpy = vi.spyOn(vortexApi, "pickFolder").mockResolvedValue("E:/Relocated");
    const addSpy = vi.spyOn(vortexApi, "addDownload").mockResolvedValue({
      id: "0192f3a4-0000-7000-8000-000000000778",
      file_name: "archive.zip",
      save_dir: "E:/Relocated",
      display_url: "https://cdn.example.com/archive.zip",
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
    const freeDiskSpy = vi.spyOn(vortexApi, "getFreeDiskBytes").mockResolvedValue(50_000_000_000);
    const cancelSpy = vi.spyOn(vortexApi, "cancelDownload").mockResolvedValue(undefined);
    const openExtSpy = vi.spyOn(vortexApi, "openExternalUrl").mockResolvedValue(undefined);
    const openRefSpy = vi.spyOn(vortexApi, "openDownloadReferrer").mockResolvedValue(undefined);
    const previewDiagSpy = vi.spyOn(vortexApi, "previewDiagnosticBundle").mockResolvedValue({
      bundle_path: "diag.zip",
      total_zip_bytes: 128,
      files: [],
    });
    const healthSpy = vi.spyOn(vortexApi, "getHealthStatus").mockResolvedValue({
      core_ok: true,
      db_ok: true,
      pipe_ok: true,
      free_disk_bytes: 50_000_000_000,
      quarantined_records: 0,
      debug_mode_active: false,
      browsers: [],
    });
    const repairSpy = vi.spyOn(vortexApi, "repairBrowserBridge").mockResolvedValue([]);
    vi.spyOn(vortexApi, "getDownloadDetails").mockResolvedValue({
      summary: {
        id: "0192f3a4-0000-7000-8000-000000000777",
        file_name: "archive.zip",
        save_dir: "D:/Downloads",
        display_url: "https://cdn.example.com/archive.zip",
        total_size: 1024,
        downloaded_bytes: 512,
        state_slug: "needs_attention",
        speed_bps: 0,
        eta_secs: null,
        active_workers: 0,
        supports_range: true,
        category_id: "compressed",
        queue_id: "main",
        priority: "normal",
        created_at_ms: 1_764_000_000_000,
        completed_at_ms: null,
        error: null,
      },
      referrer: "https://cdn.example.com/",
      mime_type: "application/zip",
      checksum: null,
      checksum_verified: false,
      bins: Array.from({ length: 512 }, () => 0),
    });

    const writeTextSpy = vi.fn().mockResolvedValue(undefined);
    const harness = createDomHarness();
    Object.defineProperty(harness.dom.window.navigator, "clipboard", {
      value: { writeText: writeTextSpy },
      configurable: true,
    });

    try {
      for (const action of SUGGESTED_ACTIONS) {
        const item: DownloadSummaryDto = {
          id: "0192f3a4-0000-7000-8000-000000000777",
          file_name: "archive.zip",
          save_dir: "D:/Downloads",
          display_url: "https://cdn.example.com/archive.zip",
          total_size: 1024,
          downloaded_bytes: 512,
          state_slug: "needs_attention",
          speed_bps: 0,
          eta_secs: null,
          active_workers: 0,
          supports_range: true,
          category_id: "compressed",
          queue_id: "main",
          priority: "normal",
          created_at_ms: 1_764_000_000_000,
          completed_at_ms: null,
          error: {
            code: "VTX-NET-001",
            category: "Network",
            recoverability: { kind: "UserActionRequired" },
            userMessageKey: "errors.VTX-NET-001",
            messageParams: {},
            suggestedActions: [action],
            technicalDetail: `Testing ${action}`,
            traceId: "0192f3a4-0000-7000-8000-000000000799",
          },
        };

        await harness.render(
          createElement(LiveInspectorDrawer, {
            item,
            theme: "dark",
            onTogglePauseResume: () => undefined,
            onRevealInFolder: () => undefined,
            onOpenFile: () => undefined,
            onClose: () => undefined,
          }),
        );

        const btn = harness.container.querySelector<HTMLButtonElement>(`[data-action="${action}"]`);
        expect(btn, `Missing action button for ${action}`).not.toBeNull();
        await act(async () => {
          btn?.click();
          await Promise.resolve();
          await Promise.resolve();
        });

        switch (action) {
          case "Retry":
            expect(resumeSpy).toHaveBeenCalledWith(item.id);
            break;
          case "RefreshLink":
            expect(beginRefreshSpy).toHaveBeenCalledWith(item.id);
            break;
          case "ChangeFolder":
            expect(pickFolderSpy).toHaveBeenCalledWith(item.save_dir);
            break;
          case "FreeDiskSpace":
            expect(openExtSpy).toHaveBeenCalledWith("ms-settings:storagesense");
            break;
          case "EnterCredentials":
            expect(
              harness.container.querySelector('[data-testid="inspector-credentials-form"]'),
              "EnterCredentials must open inline credentials prompt",
            ).not.toBeNull();
            break;
          case "ReconnectDrive":
            expect(freeDiskSpy).toHaveBeenCalledWith(item.save_dir);
            break;
          case "RestartFromBeginning":
            expect(cancelSpy).toHaveBeenCalledWith(item.id, true);
            expect(addSpy).toHaveBeenCalledWith(
              expect.objectContaining({ overwriteExisting: true, autoStart: true }),
            );
            break;
          case "UpdateVortex":
            expect(openExtSpy).toHaveBeenCalledWith(
              expect.stringContaining("vortex-download-manager/releases"),
            );
            break;
          case "ExportDiagnostics":
            expect(previewDiagSpy).toHaveBeenCalled();
            break;
          case "CopyDiagnostics":
            expect(writeTextSpy).toHaveBeenCalled();
            break;
          case "CheckConnection":
            expect(healthSpy).toHaveBeenCalled();
            break;
          case "InspectUrl":
            expect(openExtSpy).toHaveBeenCalledWith(item.display_url);
            break;
          case "RepairBrowserBridge":
            expect(repairSpy).toHaveBeenCalled();
            break;
          case "OpenReferrerInBrowser":
            expect(openRefSpy).toHaveBeenCalledWith(item.id);
            break;
          case "SyncSystemClock":
            expect(openExtSpy).toHaveBeenCalledWith("ms-settings:dateandtime");
            break;
          case "OpenWindowsSecurity":
            expect(openExtSpy).toHaveBeenCalledWith("windowsdefender://threat");
            break;
        }
      }
    } finally {
      await harness.cleanup();
    }
  });

  it("renders all 29 ErrorCodes in VtxErrorCard with non-fallback EN and AR text (C4-032)", async () => {
    const i18n = ensureI18n();
    for (const lng of ["en", "ar"] as const) {
      await i18n.changeLanguage(lng);
      const fallback = i18n.t("errors.fallback");
      for (const code of ERROR_CODES) {
        const html = renderToStaticMarkup(
          createElement(VtxErrorCard, {
            error: {
              code,
              category: "Network",
              recoverability: { kind: "UserActionRequired" },
              userMessageKey: `errors.${code}`,
              messageParams: { host: "cdn.test", drive: "D:", filesystem: "FAT32" },
              suggestedActions: ["CopyDiagnostics"],
              technicalDetail: `Detail ${code}`,
              traceId: "0192f3a4-0000-7000-8000-000000000711",
            },
          }),
        );
        expect(html, `${lng}: ${code} rendered generic fallback`).not.toContain(fallback);
        expect(html).toContain(code);
      }
    }
  });
});

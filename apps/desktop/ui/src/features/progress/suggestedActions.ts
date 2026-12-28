/**
 * Exhaustive `16 / 16` `SuggestedAction` Remediation Dispatcher (`C1-004` / `W4-R4-01`, `C4-024`).
 *
 * Uses a compile-time `Record<SuggestedAction, SuggestedActionHandler>` map so TypeScript fails
 * compilation if any `SuggestedAction` variant is ever added without a wired runtime handler.
 */

import type { SuggestedAction } from "@vortex/protocol";
import type { TFunction } from "i18next";
import { normalizeApiError, vortexApi, type DownloadSummaryDto } from "../../bindings/client.js";

const VORTEX_RELEASES_URL =
  "https://github.com/shehabhassanpro-stack/vortex-download-manager/releases";

export interface SuggestedActionContext {
  readonly item: DownloadSummaryDto;
  readonly t: TFunction;
  readonly onArmLinkRefresh: () => void;
  readonly onOpenCredentials: () => void;
  readonly onRevealInFolder: (id: string) => void;
  readonly onOpenDiagnostics?: (autoPreview?: boolean) => void;
  readonly onInspectUrl?: (url: string) => void;
  readonly onRefresh?: () => void;
  readonly onStatus: (msg: string) => void;
  readonly onError: (msg: string) => void;
}

type SuggestedActionHandler = (ctx: SuggestedActionContext) => Promise<void>;

const SUGGESTED_ACTION_HANDLERS: Readonly<Record<SuggestedAction, SuggestedActionHandler>> = {
  async Retry(ctx) {
    await vortexApi.resumeDownload(ctx.item.id);
    ctx.onRefresh?.();
  },

  async RefreshLink(ctx) {
    ctx.onArmLinkRefresh();
  },

  async ChangeFolder(ctx) {
    const picked = await vortexApi.pickFolder(ctx.item.save_dir);
    if (picked === null || picked.trim().length === 0) return;
    await vortexApi.addDownload({
      url: ctx.item.display_url,
      fileName: ctx.item.file_name,
      saveDir: picked,
      categoryId: ctx.item.category_id,
      queueId: ctx.item.queue_id,
      priority: ctx.item.priority,
      autoStart: true,
      overwriteExisting: false,
    });
    ctx.onStatus(ctx.t("progress.actionStatusRelocated"));
    ctx.onRefresh?.();
  },

  async FreeDiskSpace() {
    await vortexApi.openExternalUrl("ms-settings:storagesense");
  },

  async EnterCredentials(ctx) {
    ctx.onOpenCredentials();
  },

  async ReconnectDrive(ctx) {
    const freeBytes = await vortexApi.getFreeDiskBytes(ctx.item.save_dir);
    if (freeBytes !== null) {
      await vortexApi.resumeDownload(ctx.item.id);
      ctx.onRefresh?.();
    } else {
      ctx.onError(ctx.t("progress.actionStatusDriveOffline"));
    }
  },

  async RestartFromBeginning(ctx) {
    await vortexApi.cancelDownload(ctx.item.id, true);
    await vortexApi.addDownload({
      url: ctx.item.display_url,
      fileName: ctx.item.file_name,
      saveDir: ctx.item.save_dir,
      categoryId: ctx.item.category_id,
      queueId: ctx.item.queue_id,
      priority: ctx.item.priority,
      autoStart: true,
      overwriteExisting: true,
    });
    ctx.onStatus(ctx.t("progress.actionStatusRestarted"));
    ctx.onRefresh?.();
  },

  async UpdateVortex(ctx) {
    await vortexApi.openExternalUrl(VORTEX_RELEASES_URL);
    ctx.onStatus(ctx.t("progress.actionStatusUpdateOpened"));
  },

  async ExportDiagnostics(ctx) {
    if (ctx.onOpenDiagnostics !== undefined) {
      ctx.onOpenDiagnostics(true);
      return;
    }
    await vortexApi.previewDiagnosticBundle();
    ctx.onStatus(ctx.t("progress.actionStatusPreviewReady"));
  },

  async CopyDiagnostics() {
    // Handled natively inside VtxErrorCard via awaited navigator.clipboard.writeText
  },

  async CheckConnection(ctx) {
    const health = await vortexApi.getHealthStatus();
    ctx.onStatus(
      health.core_ok && health.db_ok && health.pipe_ok
        ? ctx.t("progress.actionStatusConnectionOk")
        : ctx.t("progress.actionStatusConnectionDegraded"),
    );
  },

  async InspectUrl(ctx) {
    if (ctx.onInspectUrl !== undefined) {
      ctx.onInspectUrl(ctx.item.display_url);
      return;
    }
    await vortexApi.openExternalUrl(ctx.item.display_url);
  },

  async RepairBrowserBridge(ctx) {
    await vortexApi.repairBrowserBridge();
    ctx.onStatus(ctx.t("progress.actionStatusBridgeRepaired"));
  },

  async OpenReferrerInBrowser(ctx) {
    await vortexApi.openDownloadReferrer(ctx.item.id);
  },

  async SyncSystemClock() {
    await vortexApi.openExternalUrl("ms-settings:dateandtime");
  },

  async OpenWindowsSecurity() {
    await vortexApi.openExternalUrl("windowsdefender://threat");
  },
};

/** Executes the remediation handler for any `SuggestedAction`, reporting normalized errors cleanly. */
export async function dispatchSuggestedAction(
  action: SuggestedAction,
  ctx: SuggestedActionContext,
): Promise<void> {
  ctx.onError("");
  ctx.onStatus("");
  try {
    await SUGGESTED_ACTION_HANDLERS[action](ctx);
  } catch (err) {
    const apiErr = normalizeApiError(err);
    ctx.onError(
      ctx.t(apiErr.userMessageKey, {
        replace: apiErr.messageParams,
        defaultValue: apiErr.technicalDetail || ctx.t("errors.fallback"),
      }),
    );
  }
}

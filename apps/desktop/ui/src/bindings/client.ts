/**
 * Typed Frontend <-> Tauri 2 Core IPC Facade (`apps/desktop/ui/src/bindings/client.ts`).
 *
 * Routes 100% of all `49` commands through `generated.ts::commands` and all `13` events
 * through `bindings/events.ts`, normalizing every rejection via `normalizeApiError`.
 * In production builds, `./devMock.js` is dead-code-eliminated to `0 B` and missing
 * Tauri IPC fails closed with a typed `VTX-IPC-001` `ApiError`.
 */

import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  createIpcUnavailableError,
  normalizeApiError,
  normalizeSummary,
  type AssertExact,
  type DownloadSummaryDto,
  type ProgressSnapshotDto,
} from "./errors.js";
import { isTauriRuntime, vortexEvents } from "./events.js";
import { commands, type AppConfig, type Priority, type UpsertQueueCommand } from "./generated.js";
import type * as G from "./generated.js";

export {
  isTauriRuntime,
  normalizeApiError,
  type AssertExact,
  type DownloadSummaryDto,
  type ProgressSnapshotDto,
};

export type AppConfigDto = AppConfig;
export type UpsertQueueRequestDto = UpsertQueueCommand;
export type QueueScheduleDto = G.QueueSchedule;
export type DownloadDetailsDto = Omit<G.DownloadDetailsDto, "summary"> & {
  readonly summary: DownloadSummaryDto;
};

/** Ergonomic optional filter input normalized to `G.DownloadFilterDto` before IPC. */
export interface DownloadFilterDto {
  readonly state_slug?: string | null;
  readonly category_id?: string | null;
  readonly queue_id?: string | null;
}

/** Ergonomic optional add-download input normalized to `G.AddDownloadRequestDto` before IPC. */
export interface AddDownloadRequestDto {
  readonly stagedId?: string | null;
  readonly url: string;
  readonly fileName?: string | null;
  readonly saveDir?: string | null;
  readonly categoryId?: string | null;
  readonly queueId?: string | null;
  readonly priority?: Priority | null;
  readonly expectedChecksum?: string | null;
  readonly autoStart: boolean;
  readonly overwriteExisting: boolean;
}

export type {
  AddDownloadPreviewDto,
  AppConfig,
  BrowserIntegrationStatusDto,
  CaptureRulesConfig,
  Checksum,
  ChecksumVerificationDto,
  ClipboardDetectedKind,
  ClipboardMediaKind,
  ClipboardUrlDetectedDto,
  ConnectivityChangedEvent,
  ContentSecurityAssessment,
  DesktopMediaDownloadReqDto,
  DiagnosticBundleReportDto,
  DiagnosticFilePreviewDto,
  DomainChangedEvent,
  DuplicateMatchDto,
  FeatureFlags,
  HashAlgorithm,
  HealthStatusDto,
  LinkRefreshLaunchMode,
  LinkRefreshSessionDto,
  LogEntryDto,
  LowDiskSpaceEvent,
  MediaDetectedNoticeDto,
  MediaInspectResultDto,
  MediaPlaylistEntryDto,
  MediaSourceKind,
  MediaStreamOptionDto,
  MediaSubtitleOptionDto,
  MeteredNetworkChangedEvent,
  OpenUrlEvent,
  PostActionCancelledEvent,
  PostActionCountdownDto,
  PostCompleteAction,
  Priority,
  QueueDto,
  QueueSchedule,
  RiskLevel,
  RuntimeOverviewDto,
  SecurityWarningKind,
  StagedChangedEventPayload,
  StagedDownloadDto,
  StateResyncRequiredEvent,
  ThemePreference,
  UpsertQueueCommand,
} from "./generated.js";

type CmdKey = keyof typeof commands;

async function ipc<K extends CmdKey>(
  key: K,
  ...args: Parameters<(typeof commands)[K]>
): Promise<Awaited<ReturnType<(typeof commands)[K]>>> {
  if (isTauriRuntime()) {
    try {
      const fn = commands[key] as (...a: unknown[]) => Promise<unknown>;
      return (await fn(...args)) as Awaited<ReturnType<(typeof commands)[K]>>;
    } catch (err) {
      throw normalizeApiError(err);
    }
  }
  if (import.meta.env.DEV) {
    const { devCommands } = await import("./devMock.js");
    try {
      const fn = devCommands[key] as (...a: unknown[]) => Promise<unknown>;
      return (await fn(...args)) as Awaited<ReturnType<(typeof commands)[K]>>;
    } catch (err) {
      throw normalizeApiError(err);
    }
  }
  throw createIpcUnavailableError(String(key));
}

async function ipcVoid<K extends CmdKey>(
  key: K,
  ...args: Parameters<(typeof commands)[K]>
): Promise<void> {
  await ipc(key, ...args);
}

const toWireFilter = (f?: DownloadFilterDto): G.DownloadFilterDto | null =>
  f === undefined
    ? null
    : {
        state_slug: f.state_slug ?? null,
        category_id: f.category_id ?? null,
        queue_id: f.queue_id ?? null,
      };

const toWireAddReq = (r: AddDownloadRequestDto): G.AddDownloadRequestDto => ({
  stagedId: r.stagedId ?? null,
  url: r.url,
  fileName: r.fileName ?? null,
  saveDir: r.saveDir ?? null,
  categoryId: r.categoryId ?? null,
  queueId: r.queueId ?? null,
  priority: r.priority ?? null,
  expectedChecksum: r.expectedChecksum ?? null,
  autoStart: r.autoStart,
  overwriteExisting: r.overwriteExisting,
});

export const vortexApi = {
  ...vortexEvents,

  listDownloads: (filter?: DownloadFilterDto): Promise<DownloadSummaryDto[]> =>
    ipc("cmdListDownloads", toWireFilter(filter)).then((list) => list.map(normalizeSummary)),
  searchDownloads: (query: string): Promise<DownloadSummaryDto[]> =>
    ipc("cmdSearchDownloads", query).then((list) => list.map(normalizeSummary)),
  checkDuplicate: (url: string, fileName?: string) =>
    ipc("cmdCheckDuplicate", url, fileName ?? null),
  prepareAddDownload: (url: string) => ipc("cmdPrepareAddDownload", url),
  addDownload: (req: AddDownloadRequestDto): Promise<DownloadSummaryDto> =>
    ipc("cmdAddDownload", toWireAddReq(req)).then(normalizeSummary),
  listStagedDownloads: () => ipc("cmdListStagedDownloads"),
  discardStagedDownload: (stagedId: string) => ipc("cmdDiscardStagedDownload", stagedId),
  discardAllStagedDownloads: () => ipc("cmdDiscardAllStagedDownloads"),
  blockCaptureHost: (stagedId: string, host: string) => ipc("cmdBlockCaptureHost", stagedId, host),
  getFreeDiskBytes: (dir: string) => ipc("cmdFreeDiskBytes", dir),
  pickFolder: (initialDir?: string) => ipc("cmdPickFolder", initialDir ?? null),
  revealInFolder: (id: string) => ipcVoid("cmdRevealInFolder", id),
  openDownloadedFile: (id: string, confirmHighRisk?: boolean) =>
    ipcVoid("cmdOpenDownloadedFile", id, confirmHighRisk ?? null),
  openDownloadReferrer: (id: string) => ipcVoid("cmdOpenDownloadReferrer", id),
  beginLinkRefresh: (downloadId: string) => ipc("cmdBeginLinkRefresh", downloadId),
  applyManualLinkRefresh: (downloadId: string, newUrl: string): Promise<DownloadSummaryDto> =>
    ipc("cmdApplyManualLinkRefresh", downloadId, newUrl).then(normalizeSummary),
  cancelLinkRefresh: (downloadId: string) => ipc("cmdCancelLinkRefresh", downloadId),
  openExternalUrl: (url: string) => ipcVoid("cmdOpenExternalUrl", url),
  openMainWindow: () => ipcVoid("cmdOpenMainWindow"),
  async closeCurrentWindow(): Promise<void> {
    if (isTauriRuntime()) await getCurrentWindow().close();
  },
  getSettings: () => ipc("cmdGetSettings"),
  updateSettings: (newConfig: AppConfigDto) => ipc("cmdUpdateSettings", newConfig),
  getRuntimeOverview: () => ipc("cmdGetRuntimeOverview"),
  inspectMediaUrl: (url: string) => ipc("cmdInspectMediaUrl", url),
  startMediaDownload: (req: G.DesktopMediaDownloadReqDto): Promise<DownloadSummaryDto> =>
    ipc("cmdStartMediaDownload", req).then(normalizeSummary),
  getDownloadDetails: (id: string): Promise<DownloadDetailsDto> =>
    ipc("cmdGetDownloadDetails", id).then((d) => ({ ...d, summary: normalizeSummary(d.summary) })),
  verifyDownloadChecksum: (id: string, expectedChecksum: string) =>
    ipc("cmdVerifyDownloadChecksum", id, expectedChecksum),
  takePendingOpenUrls: () => ipc("cmdTakePendingOpenUrls"),
  setDownloadSpeedLimit: (id: string, limitBps: number | null) =>
    ipcVoid("cmdSetDownloadSpeedLimit", id, limitBps),
  pauseDownload: (id: string) => ipcVoid("cmdPauseDownload", id),
  pauseAll: () => ipcVoid("cmdPauseAll"),
  resumeDownload: (id: string) => ipcVoid("cmdResumeDownload", id),
  cancelDownload: (id: string, deletePartialFiles: boolean) =>
    ipcVoid("cmdCancelDownload", id, deletePartialFiles),
  removeDownload: (id: string, deleteCompletedFile: boolean) =>
    ipcVoid("cmdRemoveDownload", id, deleteCompletedFile),
  undoRemoveDownload: (id: string): Promise<DownloadSummaryDto> =>
    ipc("cmdUndoRemoveDownload", id).then(normalizeSummary),
  getHealthStatus: () => ipc("cmdGetHealthStatus"),
  previewDiagnosticBundle: () => ipc("cmdPreviewDiagnosticBundle"),
  exportDiagnosticBundle: (destZipPath?: string, previewToken?: string) =>
    ipc("cmdExportDiagnosticBundle", destZipPath ?? null, previewToken ?? null),
  getRecentLogs: (limit = 200) => ipc("cmdGetRecentLogs", limit),
  setDebugMode: (enabled: boolean) => ipc("cmdSetDebugMode", enabled),
  repairBrowserBridge: () => ipc("cmdRepairBrowserBridge"),
  logFrontendError: (component: string, message: string) =>
    ipc("cmdLogFrontendError", component, message),
  listQueues: () => ipc("cmdListQueues"),
  upsertQueue: (req: UpsertQueueRequestDto) => ipc("cmdUpsertQueue", req),
  deleteQueue: (id: string) => ipc("cmdDeleteQueue", id),
  assignDownloadQueue: (id: string, queueId: string): Promise<DownloadSummaryDto> =>
    ipc("cmdAssignDownloadQueue", id, queueId).then(normalizeSummary),
  setDownloadPriority: (id: string, priority: Priority): Promise<DownloadSummaryDto> =>
    ipc("cmdSetDownloadPriority", id, priority).then(normalizeSummary),
  startQueue: (queueId: string) => ipc("cmdStartQueue", queueId),
  stopQueue: (queueId: string) => ipc("cmdStopQueue", queueId),
  cancelPostAction: (queueId: string) => ipc("cmdCancelPostAction", queueId),
};

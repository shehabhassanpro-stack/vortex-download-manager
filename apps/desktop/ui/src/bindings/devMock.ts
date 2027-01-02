/**
 * Strictly `DEV`-only browser preview & Vitest mock adapter (`C4-012`, `C4-013`).
 *
 * Dynamically imported ONLY under `if (import.meta.env.DEV)` in `client.ts` so Vite/Rollup
 * tree-shakes this entire module to `0 B` in production builds (`dist/assets/`).
 */

import { generateDemoSegmentMap } from "../segmentMap.js";
import {
  DEFAULT_MOCK_CFG,
  DEMO_FALLBACK_DOWNLOADS,
  MAIN_MOCK_QUEUE,
  buildMockPreview,
  mkMockQueue,
  mkMockRow,
  mockBrowsers,
  mockBundle,
  mockHealth,
  mockLogs,
  mockMediaInspect,
  mockRuntimeOverview,
  mockSecErr,
  verifyMockChecksum,
} from "./devMockFixtures.js";
import type * as G from "./generated.js";

export type MockCommands = {
  readonly [K in keyof typeof G.commands]: (
    ...args: Parameters<(typeof G.commands)[K]>
  ) => ReturnType<(typeof G.commands)[K]>;
};

let seq = 1000;
let rows: G.DownloadSummaryDto[] = [...DEMO_FALLBACK_DOWNLOADS];
let staged: G.StagedDownloadDto[] = [];
let queues: G.QueueDto[] = [MAIN_MOCK_QUEUE];
let trash: G.DownloadSummaryDto | null = null;
let debugOn = false;
let cfg: G.AppConfig = structuredClone(DEFAULT_MOCK_CFG);

const nextUuid = (): string => `0192f3a4-0000-7000-8000-${String(++seq).padStart(12, "0")}`;

function findDup(url: string, fileName: string | null): G.DuplicateMatchDto | null {
  const clean = (url.split("?")[0] ?? url).toLowerCase();
  const name = (fileName ?? clean.split("/").pop() ?? "").toLowerCase();
  const hit = rows.find(
    (d) =>
      (name.length > 0 && d.file_name.toLowerCase() === name) ||
      d.display_url.toLowerCase() === clean,
  );
  if (hit === undefined) return null;
  return {
    existing_id: hit.id,
    file_name: hit.file_name,
    save_dir: hit.save_dir,
    state_slug: hit.state_slug,
    file_exists_on_disk: hit.state_slug === "completed",
  };
}

function patchRow(id: string, patch: Partial<G.DownloadSummaryDto>): G.DownloadSummaryDto {
  const cur = rows.find((d) => d.id === id);
  if (cur === undefined) throw new Error(`Download ${id} not found`);
  const next: G.DownloadSummaryDto = { ...cur, ...patch };
  rows = rows.map((d) => (d.id === id ? next : d));
  return next;
}

function mapRows(
  pred: (d: G.DownloadSummaryDto) => boolean,
  patch: Partial<G.DownloadSummaryDto>,
): null {
  rows = rows.map((d) => (pred(d) ? { ...d, ...patch } : d));
  return null;
}

/** Resets DEV mock state deterministically between test cases. */
export function resetDevMockState(): void {
  seq = 1000;
  rows = [...DEMO_FALLBACK_DOWNLOADS];
  staged = [];
  queues = [MAIN_MOCK_QUEUE];
  trash = null;
  debugOn = false;
  cfg = structuredClone(DEFAULT_MOCK_CFG);
}

const noopNull = async (): Promise<null> => null;
const noopZero = async (): Promise<number> => 0;
const noopTrue = async (): Promise<boolean> => true;

export const devCommands: MockCommands = {
  cmdPrepareAddDownload: async (url) => {
    const name = url.split("?")[0]?.split("/").pop() || "download.bin";
    return buildMockPreview(url, nextUuid(), cfg.default_download_dir, findDup(url, name));
  },
  cmdAddDownload: async (r) => {
    if (r.stagedId !== null) staged = staged.filter((s) => s.staged_id !== r.stagedId);
    const created = mkMockRow({
      id: r.stagedId ?? nextUuid(),
      file_name: r.fileName ?? "new-download.bin",
      save_dir: r.saveDir ?? cfg.default_download_dir,
      display_url: r.url,
      state_slug: r.autoStart ? "downloading" : "paused",
      speed_bps: r.autoStart ? 12_582_912 : 0,
      eta_secs: r.autoStart ? 8 : null,
      active_workers: r.autoStart ? 8 : 0,
      category_id: r.categoryId ?? "others",
      queue_id: r.queueId ?? "main",
      priority: r.priority ?? "normal",
      created_at_ms: Date.now(),
    });
    rows = [created, ...rows];
    return created;
  },
  cmdListDownloads: async (f) =>
    rows.filter(
      (i) =>
        (f?.state_slug == null || i.state_slug === f.state_slug) &&
        (f?.category_id == null || i.category_id === f.category_id) &&
        (f?.queue_id == null || i.queue_id === f.queue_id),
    ),
  cmdSearchDownloads: async (q) => {
    const t = q.trim().toLowerCase();
    return t
      ? rows.filter(
          (d) => d.file_name.toLowerCase().includes(t) || d.display_url.toLowerCase().includes(t),
        )
      : [...rows];
  },
  cmdGetDownloadDetails: async (id) => {
    const summary = rows.find((d) => d.id === id) ?? rows[0];
    if (!summary) throw new Error("Download not found");
    return {
      summary,
      referrer: "https://releases.ubuntu.com/",
      mime_type: "application/octet-stream",
      checksum: null,
      checksum_verified: false,
      bins: Array.from(generateDemoSegmentMap(8)),
    };
  },
  cmdPauseDownload: async (id) =>
    mapRows((d) => d.id === id, { state_slug: "paused", speed_bps: 0, active_workers: 0 }),
  cmdPauseAll: async () =>
    mapRows((d) => d.state_slug === "downloading", {
      state_slug: "paused",
      speed_bps: 0,
      active_workers: 0,
    }),
  cmdResumeDownload: async (id) =>
    mapRows((d) => d.id === id, {
      state_slug: "downloading",
      speed_bps: 16_777_216,
      active_workers: 8,
    }),
  cmdCancelDownload: async (id, del) =>
    mapRows((d) => d.id === id, {
      state_slug: "paused",
      speed_bps: 0,
      active_workers: 0,
      ...(del ? { downloaded_bytes: 0 } : {}),
    }),
  cmdRemoveDownload: async (id) => {
    trash = rows.find((d) => d.id === id) ?? null;
    rows = rows.filter((d) => d.id !== id);
    return null;
  },
  cmdUndoRemoveDownload: async (id) => {
    if (!trash || trash.id !== id) throw new Error("Undo window expired");
    const restored = trash;
    rows = [restored, ...rows];
    trash = null;
    return restored;
  },
  cmdCheckDuplicate: async (url, fileName) => findDup(url, fileName),
  cmdGetSettings: async () => cfg,
  cmdUpdateSettings: async (next) => ((cfg = next), cfg),
  cmdGetRuntimeOverview: async () => mockRuntimeOverview(cfg.default_download_dir),
  cmdInspectMediaUrl: async (url) => {
    const t = url.trim();
    if (!/^https?:\/\//i.test(t)) {
      throw mockSecErr(
        "Only http:// and https:// media URLs are allowed",
        "InspectUrl",
        nextUuid(),
      );
    }
    return mockMediaInspect(t);
  },
  cmdStartMediaDownload: async (req) => {
    const t = req.url.trim();
    if (!/^https?:\/\//i.test(t) || req.format_id.trim().length === 0) {
      throw mockSecErr("Invalid media URL or format_id", "InspectUrl", nextUuid());
    }
    const isAudio = /audio|mp3|m4a|opus|flac|wav|aac|ogg/i.test(req.format_id);
    const ext = isAudio ? "m4a" : "mp4";
    const baseName = req.title?.trim() || "media-download";
    const fileName = baseName.includes(".") ? baseName : `${baseName}.${ext}`;
    const created = mkMockRow({
      id: nextUuid(),
      file_name: fileName,
      save_dir: req.save_dir ?? `${cfg.default_download_dir}/${isAudio ? "Music" : "Video"}`,
      display_url: t.split("?")[0] ?? t,
      total_size: isAudio ? 24_117_248 : 612_368_384,
      state_slug: "downloading",
      speed_bps: 18_874_368,
      eta_secs: 32,
      active_workers: 8,
      category_id: isAudio ? "audio" : "video",
      queue_id: "main",
      priority: "normal",
      created_at_ms: Date.now(),
    });
    rows = [created, ...rows];
    return created;
  },
  cmdGetHealthStatus: async () => mockHealth(debugOn),
  cmdPreviewDiagnosticBundle: async () => mockBundle(),
  cmdExportDiagnosticBundle: async () => mockBundle(),
  cmdGetRecentLogs: async () => mockLogs(),
  cmdSetDebugMode: async (enabled) => ((debugOn = enabled), enabled),
  cmdRepairBrowserBridge: async () => mockBrowsers(),
  cmdLogFrontendError: async () => nextUuid(),
  cmdListStagedDownloads: async () => [...staged],
  cmdDiscardStagedDownload: async (id) => {
    const n = staged.length;
    staged = staged.filter((s) => s.staged_id !== id);
    return staged.length < n;
  },
  cmdDiscardAllStagedDownloads: async () => {
    const n = staged.length;
    staged = [];
    return n;
  },
  cmdBlockCaptureHost: async (stagedId, host) => {
    const h = host.trim().toLowerCase();
    if (!cfg.capture_rules.excluded_hosts.includes(h)) {
      cfg = {
        ...cfg,
        capture_rules: {
          ...cfg.capture_rules,
          excluded_hosts: [...cfg.capture_rules.excluded_hosts, h],
        },
      };
    }
    staged = staged.filter(
      (s) => s.staged_id !== stagedId && s.security.origin_host.toLowerCase() !== h,
    );
    return cfg;
  },
  cmdFreeDiskBytes: async () => 442_381_631_488,
  cmdPickFolder: async (dir) => dir ?? cfg.default_download_dir,
  cmdRevealInFolder: noopNull,
  cmdOpenDownloadedFile: noopNull,
  cmdOpenMainWindow: noopNull,
  cmdOpenDownloadReferrer: noopNull,
  cmdOpenExternalUrl: noopNull,
  cmdVerifyDownloadChecksum: async (_id, raw) => verifyMockChecksum(raw),
  cmdTakePendingOpenUrls: async () => [],
  cmdSetDownloadSpeedLimit: async (_id, bps) => {
    if (bps === 0) {
      throw mockSecErr(
        "Download speed limit must be null or >= 1 byte/sec",
        "CopyDiagnostics",
        nextUuid(),
      );
    }
    return null;
  },
  cmdListQueues: async () => [...queues],
  cmdUpsertQueue: async (req) => {
    const next = mkMockQueue(req);
    queues = queues.some((q) => q.id === req.id)
      ? queues.map((q) => (q.id === req.id ? next : q))
      : [...queues, next];
    return next;
  },
  cmdDeleteQueue: async (id) => {
    if (id === "main") return false;
    const n = queues.length;
    queues = queues.filter((q) => q.id !== id);
    return queues.length < n;
  },
  cmdAssignDownloadQueue: async (id, queue_id) => patchRow(id, { queue_id }),
  cmdSetDownloadPriority: async (id, priority) => patchRow(id, { priority }),
  cmdStartQueue: noopZero,
  cmdStopQueue: noopZero,
  cmdCancelPostAction: noopTrue,
  cmdCancelLinkRefresh: noopTrue,
  cmdBeginLinkRefresh: async (id) => ({
    download_id: id,
    mode: rows.some((d) => d.id === id) ? "referrer_opened" : "armed_manual",
    referrer_url: rows.some((d) => d.id === id) ? "https://cdn.example.com/downloads" : null,
    expires_at_ms: Date.now() + 600_000,
  }),
  cmdApplyManualLinkRefresh: async (id, url) => {
    const t = url.trim();
    if (!/^https?:\/\//i.test(t)) {
      throw mockSecErr("Only http:// and https:// URLs are allowed", "InspectUrl", nextUuid());
    }
    return patchRow(id, {
      display_url: t.split("?")[0] ?? t,
      state_slug: "downloading",
      speed_bps: 12_582_912,
      active_workers: 4,
      error: null,
    });
  },
};

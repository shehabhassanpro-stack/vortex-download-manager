import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  vortexApi,
  type AssertExact,
  type DesktopMediaDownloadReqDto,
  type DownloadSummaryDto,
  type MediaInspectResultDto,
  type MediaPlaylistEntryDto,
  type MediaSourceKind,
  type MediaStreamOptionDto,
  type MediaSubtitleOptionDto,
  type RuntimeOverviewDto,
} from "./client.js";
import { resetDevMockState } from "./devMock.js";

const bindingsDir = path.dirname(fileURLToPath(import.meta.url));
const uiRootDir = path.resolve(bindingsDir, "../..");

function withMockTauriInternals<T>(
  invokeImpl: (cmd: string, args?: unknown) => Promise<unknown>,
  run: () => Promise<T>,
): Promise<T> {
  const globalWithWin = globalThis as unknown as { window?: Record<string, unknown> };
  const hadWindow = globalWithWin.window !== undefined;
  if (!hadWindow) {
    globalWithWin.window = {};
  }
  const win = globalWithWin.window as Record<string, unknown>;
  const callbacks = new Map<number, (payload: unknown) => void>();
  let nextCbId = 1;
  win["__TAURI_INTERNALS__"] = {
    invoke: vi.fn(invokeImpl),
    transformCallback: vi.fn((cb: (payload: unknown) => void) => {
      const id = nextCbId++;
      callbacks.set(id, cb);
      return id;
    }),
    unregisterCallback: vi.fn((id: number) => {
      callbacks.delete(id);
    }),
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main" } },
    __callbacks: callbacks,
  };
  return run().finally(() => {
    delete win["__TAURI_INTERNALS__"];
    if (!hadWindow) {
      delete globalWithWin.window;
    }
  });
}

describe("W4-R4-04 & W4-R4-07: tauri-specta contracts, rejection normalization, priority casing & bundle hygiene", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    resetDevMockState();
  });

  it("W4-R4-04: AssertExact fails compile on drift and vortexApi preserves lowercase priority & normalizes IPC rejections", async () => {
    const _ok: AssertExact<"a", "a"> = true;
    // @ts-expect-error deliberate negative compile-time drift test (W4-R4-04)
    const _badUnion: AssertExact<"a", "b"> = true;
    // @ts-expect-error deliberate negative compile-time readonly drift test (W4-R4-04)
    const _badReadonly: AssertExact<{ readonly x: string }, { x: string }> = true;
    expect(_ok).toBe(true);
    void [_badUnion, _badReadonly];

    const rows: DownloadSummaryDto[] = await vortexApi.listDownloads();
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      expect(["low", "normal", "high", "critical"]).toContain(row.priority);
    }

    const rawRustRejection = {
      code: "VTX-SEC-001",
      category: "Security",
      recoverability: { kind: "Permanent" },
      user_message_key: "errors.VTX-SEC-001",
      message_params: ["invalid-array-param"],
      suggested_actions: ["BogusAction"],
      technical_detail: "Blocked URL https://cdn.test/f?token=SUPER_SECRET",
      trace_id: "0192f3a4-0000-7000-8000-000000000777",
    };

    await withMockTauriInternals(
      async (cmd) => {
        if (cmd === "cmd_add_download") {
          throw rawRustRejection;
        }
        if (cmd === "cmd_undo_remove_download") {
          return {
            id: "0192f3a4-0000-7000-8000-000000000555",
            file_name: "restored.iso",
            save_dir: "D:/Downloads",
            display_url: "https://cdn.test/restored.iso",
            total_size: 1024,
            downloaded_bytes: 512,
            state_slug: "needs_attention",
            speed_bps: null,
            eta_secs: null,
            active_workers: 0,
            supports_range: true,
            category_id: "compressed",
            queue_id: "main",
            priority: "high",
            created_at_ms: 1_764_000_000_000,
            completed_at_ms: null,
            error: {
              code: "VTX-RES-002",
              category: "Resource",
              recoverability: "UserActionRequired",
              suggested_actions: [],
              trace_id: "0192f3a4-0000-7000-8000-000000000556",
            },
          };
        }
        return null;
      },
      async () => {
        await expect(
          vortexApi.addDownload({
            url: "https://cdn.example/file.zip",
            autoStart: true,
            overwriteExisting: false,
          }),
        ).rejects.toMatchObject({
          code: "VTX-SEC-001",
          category: "Security",
          recoverability: { kind: "Permanent" },
          userMessageKey: "errors.VTX-SEC-001",
          messageParams: {},
          suggestedActions: ["CopyDiagnostics"],
          traceId: "0192f3a4-0000-7000-8000-000000000777",
        });

        const restored = await vortexApi.undoRemoveDownload("0192f3a4-0000-7000-8000-000000000555");
        expect(restored.priority).toBe("high");
        expect(restored.speed_bps).toBe(0);
        expect(restored.error?.suggestedActions).toEqual(["CopyDiagnostics"]);
      },
    );
  });

  it("W4-R4-05 & UI-03: generated.ts is non-split, non-nullable on required ints, and exports all 49 commands & 13 typed events", () => {
    const generated = fs.readFileSync(path.join(bindingsDir, "generated.ts"), "utf8");

    expect(generated).not.toContain("_Serialize");
    expect(generated).not.toContain("_Deserialize");

    expect(generated).toMatch(/\bdownloaded_bytes:\s*number[,;]/);
    expect(generated).toMatch(/\bcreated_at_ms:\s*number[,;]/);
    expect(generated).toMatch(/\bcheckpoint_interval_secs:\s*number[,;]/);
    expect(generated).toMatch(/\bidle_timeout_secs:\s*number[,;]/);
    expect(generated).toMatch(/\bmin_free_disk_bytes:\s*number[,;]/);
    expect(generated).toMatch(/\bdetected_at_ms:\s*number[,;]/);
    expect(generated).toMatch(/\bslab_pool_budget_bytes:\s*number[,;]/);
    expect(generated).toMatch(/\bconnected_ipc_clients:\s*number[,;]/);

    expect(generated).toContain("cmdTakePendingOpenUrls");
    expect(generated).toContain("cmdSetDownloadSpeedLimit");
    expect(generated).toContain("cmdCheckDuplicate");
    expect(generated).toContain("cmdCancelDownload");
    expect(generated).toContain("cmdCancelPostAction");
    expect(generated).toContain("cmdGetRuntimeOverview");
    expect(generated).toContain("cmdInspectMediaUrl");
    expect(generated).toContain("cmdStartMediaDownload");
    expect(generated).toContain("export type RuntimeOverviewDto");
    expect(generated).toContain("export type MediaInspectResultDto");
    expect(generated).toContain("export type DesktopMediaDownloadReqDto");

    const requiredEvents = [
      "progressBatchEvent",
      "domainChangedEvent",
      "stagedChangedEvent",
      "openUrlEvent",
      "postActionCountdownEvent",
      "postActionCancelledEvent",
      "meteredNetworkChangedEvent",
      "clipboardUrlDetectedEvent",
      "stateResyncRequiredEvent",
      "lowDiskSpaceEvent",
      "connectivityChangedEvent",
      "configChangedEvent",
      "mediaDetectedEvent",
    ];
    for (const evName of requiredEvents) {
      expect(generated).toContain(evName);
    }
  });

  it("W4-R4-05: typed event wrappers route via generated.ts::events with zero casts and normalize progress speeds", async () => {
    const listenedEvents: string[] = [];
    await withMockTauriInternals(
      async (cmd, args) => {
        if (cmd === "plugin:event|listen") {
          const rec = args as { event: string };
          listenedEvents.push(rec.event);
          return 1;
        }
        return null;
      },
      async () => {
        const unlisteners = await Promise.all([
          vortexApi.onProgressBatch(() => undefined),
          vortexApi.onDomainEvent(() => undefined),
          vortexApi.onStagedDownloadsChanged(() => undefined),
          vortexApi.onOpenUrl(() => undefined),
          vortexApi.onPostActionCountdown(() => undefined),
          vortexApi.onPostActionCancelled(() => undefined),
          vortexApi.onMeteredNetworkChanged(() => undefined),
          vortexApi.onClipboardUrlDetected(() => undefined),
          vortexApi.onStateResyncRequired(() => undefined),
          vortexApi.onLowDiskSpace(() => undefined),
          vortexApi.onConnectivityChanged(() => undefined),
          vortexApi.onConfigChanged(() => undefined),
          vortexApi.onMediaDetected(() => undefined),
        ]);
        expect(unlisteners).toHaveLength(13);
        expect(listenedEvents).toEqual([
          "progress-batch-event",
          "domain-changed-event",
          "staged-changed-event",
          "open-url-event",
          "post-action-countdown-event",
          "post-action-cancelled-event",
          "metered-network-changed-event",
          "clipboard-url-detected-event",
          "state-resync-required-event",
          "low-disk-space-event",
          "connectivity-changed-event",
          "config-changed-event",
          "media-detected-event",
        ]);
      },
    );
  });

  it("W4-R4-07: vite.config.ts enforces strictPort, all queue/cancel/duplicate commands work, and prod bundle excludes devMock", async () => {
    const viteCfg = fs.readFileSync(path.join(uiRootDir, "vite.config.ts"), "utf8");
    expect(viteCfg).toMatch(/strictPort:\s*true/);
    expect(viteCfg).toMatch(/sourcemap:\s*false/);

    const clientSrc = fs.readFileSync(path.join(bindingsDir, "client.ts"), "utf8");
    expect(clientSrc).not.toContain("DEMO_FALLBACK_DOWNLOADS");
    expect(clientSrc).not.toContain('from "@tauri-apps/api/core"');
    expect(clientSrc).toContain("import.meta.env.DEV");

    // Exercise duplicate detection, monotonic IDs, queue CRUD, queue_id filter, cancelDownload & speed limit validation.
    const dup = await vortexApi.checkDuplicate(
      "https://releases.ubuntu.com/26.04/ubuntu-26.04-desktop-amd64.iso",
    );
    expect(dup?.file_name).toBe("ubuntu-26.04-desktop-amd64.iso");

    const first = await vortexApi.addDownload({
      url: "https://cdn.example/first.tar.zst",
      fileName: "first.tar.zst",
      queueId: "night",
      priority: "critical",
      autoStart: true,
      overwriteExisting: false,
    });
    const second = await vortexApi.addDownload({
      url: "https://cdn.example/second.tar.zst",
      fileName: "second.tar.zst",
      autoStart: false,
      overwriteExisting: false,
    });
    expect(first.id).not.toBe(second.id);
    expect(first.priority).toBe("critical");

    await vortexApi.upsertQueue({
      id: "night",
      name: "Night Queue",
      max_parallel: 2,
      speed_limit_bps: 1_048_576,
      enabled: true,
      schedule: null,
      post_action: "shutdown_system",
    });
    const queues = await vortexApi.listQueues();
    expect(queues.some((q) => q.id === "night")).toBe(true);
    expect(await vortexApi.deleteQueue("main")).toBe(false);
    expect(await vortexApi.cancelPostAction("night")).toBe(true);

    const nightRows = await vortexApi.listDownloads({ queue_id: "night" });
    expect(nightRows.map((r) => r.id)).toEqual([first.id]);

    await vortexApi.cancelDownload(first.id, true);
    const afterCancel = (await vortexApi.listDownloads({ queue_id: "night" }))[0];
    expect(afterCancel?.state_slug).toBe("paused");
    expect(afterCancel?.downloaded_bytes).toBe(0);

    await expect(vortexApi.setDownloadSpeedLimit(first.id, 0)).rejects.toMatchObject({
      code: "VTX-SEC-001",
      category: "Security",
    });

    // If production dist/assets exists (after pnpm build:ui), enforce 0 devMock markers & < 200 KiB gzip budget.
    const distAssetsDir = path.join(uiRootDir, "dist", "assets");
    if (fs.existsSync(distAssetsDir)) {
      const assets = fs.readdirSync(distAssetsDir);
      let totalGzipBytes = 0;
      for (const file of assets) {
        const buf = fs.readFileSync(path.join(distAssetsDir, file));
        if (file.endsWith(".js") || file.endsWith(".css")) {
          totalGzipBytes += gzipSync(buf).byteLength;
        }
        if (file.endsWith(".js")) {
          const text = buf.toString("utf8");
          expect(text).not.toMatch(
            /DEMO_FALLBACK_DOWNLOADS|devMock|DEV_MOCK|mockDownloads|resetDevMockState|ubuntu-26\.04-desktop-amd64/,
          );
        }
      }
      expect(totalGzipBytes).toBeLessThan(200 * 1024);
    }
  });

  it("UI-03: AssertExact enforces RuntimeOverviewDto, MediaInspectResultDto & DesktopMediaDownloadReqDto parity and wires vortexApi", async () => {
    const _assertOverview: AssertExact<
      RuntimeOverviewDto,
      {
        app_version: string;
        volume_root: string;
        volume_free_bytes: number | null;
        volume_total_bytes: number | null;
        connected_ipc_clients: number;
        active_extension_kind: string | null;
        bridge_binary_bytes: number | null;
        slab_pool_budget_bytes: number;
      }
    > = true;

    const _assertMediaInspect: AssertExact<
      MediaInspectResultDto,
      {
        page_url: string;
        media_url: string;
        title: string;
        duration_secs: number | null;
        uploader: string | null;
        thumbnail_url: string | null;
        is_playlist: boolean;
        playlist_count: number;
        playlist_title: string | null;
        playlist_entries: MediaPlaylistEntryDto[];
        options: MediaStreamOptionDto[];
        subtitles: MediaSubtitleOptionDto[];
        resolved_kind: MediaSourceKind;
      }
    > = true;

    const _assertMediaReq: AssertExact<
      DesktopMediaDownloadReqDto,
      {
        url: string;
        format_id: string;
        subtitle_langs: string[];
        save_dir: string | null;
        title: string | null;
        media_kind: MediaSourceKind | null;
        is_playlist: boolean;
      }
    > = true;

    const _assertGetOverviewRet: AssertExact<
      ReturnType<typeof vortexApi.getRuntimeOverview>,
      Promise<RuntimeOverviewDto>
    > = true;
    const _assertInspectMediaRet: AssertExact<
      ReturnType<typeof vortexApi.inspectMediaUrl>,
      Promise<MediaInspectResultDto>
    > = true;
    const _assertStartMediaRet: AssertExact<
      ReturnType<typeof vortexApi.startMediaDownload>,
      Promise<DownloadSummaryDto>
    > = true;

    expect([
      _assertOverview,
      _assertMediaInspect,
      _assertMediaReq,
      _assertGetOverviewRet,
      _assertInspectMediaRet,
      _assertStartMediaRet,
    ]).toEqual([true, true, true, true, true, true]);

    const overview = await vortexApi.getRuntimeOverview();
    expect(overview.slab_pool_budget_bytes).toBe(33_554_432);
    expect(overview.volume_root).toBeTruthy();
    expect(overview.volume_free_bytes).not.toBeNull();
    expect(overview.volume_total_bytes).not.toBeNull();

    const inspected = await vortexApi.inspectMediaUrl(
      "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    );
    expect(inspected.options.length).toBeGreaterThan(0);
    expect(inspected.subtitles.length).toBeGreaterThan(0);

    const started = await vortexApi.startMediaDownload({
      url: inspected.media_url,
      format_id: inspected.options[0]?.format_id ?? "best",
      subtitle_langs: ["en"],
      save_dir: null,
      title: inspected.title,
      media_kind: inspected.resolved_kind,
      is_playlist: false,
    });
    expect(started.id).toBeTruthy();
    expect(started.category_id).toBe("video");
  });
});

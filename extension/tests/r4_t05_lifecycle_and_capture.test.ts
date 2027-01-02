import type { DownloadHandoffAck, Envelope, MediaInspectResp } from "@vortex/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AhoCorasickMatcher,
  CaptureDecisionEngine,
  DEFAULT_CAPTURE_RULES,
  ExtensionRingBuffer,
  HOST_PERMISSION_BADGE_BG,
  HOST_PERMISSION_BADGE_TEXT,
  NativeBridgeClient,
  REQUIRED_HOST_ORIGINS,
  SafeSuggestGuard,
  buildOriginSafeBatchItems,
  buildVortexContextMenuSpecs,
  generateUuidV7,
  handleDeterminingFilename,
  handleFirefoxHeadersReceived,
  hasRequiredHostPermissions,
  parseContentDisposition,
  requestRequiredHostPermissions,
  scanLinksInScope,
  syncHostPermissionBadge,
} from "./test-barrel";
import wxtConfig from "../wxt.config";

async function flushMicrotasks(rounds = 12): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  delete process.env["VORTEX_STORE_BUILD"];
});

describe("C4-038 (W4-R4-21) — Least-Privilege Dual-Browser Manifest & Store-Build Key Gate", () => {
  it("manifest drops notifications, enforces extension CSP, widens options_ui and omits key on store builds", () => {
    const manifestFactory = wxtConfig.manifest;
    expect(typeof manifestFactory).toBe("function");
    if (typeof manifestFactory !== "function") {
      return;
    }

    const crDev = manifestFactory({
      browser: "chrome",
      manifestVersion: 3,
      mode: "production",
      command: "build",
    }) as Record<string, unknown>;
    const fxManifest = manifestFactory({
      browser: "firefox",
      manifestVersion: 3,
      mode: "production",
      command: "build",
    }) as Record<string, unknown>;

    expect(crDev["permissions"]).not.toContain("notifications");
    expect(fxManifest["permissions"]).not.toContain("notifications");

    const crCsp = (crDev["content_security_policy"] as { extension_pages?: string } | undefined)
      ?.extension_pages;
    expect(crCsp).toContain("script-src 'self'");
    expect(crCsp).toContain("object-src 'none'");
    expect(crCsp).toContain("base-uri 'none'");
    expect(crCsp).toContain("frame-ancestors 'none'");

    expect(crDev["options_ui"]).toMatchObject({ open_in_tab: true });
    expect(fxManifest["options_ui"]).toMatchObject({ open_in_tab: true });
    expect(typeof crDev["key"]).toBe("string");

    process.env["VORTEX_STORE_BUILD"] = "1";
    const crStore = manifestFactory({
      browser: "chrome",
      manifestVersion: 3,
      mode: "production",
      command: "build",
    }) as Record<string, unknown>;
    expect(crStore["key"]).toBeUndefined();
  });

  it("detects missing Firefox MV3 host_permissions, sets amber warning badge, and requests site access on user gesture", async () => {
    const contains = vi.fn(async () => false);
    const request = vi.fn(async () => true);
    const notifySw = vi.fn(async () => undefined);
    const setBadgeText = vi.fn(async () => undefined);
    const setBadgeBackgroundColor = vi.fn(async () => undefined);

    expect(await hasRequiredHostPermissions({ contains, request })).toBe(false);
    expect(contains).toHaveBeenCalledWith({ origins: [...REQUIRED_HOST_ORIGINS] });

    syncHostPermissionBadge(false, { setBadgeText, setBadgeBackgroundColor }, true);
    expect(setBadgeText).toHaveBeenCalledWith({ text: HOST_PERMISSION_BADGE_TEXT });
    expect(setBadgeBackgroundColor).toHaveBeenCalledWith({ color: HOST_PERMISSION_BADGE_BG });

    const granted = await requestRequiredHostPermissions({ contains, request }, notifySw);
    expect(granted).toBe(true);
    expect(request).toHaveBeenCalledWith({ origins: [...REQUIRED_HOST_ORIGINS] });
    expect(notifySw).toHaveBeenCalledTimes(1);

    syncHostPermissionBadge(true, { setBadgeText, setBadgeBackgroundColor }, true);
    expect(setBadgeText).toHaveBeenLastCalledWith({ text: "" });
  });
});

describe("C4-040 (W4-R4-22) — Context Menu Video/Audio Contexts & Tab-Scoped Bypass Contracts", () => {
  it("expands context menu link item to link/video/audio contexts", () => {
    const specs = buildVortexContextMenuSpecs("en");
    const linkSpec = specs.find((s) => s.id === "vortex-download-link");
    expect(linkSpec?.contexts).toEqual(expect.arrayContaining(["link", "video", "audio"]));
  });
});

describe("C4-044 (W4-R4-25) — Shared 1700ms AbortSignal, Suggest-First Timeout, Stale-Port & Heartbeat", () => {
  it("shared 1700ms AbortSignal discards late Core probe, stale port disconnect is ignored and media RPC survives heartbeat", async () => {
    vi.useFakeTimers();

    // 1. SafeSuggestGuard MUST invoke suggest() strictly BEFORE onTimeoutFallback
    const order: string[] = [];
    const suggestThrowing = vi.fn(() => {
      order.push("suggest");
    });
    new SafeSuggestGuard(suggestThrowing, 2_000, () => {
      order.push("fallback");
      throw new Error("boom in onTimeoutFallback");
    });
    vi.advanceTimersByTime(2_001);
    expect(order).toEqual(["suggest", "fallback"]);
    expect(suggestThrowing).toHaveBeenCalledTimes(1);

    // 2. Shared 1,700ms deadline spanning cold hello (1,100ms) + slow handoff (900ms) = 2,000ms:
    //    must release suggest() cleanly AND send `download.discardStaged` when late Core accept arrives!
    const sentMessages: Array<Record<string, unknown>> = [];
    const portListeners: Array<(msg: unknown) => void> = [];
    const latePort = {
      name: "com.vortex.bridge",
      postMessage: (env: Envelope) => {
        sentMessages.push(env as unknown as Record<string, unknown>);
        if (env.type === "hello") {
          setTimeout(() => {
            for (const l of portListeners) {
              l({
                v: 1,
                id: generateUuidV7(),
                replyTo: env.id,
                traceId: env.traceId,
                timestampMs: Date.now(),
                type: "hello.ack",
                payload: {
                  negotiatedVersion: 1,
                  coreVersion: "0.1.1",
                  capabilities: ["handoff", "media", "batch-grabber"],
                  captureRules: DEFAULT_CAPTURE_RULES,
                },
              });
            }
          }, 1_100);
        } else if (env.type === "download.handoff") {
          setTimeout(() => {
            for (const l of portListeners) {
              l({
                v: 1,
                id: generateUuidV7(),
                replyTo: env.id,
                traceId: env.traceId,
                timestampMs: Date.now(),
                type: "download.handoffAck",
                payload: {
                  downloadId: "0192f3a4-7000-7000-8000-000000000044",
                  accepted: true,
                  duplicateFound: false,
                  fallbackToBrowser: false,
                  fallbackReason: "",
                },
              });
            }
          }, 900);
        }
      },
      disconnect: vi.fn(),
      onMessage: { addListener: (cb: (msg: unknown) => void) => portListeners.push(cb) },
      onDisconnect: { addListener: vi.fn() },
    } as unknown as chrome.runtime.Port;

    const lateBridge = new NativeBridgeClient(
      { connect: () => latePort },
      new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      new ExtensionRingBuffer(50),
    );
    const suggestLate = vi.fn();
    const cancelLate = vi.fn(async () => undefined);
    const item = {
      id: 44,
      url: "https://cdn.example.com/slow.iso",
      finalUrl: "https://cdn.example.com/slow.iso",
      referrer: "https://example.com/",
      filename: "slow.iso",
      mime: "application/x-iso9660-image",
      totalBytes: 50_000_000,
      bytesReceived: 100,
      incognito: false,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;

    handleDeterminingFilename(item, suggestLate, {
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: lateBridge,
      cookiesApi: { getAll: async () => [] },
      downloadsApi: { search: async () => [item], cancel: cancelLate, erase: async () => [] },
      ring: new ExtensionRingBuffer(50),
      userAgent: "TestUA/1.0",
      isAltBypassActive: () => false,
    });

    // At t=1,750ms (past 1,700ms shared deadline, before 2,000ms guard), suggest() MUST already have fired!
    await vi.advanceTimersByTimeAsync(1_750);
    expect(suggestLate).toHaveBeenCalledTimes(1);
    expect(cancelLate).not.toHaveBeenCalled();

    // At t=2,050ms late Core accepted=true arrives -> extension MUST send download.discardStaged!
    await vi.advanceTimersByTimeAsync(300);
    expect(
      sentMessages.some(
        (m) =>
          m["type"] === "download.discardStaged" &&
          (m["payload"] as { downloadId?: string } | undefined)?.downloadId ===
            "0192f3a4-7000-7000-8000-000000000044",
      ),
    ).toBe(true);

    // 3. Stale port disconnect MUST NOT tear down active replaced port, AND long media.inspect
    //    MUST survive a 30s heartbeat tick without spurious disconnect!
    let portCount = 0;
    const staleDisconnects: Array<() => void> = [];
    const activeMsgListeners: Array<(msg: unknown) => void> = [];
    const connectMock = vi.fn(() => {
      portCount += 1;
      const idx = portCount;
      const msgListeners: Array<(msg: unknown) => void> = [];
      const discListeners: Array<() => void> = [];
      return {
        name: `port-${idx}`,
        postMessage: (env: Envelope) => {
          if (idx === 1) {
            staleDisconnects.push(...discListeners);
            return;
          }
          if (env.type === "hello") {
            queueMicrotask(() => {
              for (const l of msgListeners) {
                l({
                  v: 1,
                  id: generateUuidV7(),
                  replyTo: env.id,
                  traceId: env.traceId,
                  timestampMs: Date.now(),
                  type: "hello.ack",
                  payload: {
                    negotiatedVersion: 1,
                    coreVersion: "0.1.1",
                    capabilities: ["handoff", "media", "batch-grabber"],
                    captureRules: DEFAULT_CAPTURE_RULES,
                  },
                });
              }
            });
          } else if (env.type === "media.inspect") {
            // Takes 12s while heartbeat ping gets NO pong!
            setTimeout(() => {
              for (const l of msgListeners) {
                l({
                  v: 1,
                  id: generateUuidV7(),
                  replyTo: env.id,
                  traceId: env.traceId,
                  timestampMs: Date.now(),
                  type: "media.inspectResp",
                  payload: {
                    pageUrl: "https://example.com/v",
                    mediaUrl: "https://example.com/v.mp4",
                    title: "Long Media",
                    isPlaylist: false,
                    playlistCount: 0,
                    options: [],
                    subtitles: [],
                    resolvedKind: "direct",
                  } satisfies MediaInspectResp,
                });
              }
            }, 12_000);
          }
        },
        disconnect: vi.fn(),
        onMessage: {
          addListener: (cb: (msg: unknown) => void) => {
            msgListeners.push(cb);
            if (idx === 2) activeMsgListeners.push(cb);
          },
        },
        onDisconnect: {
          addListener: (cb: () => void) => {
            discListeners.push(cb);
          },
        },
      } as unknown as chrome.runtime.Port;
    });

    const resilientBridge = new NativeBridgeClient(
      { connect: connectMock },
      new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      new ExtensionRingBuffer(50),
    );
    // First handshake times out on port-1
    const firstAttempt = resilientBridge.ensureHandshake(generateUuidV7());
    firstAttempt.catch(() => undefined);
    await vi.advanceTimersByTimeAsync(1_700);
    await expect(firstAttempt).rejects.toThrow();

    // Second handshake succeeds on port-2
    await resilientBridge.ensureHandshake(generateUuidV7());
    expect(resilientBridge.isConnected()).toBe(true);

    // Late disconnect firing on stale port-1 MUST be ignored!
    for (const d of staleDisconnects) d();
    expect(resilientBridge.isConnected()).toBe(true);

    // Advance 25s, start a 12s media.inspect (crossing 30s heartbeat tick + 5s ping timeout at t=35s!)
    await vi.advanceTimersByTimeAsync(25_000);
    const inspectPromise = resilientBridge.sendMediaInspect(
      {
        pageUrl: "https://example.com/v",
        mediaUrl: "https://example.com/v.mp4",
        referrer: "https://example.com/v",
        userAgent: "TestUA/1.0",
        cookies: "",
        topLevelSite: "https://example.com",
        isPlaylist: false,
      },
      generateUuidV7(),
    );
    await vi.advanceTimersByTimeAsync(12_100);
    const inspectRes = await inspectPromise;
    expect(inspectRes.title).toBe("Long Media");
    expect(activeMsgListeners.length).toBeGreaterThan(0);

    // 4. Takeover cancellation failure MUST fall back cleanly to suggest() (reversible guard!)
    const suggestOnCancelErr = vi.fn();
    handleDeterminingFilename(item, suggestOnCancelErr, {
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: {
        sendDownloadHandoff: vi.fn(async (): Promise<DownloadHandoffAck> => ({
          downloadId: generateUuidV7(),
          accepted: true,
          duplicateFound: false,
          fallbackToBrowser: false,
          fallbackReason: "",
        })),
        discardStagedQuietly: vi.fn(),
      } as unknown as NativeBridgeClient,
      cookiesApi: { getAll: async () => [] },
      downloadsApi: {
        search: async () => [item],
        cancel: vi.fn(async () => {
          throw new Error("Download already closed");
        }),
        erase: vi.fn(),
      },
      ring: new ExtensionRingBuffer(50),
      userAgent: "TestUA/1.0",
      isAltBypassActive: () => false,
    });
    await flushMicrotasks();
    expect(suggestOnCancelErr).toHaveBeenCalledTimes(1);
  });
});

describe("C4-045 (W4-R4-26) — Firefox Inline PDF/Video Gate, Quoted Content-Disposition & CaptureEngine", () => {
  it("Firefox preserves inline PDF/video frames, parses quoted Content-Disposition and blocks CDN-redirect excluded hosts", () => {
    const sendDownloadHandoff = vi.fn();
    const deps = {
      engine: new CaptureDecisionEngine({
        ...DEFAULT_CAPTURE_RULES,
        excludedHosts: ["localhost", "127.0.0.1", "[::1]", "github.com"],
      }),
      bridge: { sendDownloadHandoff, sendLinkRefreshCandidate: vi.fn() },
      cookiesApi: { getAll: async () => [] },
      ring: new ExtensionRingBuffer(20),
      userAgent: "Firefox/136.0",
      isAltBypassActive: () => false,
    };

    // 1. Inline application/pdf and video/mp4 WITHOUT Content-Disposition: attachment MUST return {}
    expect(
      handleFirefoxHeadersReceived(
        {
          requestId: "pdf-inline",
          url: "https://docs.example.com/spec.pdf",
          method: "GET",
          statusCode: 200,
          tabId: 1,
          originUrl: "https://docs.example.com/",
          responseHeaders: [
            { name: "Content-Type", value: "application/pdf" },
            { name: "Content-Length", value: "5242880" },
          ],
        },
        deps,
      ),
    ).toEqual({});

    expect(
      handleFirefoxHeadersReceived(
        {
          requestId: "vid-inline",
          url: "https://media.example.com/clip.mp4",
          method: "GET",
          statusCode: 200,
          tabId: 1,
          originUrl: "https://media.example.com/",
          responseHeaders: [
            { name: "Content-Type", value: "video/mp4" },
            { name: "Content-Length", value: "10485760" },
          ],
        },
        deps,
      ),
    ).toEqual({});
    expect(sendDownloadHandoff).not.toHaveBeenCalled();

    // 2. Quoted semicolons and escaped quotes in Content-Disposition (`W4-R4-26`)
    expect(parseContentDisposition('attachment; filename="Report; \\"Final\\".pdf"')).toEqual({
      dispositionType: "attachment",
      isAttachment: true,
      filename: "Report; Final.pdf",
    });

    // 3. Excluded host on redirect chain (`github.com` -> `objects.githubusercontent.com`)
    const engine = new CaptureDecisionEngine({
      ...DEFAULT_CAPTURE_RULES,
      extensions: [".zip", "iso"],
      excludedHosts: ["localhost", "127.0.0.1", "[::1]", "github.com"],
    });
    expect(
      engine.evaluate({
        url: "https://github.com/org/repo/releases/download/v1/app.zip",
        finalUrl: "https://objects.githubusercontent.com/github-production-release/app.zip",
        totalBytes: 5_000_000,
        incognito: false,
        altKeyBypassActive: false,
      }).reason,
    ).toBe("excluded_host");

    // 4. IPv6 `[::1]:8080` excluded, dot-prefixed `.zip` normalized, non-GET (`PUT`) rejected, 0-byte gated
    expect(
      engine.evaluate({
        url: "http://[::1]:8080/build.iso",
        totalBytes: 5_000_000,
        incognito: false,
        altKeyBypassActive: false,
      }).reason,
    ).toBe("excluded_host");

    expect(
      engine.evaluate({
        url: "https://cdn.example.com/archive.zip",
        totalBytes: 5_000_000,
        incognito: false,
        altKeyBypassActive: false,
      }).shouldCapture,
    ).toBe(true);

    expect(
      engine.evaluate({
        url: "https://cdn.example.com/archive.zip",
        totalBytes: 5_000_000,
        incognito: false,
        method: "PUT",
        altKeyBypassActive: false,
      }).shouldCapture,
    ).toBe(false);

    expect(
      engine.evaluate({
        url: "https://cdn.example.com/empty.zip",
        totalBytes: 0,
        incognito: false,
        altKeyBypassActive: false,
      }).reason,
    ).toBe("below_min_size");
  });
});

describe("C4-047 (W4-R4-27) — Protocol-Relative Batch, UTF-8 Truncation, Cookie Cache & Bounded DFA", () => {
  it("batch grabber preserves protocol-relative links, truncates UTF-8 safely, caps Aho-Corasick DFA and checks batch-grabber capability", async () => {
    // 1. Protocol-relative `//cdn.example/a.zip` resolved against https baseURI; CJK/NUL filename truncated <= 512 UTF-8 bytes
    const cjkName = `${"あ".repeat(220)}\0.zip`; // 660+ UTF-8 bytes + NUL
    const doc = {
      baseURI: "https://releases.example.com/page",
      location: { href: "https://releases.example.com/page" },
      defaultView: null,
      querySelectorAll: () => [
        {
          tagName: "A",
          nodeType: 1,
          parentElement: null,
          getAttribute: (n: string) =>
            n === "href" ? "//cdn.example/a.zip" : n === "download" ? cjkName : null,
          querySelectorAll: () => [],
        },
        {
          tagName: "A",
          nodeType: 1,
          parentElement: null,
          getAttribute: (n: string) => (n === "href" ? "\\\\evil\\share\\p.zip" : null),
          querySelectorAll: () => [],
        },
      ],
    };

    const links = scanLinksInScope(doc, "page", ["zip"]);
    expect(links).toHaveLength(1);
    expect(links[0]?.url).toBe("https://cdn.example/a.zip");
    expect(links[0]?.suggestedName).not.toContain("\0");
    expect(new TextEncoder().encode(links[0]?.suggestedName ?? "").byteLength).toBeLessThanOrEqual(
      512,
    );

    // 2. Per-origin cookie cache + skip-not-break on oversized item in buildOriginSafeBatchItems
    const getAllSpy = vi.fn(async (d: chrome.cookies.GetAllDetails) => {
      if (d.partitionKey !== undefined) return [];
      const host = new URL(d.url ?? "").hostname;
      if (host === "giant.example") {
        return [{ name: "huge", value: "x".repeat(60 * 1024) } as chrome.cookies.Cookie];
      }
      return [{ name: "sid", value: "small" } as chrome.cookies.Cookie];
    });
    const batch = await buildOriginSafeBatchItems(
      [
        "https://small.example/1.zip",
        "https://giant.example/too-big.zip",
        "https://small.example/2.zip",
      ],
      {
        tabUrl: "https://small.example/",
        incognito: false,
        userAgent: "TestUA/1.0",
        cookiesApi: { getAll: getAllSpy },
        maxEnvelopeBytes: 8 * 1024,
      },
    );
    // Should skip giant.example and still include small.example/2.zip!
    expect(batch.items.map((i) => i.url)).toEqual([
      "https://small.example/1.zip",
      "https://small.example/2.zip",
    ]);
    expect(batch.truncatedBySize).toBe(true);
    // small.example cookies queried once (2 calls: normal + CHIPS), NOT twice for 2 files!
    const smallCalls = getAllSpy.mock.calls.filter(([d]) =>
      (d.url ?? "").startsWith("https://small.example/"),
    );
    expect(smallCalls).toHaveLength(2);

    // 3. Aho-Corasick caps patterns <= 256 and states <= 4,096
    const manyPatterns = Array.from(
      { length: 1_000 },
      (_, i) => `.ext${String(i).padStart(4, "0")}`,
    );
    const ac = new AhoCorasickMatcher(manyPatterns);
    expect(ac.patternCount).toBeLessThanOrEqual(256);
    expect(ac.stateCount).toBeLessThanOrEqual(4_096);

    // 4. NativeBridgeClient.sendDownloadBatch enforces negotiated `batch-grabber` capability and VTX-IPC-003
    const listeners: Array<(msg: unknown) => void> = [];
    const noBatchPort = {
      name: "com.vortex.bridge",
      postMessage: (env: Envelope) => {
        if (env.type === "hello") {
          queueMicrotask(() => {
            for (const l of listeners) {
              l({
                v: 1,
                id: generateUuidV7(),
                replyTo: env.id,
                traceId: env.traceId,
                timestampMs: Date.now(),
                type: "hello.ack",
                payload: {
                  negotiatedVersion: 1,
                  coreVersion: "0.1.1",
                  capabilities: ["handoff"], // NO batch-grabber!
                  captureRules: DEFAULT_CAPTURE_RULES,
                },
              });
            }
          });
        }
      },
      disconnect: vi.fn(),
      onMessage: { addListener: (cb: (msg: unknown) => void) => listeners.push(cb) },
      onDisconnect: { addListener: vi.fn() },
    } as unknown as chrome.runtime.Port;

    const noBatchBridge = new NativeBridgeClient(
      { connect: () => noBatchPort },
      new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      new ExtensionRingBuffer(20),
    );
    await expect(noBatchBridge.sendDownloadBatch(batch.items, generateUuidV7())).rejects.toThrow(
      /VTX-IPC-003/,
    );

    // Also test oversized envelope error code is VTX-IPC-003 (not VTX-IPC-002)
    const bigListeners: Array<(msg: unknown) => void> = [];
    const bigPort = {
      name: "com.vortex.bridge",
      postMessage: (env: Envelope) => {
        if (env.type === "hello") {
          queueMicrotask(() => {
            for (const l of bigListeners) {
              l({
                v: 1,
                id: generateUuidV7(),
                replyTo: env.id,
                traceId: env.traceId,
                timestampMs: Date.now(),
                type: "hello.ack",
                payload: {
                  negotiatedVersion: 1,
                  coreVersion: "0.1.1",
                  capabilities: ["handoff", "batch-grabber"],
                  captureRules: DEFAULT_CAPTURE_RULES,
                },
              });
            }
          });
        }
      },
      disconnect: vi.fn(),
      onMessage: { addListener: (cb: (msg: unknown) => void) => bigListeners.push(cb) },
      onDisconnect: { addListener: vi.fn() },
    } as unknown as chrome.runtime.Port;
    const bigBridge = new NativeBridgeClient(
      { connect: () => bigPort },
      new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      new ExtensionRingBuffer(20),
    );
    const hugeItems = Array.from({ length: 20 }, (_, i) => ({
      url: `https://heavy.example/f${i}.zip`,
      finalUrl: `https://heavy.example/f${i}.zip`,
      referrer: "",
      suggestedName: `f${i}.zip`,
      mimeType: "application/zip",
      userAgent: "TestUA/1.0",
      cookies: "a=".concat("z".repeat(55 * 1024)),
      headers: {},
      incognito: false,
      source: "context-menu" as const,
      autoStart: false,
      topLevelSite: "https://heavy.example",
    }));
    await expect(bigBridge.sendDownloadBatch(hugeItems, generateUuidV7())).rejects.toThrow(
      /VTX-IPC-003/,
    );
  });
});

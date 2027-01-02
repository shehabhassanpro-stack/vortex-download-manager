import type { CaptureRules, Envelope } from "@vortex/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import backgroundEntry from "../src/entrypoints/background";
import contentEntry from "../src/entrypoints/content";
import { DEFAULT_CAPTURE_RULES, generateUuidV7 } from "./test-barrel";
import { MockDomEvent, createMockBrowserEnv } from "./video_pill_dom_mock";

interface RegisteredChromeHarness {
  readonly sessionStore: Record<string, unknown>;
  readonly sessionSetCalls: Array<Record<string, unknown>>;
  readonly downloadsDownloadSpy: ReturnType<typeof vi.fn>;
  readonly sentNativeEnvelopes: Envelope[];
  readonly sentTabMessages: Array<{ readonly tabId: number; readonly payload: unknown }>;
  readonly onDeterminingFilenameListeners: Array<
    (item: chrome.downloads.DownloadItem, suggest: (s?: unknown) => void) => boolean
  >;
  readonly onContextMenuClickedListeners: Array<
    (info: chrome.contextMenus.OnClickData, tab?: chrome.tabs.Tab) => void
  >;
  readonly onWebRequestListeners: Array<
    (details: chrome.webRequest.WebResponseHeadersDetails) => void
  >;
  readonly onTabUpdatedListeners: Array<
    (tabId: number, changeInfo: chrome.tabs.TabChangeInfo, tab: chrome.tabs.Tab) => void
  >;
  readonly onMessageListeners: Array<
    (
      msg: unknown,
      sender: chrome.runtime.MessageSender,
      sendResponse: (resp: unknown) => void,
    ) => boolean | undefined
  >;
  readonly emitBridgeReply: (env: Envelope) => void;
}

function installColdWakeChromeMock(options: {
  readonly initialSession: Record<string, unknown>;
  readonly sessionGetDelayMs: number;
  readonly tabs?: readonly chrome.tabs.Tab[];
  readonly handoffBehavior?: "accept" | "fail";
}): RegisteredChromeHarness {
  const sessionStore: Record<string, unknown> = { ...options.initialSession };
  const sessionSetCalls: Array<Record<string, unknown>> = [];
  const sentNativeEnvelopes: Envelope[] = [];
  const sentTabMessages: Array<{ readonly tabId: number; readonly payload: unknown }> = [];
  const portMsgListeners: Array<(msg: unknown) => void> = [];
  const onDeterminingFilenameListeners: RegisteredChromeHarness["onDeterminingFilenameListeners"] =
    [];
  const onContextMenuClickedListeners: RegisteredChromeHarness["onContextMenuClickedListeners"] =
    [];
  const onWebRequestListeners: RegisteredChromeHarness["onWebRequestListeners"] = [];
  const onTabUpdatedListeners: RegisteredChromeHarness["onTabUpdatedListeners"] = [];
  const onMessageListeners: RegisteredChromeHarness["onMessageListeners"] = [];

  const emitBridgeReply = (env: Envelope): void => {
    for (const cb of portMsgListeners) cb(env);
  };

  const fakePort = {
    name: "com.vortex.bridge",
    postMessage: (env: Envelope) => {
      sentNativeEnvelopes.push(env);
      queueMicrotask(() => {
        if (env.type === "hello") {
          emitBridgeReply({
            v: 1,
            id: generateUuidV7(),
            replyTo: env.id,
            traceId: env.traceId,
            timestampMs: Date.now(),
            type: "hello.ack",
            payload: {
              negotiatedVersion: 1,
              coreVersion: "0.1.1",
              capabilities: ["handoff", "media", "link-refresh", "batch-grabber"],
              captureRules:
                (sessionStore["vortexCaptureRules"] as CaptureRules | undefined) ??
                DEFAULT_CAPTURE_RULES,
            },
          });
        } else if (env.type === "download.handoff" || env.type === "linkRefresh.candidate") {
          if (options.handoffBehavior === "fail") {
            const errEnv: Envelope<"error"> = {
              v: 1,
              id: generateUuidV7(),
              replyTo: env.id,
              traceId: env.traceId,
              timestampMs: Date.now(),
              type: "error",
              payload: {
                code: "VTX-IPC-001",
                category: "Ipc",
                recoverability: { kind: "Transient" },
                userMessageKey: "errors.VTX-IPC-001",
                messageParams: {},
                suggestedActions: [],
                technicalDetail: "Core offline",
                traceId: env.traceId,
              },
            };
            emitBridgeReply(errEnv);
            return;
          }
          emitBridgeReply({
            v: 1,
            id: generateUuidV7(),
            replyTo: env.id,
            traceId: env.traceId,
            timestampMs: Date.now(),
            type: "download.handoffAck",
            payload: {
              downloadId: "0192f3a4-7000-7000-8000-000000000111",
              accepted: true,
              duplicateFound: false,
              fallbackToBrowser: false,
              fallbackReason: "",
            },
          });
        }
      });
    },
    disconnect: vi.fn(),
    onMessage: { addListener: (cb: (msg: unknown) => void) => portMsgListeners.push(cb) },
    onDisconnect: { addListener: vi.fn() },
  };

  let nextDownloadId = 500;
  const downloadsDownloadSpy = vi.fn(async (opts: chrome.downloads.DownloadOptions) => {
    const id = nextDownloadId;
    nextDownloadId += 1;
    // Simulate Chromium firing onDeterminingFilename for the newly started fallback download!
    queueMicrotask(() => {
      const item = {
        id,
        url: opts.url,
        finalUrl: opts.url,
        referrer: "",
        filename: "fallback.zip",
        mime: "application/zip",
        totalBytes: 5_000_000,
        bytesReceived: 0,
        incognito: false,
        state: "in_progress",
      } as unknown as chrome.downloads.DownloadItem;
      for (const listener of onDeterminingFilenameListeners) {
        listener(item, vi.fn());
      }
    });
    return id;
  });

  const tabsList = options.tabs ?? [
    { id: 1, url: "https://site-a.example/page", incognito: false } as chrome.tabs.Tab,
    { id: 2, url: "https://site-b.example/page", incognito: false } as chrome.tabs.Tab,
  ];

  const chromeMock = {
    runtime: {
      id: "mpmpknhplomcjbdkbaopakoihjmhpbop",
      getURL: (p: string) => `chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/${p}`,
      connectNative: vi.fn(() => fakePort),
      onInstalled: { addListener: vi.fn() },
      onStartup: { addListener: vi.fn() },
      onMessage: {
        addListener: (cb: RegisteredChromeHarness["onMessageListeners"][number]) =>
          onMessageListeners.push(cb),
      },
      lastError: undefined,
    },
    storage: {
      session: {
        get: vi.fn(
          () =>
            new Promise<Record<string, unknown>>((resolve) => {
              setTimeout(() => resolve({ ...sessionStore }), options.sessionGetDelayMs);
            }),
        ),
        set: vi.fn(async (obj: Record<string, unknown>) => {
          sessionSetCalls.push({ ...obj });
          Object.assign(sessionStore, obj);
        }),
      },
    },
    action: {
      setBadgeText: vi.fn(async () => undefined),
      setBadgeBackgroundColor: vi.fn(async () => undefined),
    },
    contextMenus: {
      removeAll: vi.fn((cb?: () => void) => cb?.()),
      create: vi.fn((_props: unknown, cb?: () => void) => {
        cb?.();
        return "id";
      }),
      update: vi.fn((_id: unknown, _props: unknown, cb?: () => void) => cb?.()),
      onClicked: {
        addListener: (cb: RegisteredChromeHarness["onContextMenuClickedListeners"][number]) =>
          onContextMenuClickedListeners.push(cb),
      },
    },
    downloads: {
      onDeterminingFilename: {
        addListener: (cb: RegisteredChromeHarness["onDeterminingFilenameListeners"][number]) =>
          onDeterminingFilenameListeners.push(cb),
      },
      search: vi.fn(async () => []),
      cancel: vi.fn(async () => undefined),
      erase: vi.fn(async () => []),
      download: downloadsDownloadSpy,
    },
    cookies: {
      getAll: vi.fn(async () => []),
      getAllCookieStores: vi.fn(async () => [{ id: "0", tabIds: [1, 2] }]),
    },
    webRequest: {
      onHeadersReceived: {
        addListener: (cb: RegisteredChromeHarness["onWebRequestListeners"][number]) =>
          onWebRequestListeners.push(cb),
      },
    },
    tabs: {
      query: vi.fn(async () => [...tabsList]),
      get: vi.fn(async (id: number) => tabsList.find((t) => t.id === id) ?? tabsList[0]),
      sendMessage: vi.fn(async (tabId: number, payload: unknown) => {
        sentTabMessages.push({ tabId, payload });
        return { ok: true };
      }),
      onUpdated: {
        addListener: (cb: RegisteredChromeHarness["onTabUpdatedListeners"][number]) =>
          onTabUpdatedListeners.push(cb),
      },
      onRemoved: { addListener: vi.fn() },
    },
  };

  vi.stubGlobal("chrome", chromeMock);

  return {
    sessionStore,
    sessionSetCalls,
    downloadsDownloadSpy,
    sentNativeEnvelopes,
    sentTabMessages,
    onDeterminingFilenameListeners,
    onContextMenuClickedListeners,
    onWebRequestListeners,
    onTabUpdatedListeners,
    onMessageListeners,
    emitBridgeReply,
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("C4-039 (W4-T03) — MV3 Cold-Wake Hydration Barrier & Coalescing Session Write Queue", () => {
  it("gates cold-wake onDeterminingFilename, linkRefresh and runtime.onMessage behind 25ms hydration without clobbering session storage", async () => {
    vi.useFakeTimers();

    const persistedRules: CaptureRules = {
      ...DEFAULT_CAPTURE_RULES,
      excludedHosts: ["localhost", "127.0.0.1", "internal.corp.example"],
    };
    const armedRefresh = [
      {
        downloadId: "0192f3a4-7000-7000-8000-000000000039",
        referrerUrl: "https://mirror.example.org/releases",
        expectedName: "vortex-pack.zip",
        expectedMime: "application/zip",
        expectedSizeBytes: 8_000_000,
        createdAtMs: Date.now(),
        expiresAtMs: Date.now() + 600_000,
      },
    ];

    const harness = installColdWakeChromeMock({
      initialSession: {
        vortexCaptureRules: persistedRules,
        vortexLinkRefreshPending: armedRefresh,
      },
      sessionGetDelayMs: 25,
    });

    backgroundEntry.main();

    // Advance 1ms (STILL PRE-HYDRATION!) and fire:
    // (a) download on hydrated excluded host `internal.corp.example`
    // (b) download matching hydrated `linkRefresh` entry
    // (c) `runtime.onMessage("vortex.getStatus")` from popup
    await vi.advanceTimersByTimeAsync(1);

    const suggestExcluded = vi.fn();
    const excludedItem = {
      id: 101,
      url: "https://internal.corp.example/secret.pdf",
      finalUrl: "https://internal.corp.example/secret.pdf",
      referrer: "https://internal.corp.example/",
      filename: "secret.pdf",
      mime: "application/pdf",
      totalBytes: 5_000_000,
      bytesReceived: 0,
      incognito: false,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;

    const heldExcluded = harness.onDeterminingFilenameListeners[0]?.(excludedItem, suggestExcluded);
    expect(heldExcluded).toBe(true); // Must hold asynchronously while pre-hydration!

    const suggestRefresh = vi.fn();
    const refreshItem = {
      id: 102,
      url: "https://cdn-fresh.example.org/vortex-pack.zip",
      finalUrl: "https://cdn-fresh.example.org/vortex-pack.zip",
      referrer: "https://mirror.example.org/releases",
      filename: "vortex-pack.zip",
      mime: "application/zip",
      fileSize: 8_000_000,
      totalBytes: 8_000_000,
      bytesReceived: 0,
      incognito: false,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;
    const heldRefresh = harness.onDeterminingFilenameListeners[0]?.(refreshItem, suggestRefresh);
    expect(heldRefresh).toBe(true);

    const statusResp = vi.fn();
    harness.onMessageListeners[0]?.(
      { kind: "vortex.getStatus" },
      {
        id: "mpmpknhplomcjbdkbaopakoihjmhpbop",
        origin: "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop",
        url: "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/popup.html",
      },
      statusResp,
    );

    // Pre-hydration: ZERO storage.session.set calls may clobber persisted user rules!
    expect(harness.sessionSetCalls).toHaveLength(0);

    // Advance past 25ms hydration barrier
    await vi.advanceTimersByTimeAsync(30);

    // 1. Excluded host MUST NOT be captured (released via suggest(), never sent to bridge!)
    expect(suggestExcluded).toHaveBeenCalledTimes(1);
    expect(
      harness.sentNativeEnvelopes.some(
        (e) =>
          e.type === "download.handoff" &&
          (e.payload as { url?: string }).url === "https://internal.corp.example/secret.pdf",
      ),
    ).toBe(false);

    // 2. Armed linkRefresh MUST emit `linkRefresh.candidate` (NOT normal download.handoff)!
    expect(
      harness.sentNativeEnvelopes.some(
        (e) =>
          e.type === "linkRefresh.candidate" &&
          (e.payload as { downloadId?: string }).downloadId ===
            "0192f3a4-7000-7000-8000-000000000039",
      ),
    ).toBe(true);

    // 3. No persisted session write ever dropped `internal.corp.example`!
    for (const write of harness.sessionSetCalls) {
      const rules = write["vortexCaptureRules"] as CaptureRules | undefined;
      if (rules !== undefined) {
        expect(rules.excludedHosts).toContain("internal.corp.example");
      }
    }

    // 4. Broadcasted tab settings MUST NOT leak `internal.corp.example` to content scripts (`C4-046`)
    for (const msg of harness.sentTabMessages) {
      expect(JSON.stringify(msg.payload)).not.toContain("internal.corp.example");
    }
  });
});

describe("C4-040 (W4-R4-22) & C4-050 — Context Menu Fallback Bypass, Incognito Guard, Tab-Scoped Alt, SPA Throttle & Passive Privacy", () => {
  it("prevents context-menu fallback re-interception loop, blocks Incognito fallback leak, scopes Alt-bypass per tab, and gates passive observers", async () => {
    vi.useFakeTimers();

    const harness = installColdWakeChromeMock({
      initialSession: {
        vortexCaptureRules: {
          ...DEFAULT_CAPTURE_RULES,
          excludedHosts: ["localhost", "127.0.0.1", "private.corp.example"],
          captureInIncognito: false,
        },
      },
      sessionGetDelayMs: 0,
    });

    backgroundEntry.main();
    await vi.advanceTimersByTimeAsync(5);

    // 1. Context menu fallback in NORMAL tab registers bypass -> zero re-interception loop!
    const harnessFail = installColdWakeChromeMock({
      initialSession: {
        vortexCaptureRules: {
          ...DEFAULT_CAPTURE_RULES,
          excludedHosts: ["localhost", "127.0.0.1", "private.corp.example"],
          captureInIncognito: false,
        },
      },
      sessionGetDelayMs: 0,
      handoffBehavior: "fail",
    });
    backgroundEntry.main();
    await vi.advanceTimersByTimeAsync(5);

    harnessFail.onContextMenuClickedListeners[0]?.(
      {
        menuItemId: "vortex-download-link",
        linkUrl: "https://cdn.example.com/fallback.zip",
        pageUrl: "https://site-a.example/page",
        editable: false,
      } as chrome.contextMenus.OnClickData,
      { id: 1, url: "https://site-a.example/page", incognito: false } as chrome.tabs.Tab,
    );
    await vi.advanceTimersByTimeAsync(20);

    expect(harnessFail.downloadsDownloadSpy).toHaveBeenCalledTimes(1);
    const handoffsForFallback = harnessFail.sentNativeEnvelopes.filter(
      (e) =>
        e.type === "download.handoff" &&
        (e.payload as { url?: string }).url === "https://cdn.example.com/fallback.zip",
    );
    // Only the initial context-menu attempt — NEVER re-intercepted by onDeterminingFilename!
    expect(handoffsForFallback).toHaveLength(1);

    // 2. Context menu fallback in INCOGNITO tab MUST NOT call chrome.downloads.download!
    harnessFail.downloadsDownloadSpy.mockClear();
    harnessFail.onContextMenuClickedListeners[0]?.(
      {
        menuItemId: "vortex-download-link",
        linkUrl: "https://cdn.example.com/incognito.zip",
        pageUrl: "https://secret.example/page",
        editable: false,
      } as chrome.contextMenus.OnClickData,
      { id: 9, url: "https://secret.example/page", incognito: true } as chrome.tabs.Tab,
    );
    await vi.advanceTimersByTimeAsync(20);
    expect(harnessFail.downloadsDownloadSpy).not.toHaveBeenCalled();

    // 3. Per-tab Alt-bypass: Alt+Click in Tab 1 MUST NOT suppress capture in Tab 2!
    const harnessAlt = installColdWakeChromeMock({
      initialSession: {
        vortexCaptureRules: {
          ...DEFAULT_CAPTURE_RULES,
          excludedHosts: ["localhost", "127.0.0.1", "private.corp.example"],
          captureInIncognito: false,
        },
      },
      sessionGetDelayMs: 0,
      handoffBehavior: "accept",
    });
    backgroundEntry.main();
    await vi.advanceTimersByTimeAsync(5);

    harnessAlt.onMessageListeners[0]?.(
      { kind: "vortex.altKey" },
      {
        id: "mpmpknhplomcjbdkbaopakoihjmhpbop",
        url: "https://site-a.example/page",
        tab: { id: 1, url: "https://site-a.example/page" } as chrome.tabs.Tab,
      },
      vi.fn(),
    );

    const tab2Suggest = vi.fn();
    const tab2Item = {
      id: 202,
      url: "https://site-b.example/release.zip",
      finalUrl: "https://site-b.example/release.zip",
      referrer: "https://site-b.example/page",
      filename: "release.zip",
      mime: "application/zip",
      totalBytes: 5_000_000,
      bytesReceived: 0,
      incognito: false,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;
    const heldTab2 = harnessAlt.onDeterminingFilenameListeners[0]?.(tab2Item, tab2Suggest);
    expect(heldTab2).toBe(true);
    await vi.advanceTimersByTimeAsync(10);
    expect(
      harnessAlt.sentNativeEnvelopes.some(
        (e) =>
          e.type === "download.handoff" &&
          (e.payload as { url?: string }).url === "https://site-b.example/release.zip",
      ),
    ).toBe(true);

    // 4. Passive webRequest.onHeadersReceived & tabs.onUpdated MUST skip Incognito & excludedHosts (`C4-050`)!
    const preSessionWrites = harnessAlt.sessionSetCalls.length;
    harnessAlt.onTabUpdatedListeners[0]?.(
      99,
      { url: "https://www.youtube.com/watch?v=IncognitoVid1", status: "complete" },
      {
        id: 99,
        url: "https://www.youtube.com/watch?v=IncognitoVid1",
        title: "Private Video - YouTube",
        incognito: true,
      } as chrome.tabs.Tab,
    );
    harnessAlt.onWebRequestListeners[0]?.({
      tabId: 99,
      url: "https://cdn.example.com/private-stream.mp4",
      method: "GET",
      statusCode: 200,
      initiator: "https://www.youtube.com",
      responseHeaders: [
        { name: "Content-Type", value: "video/mp4" },
        { name: "Content-Length", value: "5242880" },
      ],
      ...({ incognito: true } as Record<string, unknown>),
    } as unknown as chrome.webRequest.WebResponseHeadersDetails);

    // Also excluded host tab
    harnessAlt.onWebRequestListeners[0]?.({
      tabId: 100,
      url: "https://private.corp.example/confidential.mp4",
      method: "GET",
      statusCode: 200,
      initiator: "https://private.corp.example",
      responseHeaders: [
        { name: "Content-Type", value: "video/mp4" },
        { name: "Content-Length", value: "5242880" },
      ],
    } as unknown as chrome.webRequest.WebResponseHeadersDetails);

    await vi.advanceTimersByTimeAsync(10);
    expect(harnessAlt.sessionSetCalls.length).toBe(preSessionWrites);
    expect(harnessAlt.sentNativeEnvelopes.some((e) => e.type === "media.detected")).toBe(false);
    expect(harness).toBeDefined();
  });

  it("throttles yt-navigate-finish on non-YouTube hosts (0 IPCs for 50 events on evil.test)", () => {
    const env = createMockBrowserEnv("https://evil.test/watch");
    const sentMessages: unknown[] = [];

    const mockChrome = {
      runtime: {
        id: "mpmpknhplomcjbdkbaopakoihjmhpbop",
        sendMessage: vi.fn(async (msg: unknown) => {
          sentMessages.push(msg);
          return { ok: true };
        }),
        onMessage: { addListener: vi.fn() },
      },
    };

    vi.stubGlobal("window", env.win);
    vi.stubGlobal("document", env.doc);
    vi.stubGlobal("chrome", mockChrome);

    (contentEntry as unknown as { main: () => void }).main();
    sentMessages.length = 0; // Ignore initial pillGetState

    // Dispatch 50 synthetic yt-navigate-finish events on evil.test within 10ms!
    for (let i = 0; i < 50; i += 1) {
      env.dispatchWindowEvent(new MockDomEvent("yt-navigate-finish", { isTrusted: false }));
    }
    const spaMessages = sentMessages.filter(
      (m) => (m as { kind?: string }).kind === "vortex.spaNavigate",
    );
    expect(spaMessages).toHaveLength(0);
  });
});

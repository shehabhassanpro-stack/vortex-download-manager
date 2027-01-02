import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import type { DownloadHandoffAck, Envelope, ProtocolMessageMap } from "@vortex/protocol";
import { describe, expect, it, vi } from "vitest";
import {
  CaptureDecisionEngine,
  DEFAULT_CAPTURE_RULES,
  ExtensionRingBuffer,
  FIREFOX_CAPTURE_EXTRA_INFO,
  FIREFOX_CAPTURE_TYPES,
  FIREFOX_CAPTURE_URLS,
  LinkRefreshRegistry,
  NativeBridgeClient,
  TabMediaCatalog,
  collectMergedCookies,
  createBackgroundMessageHandler,
  detectExtensionClientKind,
  generateUuidV7,
  handleFirefoxHeadersReceived,
  isAuthenticatedExtensionUiSender,
  parseContentDisposition,
  registerFirefoxBlockingCapture,
  type FirefoxCaptureDeps,
  type FirefoxHeadersReceivedDetails,
  type FirefoxWebRequestApiLike,
} from "./test-barrel";
import wxtConfig, { VORTEX_EXTENSION_PUBLIC_KEY, VORTEX_FIREFOX_EXTENSION_ID } from "../wxt.config";

const MAX_BUNDLE_BYTES = 200 * 1024;

interface RecordedBridgeTraffic {
  readonly bridge: NativeBridgeClient;
  readonly helloClientKinds: string[];
  readonly sentEnvelopes: Envelope[];
}

function createMockFirefoxBridge(
  ackOrBehavior: DownloadHandoffAck | "hang" | "disconnect",
): RecordedBridgeTraffic {
  const listeners: Array<(msg: unknown) => void> = [];
  const disconnectListeners: Array<() => void> = [];
  const helloClientKinds: string[] = [];
  const sentEnvelopes: Envelope[] = [];

  const fakePort = {
    name: "com.vortex.bridge",
    postMessage: (env: Envelope) => {
      sentEnvelopes.push(env);
      queueMicrotask(() => {
        if (env.type === "hello") {
          const hello = env.payload as ProtocolMessageMap["hello"];
          helloClientKinds.push(hello.clientKind);
          const ack: Envelope<"hello.ack"> = {
            v: 1,
            id: generateUuidV7(),
            replyTo: env.id,
            traceId: env.traceId,
            timestampMs: Date.now(),
            type: "hello.ack",
            payload: {
              negotiatedVersion: 1,
              coreVersion: "0.1.1",
              capabilities: ["handoff", "link-refresh"],
              captureRules: DEFAULT_CAPTURE_RULES,
              language: "en",
            },
          };
          for (const l of listeners) l(ack);
          return;
        }
        if (env.type === "download.handoff" || env.type === "linkRefresh.candidate") {
          if (ackOrBehavior === "hang") {
            return;
          }
          if (ackOrBehavior === "disconnect") {
            for (const d of disconnectListeners) d();
            return;
          }
          const hAck: Envelope<"download.handoffAck"> = {
            v: 1,
            id: generateUuidV7(),
            replyTo: env.id,
            traceId: env.traceId,
            timestampMs: Date.now(),
            type: "download.handoffAck",
            payload: ackOrBehavior,
          };
          for (const l of listeners) l(hAck);
        }
      });
    },
    disconnect: vi.fn(),
    onMessage: { addListener: (cb: (msg: unknown) => void) => listeners.push(cb) },
    onDisconnect: { addListener: (cb: () => void) => disconnectListeners.push(cb) },
  } as unknown as chrome.runtime.Port;

  const bridge = new NativeBridgeClient(
    { connect: () => fakePort },
    new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
    new ExtensionRingBuffer(50),
    undefined,
    undefined,
    undefined,
    "extension-firefox",
  );

  return { bridge, helloClientKinds, sentEnvelopes };
}

function makeAttachmentDetails(
  overrides: Partial<FirefoxHeadersReceivedDetails> = {},
): FirefoxHeadersReceivedDetails {
  return {
    requestId: "req-1",
    url: "https://cdn.example.com/releases/ubuntu-26.04.iso?sig=once123",
    method: "GET",
    statusCode: 200,
    tabId: 7,
    originUrl: "https://releases.example.com/downloads",
    incognito: false,
    responseHeaders: [
      { name: "Content-Type", value: "application/x-iso9660-image" },
      { name: "Content-Disposition", value: 'attachment; filename="ubuntu-26.04.iso"' },
      { name: "Content-Length", value: "52428800" },
    ],
    ...overrides,
  };
}

function sumDirectoryBytes(dirPath: string): number {
  let total = 0;
  for (const entry of readdirSync(dirPath)) {
    const full = join(dirPath, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      total += sumDirectoryBytes(full);
    } else {
      total += st.size;
    }
  }
  return total;
}

describe("Firefox MV3 Blocking onHeadersReceived Live-Stream Hold (P2-T12)", () => {
  it("holds 200 OK attachment, sends extension-firefox hello + handoff, and cancels browser download on accepted=true", async () => {
    const traffic = createMockFirefoxBridge({
      downloadId: "0192f3a4-0000-7000-8000-000000000901",
      accepted: true,
      duplicateFound: false,
      fallbackToBrowser: false,
      fallbackReason: "",
    });
    const ring = new ExtensionRingBuffer(50);

    let registeredListener: ((details: FirefoxHeadersReceivedDetails) => unknown) | undefined;
    const addListener = vi.fn((cb, filter, extra) => {
      registeredListener = cb;
      expect(filter.urls).toEqual([...FIREFOX_CAPTURE_URLS]);
      expect(filter.types).toEqual([...FIREFOX_CAPTURE_TYPES]);
      expect(extra).toEqual([...FIREFOX_CAPTURE_EXTRA_INFO]);
    });
    const fakeWebRequest: FirefoxWebRequestApiLike = {
      onHeadersReceived: { addListener },
    };

    const deps: FirefoxCaptureDeps = {
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: traffic.bridge,
      cookiesApi: {
        getAll: vi.fn(async (details: chrome.cookies.GetAllDetails) => {
          if (details.partitionKey !== undefined) {
            return [{ name: "chips_tok", value: "p99" } as chrome.cookies.Cookie];
          }
          return [{ name: "session", value: "fx_sess" } as chrome.cookies.Cookie];
        }),
      },
      ring,
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0",
      isAltBypassActive: () => false,
    };

    expect(registerFirefoxBlockingCapture(deps, fakeWebRequest)).toBe(true);
    expect(addListener).toHaveBeenCalledTimes(1);
    expect(registeredListener).toBeDefined();

    const details = makeAttachmentDetails({
      responseHeaders: [
        { name: "Content-Type", value: "application/octet-stream" },
        {
          name: "Content-Disposition",
          value: "attachment; filename*=UTF-8''ubuntu%2026.04.iso; filename=\"fallback.iso\"",
        },
        { name: "Content-Length", value: "104857600" },
      ],
    });
    const response = await registeredListener?.(details);

    expect(response).toEqual({ cancel: true });
    expect(traffic.helloClientKinds).toEqual(["extension-firefox"]);

    const handoffEnv = traffic.sentEnvelopes.find((e) => e.type === "download.handoff");
    expect(handoffEnv).toBeDefined();
    const payload = handoffEnv?.payload as ProtocolMessageMap["download.handoff"];
    expect(payload.suggestedName).toBe("ubuntu 26.04.iso");
    expect(payload.sizeBytes).toBe(104_857_600);
    expect(payload.cookies).toBe("session=fx_sess; chips_tok=p99");
    expect(payload.topLevelSite).toBe("https://example.com");
    expect(payload.autoStart).toBe(false);
    expect(ring.toJsonl()).not.toContain("once123");
    expect(ring.toJsonl()).not.toContain("fx_sess");
  });

  it("releases open TCP socket with {} on WAF JA4 / single-use fallbackToBrowser, disconnect, and 2.0s timeout", async () => {
    // 1. Explicit fallbackToBrowser: true (Cloudflare JA4 403 / single-use token)
    const fallbackTraffic = createMockFirefoxBridge({
      downloadId: "",
      accepted: false,
      duplicateFound: false,
      fallbackToBrowser: true,
      fallbackReason: "waf_tls_bound",
    });
    const ringFallback = new ExtensionRingBuffer(50);
    const resFallback = await handleFirefoxHeadersReceived(makeAttachmentDetails(), {
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: fallbackTraffic.bridge,
      cookiesApi: { getAll: async () => [] },
      ring: ringFallback,
      userAgent: "Firefox/136.0",
      isAltBypassActive: () => false,
    });
    expect(resFallback).toEqual({});
    expect(ringFallback.snapshot().some((e) => e.event === "handoff.fallback_to_browser")).toBe(
      true,
    );

    // 2. Native Bridge disconnect / Core offline error
    const errTraffic = createMockFirefoxBridge("disconnect");
    const ringErr = new ExtensionRingBuffer(50);
    const resErr = await handleFirefoxHeadersReceived(makeAttachmentDetails(), {
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: errTraffic.bridge,
      cookiesApi: { getAll: async () => [] },
      ring: ringErr,
      userAgent: "Firefox/136.0",
      isAltBypassActive: () => false,
    });
    expect(resErr).toEqual({});
    expect(ringErr.snapshot().some((e) => e.event === "handoff.error_fallback")).toBe(true);

    // 3. Hard 2.0s timeout guard while bridge stalls -> resolves {} cleanly (never hangs!)
    vi.useFakeTimers();
    try {
      const ringTimeout = new ExtensionRingBuffer(50);
      const pendingPromise = handleFirefoxHeadersReceived(makeAttachmentDetails(), {
        engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
        bridge: {
          sendDownloadHandoff: () => new Promise<DownloadHandoffAck>(() => undefined),
          sendLinkRefreshCandidate: () => new Promise<DownloadHandoffAck>(() => undefined),
        },
        cookiesApi: { getAll: async () => [] },
        ring: ringTimeout,
        userAgent: "Firefox/136.0",
        isAltBypassActive: () => false,
        guardTimeoutMs: 2_000,
      });

      await vi.advanceTimersByTimeAsync(2_001);
      const resTimeout = await pendingPromise;
      expect(resTimeout).toEqual({});
      expect(ringTimeout.snapshot().some((e) => e.event === "handoff.guard_timeout")).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("synchronously returns {} with zero bridge calls for 302, 206, 404, POST, Alt bypass, <1 MiB, excludedHosts, incognito, HTML, and .m3u8/.mpd", () => {
    const sendDownloadHandoff = vi.fn();
    const sendLinkRefreshCandidate = vi.fn();
    const engine = new CaptureDecisionEngine({
      ...DEFAULT_CAPTURE_RULES,
      excludedHosts: ["localhost", "127.0.0.1", "*.internal.corp"],
    });

    const makeDeps = (altActive = false): FirefoxCaptureDeps => ({
      engine,
      bridge: { sendDownloadHandoff, sendLinkRefreshCandidate },
      cookiesApi: { getAll: async () => [] },
      ring: new ExtensionRingBuffer(50),
      userAgent: "Firefox/136.0",
      isAltBypassActive: () => altActive,
    });

    const skippedCases: Array<{
      readonly label: string;
      readonly details: FirefoxHeadersReceivedDetails;
      readonly alt?: boolean;
    }> = [
      { label: "302 redirect", details: makeAttachmentDetails({ statusCode: 302 }) },
      { label: "206 range chunk", details: makeAttachmentDetails({ statusCode: 206 }) },
      { label: "404 error", details: makeAttachmentDetails({ statusCode: 404 }) },
      { label: "POST request", details: makeAttachmentDetails({ method: "POST" }) },
      { label: "Alt bypass key", details: makeAttachmentDetails(), alt: true },
      {
        label: "< 1 MiB small file",
        details: makeAttachmentDetails({
          responseHeaders: [
            { name: "Content-Type", value: "application/zip" },
            { name: "Content-Disposition", value: 'attachment; filename="tiny.zip"' },
            { name: "Content-Length", value: "512000" },
          ],
        }),
      },
      {
        label: "excludedHosts wildcard",
        details: makeAttachmentDetails({
          url: "https://files.internal.corp/secret.iso",
        }),
      },
      {
        label: "incognito private tab",
        details: makeAttachmentDetails({ incognito: true, cookieStoreId: "firefox-private" }),
      },
      {
        label: "HLS .m3u8 manifest",
        details: makeAttachmentDetails({
          url: "https://video.example.com/hls/master.m3u8",
          responseHeaders: [
            { name: "Content-Type", value: "application/vnd.apple.mpegurl" },
            { name: "Content-Length", value: "2097152" },
          ],
        }),
      },
      {
        label: "DASH .mpd manifest",
        details: makeAttachmentDetails({
          url: "https://video.example.com/dash/manifest.mpd",
          responseHeaders: [
            { name: "Content-Type", value: "application/dash+xml" },
            { name: "Content-Length", value: "2097152" },
          ],
        }),
      },
      {
        label: "rendered HTML page whose URL ends with .zip",
        details: makeAttachmentDetails({
          url: "https://github.com/org/repo/blob/main/release.zip",
          responseHeaders: [
            { name: "Content-Type", value: "text/html; charset=utf-8" },
            { name: "Content-Length", value: "2097152" },
          ],
        }),
      },
    ];

    for (const tc of skippedCases) {
      const result = handleFirefoxHeadersReceived(tc.details, makeDeps(tc.alt === true));
      // Synchronous `{}` return (not a Promise) proves zero bridge/hold overhead!
      expect(result, `case=${tc.label}`).toEqual({});
    }

    expect(sendDownloadHandoff).not.toHaveBeenCalled();
    expect(sendLinkRefreshCandidate).not.toHaveBeenCalled();

    // Verify path-traversal stripping in Content-Disposition parser
    expect(parseContentDisposition('attachment; filename="../../evil\\archive.7z"')).toEqual({
      dispositionType: "attachment",
      isAttachment: true,
      filename: "archive.7z",
    });
  });

  it("intercepts active linkRefresh.begin via onHeadersReceived, emits linkRefresh.candidate, and resolves { cancel: true } on accept", async () => {
    const now = 1_765_000_000_000;
    const fxRefreshId = "0192f3a4-7000-7000-8000-00000000f001";
    const registry = new LinkRefreshRegistry(10 * 60 * 1_000, 16, () => now);
    registry.begin({
      downloadId: fxRefreshId,
      referrerUrl: "https://mirror.example.org/files",
      expectedName: "vortex-sdk-2.0.tar.gz",
      expectedMime: "application/gzip",
      expectedSizeBytes: 64_000_000,
    });

    const traffic = createMockFirefoxBridge({
      downloadId: fxRefreshId,
      accepted: true,
      duplicateFound: false,
      fallbackToBrowser: false,
      fallbackReason: "",
    });
    const onLinkRefreshChanged = vi.fn();

    // 1. Mismatched Content-Length MUST NOT match linkRefresh entry
    const mismatched = handleFirefoxHeadersReceived(
      makeAttachmentDetails({
        url: "https://cdn-new.example.org/temp/other-token",
        originUrl: "https://mirror.example.org/files",
        responseHeaders: [
          { name: "Content-Type", value: "application/x-custom" },
          { name: "Content-Disposition", value: 'attachment; filename="vortex-sdk-2.0.tar.gz"' },
          { name: "Content-Length", value: "123456" },
        ],
      }),
      {
        engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
        bridge: traffic.bridge,
        cookiesApi: { getAll: async () => [] },
        ring: new ExtensionRingBuffer(50),
        userAgent: "Firefox/136.0",
        isAltBypassActive: () => false,
        linkRefreshRegistry: registry,
        onLinkRefreshChanged,
      },
    );
    expect(mismatched).toEqual({});
    expect(registry.countActive()).toBe(1);

    // 2. Matching size + referrer/name emits `linkRefresh.candidate` and resolves `{ cancel: true }`
    const acceptedRes = await handleFirefoxHeadersReceived(
      makeAttachmentDetails({
        url: "https://cdn-fresh.example.org/dl/signed-url-v2",
        originUrl: "https://mirror.example.org/files",
        responseHeaders: [
          { name: "Content-Type", value: "application/gzip" },
          { name: "Content-Disposition", value: 'attachment; filename="vortex-sdk-2.0.tar.gz"' },
          { name: "Content-Length", value: "64000000" },
        ],
      }),
      {
        engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
        bridge: traffic.bridge,
        cookiesApi: {
          getAll: async () => [{ name: "auth", value: "fresh_cookie" } as chrome.cookies.Cookie],
        },
        ring: new ExtensionRingBuffer(50),
        userAgent: "Firefox/136.0",
        isAltBypassActive: () => false,
        linkRefreshRegistry: registry,
        onLinkRefreshChanged,
      },
    );

    expect(acceptedRes).toEqual({ cancel: true });
    expect(registry.countActive()).toBe(0);
    expect(onLinkRefreshChanged).toHaveBeenCalledTimes(1);

    const refreshEnv = traffic.sentEnvelopes.find((e) => e.type === "linkRefresh.candidate");
    expect(refreshEnv).toBeDefined();
    expect(traffic.sentEnvelopes.some((e) => e.type === "download.handoff")).toBe(false);
    const refreshPayload = refreshEnv?.payload as ProtocolMessageMap["linkRefresh.candidate"];
    expect(refreshPayload.downloadId).toBe(fxRefreshId);
    expect(refreshPayload.candidate.url).toBe("https://cdn-fresh.example.org/dl/signed-url-v2");
    expect(refreshPayload.candidate.cookies).toBe("auth=fresh_cookie");
    expect(refreshPayload.candidate.sizeBytes).toBe(64_000_000);
  });
});

describe("Cross-Browser TH-33 Sender Validation, ClientKind & Cookie Resilience (P2-T12)", () => {
  it("accepts moz-extension://<uuid>/ with matching sender.id and rejects foreign/spoofed senders", () => {
    const geckoId = VORTEX_FIREFOX_EXTENSION_ID;
    const fxUuid = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";

    // Valid Firefox Popup/Options (both with and without `sender.origin`)
    expect(
      isAuthenticatedExtensionUiSender(
        { id: geckoId, url: `moz-extension://${fxUuid}/popup.html` },
        geckoId,
      ),
    ).toBe(true);
    expect(
      isAuthenticatedExtensionUiSender(
        {
          id: geckoId,
          origin: `moz-extension://${fxUuid}`,
          url: `moz-extension://${fxUuid}/options.html`,
        },
        geckoId,
      ),
    ).toBe(true);
    // Pinned runtime origin matches exact UUID and rejects mismatched UUID
    expect(
      isAuthenticatedExtensionUiSender(
        { id: geckoId, url: `moz-extension://${fxUuid}/popup.html` },
        geckoId,
        `moz-extension://${fxUuid}`,
      ),
    ).toBe(true);
    expect(
      isAuthenticatedExtensionUiSender(
        { id: geckoId, url: "moz-extension://99999999-1111-4222-8333-444444444444/popup.html" },
        geckoId,
        `moz-extension://${fxUuid}`,
      ),
    ).toBe(false);

    // Foreign extension ID, webpage, sandboxed null origin, and empty-host moz-extension MUST fail
    expect(
      isAuthenticatedExtensionUiSender(
        { id: "evil@addon.org", url: `moz-extension://${fxUuid}/popup.html` },
        geckoId,
      ),
    ).toBe(false);
    expect(
      isAuthenticatedExtensionUiSender(
        { id: geckoId, origin: "https://evil.example", url: "https://evil.example/page" },
        geckoId,
      ),
    ).toBe(false);
    expect(
      isAuthenticatedExtensionUiSender(
        { id: geckoId, origin: "null", url: `moz-extension://${fxUuid}/popup.html` },
        geckoId,
      ),
    ).toBe(false);
    expect(
      isAuthenticatedExtensionUiSender(
        { id: geckoId, url: "moz-extension:///popup.html" },
        geckoId,
      ),
    ).toBe(false);

    // End-to-end background router check for Firefox Popup vs foreign extension
    const engine = new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES);
    const handler = createBackgroundMessageHandler({
      runtimeId: geckoId,
      extensionOrigin: `moz-extension://${fxUuid}`,
      engine,
      bridge: {
        ensureHandshake: vi.fn(),
        sendDownloadHandoff: vi.fn(),
        sendMediaInspect: vi.fn(),
        sendMediaDownload: vi.fn(),
      },
      catalog: new TabMediaCatalog(),
      ring: new ExtensionRingBuffer(20),
      cookiesApi: { getAll: async () => [] },
      userAgent: "Firefox/136.0",
      getLanguage: () => "en",
      setLanguage: vi.fn(),
      markAltBypass: vi.fn(),
      persistSessionState: vi.fn(),
      updateTabBadge: vi.fn(),
    });

    const fxResp = vi.fn();
    handler(
      { kind: "vortex.getLogs" },
      { id: geckoId, url: `moz-extension://${fxUuid}/options.html` },
      fxResp,
    );
    expect(fxResp).toHaveBeenCalledWith({ logs: [] });

    const foreignResp = vi.fn();
    handler(
      { kind: "vortex.getLogs" },
      { id: "other@ext.org", url: `moz-extension://${fxUuid}/options.html` },
      foreignResp,
    );
    expect(foreignResp).not.toHaveBeenCalled();

    // Runtime browser clientKind detection
    expect(detectExtensionClientKind("Mozilla/5.0 Chrome/135.0", "firefox", false)).toBe(
      "extension-firefox",
    );
    expect(
      detectExtensionClientKind(
        "Mozilla/5.0 (Windows NT 10.0; rv:136.0) Gecko/20100101 Firefox/136.0",
        "chrome",
        false,
      ),
    ).toBe("extension-firefox");
    expect(
      detectExtensionClientKind("Mozilla/5.0 Chrome/135.0 Safari/537.36", "chrome", true),
    ).toBe("extension-brave");
    expect(
      detectExtensionClientKind("Mozilla/5.0 Chrome/135.0 Safari/537.36", "chrome", false),
    ).toBe("extension-chrome");
    expect(
      detectExtensionClientKind(
        "Mozilla/5.0 Chrome/135.0 Safari/537.36 Edg/135.0",
        "chrome",
        false,
      ),
    ).toBe("extension-edge");
  });

  it("gracefully retains standard HttpOnly cookies when Firefox partitionKey query throws synchronously or rejects", async () => {
    const throwingSyncApi = {
      getAll: vi.fn((details: chrome.cookies.GetAllDetails) => {
        if (details.partitionKey !== undefined) {
          throw new TypeError(
            "Type error for parameter details (Unexpected property partitionKey)",
          );
        }
        return Promise.resolve([
          { name: "httponly_sid", value: "abc123" } as chrome.cookies.Cookie,
          { name: "bad\nheader", value: "injected" } as chrome.cookies.Cookie,
        ]);
      }),
    };

    const resSync = await collectMergedCookies(
      throwingSyncApi,
      "https://cdn.example.com/file.zip",
      "https://example.com",
      "firefox-default",
    );
    expect(resSync).toBe("httponly_sid=abc123");
    expect(throwingSyncApi.getAll).toHaveBeenCalledWith({
      url: "https://cdn.example.com/file.zip",
      storeId: "firefox-default",
    });

    const rejectingAsyncApi = {
      getAll: vi.fn(async (details: chrome.cookies.GetAllDetails) => {
        if (details.partitionKey !== undefined) {
          throw new Error("partitionKey unsupported");
        }
        return [{ name: "session_cookie", value: "xyz789" } as chrome.cookies.Cookie];
      }),
    };

    const resAsync = await collectMergedCookies(
      rejectingAsyncApi,
      "https://cdn.example.com/file.zip",
      "https://example.com",
    );
    expect(resAsync).toBe("session_cookie=xyz789");
  });
});

describe("Multi-Browser WXT Manifest, Native Host JSON & Bundle Budget Verification (P2-T12)", () => {
  it("emits Firefox-only gecko.id + webRequestBlocking and Chromium-only key with valid Native Host manifests", () => {
    const manifestFactory = wxtConfig.manifest;
    expect(typeof manifestFactory).toBe("function");
    if (typeof manifestFactory !== "function") {
      return;
    }

    const fxManifest = manifestFactory({
      browser: "firefox",
      manifestVersion: 3,
      mode: "production",
      command: "build",
    }) as Record<string, unknown>;
    const crManifest = manifestFactory({
      browser: "chrome",
      manifestVersion: 3,
      mode: "production",
      command: "build",
    }) as Record<string, unknown>;

    const fxPerms = fxManifest["permissions"] as string[];
    const crPerms = crManifest["permissions"] as string[];
    expect(fxPerms).toContain("webRequestBlocking");
    expect(crPerms).not.toContain("webRequestBlocking");

    expect(fxManifest["browser_specific_settings"]).toEqual({
      gecko: {
        id: VORTEX_FIREFOX_EXTENSION_ID,
        strict_min_version: "128.0",
      },
    });
    expect(fxManifest["key"]).toBeUndefined();

    expect(crManifest["browser_specific_settings"]).toBeUndefined();
    expect(crManifest["key"]).toBe(VORTEX_EXTENSION_PUBLIC_KEY);

    // Verify Windows installer Native Messaging manifest schemas
    const repoRoot = resolve(import.meta.dirname, "..", "..");
    const chromeHost = JSON.parse(
      readFileSync(resolve(repoRoot, "installer/windows/com.vortex.bridge.json"), "utf8"),
    ) as Record<string, unknown>;
    const firefoxHost = JSON.parse(
      readFileSync(resolve(repoRoot, "installer/windows/com.vortex.bridge.firefox.json"), "utf8"),
    ) as Record<string, unknown>;

    expect(chromeHost["allowed_origins"]).toEqual([
      "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/",
    ]);
    expect(chromeHost["allowed_extensions"]).toBeUndefined();

    expect(firefoxHost["allowed_extensions"]).toEqual([VORTEX_FIREFOX_EXTENSION_ID]);
    expect(firefoxHost["allowed_origins"]).toBeUndefined();
  });

  const extRoot = resolve(import.meta.dirname, "..");
  const chromeOut = resolve(extRoot, ".output/chrome-mv3");
  const firefoxOut = resolve(extRoot, ".output/firefox-mv3");
  const hasBuiltOutputs =
    existsSync(join(chromeOut, "manifest.json")) && existsSync(join(firefoxOut, "manifest.json"));

  it.skipIf(!hasBuiltOutputs && process.env["VORTEX_REQUIRE_EXT_OUTPUT"] !== "1")(
    "verifies built chrome-mv3 and firefox-mv3 manifests, tree-shaking, and < 200 KiB bundle budgets without silent skips",
    () => {
      expect(existsSync(join(chromeOut, "manifest.json"))).toBe(true);
      expect(existsSync(join(firefoxOut, "manifest.json"))).toBe(true);

      const builtChrome = JSON.parse(
        readFileSync(join(chromeOut, "manifest.json"), "utf8"),
      ) as Record<string, unknown>;
      expect(builtChrome["permissions"]).not.toContain("webRequestBlocking");
      expect(builtChrome["permissions"]).not.toContain("notifications");
      expect(builtChrome["browser_specific_settings"]).toBeUndefined();
      expect(builtChrome["key"]).toBe(VORTEX_EXTENSION_PUBLIC_KEY);
      expect(sumDirectoryBytes(chromeOut)).toBeLessThan(MAX_BUNDLE_BYTES);

      // Confirm Firefox-only blocking capture was tree-shaken out of chrome-mv3/background.js
      const chromeBg = readFileSync(join(chromeOut, "background.js"), "utf8");
      expect(chromeBg).not.toContain("Firefox blocking hold");
      expect(chromeBg).not.toContain("registerFirefoxBlockingCapture");

      const builtFirefox = JSON.parse(
        readFileSync(join(firefoxOut, "manifest.json"), "utf8"),
      ) as Record<string, unknown>;
      expect(builtFirefox["permissions"]).toContain("webRequestBlocking");
      expect(builtFirefox["permissions"]).not.toContain("notifications");
      expect(builtFirefox["browser_specific_settings"]).toEqual({
        gecko: {
          id: VORTEX_FIREFOX_EXTENSION_ID,
          strict_min_version: "128.0",
        },
      });
      expect(builtFirefox["key"]).toBeUndefined();
      const fxBgMeta = builtFirefox["background"] as { readonly scripts?: string[] } | undefined;
      expect(fxBgMeta?.scripts).toContain("background.js");
      expect(sumDirectoryBytes(firefoxOut)).toBeLessThan(MAX_BUNDLE_BYTES);
    },
  );
});

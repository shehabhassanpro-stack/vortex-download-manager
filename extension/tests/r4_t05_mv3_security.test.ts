import type {
  CaptureRules,
  DownloadHandoffAck,
  MediaDownloadAck,
  MediaInspectResp,
} from "@vortex/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CaptureDecisionEngine,
  DEFAULT_CAPTURE_RULES,
  ExtensionRingBuffer,
  LinkRefreshRegistry,
  TabMediaCatalog,
  buildOriginSafeBatchItems,
  collectMergedCookies,
  createBackgroundMessageHandler,
  deriveTopLevelSite,
  generateUuidV7,
  handleDeterminingFilename,
  handleFirefoxHeadersReceived,
  redactForExtensionLog,
  type NativeBridgeClient,
} from "./test-barrel";

const RUNTIME_ID = "mpmpknhplomcjbdkbaopakoihjmhpbop";

async function flushMicrotasks(rounds = 12): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("C4-043 — Store-Scoped Cookie Isolation, PSL CHIPS, RFC 6265 Path Precedence & Ring Redaction", () => {
  it("incognito_and_containers_never_leak_default_store_cookies_and_ring_buffer_redacts_presigned_cloud_urls", async () => {
    // 1. CHIPS topLevelSite MUST resolve to registrable scheme://eTLD+1 (compact PSL)
    expect(deriveTopLevelSite("https://portal.example.com/downloads?id=9")).toBe(
      "https://example.com",
    );
    expect(deriveTopLevelSite("https://dl.bank.co.uk/export")).toBe("https://bank.co.uk");
    expect(deriveTopLevelSite("https://user.github.io/releases")).toBe("https://user.github.io");

    // 2. RFC 6265 longest-path precedence & NUL filtering in cookies.ts
    const pathCookiesApi = {
      getAll: vi.fn(async (details: chrome.cookies.GetAllDetails) => {
        if (details.partitionKey !== undefined) {
          return [];
        }
        return [
          { name: "auth", path: "/dl", value: "SPECIFIC" } as chrome.cookies.Cookie,
          { name: "auth", path: "/", value: "ROOT\0BAD" } as chrome.cookies.Cookie,
          { name: "sid", path: "/dl/sub", value: "LONGEST" } as chrome.cookies.Cookie,
          { name: "sid", path: "/", value: "SHORT" } as chrome.cookies.Cookie,
        ];
      }),
    };
    const mergedPath = await collectMergedCookies(
      pathCookiesApi,
      "https://cdn.example.com/dl/sub/file.iso",
      "https://example.com",
      "0",
    );
    expect(mergedPath).toContain("auth=SPECIFIC");
    expect(mergedPath).not.toContain("ROOT");
    expect(mergedPath).toContain("sid=LONGEST");
    expect(mergedPath).not.toContain("sid=SHORT");

    // 3. Incognito with captureInIncognito=true MUST fail closed when no incognito store exists
    //    (NEVER querying default store "0" or omitting storeId!)
    const leakedQueries: chrome.cookies.GetAllDetails[] = [];
    const defaultOnlyCookiesApi = {
      getAll: vi.fn(async (details: chrome.cookies.GetAllDetails) => {
        leakedQueries.push(details);
        if (details.storeId === undefined || details.storeId === "0") {
          return [{ name: "sid", value: "NORMAL_SECRET" } as chrome.cookies.Cookie];
        }
        return [];
      }),
      getAllCookieStores: vi.fn(async () => [{ id: "0", tabIds: [1] }]),
    };

    const sentHandoffs: unknown[] = [];
    const incogRules: CaptureRules = {
      ...DEFAULT_CAPTURE_RULES,
      captureInIncognito: true,
    };
    const mockBridge = {
      ensureHandshake: vi.fn(async () => ({
        negotiatedVersion: 1,
        coreVersion: "0.1.1",
        capabilities: ["handoff", "media", "batch-grabber"],
        captureRules: incogRules,
      })),
      sendDownloadHandoff: vi.fn(async (h): Promise<DownloadHandoffAck> => {
        sentHandoffs.push(h);
        return {
          downloadId: generateUuidV7(),
          accepted: true,
          duplicateFound: false,
          fallbackToBrowser: false,
          fallbackReason: "",
        };
      }),
      sendLinkRefreshCandidate: vi.fn(),
      sendMediaInspect: vi.fn(async (req): Promise<MediaInspectResp> => {
        sentHandoffs.push(req);
        return {
          pageUrl: req.pageUrl,
          mediaUrl: req.mediaUrl,
          title: "Private",
          isPlaylist: false,
          playlistCount: 0,
          options: [],
          subtitles: [],
          resolvedKind: "direct",
        };
      }),
      sendMediaDownload: vi.fn(async (req): Promise<MediaDownloadAck> => {
        sentHandoffs.push(req);
        return {
          jobId: generateUuidV7(),
          accepted: true,
          formatId: req.formatId,
          title: "Private",
        };
      }),
    } as unknown as NativeBridgeClient;

    const incogItem = {
      id: 99,
      url: "https://cdn.example.com/archive.iso",
      finalUrl: "https://cdn.example.com/archive.iso",
      referrer: "https://example.com/dl",
      filename: "archive.iso",
      mime: "application/x-iso9660-image",
      totalBytes: 50_000_000,
      bytesReceived: 100,
      incognito: true,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;

    handleDeterminingFilename(incogItem, vi.fn(), {
      engine: new CaptureDecisionEngine(incogRules),
      bridge: mockBridge,
      cookiesApi: defaultOnlyCookiesApi,
      downloadsApi: {
        search: async () => [incogItem],
        cancel: async () => undefined,
        erase: async () => [99],
      },
      ring: new ExtensionRingBuffer(50),
      userAgent: "TestUA/1.0",
      isAltBypassActive: () => false,
    });
    await flushMicrotasks();

    expect(leakedQueries).toHaveLength(0);
    expect(sentHandoffs).toHaveLength(1);
    expect((sentHandoffs[0] as { cookies: string }).cookies).toBe("");

    // 4. Media inspect/download MUST block Incognito tabs when captureInIncognito=false
    const mediaCookiesSpy = vi.fn(async () => [
      { name: "sid", value: "NORMAL_SECRET" } as chrome.cookies.Cookie,
    ]);
    const sendMediaInspectSpy = vi.fn();
    const router = createBackgroundMessageHandler({
      runtimeId: RUNTIME_ID,
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES), // captureInIncognito: false
      bridge: {
        ensureHandshake: vi.fn(),
        sendDownloadHandoff: vi.fn(),
        sendMediaInspect: sendMediaInspectSpy,
        sendMediaDownload: vi.fn(),
      },
      catalog: new TabMediaCatalog(),
      ring: new ExtensionRingBuffer(20),
      cookiesApi: { getAll: mediaCookiesSpy },
      userAgent: "TestUA/1.0",
      getLanguage: () => "en",
      setLanguage: vi.fn(),
      markAltBypass: vi.fn(),
      persistSessionState: vi.fn(),
      updateTabBadge: vi.fn(),
    });
    const incogPillResp = vi.fn();
    router(
      { kind: "vortex.pillInspect" },
      {
        id: RUNTIME_ID,
        url: "https://example.com/watch",
        tab: {
          id: 55,
          url: "https://example.com/watch",
          incognito: true,
        } as unknown as { id: number; url: string },
      },
      incogPillResp,
    );
    await flushMicrotasks();
    expect(mediaCookiesSpy).not.toHaveBeenCalled();
    expect(sendMediaInspectSpy).not.toHaveBeenCalled();
    expect(incogPillResp).toHaveBeenCalledWith(expect.objectContaining({ ok: false }));

    // 5. Firefox Container storeId MUST be propagated in batch-dispatch (never default jar)
    const fxContainerQueries: chrome.cookies.GetAllDetails[] = [];
    const builtBatch = await buildOriginSafeBatchItems(["https://work.example/report.zip"], {
      tabUrl: "https://work.example/files",
      incognito: false,
      userAgent: "Firefox/136.0",
      cookiesApi: {
        getAll: async (d) => {
          fxContainerQueries.push(d);
          return d.storeId === "firefox-container-2"
            ? [{ name: "work_sid", value: "CONTAINER_OK" } as chrome.cookies.Cookie]
            : [{ name: "default_sid", value: "WRONG_JAR" } as chrome.cookies.Cookie];
        },
      },
      ...({ cookieStoreId: "firefox-container-2", tabId: 4 } as Record<string, unknown>),
    });
    expect(fxContainerQueries.every((q) => q.storeId === "firefox-container-2")).toBe(true);
    expect(builtBatch.items[0]?.cookies).toContain("CONTAINER_OK");
    expect(builtBatch.items[0]?.cookies).not.toContain("WRONG_JAR");

    // 6. ExtensionRingBuffer scrubs AWS/GCS/CloudFront/OAuth/#fragment/headers, scrubs seeds,
    //    caps detail bytes, and returns "" on toJsonl(0) / toJsonl(NaN)
    const presigned =
      "https://objects.githubusercontent.com/dl.zip?X-Amz-Signature=AWS_SEC&X-Amz-Security-Token=STS_SEC&X-Goog-Signature=GCS_SEC&Policy=CF_POL&Key-Pair-Id=CF_KID&refresh_token=RT_SEC#access_token=FRAG_SEC Authorization: Bearer BEARER_SEC Cookie: sid=CK_SEC";
    const redacted = redactForExtensionLog(presigned);
    for (const secret of [
      "AWS_SEC",
      "STS_SEC",
      "GCS_SEC",
      "CF_POL",
      "CF_KID",
      "RT_SEC",
      "FRAG_SEC",
      "BEARER_SEC",
      "CK_SEC",
    ]) {
      expect(redacted).not.toContain(secret);
    }

    const seededRing = new ExtensionRingBuffer(10, [
      {
        tsMs: 1,
        level: "WARN",
        traceId: "t1",
        event: "seed",
        detail: "https://s3.example/f?X-Amz-Signature=SEED_SECRET",
      },
    ]);
    expect(seededRing.snapshot()[0]?.detail).not.toContain("SEED_SECRET");

    const hugeEntry = seededRing.push("INFO", "t2", "huge", "A".repeat(4_000));
    expect(new TextEncoder().encode(hugeEntry.detail).byteLength).toBeLessThanOrEqual(1_024);
    expect(new TextEncoder().encode(seededRing.toJsonl(1)).byteLength).toBeLessThanOrEqual(2_048);
    expect(seededRing.toJsonl(0)).toBe("");
    expect(seededRing.toJsonl(Number.NaN)).toBe("");
    expect(seededRing.toJsonl(-5)).toBe("");
  });
});

describe("C4-046 — Confused-Deputy SOP Guard, Strict Router Validation & Zero excludedHosts Leakage", () => {
  it("pill_inspect_and_download_reject_uncataloged_cross_origin_targets_and_never_broadcast_excluded_hosts", async () => {
    const engine = new CaptureDecisionEngine({
      ...DEFAULT_CAPTURE_RULES,
      excludedHosts: ["corp.internal", "bank.victim.example"],
    });
    const catalog = new TabMediaCatalog();
    const cookiesGetAll = vi.fn(async () => [
      { name: "bank_sid", value: "VICTIM_COOKIE" } as chrome.cookies.Cookie,
    ]);
    const sendMediaInspect = vi.fn();
    const sendMediaDownload = vi.fn();
    const sendDownloadHandoff = vi.fn();

    const handler = createBackgroundMessageHandler({
      runtimeId: RUNTIME_ID,
      engine,
      bridge: {
        ensureHandshake: vi.fn(),
        sendDownloadHandoff,
        sendMediaInspect,
        sendMediaDownload,
      },
      catalog,
      ring: new ExtensionRingBuffer(20),
      cookiesApi: { getAll: cookiesGetAll },
      userAgent: "TestUA/1.0",
      getLanguage: () => "en",
      setLanguage: vi.fn(),
      markAltBypass: vi.fn(),
      persistSessionState: vi.fn(),
      updateTabBadge: vi.fn(),
    });

    const evilContentSender = {
      id: RUNTIME_ID,
      origin: "https://evil.example",
      url: "https://evil.example/watch",
      tab: { id: 10, url: "https://evil.example/watch" },
    };

    // (1) Confused-deputy pillDownload targeting uncataloged cross-origin bank URL -> REJECTED!
    const dlResp = vi.fn();
    handler(
      {
        kind: "vortex.pillDownload",
        mediaUrl: "https://bank.victim.example/export.mp4",
        formatId: "best",
      },
      evilContentSender,
      dlResp,
    );
    await flushMicrotasks();
    expect(dlResp).toHaveBeenCalledWith(expect.objectContaining({ ok: false }));
    expect(cookiesGetAll).not.toHaveBeenCalled();
    expect(sendMediaDownload).not.toHaveBeenCalled();

    // (2) Confused-deputy pillInspect with DOM videoSrc pointing to bank -> REJECTED!
    const inspectResp = vi.fn();
    handler(
      {
        kind: "vortex.pillInspect",
        videoSrc: "https://bank.victim.example/private.mp4",
      },
      evilContentSender,
      inspectResp,
    );
    await flushMicrotasks();
    expect(inspectResp).toHaveBeenCalledWith(expect.objectContaining({ ok: false }));
    expect(cookiesGetAll).not.toHaveBeenCalled();
    expect(sendMediaInspect).not.toHaveBeenCalled();

    // (3) Cross-origin spaNavigate spoof rejected!
    const navResp = vi.fn();
    const navResult = handler(
      {
        kind: "vortex.spaNavigate",
        url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        title: "Spoofed YouTube",
      },
      evilContentSender,
      navResp,
    );
    expect(navResult).toBe(false);
    expect(navResp).not.toHaveBeenCalled();
    expect(catalog.getTabCount(10)).toBe(0);

    // (4) pillGetState MUST NOT expose global excludedHosts list to content scripts!
    const stateResp = vi.fn();
    handler({ kind: "vortex.pillGetState" }, evilContentSender, stateResp);
    expect(stateResp).toHaveBeenCalledTimes(1);
    const serializedState = JSON.stringify(stateResp.mock.calls[0]?.[0]);
    expect(serializedState).not.toContain("corp.internal");
    expect(serializedState).not.toContain("bank.victim.example");
    expect(stateResp.mock.calls[0]?.[0]).toMatchObject({
      ok: true,
      enabled: true,
      siteExcluded: false,
      tabExcluded: false,
    });

    // (5) Privileged quickDownload MUST reject file:// and javascript: (`TH-03`)
    const popupSender = {
      id: RUNTIME_ID,
      origin: `chrome-extension://${RUNTIME_ID}`,
      url: `chrome-extension://${RUNTIME_ID}/popup.html`,
    };
    const quickFileResp = vi.fn();
    handler(
      { kind: "vortex.quickDownload", url: "file:///C:/Windows/win.ini" },
      popupSender,
      quickFileResp,
    );
    const quickJsResp = vi.fn();
    handler({ kind: "vortex.quickDownload", url: "javascript:alert(1)" }, popupSender, quickJsResp);
    expect(quickFileResp).toHaveBeenCalledWith(expect.objectContaining({ ok: false }));
    expect(quickJsResp).toHaveBeenCalledWith(expect.objectContaining({ ok: false }));
    expect(sendDownloadHandoff).not.toHaveBeenCalled();

    // (6) Privileged updateRules MUST reject malformed/prototype-polluted schema payloads
    const badRulesResp = vi.fn();
    handler(
      {
        kind: "vortex.updateRules",
        rules: { enabled: "yes", minFileSizeBytes: -1 } as unknown as CaptureRules,
      },
      popupSender,
      badRulesResp,
    );
    expect(badRulesResp).toHaveBeenCalledWith(expect.objectContaining({ ok: false }));
    expect(engine.currentRules().enabled).toBe(true);
  });
});

describe("C4-050 — LinkRefresh Anti-Hijack & Rules/Exclusion Gating", () => {
  it("link_refresh_blocks_cross_origin_and_wildcard_slot_hijack_and_gates_disabled_and_excluded_hosts", async () => {
    const registry = new LinkRefreshRegistry(10 * 60 * 1_000, 16, () => 1_000_000);
    registry.begin({
      downloadId: "0192f3a4-7000-7000-8000-000000000050",
      referrerUrl: "https://mirror-a.example/downloads",
      expectedName: "ubuntu-26.04.iso",
      expectedMime: "application/x-iso9660-image",
      // Unknown size (0 partial bytes / no expectedSizeBytes)
    });

    // (1a) Cross-origin extensionless hijack (`https://evil.example/ubuntu-26.04`) -> REJECTED!
    expect(
      registry.findMatchingEntry({
        url: "https://evil.example/ubuntu-26.04",
        referrer: "https://evil.example/",
        filename: "ubuntu-26.04",
        mime: "application/octet-stream",
        fileSize: -1,
      }),
    ).toBeNull();

    // (1b) Same-origin unrelated filename with wildcard `application/octet-stream` -> REJECTED!
    expect(
      registry.findMatchingEntry({
        url: "https://mirror-a.example/readme.bin",
        referrer: "https://mirror-a.example/downloads",
        filename: "readme.bin",
        mime: "application/octet-stream",
        fileSize: 5_000_000,
      }),
    ).toBeNull();

    // (1c) Cross-origin same basename with unknown expectedSizeBytes -> REJECTED!
    expect(
      registry.findMatchingEntry({
        url: "https://evil-mirror.example/ubuntu-26.04.iso",
        referrer: "https://evil-mirror.example/",
        filename: "ubuntu-26.04.iso",
        mime: "application/x-iso9660-image",
        fileSize: 5_000_000,
      }),
    ).toBeNull();

    // (1d) Disabled capture (`rules.enabled === false`) OR excluded host MUST NOT trigger linkRefresh!
    const sendLinkRefreshCandidate = vi.fn();
    const disabledEngine = new CaptureDecisionEngine({
      ...DEFAULT_CAPTURE_RULES,
      enabled: false,
    });
    const excludedEngine = new CaptureDecisionEngine({
      ...DEFAULT_CAPTURE_RULES,
      excludedHosts: ["mirror-a.example"],
    });

    const refreshItem = {
      id: 70,
      url: "https://mirror-a.example/dl/ubuntu-26.04.iso",
      finalUrl: "https://mirror-a.example/dl/ubuntu-26.04.iso",
      referrer: "https://mirror-a.example/downloads",
      filename: "ubuntu-26.04.iso",
      mime: "application/x-iso9660-image",
      totalBytes: 5_000_000,
      bytesReceived: 0,
      incognito: false,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;

    const suggestDisabled = vi.fn();
    expect(
      handleDeterminingFilename(refreshItem, suggestDisabled, {
        engine: disabledEngine,
        bridge: {
          sendDownloadHandoff: vi.fn(),
          sendLinkRefreshCandidate,
        } as unknown as NativeBridgeClient,
        cookiesApi: { getAll: async () => [] },
        downloadsApi: { search: async () => [], cancel: vi.fn(), erase: vi.fn() },
        ring: new ExtensionRingBuffer(20),
        userAgent: "TestUA/1.0",
        isAltBypassActive: () => false,
        linkRefreshRegistry: registry,
      }),
    ).toBe(false);
    expect(suggestDisabled).toHaveBeenCalledTimes(1);

    const fxExcludedRes = handleFirefoxHeadersReceived(
      {
        requestId: "fx-excl-1",
        url: "https://mirror-a.example/dl/ubuntu-26.04.iso",
        method: "GET",
        statusCode: 200,
        tabId: 1,
        originUrl: "https://mirror-a.example/downloads",
        incognito: false,
        responseHeaders: [
          { name: "Content-Type", value: "application/x-iso9660-image" },
          { name: "Content-Disposition", value: 'attachment; filename="ubuntu-26.04.iso"' },
          { name: "Content-Length", value: "5000000" },
        ],
      },
      {
        engine: excludedEngine,
        bridge: { sendDownloadHandoff: vi.fn(), sendLinkRefreshCandidate },
        cookiesApi: { getAll: async () => [] },
        ring: new ExtensionRingBuffer(20),
        userAgent: "Firefox/136.0",
        isAltBypassActive: () => false,
        linkRefreshRegistry: registry,
      },
    );
    expect(fxExcludedRes).toEqual({});
    expect(sendLinkRefreshCandidate).not.toHaveBeenCalled();
  });
});

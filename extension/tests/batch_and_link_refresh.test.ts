import {
  ERROR_CODES,
  type DownloadHandoffAck,
  type Envelope,
  type ProtocolMessageMap,
} from "@vortex/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AhoCorasickMatcher,
  CONTEXT_MENU_GRAB_ALL_ID,
  CONTEXT_MENU_GRAB_SELECTED_ID,
  CONTEXT_MENU_LINK_ID,
  CaptureDecisionEngine,
  DEFAULT_CAPTURE_RULES,
  ExtensionRingBuffer,
  LINK_REFRESH_TTL_MS,
  LinkRefreshRegistry,
  MAX_BATCH_ENVELOPE_BYTES,
  MAX_BATCH_LINKS,
  MAX_PENDING_LINK_REFRESHES,
  NativeBridgeClient,
  TabMediaCatalog,
  applyDocumentLocale,
  buildOriginSafeBatchItems,
  createBackgroundMessageHandler,
  createBatchLinkMatcher,
  dispatchOriginSafeBatch,
  extractPlainTextDownloadUrls,
  generateUuidV7,
  getMessages,
  handleDeterminingFilename,
  openOrFocusReferrerTab,
  registerVortexContextMenus,
  renderLinkRefreshBanner,
  scanLinksInScope,
  updateVortexContextMenuTitles,
  type ContextMenusApiLike,
  type TabsApiLike,
} from "./test-barrel";

async function flushMicrotasks(rounds = 16): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

function makeUuid(seq: number): string {
  return `0192f3a4-7000-7000-8000-${String(seq).padStart(12, "0")}`;
}

afterEach(() => {
  vi.useRealTimers();
});

interface FakeEl {
  readonly tagName: string;
  readonly nodeType: number;
  getAttribute(name: string): string | null;
  closest?(): FakeEl | null;
  querySelectorAll?(): FakeEl[];
}

function el(tag: string, attrs: Record<string, string>): FakeEl {
  return {
    tagName: tag.toUpperCase(),
    nodeType: 1,
    getAttribute: (n: string) => attrs[n] ?? null,
    closest: () => null,
    querySelectorAll: () => [],
  };
}

function makeDoc(
  baseURI: string,
  elements: readonly FakeEl[],
  sel?: { readonly text: string; readonly intersecting: readonly FakeEl[] },
): Document {
  const root: FakeEl = {
    tagName: "DIV",
    nodeType: 1,
    getAttribute: () => null,
    closest: () => null,
    querySelectorAll: () => [...elements],
  };
  const hitSet = new Set(sel?.intersecting ?? []);
  const win =
    sel === undefined
      ? null
      : {
          getSelection: () =>
            ({
              rangeCount: 1,
              getRangeAt: () => ({
                commonAncestorContainer: root,
                intersectsNode: (node: unknown) => hitSet.has(node as FakeEl),
              }),
              toString: () => sel.text,
            }) as unknown as Selection,
        };
  return {
    baseURI,
    location: { href: baseURI },
    defaultView: win,
    querySelectorAll: () => [...elements],
  } as unknown as Document;
}

describe("Aho-Corasick Automaton & Single-Pass Link Scanner (P2-T11)", () => {
  it("matches overlapping extensions and URL prefixes case-insensitively in one linear pass", () => {
    const matcher = createBatchLinkMatcher(["zip", "tar.gz", "gz", "mp4", "pdf"]);
    const sample =
      "Visit HTTPS://cdn.example.com/archive.TAR.GZ and http://dl.org/clip.MP4 plus doc.pdf";
    const matched = matcher.findAll(sample).map((h) => h.pattern);
    expect(matched).toEqual(
      expect.arrayContaining(["https://", "http://", ".tar.gz", ".gz", ".mp4", ".pdf"]),
    );

    // Failure + dictionary suffix links on overlapping patterns
    const ac = new AhoCorasickMatcher(["he", "she", "his", "hers"]);
    expect(ac.findAll("ushers").map((m) => `${m.pattern}@${m.start}`)).toEqual([
      "she@1",
      "he@2",
      "hers@2",
    ]);

    const plain = extractPlainTextDownloadUrls(
      "Mirrors: (https://a.example/pack.ZIP?sig=1), http://b.example/movie_(1).mp4. Skip https://files.zip/page and file:///C:/evil.zip",
      matcher,
    );
    expect(plain).toEqual(["https://a.example/pack.ZIP?sig=1", "http://b.example/movie_(1).mp4"]);
  });

  it("extracts page & selection links, resolves relative URLs, blocks TH-03 schemes/excludedHosts, and caps at 500 (TH-14)", () => {
    const base = "https://releases.example.com/v2/index.html";
    const els: FakeEl[] = [
      el("a", { href: "app-v2.zip" }),
      el("a", { href: "/shared/manual.pdf?lang=en" }),
      el("a", { href: "app-v2.zip" }), // duplicate -> deduped
      el("area", { href: "https://cdn.example.net/patch.7z" }),
      el("video", { src: "https://media.example.net/demo.mp4" }),
      el("audio", { src: "/audio/track.mp3" }),
      el("source", { src: "https://media.example.net/alt.mkv" }),
      el("a", { href: "/about.html" }),
      el("a", { href: "javascript:alert(1)//fake.zip" }),
      el("a", { href: "file:///C:/Windows/win.zip" }),
      el("a", { href: "blob:https://releases.example.com/123.mp4" }),
      el("a", { href: "data:application/zip;base64,AAAA" }),
      el("a", { href: "mailto:admin@example.com?file=a.pdf" }),
      el("a", { href: "\\\\fileserver\\share\\secret.zip" }),
      el("a", { href: "//cdn.example.net/proto-rel.zip" }),
      el("a", { href: "https://secret.internal.corp/dump.iso" }),
    ];

    const pageLinks = scanLinksInScope(
      makeDoc(base, els),
      "page",
      DEFAULT_CAPTURE_RULES.extensions,
      {
        excludedHosts: ["localhost", "*.internal.corp"],
      },
    );
    expect(pageLinks.map((l) => l.url)).toEqual([
      "https://releases.example.com/v2/app-v2.zip",
      "https://releases.example.com/shared/manual.pdf?lang=en",
      "https://cdn.example.net/patch.7z",
      "https://media.example.net/demo.mp4",
      "https://releases.example.com/audio/track.mp3",
      "https://media.example.net/alt.mkv",
      "https://cdn.example.net/proto-rel.zip",
    ]);

    const selDoc = makeDoc(base, els, {
      intersecting: [els[0] as FakeEl],
      text: "Grab https://mirror.example.org/extra.iso and https://releases.example.com/v2/app-v2.zip or https://blocked.internal.corp/nope.zip",
    });
    const selLinks = scanLinksInScope(selDoc, "selection", DEFAULT_CAPTURE_RULES.extensions, {
      excludedHosts: ["*.internal.corp"],
    });
    expect(selLinks.map((l) => l.url)).toEqual([
      "https://releases.example.com/v2/app-v2.zip",
      "https://mirror.example.org/extra.iso",
    ]);

    // Anti-DoS cap: 620 unique links strictly capped at MAX_BATCH_LINKS (500)
    const flood = Array.from({ length: 620 }, (_, i) =>
      el("a", { href: `https://cdn.example.com/files/part-${i}.zip` }),
    );
    const capped = scanLinksInScope(makeDoc(base, flood), "page", ["zip"]);
    expect(capped).toHaveLength(MAX_BATCH_LINKS);
    expect(capped[0]?.url).toBe("https://cdn.example.com/files/part-0.zip");
    expect(capped[499]?.url).toBe("https://cdn.example.com/files/part-499.zip");
  });
});

describe("Origin-Safe download.batch & Bilingual MV3 Context Menus (P2-T11)", () => {
  it("never leaks Tab A cookies onto cross-origin Domain B links and caps batch envelope below 900 KiB", async () => {
    const TAB_A_SECRET = "TAB_A_PRIVATE_SESSION_SECRET";
    const DOMAIN_B_OWN = "DOMAIN_B_OWN_COOKIE";
    const DOMAIN_B_CHIPS = "DOMAIN_B_CHIPS_PARTITIONED";

    const cookiesApi = {
      getAll: vi.fn(async (details: chrome.cookies.GetAllDetails) => {
        const host = new URL(details.url ?? "https://invalid.local").hostname;
        if (host === "site-a.example") {
          return details.partitionKey !== undefined
            ? []
            : [{ name: "sid_a", value: TAB_A_SECRET } as chrome.cookies.Cookie];
        }
        if (host === "domain-b.other") {
          return details.partitionKey !== undefined
            ? [{ name: "chips_b", value: DOMAIN_B_CHIPS } as chrome.cookies.Cookie]
            : [{ name: "sid_b", value: DOMAIN_B_OWN } as chrome.cookies.Cookie];
        }
        return [];
      }),
    };

    const built = await buildOriginSafeBatchItems(
      [
        { url: "https://site-a.example/files/one.zip", suggestedName: "one.zip" },
        { url: "https://domain-b.other/cdn/two.iso", suggestedName: "two.iso" },
        { url: "https://domain-c.clean/public/three.pdf", suggestedName: "three.pdf" },
      ],
      {
        tabUrl: "https://site-a.example/downloads",
        incognito: false,
        userAgent: "VortexTest/1.0",
        cookiesApi,
      },
    );

    expect(built.items).toHaveLength(3);
    expect(built.items[0]?.autoStart).toBe(false);
    expect(built.items[0]?.referrer).toBe("https://site-a.example/downloads");
    expect(built.items[0]?.topLevelSite).toBe("https://site-a.example");
    expect(built.items[0]?.cookies).toContain(TAB_A_SECRET);
    expect(built.items[1]?.cookies).toContain(DOMAIN_B_OWN);
    expect(built.items[1]?.cookies).toContain(DOMAIN_B_CHIPS);
    expect(built.items[1]?.cookies).not.toContain(TAB_A_SECRET);
    expect(built.items[2]?.cookies).toBe("");

    // Size ceiling: 40 links x 40 KiB cookies (~1.6 MiB raw) capped strictly <= 900 KiB
    const huge = "x".repeat(40 * 1024);
    const largeBatch = await buildOriginSafeBatchItems(
      Array.from({ length: 40 }, (_, i) => `https://heavy.example/file-${i}.bin`),
      {
        tabUrl: "https://heavy.example/page",
        incognito: false,
        userAgent: "VortexTest/1.0",
        cookiesApi: {
          getAll: async (d) =>
            d.partitionKey !== undefined
              ? []
              : [{ name: "big", value: huge } as chrome.cookies.Cookie],
        },
      },
    );
    expect(largeBatch.truncatedBySize).toBe(true);
    expect(largeBatch.items.length).toBeGreaterThan(0);
    expect(largeBatch.items.length).toBeLessThan(40);
    const envBytes = new TextEncoder().encode(
      JSON.stringify({
        v: 1,
        id: generateUuidV7(),
        replyTo: "",
        traceId: generateUuidV7(),
        timestampMs: Date.now(),
        type: "download.batch",
        payload: { items: largeBatch.items },
      }),
    ).byteLength;
    expect(envBytes).toBeLessThanOrEqual(MAX_BATCH_ENVELOPE_BYTES);

    const sentBatches: (readonly unknown[])[] = [];
    const res = await dispatchOriginSafeBatch(
      ["https://site-a.example/files/one.zip"],
      {
        tabUrl: "https://site-a.example/downloads",
        incognito: false,
        userAgent: "VortexTest/1.0",
        cookiesApi,
      },
      {
        sendDownloadBatch: async (items): Promise<DownloadHandoffAck> => {
          sentBatches.push([...items]);
          return {
            downloadId: generateUuidV7(),
            accepted: true,
            duplicateFound: false,
            fallbackToBrowser: false,
            fallbackReason: "",
          };
        },
      },
      generateUuidV7(),
    );
    expect(res.sent).toBe(1);
    expect(res.ack?.accepted).toBe(true);
    expect(sentBatches).toHaveLength(1);
  });

  it("registers 3 MV3 context menus idempotently and syncs titles live between en and ar", () => {
    const created: Array<{ id: string | undefined; title: string | undefined; contexts: unknown }> =
      [];
    const updated: Array<{ id: string | number; title: string | undefined }> = [];
    const removeAll = vi.fn((cb?: () => void) => cb?.());
    const api: ContextMenusApiLike = {
      removeAll,
      create: (props, cb) => {
        created.push({ id: props.id, title: props.title, contexts: props.contexts });
        cb?.();
        return props.id ?? "";
      },
      update: (id, props, cb) => {
        updated.push({ id, title: props.title });
        cb?.();
      },
    };

    registerVortexContextMenus(api, "en");
    expect(removeAll).toHaveBeenCalledTimes(1);
    expect(created).toEqual([
      {
        id: CONTEXT_MENU_LINK_ID,
        title: "Download with Vortex",
        contexts: ["link", "video", "audio"],
      },
      { id: CONTEXT_MENU_GRAB_ALL_ID, title: "Download all links with Vortex", contexts: ["page"] },
      {
        id: CONTEXT_MENU_GRAB_SELECTED_ID,
        title: "Download selected links with Vortex",
        contexts: ["selection"],
      },
    ]);

    updateVortexContextMenuTitles(api, "ar");
    expect(updated).toEqual([
      { id: CONTEXT_MENU_LINK_ID, title: "تحميل بـ Vortex" },
      { id: CONTEXT_MENU_GRAB_ALL_ID, title: "تحميل كل الروابط بـ Vortex" },
      { id: CONTEXT_MENU_GRAB_SELECTED_ID, title: "تحميل الروابط المحددة بـ Vortex" },
    ]);

    updateVortexContextMenuTitles(api, "en");
    expect(updated.slice(-3).map((u) => u.title)).toEqual([
      getMessages("en").contextMenuTitle,
      getMessages("en").contextMenuGrabAllTitle,
      getMessages("en").contextMenuGrabSelectedTitle,
    ]);
  });
});

describe("Link-Refresh End-to-End State Machine, Wire Protocol & Popup Cancel (P2-T11)", () => {
  it("persists zero-cookie session state, enforces 10m TTL & 16-entry cap, and blocks non-http(s) referrer tabs (TH-03/TH-08)", async () => {
    let now = 1_000_000;
    const registry = new LinkRefreshRegistry(
      LINK_REFRESH_TTL_MS,
      MAX_PENDING_LINK_REFRESHES,
      () => now,
    );
    for (let i = 1; i <= 18; i += 1) {
      registry.begin({
        downloadId: makeUuid(i),
        referrerUrl: `https://mirror.example/page-${i}`,
        expectedName: `file-${i}.iso`,
        expectedMime: "application/x-iso9660-image",
        expectedSizeBytes: 50_000 + i,
      });
    }
    expect(registry.countActive()).toBe(16);
    expect(registry.listActive().some((e) => e.downloadId === makeUuid(1))).toBe(false);
    expect(registry.listActive().some((e) => e.downloadId === makeUuid(18))).toBe(true);

    const snap = registry.toSessionSnapshot();
    expect(JSON.stringify(snap)).not.toContain("cookie");
    const restored = new LinkRefreshRegistry(
      LINK_REFRESH_TTL_MS,
      MAX_PENDING_LINK_REFRESHES,
      () => now,
    );
    restored.hydrateFromSession(snap);
    expect(restored.countActive()).toBe(16);

    now += LINK_REFRESH_TTL_MS + 1;
    expect(restored.countActive()).toBe(0);

    const updateFn = vi.fn(async () => undefined);
    const createFn = vi.fn(async () => ({ id: 99 }) as chrome.tabs.Tab);
    const tabsApi: TabsApiLike = {
      query: async () => [{ id: 12, url: "https://files.example/dl" } as chrome.tabs.Tab],
      update: updateFn,
      create: createFn,
    };
    expect(await openOrFocusReferrerTab(tabsApi, "javascript:alert(1)")).toBe(false);
    expect(await openOrFocusReferrerTab(tabsApi, "file:///C:/secret.txt")).toBe(false);
    expect(createFn).not.toHaveBeenCalled();
    expect(await openOrFocusReferrerTab(tabsApi, "https://files.example/dl")).toBe(true);
    expect(updateFn).toHaveBeenCalledWith(12, { active: true });
    expect(await openOrFocusReferrerTab(tabsApi, "https://files.example/new")).toBe(true);
    expect(createFn).toHaveBeenCalledWith({ url: "https://files.example/new", active: true });
  });

  it("handles linkRefresh.begin -> size/origin/name matching -> linkRefresh.candidate -> correlated download.handoffAck & timeout fallback", async () => {
    vi.useFakeTimers();
    const REFRESH_UUID = makeUuid(1001);
    const SECRET_COOKIE = "REFRESH_TOP_SECRET_COOKIE";
    const CHIPS_COOKIE = "REFRESH_CHIPS_COOKIE";
    const sentEnvelopes: Envelope[] = [];
    const listeners: Array<(msg: unknown) => void> = [];
    let ackMode: "accept" | "fallback" | "hang" = "accept";

    const fakePort = {
      name: "com.vortex.bridge",
      postMessage: (env: Envelope) => {
        sentEnvelopes.push(env);
        queueMicrotask(() => {
          if (env.type === "hello") {
            const reply: Envelope<"hello.ack"> = {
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
              },
            };
            for (const l of listeners) l(reply);
          } else if (env.type === "linkRefresh.candidate" && ackMode !== "hang") {
            const reply: Envelope<"download.handoffAck"> = {
              v: 1,
              id: generateUuidV7(),
              replyTo: env.id,
              traceId: env.traceId,
              timestampMs: Date.now(),
              type: "download.handoffAck",
              payload:
                ackMode === "accept"
                  ? {
                      downloadId: REFRESH_UUID,
                      accepted: true,
                      duplicateFound: false,
                      fallbackToBrowser: false,
                      fallbackReason: "",
                    }
                  : {
                      downloadId: "",
                      accepted: false,
                      duplicateFound: false,
                      fallbackToBrowser: true,
                      fallbackReason: "prefix_mismatch",
                    },
            };
            for (const l of listeners) l(reply);
          }
        });
      },
      disconnect: vi.fn(),
      onMessage: { addListener: (cb: (msg: unknown) => void) => listeners.push(cb) },
      onDisconnect: { addListener: vi.fn() },
    } as unknown as chrome.runtime.Port;

    const engine = new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES);
    const ring = new ExtensionRingBuffer(50);
    const registry = new LinkRefreshRegistry();
    const persisted: unknown[] = [];

    const bridge = new NativeBridgeClient(
      { connect: () => fakePort },
      engine,
      ring,
      undefined,
      undefined,
      (req) => {
        registry.begin(req);
        persisted.push(registry.toSessionSnapshot());
      },
    );
    await bridge.ensureHandshake(generateUuidV7());

    // 1. Core pushes `linkRefresh.begin`
    for (const l of listeners) {
      l({
        v: 1,
        id: generateUuidV7(),
        replyTo: "",
        traceId: generateUuidV7(),
        timestampMs: Date.now(),
        type: "linkRefresh.begin",
        payload: {
          downloadId: REFRESH_UUID,
          referrerUrl: "https://drive.example.com/folder/42",
          expectedName: "ubuntu-26.04.iso",
          expectedMime: "application/x-iso9660-image",
          expectedSizeBytes: 250_000_000,
        },
      } satisfies Envelope<"linkRefresh.begin">);
    }
    expect(registry.countActive()).toBe(1);

    // 2. Size mismatch rejected; unrelated renamed file rejected (`C4-050`); matching stem+ext+origin accepted
    expect(
      registry.findMatchingEntry({
        url: "https://cdn-new.example.net/dl?tok=fresh",
        referrer: "https://drive.example.com/folder/42",
        filename: "ubuntu-26.04.iso",
        mime: "application/x-iso9660-image",
        fileSize: 999_999,
      }),
    ).toBeNull();
    expect(
      registry.findMatchingEntry({
        url: "https://cdn-new.example.net/blob/998877",
        referrer: "https://drive.example.com/other-path",
        filename: "renamed-mirror.iso",
        mime: "application/octet-stream",
        fileSize: 250_000_000,
      }),
    ).toBeNull();
    expect(
      registry.findMatchingEntry({
        url: "https://cdn-new.example.net/blob/998877",
        referrer: "https://drive.example.com/other-path",
        filename: "ubuntu-26.04 (2).iso",
        mime: "application/octet-stream",
        fileSize: 250_000_000,
      })?.downloadId,
    ).toBe(REFRESH_UUID);
    expect(
      registry.findMatchingEntry({
        url: "https://cdn-new.example.net/readme.pdf",
        referrer: "https://drive.example.com/folder/42",
        filename: "readme.pdf",
        mime: "application/pdf",
        fileSize: -1,
      }),
    ).toBeNull();

    const cookiesApi = {
      getAll: vi.fn(async (d: chrome.cookies.GetAllDetails) =>
        d.partitionKey !== undefined
          ? [{ name: "chips", value: CHIPS_COOKIE } as chrome.cookies.Cookie]
          : [{ name: "sid", value: SECRET_COOKIE } as chrome.cookies.Cookie],
      ),
    };
    const item = {
      id: 77,
      url: "https://cdn-fresh.example.net/stream?sig=newtoken",
      finalUrl: "https://cdn-fresh.example.net/stream?sig=newtoken",
      referrer: "https://drive.example.com/folder/42",
      filename: "C:\\Users\\PC\\Downloads\\ubuntu-26.04 (1).iso",
      mime: "application/octet-stream",
      fileSize: 250_000_000,
      totalBytes: 250_000_000,
      bytesReceived: 12_000,
      incognito: false,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;

    // 3-5. Fallback, Timeout, and Accepted paths via shared base deps
    const baseDeps = {
      engine,
      bridge,
      cookiesApi,
      ring,
      userAgent: "BraveTest/1.0",
      isAltBypassActive: () => false,
      linkRefreshRegistry: registry,
    };

    ackMode = "fallback";
    const suggestFb = vi.fn();
    const cancelFb = vi.fn(async () => undefined);
    expect(
      handleDeterminingFilename(item, suggestFb, {
        ...baseDeps,
        downloadsApi: { search: async () => [item], cancel: cancelFb, erase: async () => [] },
      }),
    ).toBe(true);
    await flushMicrotasks();
    expect(suggestFb).toHaveBeenCalledTimes(1);
    expect(cancelFb).not.toHaveBeenCalled();
    expect(registry.countActive()).toBe(1);

    ackMode = "hang";
    const suggestTimeout = vi.fn();
    const cancelTimeout = vi.fn(async () => undefined);
    handleDeterminingFilename(item, suggestTimeout, {
      ...baseDeps,
      guardTimeoutMs: 25,
      downloadsApi: { search: async () => [item], cancel: cancelTimeout, erase: async () => [] },
    });
    await vi.advanceTimersByTimeAsync(50);
    expect(suggestTimeout).toHaveBeenCalledTimes(1);
    expect(cancelTimeout).not.toHaveBeenCalled();

    ackMode = "accept";
    const suggestOk = vi.fn();
    const cancelOk = vi.fn(async () => undefined);
    const eraseOk = vi.fn(async () => [77]);
    const onChanged = vi.fn();
    handleDeterminingFilename(item, suggestOk, {
      ...baseDeps,
      downloadsApi: { search: async () => [item], cancel: cancelOk, erase: eraseOk },
      onLinkRefreshChanged: onChanged,
    });
    await flushMicrotasks();

    const refreshMsgs = sentEnvelopes.filter((e) => e.type === "linkRefresh.candidate");
    expect(refreshMsgs.length).toBe(3);
    const lastPayload = refreshMsgs[2]?.payload as ProtocolMessageMap["linkRefresh.candidate"];
    expect(lastPayload.downloadId).toBe(REFRESH_UUID);
    expect(lastPayload.candidate.cookies).toContain(SECRET_COOKIE);
    expect(lastPayload.candidate.cookies).toContain(CHIPS_COOKIE);
    expect(suggestOk).not.toHaveBeenCalled();
    expect(cancelOk).toHaveBeenCalledWith(77);
    expect(eraseOk).toHaveBeenCalledWith({ id: 77 });
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(registry.countActive()).toBe(0);
    expect(JSON.stringify(persisted)).not.toContain(SECRET_COOKIE);
    expect(JSON.stringify(persisted)).not.toContain(CHIPS_COOKIE);
  });

  it("exposes TH-33-guarded Popup cancel & renders isTrusted-guarded bilingual refresh banner", async () => {
    const RUNTIME_ID = "mpmpknhplomcjbdkbaopakoihjmhpbop";
    const UI_UUID = makeUuid(2001);
    const registry = new LinkRefreshRegistry();
    registry.begin({
      downloadId: UI_UUID,
      referrerUrl: "https://cdn.example/page",
      expectedName: "archive.7z",
      expectedMime: "application/x-7z-compressed",
    });
    const onRefreshChanged = vi.fn();
    const grabTabLinks = vi.fn(async () => ({ ok: true, sent: 4 }));

    const handler = createBackgroundMessageHandler({
      runtimeId: RUNTIME_ID,
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: {
        ensureHandshake: vi.fn(async () => ({
          negotiatedVersion: 1,
          coreVersion: "0.1.1",
          capabilities: ["handoff", "link-refresh"],
          captureRules: DEFAULT_CAPTURE_RULES,
        })),
        sendDownloadHandoff: vi.fn(),
        sendMediaInspect: vi.fn(),
        sendMediaDownload: vi.fn(),
      },
      catalog: new TabMediaCatalog(),
      ring: new ExtensionRingBuffer(20),
      cookiesApi: { getAll: async () => [] },
      userAgent: "VortexTest/1.0",
      getLanguage: () => "en",
      setLanguage: vi.fn(),
      markAltBypass: vi.fn(),
      persistSessionState: vi.fn(),
      updateTabBadge: vi.fn(),
      linkRefresh: registry,
      onLinkRefreshChanged: onRefreshChanged,
      grabTabLinks,
    });

    const blocked = vi.fn();
    expect(
      handler(
        { kind: "vortex.cancelLinkRefresh", downloadId: UI_UUID },
        { id: RUNTIME_ID, origin: "https://evil.example", url: "https://evil.example/" },
        blocked,
      ),
    ).toBe(false);
    expect(blocked).not.toHaveBeenCalled();

    const popupSender = {
      id: RUNTIME_ID,
      origin: `chrome-extension://${RUNTIME_ID}`,
      url: `chrome-extension://${RUNTIME_ID}/popup.html`,
    };
    const grabResp = await new Promise<unknown>((resolve) => {
      expect(
        handler({ kind: "vortex.grabTabLinks", tabId: 3, scope: "page" }, popupSender, resolve),
      ).toBe(true);
    });
    expect(grabResp).toEqual({ ok: true, sent: 4 });
    expect(grabTabLinks).toHaveBeenCalledWith(3, "page");

    const cancelListeners: Array<(ev: { isTrusted: boolean }) => void> = [];
    const createdNodes: Array<{
      tag: string;
      textContent: string;
      dir: string;
      attrs: Record<string, string>;
    }> = [];
    const cardEl = { hidden: true } as unknown as HTMLElement;
    const listEl = { replaceChildren: vi.fn() } as unknown as HTMLElement;
    const fakeDoc = {
      createDocumentFragment: () => ({ append: vi.fn() }),
      createElement: (tag: string) => {
        const attrs: Record<string, string> = {};
        const node = {
          tag,
          className: "",
          textContent: "",
          title: "",
          type: "",
          dir: "",
          attrs,
          setAttribute: (k: string, v: string) => {
            attrs[k] = v;
          },
          append: vi.fn(),
          addEventListener: (_: string, cb: (ev: { isTrusted: boolean }) => void) =>
            cancelListeners.push(cb),
        };
        createdNodes.push(node);
        return node;
      },
    } as unknown as Document;

    const cancelledIds: string[] = [];
    renderLinkRefreshBanner(
      fakeDoc,
      cardEl,
      listEl,
      registry.listActive(),
      getMessages("ar"),
      (id) => cancelledIds.push(id),
    );
    expect(cardEl.hidden).toBe(false);
    expect(createdNodes.some((n) => n.textContent === "إلغاء")).toBe(true);
    cancelListeners[0]?.({ isTrusted: false });
    expect(cancelledIds).toEqual([]);
    cancelListeners[0]?.({ isTrusted: true });
    expect(cancelledIds).toEqual([UI_UUID]);

    const cancelResp = vi.fn();
    handler({ kind: "vortex.cancelLinkRefresh", downloadId: UI_UUID }, popupSender, cancelResp);
    expect(cancelResp).toHaveBeenCalledWith({ ok: true, entries: [] });
    expect(registry.countActive()).toBe(0);
    expect(onRefreshChanged).toHaveBeenCalledTimes(1);
  });

  it("LinkRefresh coordinates single tab, syncs cancel, isolates RTLO filenames and localizes all 29 ErrorCodes and 6-form Arabic plurals", async () => {
    // 1. UUID validation + TTL/maxEntries clamp on LinkRefreshRegistry
    const reg = new LinkRefreshRegistry(Number.NaN, -3, () => 10_000);
    expect(
      reg.begin({
        downloadId: "not-a-uuid",
        referrerUrl: "https://files.example/dl",
        expectedName: "a.zip",
        expectedMime: "application/zip",
      }),
    ).toBeNull();
    expect(
      reg.begin({
        downloadId: "00000000-0000-0000-0000-000000000000",
        referrerUrl: "https://files.example/dl",
        expectedName: "a.zip",
        expectedMime: "application/zip",
      }),
    ).toBeNull();
    const validId = makeUuid(52);
    const armed = reg.begin({
      downloadId: validId,
      referrerUrl: "https://files.example/dl",
      expectedName: "evil_\u202Efdp.exe",
      expectedMime: "application/octet-stream",
    });
    expect(armed).not.toBeNull();
    expect(armed?.expiresAtMs).toBe(10_000 + LINK_REFRESH_TTL_MS);

    // 2. Single-tab normalized URL matching (ignoring trailing slash, #hash, http->https) + window focus
    const tabUpdate = vi.fn(async () => undefined);
    const tabCreate = vi.fn(async () => ({ id: 99 }) as chrome.tabs.Tab);
    const winUpdate = vi.fn(async () => undefined);
    const normTabsApi: TabsApiLike = {
      query: async () => [
        { id: 42, windowId: 7, url: "http://files.example/dl/#section" } as chrome.tabs.Tab,
      ],
      update: tabUpdate,
      create: tabCreate,
    };
    const focused = await (
      openOrFocusReferrerTab as (
        t: TabsApiLike,
        u: string,
        w?: { update(id: number, props: { focused: boolean }): Promise<unknown> },
      ) => Promise<boolean>
    )(normTabsApi, "https://files.example/dl", { update: winUpdate });
    expect(focused).toBe(true);
    expect(tabCreate).not.toHaveBeenCalled();
    expect(tabUpdate).toHaveBeenCalledWith(42, { active: true });
    expect(winUpdate).toHaveBeenCalledWith(7, { focused: true });

    // 3. Popup cancel syncs to Core via bridge.sendLinkRefreshCancelIfConnected
    const sendCancelToCore = vi.fn(() => true);
    const RUNTIME_ID = "mpmpknhplomcjbdkbaopakoihjmhpbop";
    const handler = createBackgroundMessageHandler({
      runtimeId: RUNTIME_ID,
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: {
        ensureHandshake: vi.fn(),
        sendDownloadHandoff: vi.fn(),
        sendMediaInspect: vi.fn(),
        sendMediaDownload: vi.fn(),
        ...({ sendLinkRefreshCancelIfConnected: sendCancelToCore } as Record<string, unknown>),
      },
      catalog: new TabMediaCatalog(),
      ring: new ExtensionRingBuffer(20),
      cookiesApi: { getAll: async () => [] },
      userAgent: "VortexTest/1.0",
      getLanguage: () => "ar",
      setLanguage: vi.fn(),
      markAltBypass: vi.fn(),
      persistSessionState: vi.fn(),
      updateTabBadge: vi.fn(),
      linkRefresh: reg,
      onLinkRefreshChanged: vi.fn(),
    });
    const cancelResp = vi.fn();
    handler(
      { kind: "vortex.cancelLinkRefresh", downloadId: validId },
      {
        id: RUNTIME_ID,
        origin: `chrome-extension://${RUNTIME_ID}`,
        url: `chrome-extension://${RUNTIME_ID}/popup.html`,
      },
      cancelResp,
    );
    expect(sendCancelToCore).toHaveBeenCalledWith(validId);

    // 4. Bidi isolation (<bdi dir="auto">), RTLO strip (\u202E), and contextual Cancel aria-label
    const bannerNodes: Array<{
      tag: string;
      dir: string;
      textContent: string;
      attrs: Record<string, string>;
    }> = [];
    const fakeDoc = {
      createDocumentFragment: () => ({ append: vi.fn() }),
      createElement: (tag: string) => {
        const attrs: Record<string, string> = {};
        const node = {
          tag: tag.toLowerCase(),
          className: "",
          textContent: "",
          title: "",
          type: "",
          dir: "",
          attrs,
          setAttribute: (k: string, v: string) => {
            attrs[k] = v;
          },
          append: vi.fn(),
          addEventListener: vi.fn(),
        };
        bannerNodes.push(node);
        return node;
      },
    } as unknown as Document;

    if (armed === null) {
      throw new Error("Expected LinkRefreshRegistry.begin to return entry");
    }
    renderLinkRefreshBanner(
      fakeDoc,
      { hidden: true } as unknown as HTMLElement,
      { replaceChildren: vi.fn() } as unknown as HTMLElement,
      [armed],
      getMessages("ar"),
      vi.fn(),
    );
    const bdiNode = bannerNodes.find((n) => n.tag === "bdi");
    expect(bdiNode).toBeDefined();
    expect(bdiNode?.dir).toBe("auto");
    expect(bdiNode?.textContent).toBe("evil_fdp.exe");
    expect(bdiNode?.textContent).not.toContain("\u202E");
    const cancelBtn = bannerNodes.find((n) => n.tag === "button");
    expect(cancelBtn?.attrs["aria-label"]).toContain("evil_fdp.exe");

    // 5. All 29/29 ErrorCodes localized in EN & AR + 6-form Arabic plurals + Object.hasOwn guard
    const enMsg = getMessages("en") as unknown as {
      errorMessage?: (code: string) => string;
      grabSentFeedback: (n: number) => string;
      mediaPlaylistNotice: (n: number) => string;
    };
    const arMsg = getMessages("ar") as unknown as {
      errorMessage?: (code: string) => string;
      grabSentFeedback: (n: number) => string;
      mediaPlaylistNotice: (n: number) => string;
    };
    expect(typeof enMsg.errorMessage).toBe("function");
    expect(typeof arMsg.errorMessage).toBe("function");
    for (const code of ERROR_CODES) {
      const enText = enMsg.errorMessage?.(code) ?? "";
      const arText = arMsg.errorMessage?.(code) ?? "";
      expect(enText.length, `en ${code}`).toBeGreaterThan(5);
      expect(arText.length, `ar ${code}`).toBeGreaterThan(5);
      expect(enText, `distinct ${code}`).not.toBe(arText);
    }

    // 6-form CLDR Arabic plurals: 0 (zero), 1 (one), 2 (two), 5 (few), 11 (many), 100 (other)
    const arGrabForms = new Set([0, 1, 2, 5, 11, 100].map((n) => arMsg.grabSentFeedback(n)));
    expect(arGrabForms.size).toBe(6);
    expect(arMsg.grabSentFeedback(2)).toContain("رابطين");
    expect(arMsg.grabSentFeedback(5)).toContain("روابط");
    expect(arMsg.grabSentFeedback(11)).toContain("رابطاً");

    const arPlaylistForms = new Set([0, 1, 2, 5, 11, 100].map((n) => arMsg.mediaPlaylistNotice(n)));
    expect(arPlaylistForms.size).toBe(6);

    // `applyDocumentLocale` MUST NOT read Object.prototype properties (`toString`, `constructor`)
    const protoEl = {
      dataset: { i18n: "toString" } as Record<string, string>,
      textContent: "keep",
      setAttribute: vi.fn(),
    };
    applyDocumentLocale(
      {
        documentElement: { lang: "en", dir: "ltr" },
        querySelectorAll: (sel: string) => (sel === "[data-i18n]" ? [protoEl] : []),
      },
      "en",
    );
    expect(protoEl.textContent).toBe("keep");
  });
});

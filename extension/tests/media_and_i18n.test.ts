import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { Envelope, MediaDownloadAck, MediaInspectResp, UiLanguage } from "@vortex/protocol";
import { describe, expect, it, vi } from "vitest";
import {
  CaptureDecisionEngine,
  DEFAULT_CAPTURE_RULES,
  DEFAULT_LOCALE,
  ExtensionRingBuffer,
  NativeBridgeClient,
  TabMediaCatalog,
  applyDocumentLocale,
  classifyWebRequestMedia,
  createBackgroundMessageHandler,
  detectPageMedia,
  formatMediaBadgeText,
  generateUuidV7,
  getMessages,
  localeDirection,
  normalizeLocale,
  type ExtensionLocale,
} from "../src/index";

describe("Media Stream & YouTube/SPA Detector (P2-T09)", () => {
  it("detects HLS (.m3u8), DASH (.mpd), and large direct streams while ignoring .ts/.m4s/googlevideo chunk noise", () => {
    const hls = classifyWebRequestMedia(
      {
        tabId: 10,
        url: "https://cdn.example.com/hls/master.m3u8?token=abc&_=111",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/vnd.apple.mpegurl" }],
      },
      { pageUrl: "https://watch.example.com/v/1", title: "Live Talk" },
      undefined,
      1_000,
    );
    expect(hls).not.toBeNull();
    expect(hls?.kind).toBe("hls");
    expect(hls?.title).toBe("Live Talk");

    const hlsByMime = classifyWebRequestMedia({
      tabId: 10,
      url: "https://cdn.example.com/playlist?id=42",
      method: "GET",
      statusCode: 200,
      responseHeaders: [{ name: "Content-Type", value: "application/x-mpegURL; charset=utf-8" }],
    });
    expect(hlsByMime?.kind).toBe("hls");

    const dash = classifyWebRequestMedia({
      tabId: 10,
      url: "https://cdn.example.com/dash/manifest.mpd",
      method: "GET",
      statusCode: 200,
      responseHeaders: [{ name: "Content-Type", value: "application/dash+xml" }],
    });
    expect(dash?.kind).toBe("dash");

    // 206 Partial Content with Content-Range total >= 512 KiB is detected as direct stream
    const directLarge = classifyWebRequestMedia({
      tabId: 10,
      url: "https://media.example.com/movie.mp4",
      method: "GET",
      statusCode: 206,
      responseHeaders: [
        { name: "Content-Type", value: "video/mp4" },
        { name: "Content-Length", value: "65536" },
        { name: "Content-Range", value: "bytes 0-65535/25000000" },
      ],
    });
    expect(directLarge?.kind).toBe("direct");
    expect(directLarge?.sizeBytes).toBe(25_000_000);

    // Chunk noise and tiny files MUST be ignored!
    const noiseCases = [
      {
        url: "https://cdn.example.com/hls/seg_0001.ts",
        headers: [{ name: "Content-Type", value: "video/mp2t" }],
      },
      {
        url: "https://cdn.example.com/dash/chunk-stream0-00012.m4s",
        headers: [
          { name: "Content-Type", value: "video/mp4" },
          { name: "Content-Length", value: "2000000" },
        ],
      },
      {
        url: "https://rr3---sn-ab5l6nzy.googlevideo.com/videoplayback?expire=1&itag=248&range=0-900000",
        headers: [
          { name: "Content-Type", value: "video/webm" },
          { name: "Content-Length", value: "900000" },
        ],
      },
      {
        url: "https://example.com/ui-click.mp3",
        headers: [
          { name: "Content-Type", value: "audio/mpeg" },
          { name: "Content-Length", value: "18000" },
        ],
      },
      {
        url: "blob:https://example.com/999-uuid",
        headers: [
          { name: "Content-Type", value: "video/mp4" },
          { name: "Content-Length", value: "5000000" },
        ],
      },
    ];
    for (const c of noiseCases) {
      expect(
        classifyWebRequestMedia({
          tabId: 10,
          url: c.url,
          method: "GET",
          statusCode: 200,
          responseHeaders: c.headers,
        }),
      ).toBeNull();
    }
  });

  it("detects YouTube watch/shorts/youtu.be/playlist SPA navigations, deduplicates per tab in session storage, and cleans up on close", () => {
    const watch = detectPageMedia(
      5,
      "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s",
      "(2) Never Gonna Give You Up - YouTube",
    );
    expect(watch?.kind).toBe("youtube");
    expect(watch?.mediaUrl).toBe("https://www.youtube.com/watch?v=dQw4w9WgXcQ");
    expect(watch?.title).toBe("Never Gonna Give You Up");

    const shorts = detectPageMedia(
      5,
      "https://m.youtube.com/shorts/abcDEF_1234",
      "Cool Short - YouTube",
    );
    expect(shorts?.kind).toBe("youtube");
    expect(shorts?.mediaUrl).toBe("https://www.youtube.com/shorts/abcDEF_1234");

    const shortLink = detectPageMedia(5, "https://youtu.be/dQw4w9WgXcQ?si=xyz");
    expect(shortLink?.kind).toBe("youtube");
    expect(shortLink?.mediaUrl).toBe("https://www.youtube.com/watch?v=dQw4w9WgXcQ");

    const playlist = detectPageMedia(
      5,
      "https://www.youtube.com/playlist?list=PL1234567890abcdef",
      "Rust Course - YouTube",
    );
    expect(playlist?.kind).toBe("playlist");
    expect(playlist?.isPlaylist).toBe(true);

    // Per-tab deduplication + SPA route transition auto-reset + session round-trip + tab close cleanup
    const catalog = new TabMediaCatalog(4, 3);
    catalog.handleNavigation(
      5,
      "https://www.youtube.com/watch?v=VideoOne111",
      "Video One - YouTube",
      100,
    );
    catalog.handleNavigation(
      5,
      "https://www.youtube.com/watch?v=VideoOne111",
      "Video One - YouTube",
      200,
    );
    expect(catalog.getTabCount(5)).toBe(1);

    // Add duplicate HLS stream with different cache-buster query -> deduplicated to 1!
    const hls1 = classifyWebRequestMedia(
      {
        tabId: 5,
        url: "https://cdn.example.com/a/master.m3u8?_=1",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/vnd.apple.mpegurl" }],
      },
      { pageUrl: "https://www.youtube.com/watch?v=VideoOne111" },
      undefined,
      250,
    );
    const hls2 = classifyWebRequestMedia(
      {
        tabId: 5,
        url: "https://cdn.example.com/a/master.m3u8?_=2",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/vnd.apple.mpegurl" }],
      },
      { pageUrl: "https://www.youtube.com/watch?v=VideoOne111" },
      undefined,
      260,
    );
    expect(hls1).not.toBeNull();
    expect(hls2).not.toBeNull();
    if (hls1 !== null) catalog.addDetected(hls1);
    if (hls2 !== null) catalog.addDetected(hls2);
    expect(catalog.getTabCount(5)).toBe(2);
    expect(formatMediaBadgeText(2)).toBe("2");
    expect(formatMediaBadgeText(12)).toBe("9+");
    expect(formatMediaBadgeText(0)).toBe("");

    // Session persistence round-trip (MV3 SW suspend/wake)
    const snapshot = catalog.toSessionSnapshot();
    const restored = new TabMediaCatalog(4, 3);
    restored.hydrateFromSession(snapshot);
    expect(restored.getTabCount(5)).toBe(2);

    // SPA navigation to second video clears stale video #1 & HLS entries automatically!
    restored.handleNavigation(
      5,
      "https://www.youtube.com/watch?v=VideoTwo222",
      "Video Two - YouTube",
      300,
    );
    expect(restored.getTabCount(5)).toBe(1);
    expect(restored.getTabItems(5)[0]?.mediaUrl).toBe(
      "https://www.youtube.com/watch?v=VideoTwo222",
    );

    // Tab close cleanup (`tabs.onRemoved`)
    expect(restored.clearTab(5)).toBe(true);
    expect(restored.getTabCount(5)).toBe(0);
  });
});

describe("TH-33 Sender Validation & Zero Cookie Persistence in chrome.storage.session (P2-T09)", () => {
  it("enforces strict sender.id / origin checks and collects cookies ONLY on explicit inspect/download without persisting them", async () => {
    const RUNTIME_ID = "mpmpknhplomcjbdkbaopakoihjmhpbop";
    const SECRET_COOKIE = "TOP_SECRET_SESSION_COOKIE_999";
    const CHIPS_COOKIE = "TOP_SECRET_CHIPS_777";

    const engine = new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES);
    const catalog = new TabMediaCatalog();
    const ring = new ExtensionRingBuffer(50);
    let currentLang: ExtensionLocale = DEFAULT_LOCALE;
    const persistedSnapshots: unknown[] = [];

    const cookiesGetAll = vi.fn(async (details: chrome.cookies.GetAllDetails) => {
      if (details.partitionKey !== undefined) {
        return [{ name: "chips_tok", value: CHIPS_COOKIE } as chrome.cookies.Cookie];
      }
      return [{ name: "sid", value: SECRET_COOKIE } as chrome.cookies.Cookie];
    });

    const sendMediaInspect = vi.fn(async (req): Promise<MediaInspectResp> => ({
      pageUrl: req.pageUrl,
      mediaUrl: req.mediaUrl,
      title: "Protected Video",
      durationSecs: 120,
      isPlaylist: false,
      playlistCount: 0,
      options: [
        {
          formatId: "split-299+140",
          label: "1080p60",
          container: "mp4",
          audioOnly: false,
          height: 1080,
          fps: 60,
        },
      ],
      subtitles: [{ language: "en", label: "English", isAutoGenerated: false }],
      resolvedKind: "youtube",
    }));

    const sendMediaDownload = vi.fn(async (req): Promise<MediaDownloadAck> => ({
      jobId: generateUuidV7(),
      accepted: true,
      formatId: req.formatId,
      title: req.title ?? "Protected Video",
    }));

    const handler = createBackgroundMessageHandler({
      runtimeId: RUNTIME_ID,
      engine,
      bridge: {
        ensureHandshake: vi.fn(async () => ({
          negotiatedVersion: 1,
          coreVersion: "0.1.1",
          capabilities: ["handoff", "media"],
          captureRules: DEFAULT_CAPTURE_RULES,
          language: "en" as const,
        })),
        sendDownloadHandoff: vi.fn(),
        sendMediaInspect,
        sendMediaDownload,
      },
      catalog,
      ring,
      cookiesApi: { getAll: cookiesGetAll },
      userAgent: "VortexExtTest/1.0",
      getLanguage: () => currentLang,
      setLanguage: (lang) => {
        currentLang = lang;
      },
      markAltBypass: vi.fn(),
      persistSessionState: () => {
        persistedSnapshots.push({
          rules: engine.currentRules(),
          logs: ring.snapshot(),
          language: currentLang,
          media: catalog.toSessionSnapshot(),
        });
      },
      updateTabBadge: vi.fn(),
    });

    // 1. Foreign extension ID rejected unconditionally (`TH-33`)
    const foreignResp = vi.fn();
    expect(
      handler(
        { kind: "vortex.getStatus" },
        { id: "evil-extension-id", origin: "chrome-extension://evil-extension-id" },
        foreignResp,
      ),
    ).toBe(false);
    expect(foreignResp).not.toHaveBeenCalled();

    // 2. Webpage content script allowed ONLY for `spaNavigate` / `altKey` — ZERO cookies read!
    const navResp = vi.fn();
    handler(
      {
        kind: "vortex.spaNavigate",
        url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        title: "Protected Video - YouTube",
      },
      {
        id: RUNTIME_ID,
        url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        tab: { id: 7, url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ" },
      },
      navResp,
    );
    expect(navResp).toHaveBeenCalledWith({ ok: true, count: 1 });
    expect(cookiesGetAll).not.toHaveBeenCalled();

    // 3. Webpage content script REJECTED for privileged `mediaInspect` / `mediaDownload` / `updateRules` (`TH-33`)!
    const csBlockedResp = vi.fn();
    expect(
      handler(
        { kind: "vortex.mediaInspect", tabId: 7, itemId: "yt:dQw4w9WgXcQ" },
        {
          id: RUNTIME_ID,
          origin: "https://www.youtube.com",
          url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
          tab: { id: 7 },
        },
        csBlockedResp,
      ),
    ).toBe(false);
    expect(csBlockedResp).not.toHaveBeenCalled();
    expect(cookiesGetAll).not.toHaveBeenCalled();

    // 4. Authenticated Extension Popup UI triggers `vortex.mediaInspect` -> collects normal + CHIPS on-demand!
    const popupSender = {
      id: RUNTIME_ID,
      origin: `chrome-extension://${RUNTIME_ID}`,
      url: `chrome-extension://${RUNTIME_ID}/popup.html`,
    };
    const inspectResult = await new Promise<unknown>((resolvePromise) => {
      const asyncFlag = handler(
        { kind: "vortex.mediaInspect", tabId: 7, itemId: "yt:dQw4w9WgXcQ" },
        popupSender,
        resolvePromise,
      );
      expect(asyncFlag).toBe(true);
    });
    expect((inspectResult as { ok: boolean }).ok).toBe(true);
    expect(sendMediaInspect).toHaveBeenCalledTimes(1);
    const sentInspectReq = sendMediaInspect.mock.calls[0]?.[0];
    expect(sentInspectReq?.cookies).toContain(SECRET_COOKIE);
    expect(sentInspectReq?.cookies).toContain(CHIPS_COOKIE);

    // 5. Authenticated Extension Popup triggers `vortex.mediaDownload`
    const dlResult = await new Promise<unknown>((resolvePromise) => {
      const asyncFlag = handler(
        {
          kind: "vortex.mediaDownload",
          tabId: 7,
          itemId: "yt:dQw4w9WgXcQ",
          formatId: "split-299+140",
          subtitleLangs: ["en"],
        },
        popupSender,
        resolvePromise,
      );
      expect(asyncFlag).toBe(true);
    });
    expect((dlResult as { ok: boolean }).ok).toBe(true);
    expect(sendMediaDownload).toHaveBeenCalledTimes(1);

    // 6. CRITICAL INVARIANT (`TH-08` / `TH-28`): ZERO cookies ever serialized to `chrome.storage.session`!
    const serializedAll = JSON.stringify(persistedSnapshots);
    expect(serializedAll).not.toContain(SECRET_COOKIE);
    expect(serializedAll).not.toContain(CHIPS_COOKIE);
    expect(serializedAll).not.toContain("chips_tok");
  });
});

describe("Bilingual Extension (Default 'en' LTR + 'ar' RTL) & Core Language Sync (P2-T09)", () => {
  it("ships popup and options HTML in clean English LTR by default and toggles cleanly to Arabic RTL", () => {
    const popupHtml = readFileSync(
      resolve(__dirname, "../src/entrypoints/popup/index.html"),
      "utf8",
    );
    const optionsHtml = readFileSync(
      resolve(__dirname, "../src/entrypoints/options/index.html"),
      "utf8",
    );
    expect(popupHtml).toContain('<html lang="en" dir="ltr">');
    expect(optionsHtml).toContain('<html lang="en" dir="ltr">');
    expect(DEFAULT_LOCALE).toBe("en");
    expect(normalizeLocale(undefined)).toBe("en");
    expect(normalizeLocale("fr")).toBe("en");
    expect(normalizeLocale("ar")).toBe("ar");
    expect(localeDirection("en")).toBe("ltr");
    expect(localeDirection("ar")).toBe("rtl");

    // Lightweight DOM mock verifying `applyDocumentLocale` updates `lang`, `dir`, textContent, and aria-label
    const headingEl = {
      dataset: { i18n: "optionsHeading" } as Record<string, string>,
      textContent: "",
      title: "",
      setAttribute: vi.fn(),
    };
    const inputEl = {
      dataset: { i18nAria: "quickUrlAria" } as Record<string, string>,
      textContent: "",
      title: "",
      setAttribute: vi.fn(),
    };
    const mockDoc = {
      documentElement: { lang: "en", dir: "ltr" },
      querySelectorAll: (selector: string) => {
        if (selector === "[data-i18n]") return [headingEl];
        if (selector === "[data-i18n-aria]") return [inputEl];
        return [];
      },
    } as unknown as Document;

    const enDict = applyDocumentLocale(mockDoc, "en");
    expect(mockDoc.documentElement.lang).toBe("en");
    expect(mockDoc.documentElement.dir).toBe("ltr");
    expect(headingEl.textContent).toBe(enDict.optionsHeading);
    expect(headingEl.textContent).toContain("Vortex Browser Capture Settings");
    expect(inputEl.setAttribute).toHaveBeenCalledWith("aria-label", enDict.quickUrlAria);

    const arDict = applyDocumentLocale(mockDoc, "ar");
    expect(mockDoc.documentElement.lang).toBe("ar");
    expect(mockDoc.documentElement.dir).toBe("rtl");
    expect(headingEl.textContent).toBe(arDict.optionsHeading);
    expect(headingEl.textContent).not.toBe(enDict.optionsHeading);
    expect(getMessages("ar").contextMenuTitle).toContain("Vortex");
  });

  it("syncs language updates from Core hello.ack and settings.changed messages", async () => {
    const listeners: Array<(msg: unknown) => void> = [];
    const seenLanguages: UiLanguage[] = [];
    const fakePort = {
      name: "com.vortex.bridge",
      postMessage: (env: Envelope) => {
        queueMicrotask(() => {
          if (env.type === "hello") {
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
                capabilities: ["handoff", "media"],
                captureRules: DEFAULT_CAPTURE_RULES,
                language: "en",
              },
            };
            for (const l of listeners) l(ack);
          }
        });
      },
      disconnect: vi.fn(),
      onMessage: { addListener: (cb: (msg: unknown) => void) => listeners.push(cb) },
      onDisconnect: { addListener: vi.fn() },
    } as unknown as chrome.runtime.Port;

    const bridge = new NativeBridgeClient(
      { connect: () => fakePort },
      new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      new ExtensionRingBuffer(20),
      undefined,
      (lang) => {
        seenLanguages.push(lang);
      },
    );

    await bridge.ensureHandshake(generateUuidV7());
    expect(seenLanguages).toEqual(["en"]);

    // Simulate Core pushing `settings.changed` switching UI language to Arabic (`"ar"`)
    const push: Envelope<"settings.changed"> = {
      v: 1,
      id: generateUuidV7(),
      replyTo: "",
      traceId: generateUuidV7(),
      timestampMs: Date.now(),
      type: "settings.changed",
      payload: {
        captureRules: DEFAULT_CAPTURE_RULES,
        language: "ar",
      },
    };
    for (const l of listeners) l(push);
    expect(seenLanguages).toEqual(["en", "ar"]);
  });
});

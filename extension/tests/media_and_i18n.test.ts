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
} from "./test-barrel";
import { sanitizeFormatId, sanitizeSubtitleLangs } from "../src/lib/media-target-selector";

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace(/^#/, "");
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  return [r, g, b];
}

function relLuminance([r, g, b]: [number, number, number]): number {
  const lin = (c: number): number => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relLuminance(hexToRgb(fgHex));
  const l2 = relLuminance(hexToRgb(bgHex));
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function alphaBlend(fgHex: string, alpha: number, bgHex: string): string {
  const [fr, fg, fb] = hexToRgb(fgHex);
  const [br, bg, bb] = hexToRgb(bgHex);
  const mix = (f: number, b: number): string =>
    Math.round(f * alpha + b * (1 - alpha))
      .toString(16)
      .padStart(2, "0");
  return `#${mix(fr, br)}${mix(fg, bg)}${mix(fb, bb)}`;
}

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

describe("C4-042 (W4-R4-24) — Popup & Options WCAG 2.2 AA Contrast, Focus-Visible, Heading & Bidi Isolation", () => {
  it("Popup and Options stylesheets meet WCAG 2.2 AA contrast, focus-visible, heading and bidi isolation", () => {
    const popupCss = readFileSync(resolve(__dirname, "../src/entrypoints/popup/style.css"), "utf8");
    const optionsCss = readFileSync(
      resolve(__dirname, "../src/entrypoints/options/style.css"),
      "utf8",
    );
    const popupHtml = readFileSync(
      resolve(__dirname, "../src/entrypoints/popup/index.html"),
      "utf8",
    );
    const popupMain = readFileSync(resolve(__dirname, "../src/entrypoints/popup/main.ts"), "utf8");
    const popupMediaList = readFileSync(
      resolve(__dirname, "../src/entrypoints/popup/media-list.ts"),
      "utf8",
    );
    const popupControls = readFileSync(
      resolve(__dirname, "../src/entrypoints/popup/controls.ts"),
      "utf8",
    );
    const optionsMain = readFileSync(
      resolve(__dirname, "../src/entrypoints/options/main.ts"),
      "utf8",
    );
    const bannerSrc = readFileSync(resolve(__dirname, "../src/lib/link-refresh-banner.ts"), "utf8");

    // 1. Zero `outline: none` rules; explicit `:focus-visible` present in both stylesheets
    expect(popupCss).not.toMatch(/outline\s*:\s*none/i);
    expect(optionsCss).not.toMatch(/outline\s*:\s*none/i);
    expect(popupCss).toContain(":focus-visible");
    expect(optionsCss).toContain(":focus-visible");

    // 2. Mathematically verified >= 4.5:1 button contrast ratios
    const mediaBtnBlock = /\.btn-media-action\b[^{]*\{[^}]*\}/.exec(popupCss)?.[0] ?? "";
    expect(mediaBtnBlock).toContain("#4f46e5");
    expect(contrastRatio("#ffffff", "#4f46e5")).toBeGreaterThanOrEqual(6.2);

    const primaryBlock = /\.btn-primary\b[^{]*\{[^}]*\}/.exec(popupCss)?.[0] ?? "";
    expect(primaryBlock).toContain("#4338ca");
    expect(primaryBlock).toContain("#0e7490");
    expect(contrastRatio("#ffffff", "#4338ca")).toBeGreaterThanOrEqual(7.8);
    expect(contrastRatio("#ffffff", "#0e7490")).toBeGreaterThanOrEqual(5.3);

    const saveBlock = /\.btn-save\b[^{]*\{[^}]*\}/.exec(optionsCss)?.[0] ?? "";
    expect(saveBlock).toContain("#4338ca");
    expect(saveBlock).toContain("#0e7490");

    const cancelBlock = /\.btn-refresh-cancel\b[^{]*\{[^}]*\}/.exec(popupCss)?.[0] ?? "";
    expect(cancelBlock).toContain("#fca5a5");
    const cancelBg = alphaBlend("#f87171", 0.14, "#232732");
    expect(contrastRatio("#fca5a5", cancelBg)).toBeGreaterThanOrEqual(6.0);

    // 3. Semantic `<h1>` heading & accessible labels on `#lang-toggle` and `formatSelect`
    expect(popupHtml).toMatch(/<h1\b[^>]*class="brand-title"/);
    expect(popupHtml).toMatch(/id="lang-toggle"[^>]*data-i18n-aria=/);
    expect(popupMediaList).toMatch(/formatSelect\.setAttribute\("aria-label"/);

    // 4. Bidi isolation on `dir="ltr"` elements in both Popup & Options
    expect(popupCss).toContain("unicode-bidi: isolate");
    expect(optionsCss).toContain("unicode-bidi: isolate");

    // 5. Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` across Popup, Options & Banner
    for (const src of [popupMain, popupMediaList, popupControls, optionsMain, bannerSrc]) {
      expect(src).not.toMatch(/\.innerHTML\b|insertAdjacentHTML\b|outerHTML\b/);
    }
  });
});

describe("C4-051 (W4-R4-28) — Resilient Media Detector, Hash-SPA Catalog & Strict formatId Grammar", () => {
  it("media detector accepts octet-stream manifests, YouTube live/embed/music routes, clears hash-SPA streams and enforces formatId grammar", () => {
    // 1. S3/CloudFront `.m3u8` & `.mpd` served with `application/octet-stream` MUST be detected!
    const octetHls = classifyWebRequestMedia(
      {
        tabId: 11,
        url: "https://cdn.test/master.m3u8",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/octet-stream" }],
      },
      { pageUrl: "https://watch.test/v/1" },
      undefined,
      1_000,
    );
    expect(octetHls?.kind).toBe("hls");

    const octetDash = classifyWebRequestMedia(
      {
        tabId: 11,
        url: "https://cdn.test/manifest.mpd",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/octet-stream" }],
      },
      { pageUrl: "https://watch.test/v/1" },
      undefined,
      1_010,
    );
    expect(octetDash?.kind).toBe("dash");

    // Chunked direct video stream without Content-Length is accepted
    const chunkedDirect = classifyWebRequestMedia(
      {
        tabId: 11,
        url: "https://stream.test/live-feed.mp4",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "video/mp4" }],
      },
      { pageUrl: "https://watch.test/v/1" },
      undefined,
      1_020,
    );
    expect(chunkedDirect?.kind).toBe("direct");

    // 2. YouTube `/embed`, `/live`, `youtube-nocookie.com`, and `music.youtube.com` origin preservation
    const nocookieEmbed = detectPageMedia(
      11,
      "https://www.youtube-nocookie.com/embed/abc",
      "Embedded Clip - YouTube",
    );
    expect(nocookieEmbed?.kind).toBe("youtube");

    const ytLive = detectPageMedia(11, "https://www.youtube.com/live/xyz", "Live Stream - YouTube");
    expect(ytLive?.kind).toBe("youtube");
    expect(ytLive?.mediaUrl).toContain("/live/xyz");

    const ytMusic = detectPageMedia(
      11,
      "https://music.youtube.com/watch?v=1&list=PL",
      "Ambient Track - YouTube Music",
    );
    expect(ytMusic?.kind).toBe("youtube");
    expect(ytMusic?.mediaUrl.startsWith("https://music.youtube.com/watch?v=1")).toBe(true);
    expect(ytMusic?.mediaUrl).toContain("list=PL");
    expect(ytMusic?.title).toBe("Ambient Track");

    // 3. Hash-SPA navigation `#/v/1` -> `#/v/2` clears stale streams
    const catalog = new TabMediaCatalog();
    catalog.handleNavigation(20, "https://spa.test/#/v/1", "Video 1", 100);
    const stream1 = classifyWebRequestMedia(
      {
        tabId: 20,
        url: "https://cdn.test/v1/master.m3u8?token=tok1",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/octet-stream" }],
      },
      { pageUrl: "https://spa.test/#/v/1" },
      undefined,
      110,
    );
    expect(stream1).not.toBeNull();
    if (stream1 !== null) catalog.addDetected(stream1);
    expect(catalog.getTabCount(20)).toBe(1);

    // Rotated CDN token updates mediaUrl in-place without duplicating
    const stream1Rotated = classifyWebRequestMedia(
      {
        tabId: 20,
        url: "https://cdn.test/v1/master.m3u8?token=tok2",
        method: "GET",
        statusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/octet-stream" }],
      },
      { pageUrl: "https://spa.test/#/v/1" },
      undefined,
      120,
    );
    if (stream1Rotated !== null) catalog.addDetected(stream1Rotated);
    expect(catalog.getTabCount(20)).toBe(1);
    expect(catalog.getTabItems(20)[0]?.mediaUrl).toContain("token=tok2");

    catalog.handleNavigation(20, "https://spa.test/#/v/2", "Video 2", 200);
    expect(catalog.getTabCount(20)).toBe(0);

    // 4. Hydrating `lastAccessMs: NaN` MUST still enforce MAX_TRACKED_TABS = 32!
    const poisonedTabs: Record<string, unknown> = {};
    for (let i = 1; i <= 40; i += 1) {
      poisonedTabs[String(i)] = {
        pageUrl: `https://site.test/p/${i}`,
        lastAccessMs: Number.NaN,
        items: [],
      };
    }
    const hydrated = new TabMediaCatalog();
    hydrated.hydrateFromSession({ version: 1, tabs: poisonedTabs });
    expect(Object.keys(hydrated.toSessionSnapshot().tabs).length).toBeLessThanOrEqual(32);

    // 5. Strict `sanitizeFormatId` grammar & `MAX_SUBTITLE_LANGS = 16` case-insensitive dedupe
    expect(sanitizeFormatId("best --exec")).toBeNull();
    expect(sanitizeFormatId("split-299+140")).toBe("split-299+140");
    const manyLangs = [
      "en",
      "EN",
      ...Array.from({ length: 18 }, (_, i) => `l${String(i).padStart(2, "0")}`),
    ];
    const cleanLangs = sanitizeSubtitleLangs(manyLangs);
    expect(cleanLangs).toHaveLength(16);
    expect(cleanLangs.filter((l) => l.toLowerCase() === "en")).toHaveLength(1);
  });
});

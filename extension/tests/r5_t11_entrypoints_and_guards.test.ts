import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { CaptureRules, MediaInspectResp } from "@vortex/protocol";
import { afterEach, describe, expect, it, vi } from "vitest";
import backgroundEntry from "../src/entrypoints/background";
import contentEntry from "../src/entrypoints/content";
import {
  AhoCorasickMatcher,
  DEFAULT_CAPTURE_RULES,
  LinkRefreshRegistry,
  TabMediaCatalog,
  formatFriendlyError,
  formatOptionSize,
  formatVideoDuration,
  getCachedExcludedHostTrie,
  getMessages,
  isUrlEligibleForCaptureRules,
  mediaKindLabel,
  normalizeMime,
} from "./test-barrel";
import { MockDomEvent, createMockBrowserEnv, type MockNode } from "./video_pill_dom_mock";

async function flushMicrotasks(rounds = 24): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

function collectTsFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) collectTsFiles(full, out);
    else if (entry.name.endsWith(".ts")) out.push(full);
  }
  return out;
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("R5-T11 (C4-048 / C4-056) — Entrypoint Behavioral & Runtime Boundary Guard Coverage", () => {
  it("background entrypoint rejects malformed storage logs & unknown IPC kinds safely while serving valid status", async () => {
    const onMsgListeners: Array<
      (
        msg: unknown,
        sender: chrome.runtime.MessageSender,
        sendResponse: (r: unknown) => void,
      ) => unknown
    > = [];
    vi.stubGlobal("chrome", {
      runtime: {
        id: "mpmpknhplomcjbdkbaopakoihjmhpbop",
        getURL: (p: string) => `chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/${p}`,
        connectNative: vi.fn(() => ({
          postMessage: vi.fn(),
          disconnect: vi.fn(),
          onMessage: { addListener: vi.fn() },
          onDisconnect: { addListener: vi.fn() },
        })),
        onInstalled: { addListener: vi.fn() },
        onStartup: { addListener: vi.fn() },
        onMessage: {
          addListener: (cb: (typeof onMsgListeners)[number]) => onMsgListeners.push(cb),
        },
      },
      storage: {
        local: {
          get: vi.fn(async () => ({})),
          set: vi.fn(async () => undefined),
        },
        session: {
          get: vi.fn(async () => ({
            vortexRingLogs: [{ broken: true }, null, 42],
            vortexTabMediaCatalog: { tabs: { "9": { pageUrl: 123, items: [null, { id: 5 }] } } },
            vortexLinkRefreshPending: [{ downloadId: 99 }, "invalid"],
          })),
          set: vi.fn(async () => undefined),
        },
      },
      cookies: { getAll: vi.fn(async () => []), getAllCookieStores: vi.fn(async () => []) },
      downloads: {
        onDeterminingFilename: { addListener: vi.fn() },
        search: vi.fn(async () => []),
        cancel: vi.fn(async () => undefined),
        erase: vi.fn(async () => []),
      },
      contextMenus: {
        removeAll: vi.fn((cb?: () => void) => cb?.()),
        create: vi.fn((_p: unknown, cb?: () => void) => {
          cb?.();
          return "id";
        }),
        update: vi.fn((_id: unknown, _p: unknown, cb?: () => void) => cb?.()),
        onClicked: { addListener: vi.fn() },
      },
      webRequest: { onHeadersReceived: { addListener: vi.fn() } },
      tabs: {
        query: vi.fn(async () => []),
        onUpdated: { addListener: vi.fn() },
        onRemoved: { addListener: vi.fn() },
      },
      action: {
        setBadgeText: vi.fn(async () => undefined),
        setBadgeBackgroundColor: vi.fn(async () => undefined),
      },
      alarms: {
        create: vi.fn(),
        clear: vi.fn(async () => true),
        onAlarm: { addListener: vi.fn() },
      },
    });

    backgroundEntry.main();
    await flushMicrotasks();

    expect(onMsgListeners).toHaveLength(1);
    const handler = onMsgListeners[0];
    expect(handler).toBeDefined();
    if (handler === undefined) return;

    const uiSender = {
      id: "mpmpknhplomcjbdkbaopakoihjmhpbop",
      origin: "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop",
      url: "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/popup.html",
    };

    const badResp = vi.fn();
    expect(handler({ kind: "vortex.unknownCommand" }, uiSender, badResp)).toBe(false);
    expect(handler({ kind: 123 }, uiSender, badResp)).toBe(false);
    expect(handler(null, uiSender, badResp)).toBe(false);
    expect(badResp).not.toHaveBeenCalled();

    const logsResp = vi.fn();
    handler({ kind: "vortex.getLogs" }, uiSender, logsResp);
    expect(logsResp).toHaveBeenCalledWith({ logs: [] });
  });

  it("content entrypoint handles malformed pillGetState replies & executes scanLinks cleanly", async () => {
    const env = createMockBrowserEnv("https://downloads.example.com/releases");
    const anchor = env.doc.createElement("a") as unknown as MockNode;
    anchor.setAttribute("href", "https://downloads.example.com/vortex-1.0.zip");
    env.body.append(anchor);
    // Attach querySelectorAll for anchor selector on mock document
    const origQsa = env.doc.querySelectorAll.bind(env.doc);
    env.doc.querySelectorAll = ((sel: string) =>
      sel.includes("a[href]") ? [anchor] : origQsa(sel)) as unknown as Document["querySelectorAll"];

    const contentMsgListeners: Array<
      (
        msg: unknown,
        sender: chrome.runtime.MessageSender,
        sendResponse: (r: unknown) => void,
      ) => unknown
    > = [];
    vi.stubGlobal("document", env.doc);
    vi.stubGlobal("window", env.win);
    vi.stubGlobal("chrome", {
      runtime: {
        id: "mpmpknhplomcjbdkbaopakoihjmhpbop",
        sendMessage: vi.fn(async () => ({ ok: "not-a-boolean", rules: "broken" })),
        onMessage: {
          addListener: (cb: (typeof contentMsgListeners)[number]) => contentMsgListeners.push(cb),
        },
      },
    });

    contentEntry.main(undefined as never);
    await flushMicrotasks();

    expect(contentMsgListeners).toHaveLength(1);
    const onMsg = contentMsgListeners[0];
    expect(onMsg).toBeDefined();
    if (onMsg === undefined) return;

    const scanReply = vi.fn();
    onMsg(
      { kind: "vortex.scanLinks", scope: "page", extensions: ["zip"] },
      { id: "mpmpknhplomcjbdkbaopakoihjmhpbop" },
      scanReply,
    );
    expect(scanReply).toHaveBeenCalledWith(
      expect.objectContaining({
        ok: true,
        links: [
          {
            url: "https://downloads.example.com/vortex-1.0.zip",
            suggestedName: "vortex-1.0.zip",
          },
        ],
      }),
    );
  });

  it("popup & options entrypoints survive malformed IPC payloads and render media controls via shared format-utils", async () => {
    const popEnv = createMockBrowserEnv("chrome-extension://test/popup.html");
    const mk = (tag: string, id: string): MockNode => {
      const n = popEnv.doc.createElement(tag) as unknown as MockNode;
      n.id = id;
      popEnv.body.append(n);
      return n;
    };
    const badge = mk("span", "status-badge");
    mk("span", "status-text");
    mk("button", "lang-toggle");
    mk("section", "host-perm-card").hidden = true;
    mk("button", "grant-perm-btn");
    mk("section", "refresh-card").hidden = true;
    mk("div", "refresh-list");
    mk("input", "capture-toggle");
    const mediaCard = mk("section", "media-card");
    mediaCard.hidden = true;
    const mediaPill = mk("span", "media-count-pill");
    const mediaList = mk("div", "media-list");
    mk("section", "site-card").hidden = true;
    mk("code", "current-host");
    mk("button", "toggle-site-btn");
    mk("button", "grab-links-btn");
    mk("form", "quick-form");
    mk("input", "quick-url");
    mk("p", "feedback-msg");
    mk("button", "open-options");

    const sampleInspect: MediaInspectResp = {
      pageUrl: "https://www.youtube.com/watch?v=abc123",
      mediaUrl: "https://www.youtube.com/watch?v=abc123",
      title: "Sample 4K",
      durationSecs: 125,
      isPlaylist: false,
      playlistCount: 0,
      resolvedKind: "youtube",
      options: [
        {
          formatId: "fmt-1080",
          label: "1080p",
          container: "mp4",
          approxSizeBytes: 50 * 1024 * 1024,
          audioOnly: false,
          height: 1080,
          fps: 60,
        },
      ],
      subtitles: [],
    };

    vi.stubGlobal("document", popEnv.doc);
    vi.stubGlobal("window", popEnv.win);
    vi.stubGlobal("chrome", {
      runtime: {
        sendMessage: vi.fn(async (msg: { readonly kind: string }) => {
          if (msg.kind === "vortex.getStatus") return { connected: "malformed", rules: null };
          if (msg.kind === "vortex.getTabMedia") {
            return {
              items: [
                {
                  id: "yt:abc123",
                  tabId: 3,
                  pageUrl: "https://www.youtube.com/watch?v=abc123",
                  mediaUrl: "https://www.youtube.com/watch?v=abc123",
                  title: "Sample 4K",
                  mimeType: "text/html",
                  kind: "youtube",
                  isPlaylist: false,
                  detectedAtMs: 1_000,
                },
              ],
            };
          }
          if (msg.kind === "vortex.mediaInspect") return { ok: true, result: sampleInspect };
          return { ok: true };
        }),
        openOptionsPage: vi.fn(async () => undefined),
      },
      tabs: {
        query: vi.fn(async () => [{ id: 3, url: "https://www.youtube.com/watch?v=abc123" }]),
      },
    });

    await import("../src/entrypoints/popup/main");
    await flushMicrotasks();

    // Malformed status safely fell back to disconnected default
    expect(badge.dataset["connected"]).toBe("false");
    expect(mediaCard.hidden).toBe(false);
    expect(mediaPill.textContent).toBe("1");

    // Trusted click on Inspect renders quality select using shared IEC size & duration formatters
    const inspectBtn = mediaList.querySelector(".btn-media-action") as unknown as MockNode | null;
    expect(inspectBtn).not.toBeNull();
    inspectBtn?.dispatchEvent(new MockDomEvent("click", { isTrusted: true }));
    await flushMicrotasks();
    const selectEl = mediaList.querySelector(".media-select") as unknown as MockNode | null;
    expect(selectEl).not.toBeNull();
    expect(selectEl?.getAttribute("aria-label")).toBe(getMessages("en").mediaFormatSelectAria);

    // Options entrypoint survives malformed getLogs & getStatus without crashing
    vi.resetModules();
    const optEnv = createMockBrowserEnv("chrome-extension://test/options.html");
    const mkOpt = (tag: string, id: string): MockNode => {
      const n = optEnv.doc.createElement(tag) as unknown as MockNode;
      n.id = id;
      optEnv.body.append(n);
      return n;
    };
    mkOpt("section", "host-perm-card").hidden = true;
    mkOpt("button", "grant-perm-btn");
    mkOpt("select", "language-select");
    mkOpt("input", "min-size-mb");
    mkOpt("textarea", "extensions-input");
    mkOpt("textarea", "excluded-hosts");
    mkOpt("input", "incognito-toggle");
    mkOpt("form", "options-form");
    const saveBtn = mkOpt("button", "options-save-btn");
    mkOpt("span", "save-status");
    const logsView = mkOpt("pre", "logs-view");
    mkOpt("button", "refresh-logs");

    vi.stubGlobal("document", optEnv.doc);
    vi.stubGlobal("window", optEnv.win);
    vi.stubGlobal("chrome", {
      runtime: {
        sendMessage: vi.fn(async (msg: { readonly kind: string }) => {
          if (msg.kind === "vortex.getLogs") return { logs: [null, "corrupt"] };
          if (msg.kind === "vortex.getStatus") return "not-an-object";
          return { ok: true };
        }),
      },
    });

    await import("../src/entrypoints/options/main");
    await flushMicrotasks();
    expect(saveBtn.disabled).toBe(false);
    expect(logsView.textContent).toBe(getMessages("en").optionsNoLogs);
  });
});

describe("R5-T11 (C4-049 / C4-056 / C4-057) — Shared Format Utils, DFA Hygiene & Zero-Cast Gate", () => {
  it("unifies normalizeMime, formatters, cached radix-trie eligibility & single-output Aho-Corasick DFA", () => {
    expect(normalizeMime("Application/PDF; charset=UTF-8")).toBe("application/pdf");
    expect(normalizeMime("video/mp4; codecs=avc1", 5)).toBe("video");
    expect(formatOptionSize(1024 * 1024 * 25)).toBe("~25 MiB");
    expect(formatVideoDuration(3661)).toBe("1:01:01");
    expect(mediaKindLabel("hls", getMessages("en"))).toBe("HLS");
    expect(formatFriendlyError("VTX-SEC-002: drm", getMessages("en"))).toContain("DRM");

    const rules: CaptureRules = {
      ...DEFAULT_CAPTURE_RULES,
      excludedHosts: ["blocked.example", "*.internal.corp"],
    };
    const trieA = getCachedExcludedHostTrie(rules.excludedHosts);
    const trieB = getCachedExcludedHostTrie(rules.excludedHosts);
    expect(trieA).toBe(trieB);
    expect(isUrlEligibleForCaptureRules(rules, "https://ok.example/video")).toBe(true);
    expect(isUrlEligibleForCaptureRules(rules, "https://sub.internal.corp/video")).toBe(false);

    // Aho-Corasick single-output-per-state preserves all overlapping dictionary-suffix matches
    const ac = new AhoCorasickMatcher([".tar.gz", ".gz", "he", "she", "hers", "his", ".gz"]);
    expect(ac.findAll("archive.tar.gz").map((m) => m.pattern)).toEqual([".tar.gz", ".gz"]);
    expect(ac.findAll("ushers").map((m) => `${m.pattern}@${m.start}`)).toEqual([
      "she@1",
      "he@2",
      "hers@2",
    ]);

    // Malformed session storage payloads rejected cleanly by TabMediaCatalog & LinkRefreshRegistry
    const catalog = new TabMediaCatalog();
    catalog.hydrateFromSession({
      tabs: { bad: {}, "2": { pageUrl: "javascript:x", items: [null] } },
    });
    expect(catalog.getTabCount(2)).toBe(0);

    const reg = new LinkRefreshRegistry();
    reg.hydrateFromSession([
      null,
      42,
      { downloadId: "not-a-uuid", expiresAtMs: Date.now() + 9_000 },
    ]);
    expect(reg.countActive()).toBe(0);
  });

  it("enforces R5-T11 structural hygiene: no src/index.ts, no pillAudioOnlyBadge/outNext, single normalizeMime & 0 non-const casts", () => {
    const srcRoot = resolve(__dirname, "../src");
    expect(existsSync(join(srcRoot, "index.ts"))).toBe(false);

    const i18nSrc = readFileSync(join(srcRoot, "lib/i18n.ts"), "utf8");
    expect(i18nSrc).not.toContain("pillAudioOnlyBadge");

    const ahoSrc = readFileSync(join(srcRoot, "lib/aho-corasick.ts"), "utf8");
    expect(ahoSrc).not.toContain("outNext");

    const bgSrc = readFileSync(join(srcRoot, "entrypoints/background.ts"), "utf8");
    expect(bgSrc).not.toContain("export type { ExtensionUiMessage }");

    const allTs = collectTsFiles(srcRoot);
    let normalizeMimeDefs = 0;
    const castViolations: string[] = [];

    for (const file of allTs) {
      const content = readFileSync(file, "utf8");
      if (/function\s+normalizeMime\b/.test(content)) normalizeMimeDefs += 1;
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i] ?? "";
        const trimmed = line.trim();
        if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) {
          continue;
        }
        // Strip inline comments and string literals before checking for non-const `as` casts
        const codeOnly = trimmed.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`/g, '""');
        if (/\bas\s+(?!const\b)[A-Za-z_{([]/.test(codeOnly)) {
          // Allow ES module `import { a as b }` / `export { a as b }` aliasing
          if (/^(?:import|export)\b/.test(codeOnly) || /\b(?:import|export)\s*\{/.test(codeOnly)) {
            continue;
          }
          if (/^\w+\s+as\s+\w+,?$/.test(codeOnly)) continue;
          castViolations.push(`${file}:${i + 1}: ${trimmed}`);
        }
      }
    }

    expect(normalizeMimeDefs).toBe(1);
    expect(castViolations).toEqual([]);
  });
});

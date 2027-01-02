import fc from "fast-check";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { CaptureRules, Envelope, ProtocolMessageMap } from "@vortex/protocol";
import {
  CaptureDecisionEngine,
  DEFAULT_CAPTURE_RULES,
  ExtensionRingBuffer,
  NativeBridgeClient,
  ReversedLabelRadixTrie,
  SafeSuggestGuard,
  collectMergedCookies,
  deriveTopLevelSite,
  generateUuidV7,
  handleDeterminingFilename,
} from "./test-barrel";
import { MockDomEvent, MockNode, createMockBrowserEnv } from "./video_pill_dom_mock";

async function flushMicrotasks(rounds = 32): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("ReversedLabelRadixTrie & CaptureDecisionEngine (P1-T27)", () => {
  it("matches exact and wildcard subdomains without false-matching sibling suffixes (property-based)", () => {
    const trie = new ReversedLabelRadixTrie([
      "localhost",
      "127.0.0.1",
      "*.internal.corp",
      "exact.org",
    ]);
    expect(trie.isExcluded("localhost")).toBe(true);
    expect(trie.isExcluded("internal.corp")).toBe(true);
    expect(trie.isExcluded("a.b.c.internal.corp")).toBe(true);
    expect(trie.isExcluded("evilinternal.corp")).toBe(false);
    expect(trie.isExcluded("exact.org")).toBe(true);
    expect(trie.isExcluded("sub.exact.org")).toBe(false);

    const labelArb = fc.stringMatching(/^[a-z0-9]{1,10}$/);
    fc.assert(
      fc.property(fc.array(labelArb, { minLength: 1, maxLength: 4 }), (subLabels) => {
        const subHost = `${subLabels.join(".")}.internal.corp`;
        const unrelatedHost = `${subLabels.join(".")}.external.net`;
        expect(trie.isExcluded(subHost)).toBe(true);
        expect(trie.isExcluded(unrelatedHost)).toBe(false);
      }),
    );
  });

  it("enforces Alt bypass, Incognito privacy, POST, blob:/data:, 1 MiB threshold, and MIME/ext match", () => {
    const engine = new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES);

    expect(
      engine.evaluate({
        url: "https://releases.ubuntu.com/26.04/ubuntu.iso",
        totalBytes: 5_000_000_000,
        incognito: false,
        altKeyBypassActive: false,
      }),
    ).toEqual({ shouldCapture: true, reason: "matched" });

    expect(
      engine.evaluate({
        url: "https://releases.ubuntu.com/26.04/ubuntu.iso",
        totalBytes: 5_000_000_000,
        incognito: false,
        altKeyBypassActive: true,
      }).reason,
    ).toBe("alt_bypass");

    expect(
      engine.evaluate({
        url: "blob:https://example.com/123",
        totalBytes: 5_000_000,
        incognito: false,
        altKeyBypassActive: false,
      }).reason,
    ).toBe("forbidden_scheme");

    expect(
      engine.evaluate({
        url: "https://example.com/archive.zip",
        totalBytes: 5_000_000,
        incognito: false,
        method: "POST",
        altKeyBypassActive: false,
      }).reason,
    ).toBe("post_method");

    expect(
      engine.evaluate({
        url: "https://example.com/archive.zip",
        totalBytes: 5_000_000,
        incognito: true,
        altKeyBypassActive: false,
      }).reason,
    ).toBe("incognito_blocked");

    expect(
      engine.evaluate({
        url: "https://example.com/tiny.zip",
        totalBytes: 12_000,
        incognito: false,
        altKeyBypassActive: false,
      }).reason,
    ).toBe("below_min_size");
  });
});

describe("SafeSuggestGuard, CHIPS Cookies & Live-Stream Hold without downloads.pause() (P1-T28)", () => {
  it("merges unpartitioned and CHIPS partitioned cookies cleanly", async () => {
    expect(deriveTopLevelSite("https://portal.example.com/downloads?id=9")).toBe(
      "https://example.com",
    );

    const mockCookiesApi = {
      getAll: vi.fn(async (details: chrome.cookies.GetAllDetails) => {
        if (details.partitionKey !== undefined) {
          return [{ name: "chips_token", value: "part_v2" } as chrome.cookies.Cookie];
        }
        return [
          { name: "session_id", value: "norm_v1" } as chrome.cookies.Cookie,
          { name: "chips_token", value: "old_unpartitioned" } as chrome.cookies.Cookie,
        ];
      }),
    };

    const header = await collectMergedCookies(
      mockCookiesApi,
      "https://cdn.example.net/file.iso",
      "https://portal.example.com",
    );
    expect(header).toBe("session_id=norm_v1; chips_token=part_v2");
  });

  it("always calls suggest() on 2.0s timeout and never fires more than once", async () => {
    vi.useFakeTimers();
    const suggest = vi.fn();
    let timedOut = false;
    const guard = new SafeSuggestGuard(suggest, 2_000, () => {
      timedOut = true;
    });

    vi.advanceTimersByTime(2_001);
    expect(timedOut).toBe(true);
    expect(suggest).toHaveBeenCalledTimes(1);
    expect(guard.releaseToBrowser()).toBe(false);
    expect(guard.markTakenOverByVortex()).toBe(false);
    expect(suggest).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
  });

  it("cancels & erases on accepted=true (<80%) and seamlessly calls suggest() on WAF JA4 403 fallback WITHOUT pause()", async () => {
    const createMockBridge = (fallback: boolean): NativeBridgeClient => {
      const listeners: Array<(msg: unknown) => void> = [];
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
                  coreVersion: "0.1.0",
                  capabilities: ["handoff"],
                  captureRules: DEFAULT_CAPTURE_RULES,
                },
              };
              for (const l of listeners) l(ack);
            } else if (env.type === "download.handoff") {
              const payload = env.payload as ProtocolMessageMap["download.handoff"];
              expect(payload.autoStart).toBe(false);
              const hAck: Envelope<"download.handoffAck"> = {
                v: 1,
                id: generateUuidV7(),
                replyTo: env.id,
                traceId: env.traceId,
                timestampMs: Date.now(),
                type: "download.handoffAck",
                payload: fallback
                  ? {
                      downloadId: "",
                      accepted: false,
                      duplicateFound: false,
                      fallbackToBrowser: true,
                      fallbackReason: "waf_tls_bound",
                    }
                  : {
                      downloadId: "0192f3a4-0000-7000-8000-000000000777",
                      accepted: true,
                      duplicateFound: false,
                      fallbackToBrowser: false,
                      fallbackReason: "",
                    },
              };
              for (const l of listeners) l(hAck);
            }
          });
        },
        disconnect: vi.fn(),
        onMessage: { addListener: (cb: (msg: unknown) => void) => listeners.push(cb) },
        onDisconnect: { addListener: vi.fn() },
      } as unknown as chrome.runtime.Port;

      return new NativeBridgeClient(
        { connect: () => fakePort },
        new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
        new ExtensionRingBuffer(50),
      );
    };

    const baseItem = {
      id: 42,
      url: "https://cdn.example.com/big.iso?token=secret123",
      finalUrl: "https://cdn.example.com/big.iso?token=secret123",
      referrer: "https://example.com/dl",
      filename: "big.iso",
      mime: "application/x-iso9660-image",
      totalBytes: 100_000_000,
      bytesReceived: 1_000_000,
      incognito: false,
      state: "in_progress",
    } as unknown as chrome.downloads.DownloadItem;

    // Scenario A: Core accepts -> cancel() + erase(), suggest() NOT called!
    const suggestAccepted = vi.fn();
    const cancelFn = vi.fn(async () => undefined);
    const eraseFn = vi.fn(async () => [42]);
    const ringA = new ExtensionRingBuffer(50);

    const heldA = handleDeterminingFilename(baseItem, suggestAccepted, {
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: createMockBridge(false),
      cookiesApi: { getAll: async () => [] },
      downloadsApi: {
        search: async () => [baseItem],
        cancel: cancelFn,
        erase: eraseFn,
      },
      ring: ringA,
      userAgent: "BraveTest/1.0",
      isAltBypassActive: () => false,
    });
    expect(heldA).toBe(true);
    await flushMicrotasks();
    expect(cancelFn).toHaveBeenCalledWith(42);
    expect(eraseFn).toHaveBeenCalledWith({ id: 42 });
    expect(suggestAccepted).not.toHaveBeenCalled();
    expect(ringA.toJsonl()).not.toContain("secret123");

    // Scenario B: Cloudflare JA4 403 / Single-Use Token -> `fallbackToBrowser: true` -> `suggest()` called on ORIGINAL stream!
    const suggestFallback = vi.fn();
    const cancelFallback = vi.fn(async () => undefined);
    const ringB = new ExtensionRingBuffer(50);

    handleDeterminingFilename(baseItem, suggestFallback, {
      engine: new CaptureDecisionEngine(DEFAULT_CAPTURE_RULES),
      bridge: createMockBridge(true),
      cookiesApi: { getAll: async () => [] },
      downloadsApi: {
        search: async () => [baseItem],
        cancel: cancelFallback,
        erase: async () => [],
      },
      ring: ringB,
      userAgent: "BraveTest/1.0",
      isAltBypassActive: () => false,
    });
    await flushMicrotasks();
    expect(suggestFallback).toHaveBeenCalledTimes(1);
    expect(cancelFallback).not.toHaveBeenCalled();

    // Verify unused ProtocolMessageMap type stays valid
    const _check: ProtocolMessageMap["ping"] = { sentAtMs: 1 };
    expect(_check.sentAtMs).toBe(1);
  });
});

describe("C4-041 (W4-R4-23) — Popup/Options Core Settings Sync, Validation & Wildcard Host Toggles", () => {
  it("Popup/Options settings sync to Core surviving HelloAck, reject NaN minFileSizeBytes and match wildcard hosts", async () => {
    // 1. Offline settings edit queued on NativeBridgeClient flushes `settings.changed` on reconnect
    //    and survives a stale Core `HelloAck` without reverting user edits!
    const editedRules: CaptureRules = {
      ...DEFAULT_CAPTURE_RULES,
      minFileSizeBytes: 2 * 1024 * 1024,
      excludedHosts: ["localhost", "127.0.0.1", "[::1]", "*.example.com"],
    };
    const sentEnvelopes: Envelope[] = [];
    const portListeners: Array<(msg: unknown) => void> = [];
    const fakePort = {
      name: "com.vortex.bridge",
      postMessage: (env: Envelope) => {
        sentEnvelopes.push(env);
        if (env.type === "hello") {
          queueMicrotask(() => {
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
                  capabilities: ["handoff", "settings-sync"],
                  captureRules: DEFAULT_CAPTURE_RULES, // stale Core defaults!
                  language: "en",
                },
              });
            }
          });
        }
      },
      disconnect: vi.fn(),
      onMessage: { addListener: (cb: (msg: unknown) => void) => portListeners.push(cb) },
      onDisconnect: { addListener: vi.fn() },
    } as unknown as chrome.runtime.Port;

    const engine = new CaptureDecisionEngine(editedRules);
    const seenLangs: string[] = [];
    const bridge = new NativeBridgeClient(
      { connect: () => fakePort },
      engine,
      new ExtensionRingBuffer(30),
      undefined,
      (lang) => seenLangs.push(lang),
    );

    // Edit occurs while Core is offline -> queued for reconnect flush
    expect(bridge.sendSettingsChangedIfConnected(editedRules, "ar")).toBe(false);

    // Core reconnects sending stale HelloAck -> bridge MUST flush user edits and preserve them!
    await bridge.ensureHandshake(generateUuidV7());
    const flushed = sentEnvelopes.find((e) => e.type === "settings.changed");
    expect(flushed).toBeDefined();
    expect(flushed?.payload).toMatchObject({
      captureRules: editedRules,
      language: "ar",
    });
    expect(engine.currentRules().excludedHosts).toContain("*.example.com");
    expect(engine.currentRules().minFileSizeBytes).toBe(2 * 1024 * 1024);
    expect(seenLangs).not.toContain("en");

    // 2. Options page rejects `"abc"` in `#min-size-mb` (never sends `null`/`NaN`) & shows validation error
    const optEnv = createMockBrowserEnv("chrome-extension://test/options.html");
    const mk = (tag: string, id: string): MockNode => {
      const n = optEnv.doc.createElement(tag) as unknown as MockNode;
      n.id = id;
      optEnv.body.append(n);
      return n;
    };
    const langSel = mk("select", "language-select");
    const minSizeInput = mk("input", "min-size-mb");
    const extInput = mk("textarea", "extensions-input");
    const hostsInput = mk("textarea", "excluded-hosts");
    const incogToggle = mk("input", "incognito-toggle");
    const optForm = mk("form", "options-form");
    const saveBtn = mk("button", "options-save-btn");
    optForm.append(saveBtn);
    const saveStatus = mk("span", "save-status");
    const logsView = mk("pre", "logs-view");
    const refreshLogs = mk("button", "refresh-logs");
    const optHostPermCard = mk("section", "host-perm-card");
    optHostPermCard.hidden = true;
    const optGrantBtn = mk("button", "grant-perm-btn");
    optHostPermCard.append(optGrantBtn);

    const optSent: unknown[] = [];
    vi.stubGlobal("document", optEnv.doc);
    vi.stubGlobal("window", optEnv.win);
    vi.stubGlobal("chrome", {
      runtime: {
        sendMessage: vi.fn(async (msg: { kind: string }) => {
          optSent.push(msg);
          if (msg.kind === "vortex.getStatus") {
            return {
              connected: true,
              rules: editedRules,
              language: "en",
              hostPermissionsGranted: true,
            };
          }
          if (msg.kind === "vortex.getLogs") {
            return { logs: [] };
          }
          return { ok: true };
        }),
      },
    });

    await import("../src/entrypoints/options/main");
    await flushMicrotasks();

    expect(langSel.value).toBe("en");
    expect(minSizeInput.value).toBe("2");
    expect(extInput.value).toContain("zip");
    expect(hostsInput.value).toContain("*.example.com");
    expect(incogToggle.checked).toBe(false);
    expect(logsView.textContent.length).toBeGreaterThan(0);
    expect(refreshLogs.id).toBe("refresh-logs");

    optSent.length = 0;
    minSizeInput.value = "abc";
    optForm.dispatchEvent(new MockDomEvent("submit", { isTrusted: true }));
    await flushMicrotasks();
    expect(optSent.some((m) => (m as { kind?: string }).kind === "vortex.updateRules")).toBe(false);
    expect(saveStatus.textContent.trim().length).toBeGreaterThan(0);

    // 3. Popup matches wildcard `*.example.com` for `cdn.example.com` via radix trie -> shows "Re-enable site"
    //    AND disables controls until hydration completes + shows Firefox host-permission banner when revoked!
    vi.resetModules();
    const popEnv = createMockBrowserEnv("chrome-extension://test/popup.html");
    const mkPop = (tag: string, id: string): MockNode => {
      const n = popEnv.doc.createElement(tag) as unknown as MockNode;
      n.id = id;
      popEnv.body.append(n);
      return n;
    };
    mkPop("span", "status-badge");
    mkPop("span", "status-text");
    mkPop("button", "lang-toggle");
    const popHostPermCard = mkPop("section", "host-perm-card");
    popHostPermCard.hidden = true;
    const popGrantBtn = mkPop("button", "grant-perm-btn");
    popHostPermCard.append(popGrantBtn);
    mkPop("section", "refresh-card").hidden = true;
    mkPop("div", "refresh-list");
    const captureToggle = mkPop("input", "capture-toggle");
    mkPop("section", "media-card").hidden = true;
    mkPop("span", "media-count-pill");
    mkPop("div", "media-list");
    const siteCard = mkPop("section", "site-card");
    siteCard.hidden = true;
    mkPop("code", "current-host");
    const toggleSiteBtn = mkPop("button", "toggle-site-btn");
    mkPop("button", "grab-links-btn");
    mkPop("form", "quick-form");
    mkPop("input", "quick-url");
    mkPop("p", "feedback-msg");
    mkPop("button", "open-options");

    let resolveStatus!: (val: unknown) => void;
    const permRequestSpy = vi.fn(async () => true);
    const popSent: unknown[] = [];

    vi.stubGlobal("document", popEnv.doc);
    vi.stubGlobal("window", popEnv.win);
    vi.stubGlobal("chrome", {
      runtime: {
        sendMessage: vi.fn((msg: { kind: string }) => {
          popSent.push(msg);
          if (msg.kind === "vortex.getStatus") {
            return new Promise((resolve) => {
              resolveStatus = resolve;
            });
          }
          if (msg.kind === "vortex.getTabMedia") {
            return Promise.resolve({ items: [], language: "en" });
          }
          return Promise.resolve({ ok: true });
        }),
        openOptionsPage: vi.fn(async () => undefined),
      },
      tabs: {
        query: vi.fn(async () => [{ id: 7, url: "https://cdn.example.com/archive.zip" }]),
      },
      permissions: {
        contains: vi.fn(async () => false),
        request: permRequestSpy,
      },
    });

    await import("../src/entrypoints/popup/main");
    // Pre-hydration: controls MUST be disabled so clicks cannot clobber persisted rules!
    expect(captureToggle.disabled).toBe(true);
    expect(toggleSiteBtn.disabled).toBe(true);

    resolveStatus({
      connected: true,
      rules: editedRules,
      language: "en",
      pendingRefreshes: [],
      hostPermissionsGranted: false,
    });
    await flushMicrotasks();

    expect(captureToggle.disabled).toBe(false);
    expect(toggleSiteBtn.disabled).toBe(false);
    expect(toggleSiteBtn.dataset["excluded"]).toBe("true");
    expect(toggleSiteBtn.textContent).toBe("Re-enable site");
    expect(popHostPermCard.hidden).toBe(false);

    // Trusted click on Grant Site Access triggers chrome.permissions.request
    popGrantBtn.dispatchEvent(new MockDomEvent("click", { isTrusted: true }));
    await flushMicrotasks();
    expect(permRequestSpy).toHaveBeenCalledTimes(1);
    expect(popHostPermCard.hidden).toBe(true);
    expect(popSent.some((m) => (m as { kind?: string }).kind === "vortex.permissionsUpdated")).toBe(
      true,
    );
  });
});

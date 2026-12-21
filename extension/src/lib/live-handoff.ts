/**
 * Native Messaging Client (`com.vortex.bridge`) & Live-Stream Handoff Coordinator (`P1-T28`).
 *
 * Implements:
 * - Handshake (`hello` -> `hello.ack`) + `30s` `ping`/`pong` liveness
 * - Live `settings.changed` (`CaptureRules`) subscription
 * - `handleDeterminingFilename` WITHOUT `downloads.pause()` inside `SafeSuggestGuard` (`2.0s` budget):
 *   - `< 80%` progress + `accepted: true` -> `cancel(id)` + `erase({ id })`
 *   - `>= 80%` progress OR `fallbackToBrowser: true` OR timeout/disconnect -> `suggest()` on the
 *     **same open browser TCP socket**!
 */

import {
  PROTOCOL_VERSION,
  PROBE_BUDGET_MS,
  SAFE_SUGGEST_GUARD_TIMEOUT_MS,
  isAllowedTransferUrl,
  type CaptureRules,
  type DownloadHandoff,
  type DownloadHandoffAck,
  type Envelope,
  type HelloAck,
  type HelloRequest,
  type LinkRefreshBegin,
  type LinkRefreshCandidate,
  type MediaDetected,
  type MediaDownloadAck,
  type MediaDownloadRequest,
  type MediaInspectRequest,
  type MediaInspectResp,
  type ProtocolMessageMap,
  type ProtocolMessageType,
  type UiLanguage,
} from "@vortex/protocol";
import { MAX_BATCH_ENVELOPE_BYTES } from "./batch-grabber";
import type { CaptureDecisionEngine } from "./capture-engine";
import { collectMergedCookies, deriveTopLevelSite, type CookiesApiLike } from "./cookies";
import type { LinkRefreshRegistry } from "./link-refresh-state";
import { ExtensionRingBuffer, generateUuidV7 } from "./ring-buffer";
import { SafeSuggestGuard, type SuggestFn } from "./safe-suggest-guard";

export const NATIVE_HOST_ID = "com.vortex.bridge";
export const NEARLY_DONE_RATIO = 0.8;

/**
 * Accurately detects the runtime browser kind for `HelloRequest.clientKind` (`P2-T12`).
 */
export function detectExtensionClientKind(
  userAgent?: string,
  browserTarget?: string,
  hasBraveApi?: boolean,
): HelloRequest["clientKind"] {
  const target = (browserTarget ?? import.meta.env.BROWSER ?? "").toLowerCase();
  if (target === "firefox") {
    return "extension-firefox";
  }
  const ua = (
    userAgent ?? (typeof navigator !== "undefined" ? navigator.userAgent : "")
  ).toLowerCase();
  if (ua.includes("firefox/")) {
    return "extension-firefox";
  }
  if (ua.includes("edg/")) {
    return "extension-edge";
  }
  if (ua.includes("vivaldi/")) {
    return "extension-vivaldi";
  }
  if (ua.includes("opr/") || ua.includes("opera")) {
    return "extension-opera";
  }
  const braveDetected = hasBraveApi ?? (typeof navigator !== "undefined" && "brave" in navigator);
  if (braveDetected || ua.includes("brave")) {
    return "extension-brave";
  }
  if (ua.includes("chrome/") || ua.includes("chromium/")) {
    return "extension-chrome";
  }
  return "extension-brave";
}

interface PendingRpc {
  readonly resolve: (env: Envelope) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

export interface NativeBridgeTransport {
  connect(): chrome.runtime.Port;
}

export class NativeBridgeClient {
  private port: chrome.runtime.Port | undefined;
  private handshakePromise: Promise<HelloAck> | undefined;
  private readonly pending = new Map<string, PendingRpc>();
  private heartbeatTimer: ReturnType<typeof setInterval> | undefined;
  private connected = false;
  private readonly transport: NativeBridgeTransport;
  private readonly engine: CaptureDecisionEngine;
  private readonly ring: ExtensionRingBuffer;
  private readonly onRulesUpdated: ((rules: CaptureRules) => void) | undefined;
  private readonly onLanguageUpdated: ((language: UiLanguage) => void) | undefined;
  private readonly onLinkRefreshBegin:
    ((req: LinkRefreshBegin, traceId: string) => void) | undefined;
  private readonly clientKind: HelloRequest["clientKind"];

  public constructor(
    transport: NativeBridgeTransport,
    engine: CaptureDecisionEngine,
    ring: ExtensionRingBuffer,
    onRulesUpdated?: (rules: CaptureRules) => void,
    onLanguageUpdated?: (language: UiLanguage) => void,
    onLinkRefreshBegin?: (req: LinkRefreshBegin, traceId: string) => void,
    clientKind: HelloRequest["clientKind"] = detectExtensionClientKind(),
  ) {
    this.transport = transport;
    this.engine = engine;
    this.ring = ring;
    this.onRulesUpdated = onRulesUpdated;
    this.onLanguageUpdated = onLanguageUpdated;
    this.onLinkRefreshBegin = onLinkRefreshBegin;
    this.clientKind = clientKind;
  }

  public isConnected(): boolean {
    return this.connected;
  }

  public async ensureHandshake(traceId: string): Promise<HelloAck> {
    if (this.handshakePromise !== undefined) {
      return this.handshakePromise;
    }

    const promise = (async (): Promise<HelloAck> => {
      const port = this.openPort();
      const helloEnv = this.makeEnvelope("hello", traceId, {
        clientKind: this.clientKind,
        clientVersion: "0.1.1",
        minSupportedV: PROTOCOL_VERSION,
        maxSupportedV: PROTOCOL_VERSION,
        capabilities: [
          "handoff",
          "batch-grabber",
          "media",
          "link-refresh",
          "diag-dump",
          "health-check",
        ],
      });

      const ack = await this.awaitExpectedReply(port, helloEnv, "hello.ack", 1_600);
      this.connected = true;
      this.engine.updateRules(ack.captureRules);
      this.onRulesUpdated?.(ack.captureRules);
      if (ack.language === "en" || ack.language === "ar") {
        this.onLanguageUpdated?.(ack.language);
      }
      this.startHeartbeat();
      return ack;
    })();

    this.handshakePromise = promise;
    try {
      return await promise;
    } catch (err) {
      this.teardownPort(err instanceof Error ? err : new Error(String(err)));
      throw err;
    }
  }

  public async sendDownloadHandoff(
    handoff: DownloadHandoff,
    traceId: string,
    timeoutMs: number = PROBE_BUDGET_MS + 350,
  ): Promise<DownloadHandoffAck> {
    return this.sendTypedRpc(
      "download.handoff",
      handoff,
      "download.handoffAck",
      traceId,
      timeoutMs,
    );
  }

  public async sendDownloadBatch(
    items: readonly DownloadHandoff[],
    traceId: string,
    timeoutMs = 10_000,
  ): Promise<DownloadHandoffAck> {
    await this.ensureHandshake(traceId);
    if (this.port === undefined) {
      throw new Error("VTX-IPC-001: Native port unavailable");
    }
    const env = this.makeEnvelope("download.batch", traceId, { items });
    const serializedBytes = new TextEncoder().encode(JSON.stringify(env)).byteLength;
    if (serializedBytes > MAX_BATCH_ENVELOPE_BYTES) {
      throw new Error(
        `VTX-IPC-002: Batch envelope (${serializedBytes} bytes) exceeds 900 KiB ceiling`,
      );
    }
    return this.awaitExpectedReply(this.port, env, "download.handoffAck", timeoutMs);
  }

  public async sendLinkRefreshCandidate(
    candidate: LinkRefreshCandidate,
    traceId: string,
    timeoutMs: number = PROBE_BUDGET_MS + 350,
  ): Promise<DownloadHandoffAck> {
    return this.sendTypedRpc(
      "linkRefresh.candidate",
      candidate,
      "download.handoffAck",
      traceId,
      timeoutMs,
    );
  }

  public notifyMediaDetectedIfConnected(detected: MediaDetected, traceId: string): void {
    if (!this.connected || this.port === undefined) {
      return;
    }
    const env = this.makeEnvelope("media.detected", traceId, detected);
    try {
      this.port.postMessage(env);
    } catch {
      // Ignore transient disconnected port for passive notifications
    }
  }

  public async sendMediaInspect(
    request: MediaInspectRequest,
    traceId: string,
    timeoutMs = 20_000,
  ): Promise<MediaInspectResp> {
    return this.sendTypedRpc("media.inspect", request, "media.inspectResp", traceId, timeoutMs);
  }

  public async sendMediaDownload(
    request: MediaDownloadRequest,
    traceId: string,
    timeoutMs = 15_000,
  ): Promise<MediaDownloadAck> {
    return this.sendTypedRpc("media.download", request, "media.downloadAck", traceId, timeoutMs);
  }

  private async sendTypedRpc<TReq extends ProtocolMessageType, TResp extends ProtocolMessageType>(
    reqType: TReq,
    payload: ProtocolMessageMap[TReq],
    expectedRespType: TResp,
    traceId: string,
    timeoutMs: number,
  ): Promise<ProtocolMessageMap[TResp]> {
    await this.ensureHandshake(traceId);
    if (this.port === undefined) {
      throw new Error("VTX-IPC-001: Native port unavailable");
    }
    const env = this.makeEnvelope(reqType, traceId, payload);
    return this.awaitExpectedReply(this.port, env, expectedRespType, timeoutMs);
  }

  private async awaitExpectedReply<TResp extends ProtocolMessageType>(
    port: chrome.runtime.Port,
    env: Envelope,
    expectedRespType: TResp,
    timeoutMs: number,
  ): Promise<ProtocolMessageMap[TResp]> {
    const reply = await this.sendRpcOverPort(port, env, timeoutMs);
    if (reply.type === "error") {
      const apiErr = reply.payload as ProtocolMessageMap["error"];
      throw new Error(`${apiErr.code}: ${apiErr.technicalDetail}`);
    }
    if (reply.type !== expectedRespType) {
      throw new Error(`Unexpected ${env.type} reply: ${reply.type}`);
    }
    return reply.payload as ProtocolMessageMap[TResp];
  }

  private openPort(): chrome.runtime.Port {
    if (this.port !== undefined) {
      return this.port;
    }
    const p = this.transport.connect();
    p.onMessage.addListener((raw: unknown) => {
      this.onIncomingMessage(raw);
    });
    p.onDisconnect.addListener(() => {
      const portErr = (p as { readonly error?: { readonly message?: string } }).error?.message;
      const runtimeErr =
        typeof chrome !== "undefined" ? chrome.runtime?.lastError?.message : undefined;
      const lastErr = portErr ?? runtimeErr ?? "Native host disconnected";
      this.teardownPort(new Error(`VTX-IPC-001: ${lastErr}`));
    });
    this.port = p;
    return p;
  }

  private onIncomingMessage(raw: unknown): void {
    if (typeof raw !== "object" || raw === null) {
      return;
    }
    const env = raw as Envelope;
    if (env.type === "settings.changed") {
      const payload = env.payload as ProtocolMessageMap["settings.changed"];
      this.engine.updateRules(payload.captureRules);
      this.onRulesUpdated?.(payload.captureRules);
      if (payload.language === "en" || payload.language === "ar") {
        this.onLanguageUpdated?.(payload.language);
      }
      this.ring.push("INFO", env.traceId, "settings.changed", "Updated live CaptureRules");
      return;
    }
    if (env.type === "linkRefresh.begin") {
      const payload = env.payload as ProtocolMessageMap["linkRefresh.begin"];
      this.onLinkRefreshBegin?.(payload, env.traceId);
      this.ring.push("INFO", env.traceId, "linkRefresh.begin", `downloadId=${payload.downloadId}`);
      return;
    }
    if (env.type === "diagnostics.dumpReq" && this.port !== undefined) {
      const req = env.payload as ProtocolMessageMap["diagnostics.dumpReq"];
      const resp = this.makeEnvelope(
        "diagnostics.dumpResp",
        env.traceId,
        { extensionLogsJsonl: this.ring.toJsonl(req.maxEntries) },
        env.id,
      );
      try {
        this.port.postMessage(resp);
      } catch {
        // Ignore broken port
      }
      return;
    }

    if (typeof env.replyTo === "string" && env.replyTo.length > 0) {
      const waiter = this.pending.get(env.replyTo);
      if (waiter !== undefined) {
        clearTimeout(waiter.timer);
        this.pending.delete(env.replyTo);
        waiter.resolve(env);
      }
    }
  }

  private sendRpcOverPort(
    port: chrome.runtime.Port,
    env: Envelope,
    timeoutMs: number,
  ): Promise<Envelope> {
    return new Promise<Envelope>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(env.id);
        reject(new Error(`VTX-IPC-001: Native Messaging timeout after ${timeoutMs}ms`));
      }, timeoutMs);

      this.pending.set(env.id, { resolve, reject, timer });
      try {
        port.postMessage(env);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(env.id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private startHeartbeat(): void {
    if (this.heartbeatTimer !== undefined) {
      clearInterval(this.heartbeatTimer);
    }
    this.heartbeatTimer = setInterval(() => {
      if (!this.connected || this.port === undefined) {
        return;
      }
      const tid = generateUuidV7();
      const ping = this.makeEnvelope("ping", tid, { sentAtMs: Date.now() });
      void this.sendRpcOverPort(this.port, ping, 5_000).catch(() => {
        this.teardownPort(new Error("Heartbeat ping timed out"));
      });
    }, 30_000);
  }

  private teardownPort(reason: Error): void {
    this.connected = false;
    this.handshakePromise = undefined;
    if (this.heartbeatTimer !== undefined) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = undefined;
    }
    if (this.port !== undefined) {
      try {
        this.port.disconnect();
      } catch {
        // Already disconnected
      }
      this.port = undefined;
    }
    for (const [id, waiter] of this.pending.entries()) {
      clearTimeout(waiter.timer);
      waiter.reject(reason);
      this.pending.delete(id);
    }
  }

  private makeEnvelope<T extends ProtocolMessageType>(
    type: T,
    traceId: string,
    payload: ProtocolMessageMap[T],
    replyTo = "",
  ): Envelope<T> {
    return {
      v: PROTOCOL_VERSION,
      id: generateUuidV7(),
      replyTo,
      traceId,
      timestampMs: Date.now(),
      type,
      payload,
    };
  }
}

export interface DownloadsApiLike {
  search(query: chrome.downloads.DownloadQuery): Promise<chrome.downloads.DownloadItem[]>;
  cancel(downloadId: number): Promise<void>;
  erase(query: chrome.downloads.DownloadQuery): Promise<number[]>;
}

export interface LiveHandoffDeps {
  readonly engine: CaptureDecisionEngine;
  readonly bridge: NativeBridgeClient;
  readonly cookiesApi: CookiesApiLike;
  readonly downloadsApi: DownloadsApiLike;
  readonly ring: ExtensionRingBuffer;
  readonly userAgent: string;
  readonly isAltBypassActive: () => boolean;
  readonly guardTimeoutMs?: number;
  readonly linkRefreshRegistry?: LinkRefreshRegistry;
  readonly onLinkRefreshChanged?: () => void;
}

/**
 * Intercepts `chrome.downloads.onDeterminingFilename(item, suggest)`.
 *
 * Returns `true` when holding `suggest()` asynchronously inside `SafeSuggestGuard`, or `false`
 * when immediately releasing non-captured items to Brave/Chromium.
 *
 * Checks active unexpired `LinkRefreshBegin` entries BEFORE normal `download.handoff` so
 * re-clicked expired downloads emit `linkRefresh.candidate` without ever calling `downloads.pause()`.
 */
export function handleDeterminingFilename(
  item: chrome.downloads.DownloadItem,
  suggest: SuggestFn,
  deps: LiveHandoffDeps,
): boolean {
  const effectiveUrl = item.finalUrl.length > 0 ? item.finalUrl : item.url;
  const altBypass = deps.isAltBypassActive();
  const incognitoBlocked = item.incognito && !deps.engine.currentRules().captureInIncognito;

  const matchedRefresh =
    !altBypass &&
    !incognitoBlocked &&
    isAllowedTransferUrl(effectiveUrl) &&
    deps.linkRefreshRegistry !== undefined
      ? deps.linkRefreshRegistry.findMatchingEntry({
          url: item.url,
          finalUrl: item.finalUrl,
          referrer: item.referrer,
          filename: item.filename,
          mime: item.mime,
          ...(typeof item.fileSize === "number" ? { fileSize: item.fileSize } : {}),
          totalBytes: item.totalBytes,
        })
      : null;

  if (matchedRefresh === null) {
    const decision = deps.engine.evaluate({
      url: item.url,
      ...(item.finalUrl.length > 0 ? { finalUrl: item.finalUrl } : {}),
      ...(item.filename.length > 0 ? { filename: item.filename } : {}),
      ...(item.mime.length > 0 ? { mime: item.mime } : {}),
      totalBytes: item.totalBytes,
      incognito: item.incognito,
      altKeyBypassActive: altBypass,
    });

    if (!decision.shouldCapture) {
      suggest();
      return false;
    }
  }

  const traceId = generateUuidV7();
  const logPrefix = matchedRefresh !== null ? "linkRefresh" : "handoff";
  const guard = new SafeSuggestGuard(
    suggest,
    deps.guardTimeoutMs ?? SAFE_SUGGEST_GUARD_TIMEOUT_MS,
    () => {
      deps.ring.push(
        "WARN",
        traceId,
        `${logPrefix}.guard_timeout`,
        `SafeSuggestGuard 2.0s elapsed -> browser continues seamlessly for ${item.url}`,
      );
    },
  );

  void (async (): Promise<void> => {
    try {
      // Fast-file pre-check applies only to normal downloads (link-refresh resumes existing jobs)
      if (
        matchedRefresh === null &&
        item.totalBytes > 0 &&
        item.bytesReceived / item.totalBytes >= NEARLY_DONE_RATIO
      ) {
        deps.ring.push("INFO", traceId, "handoff.nearly_done", item.url);
        guard.releaseToBrowser();
        return;
      }

      const topLevelSite = deriveTopLevelSite(item.referrer);
      const mergedCookies = await collectMergedCookies(deps.cookiesApi, effectiveUrl, topLevelSite);
      const knownSize =
        typeof item.fileSize === "number" && item.fileSize > 0 ? item.fileSize : item.totalBytes;

      const handoff: DownloadHandoff = {
        url: item.url,
        finalUrl: item.finalUrl,
        referrer: item.referrer,
        suggestedName: item.filename,
        mimeType: item.mime,
        ...(knownSize > 0 ? { sizeBytes: knownSize } : {}),
        userAgent: deps.userAgent,
        cookies: mergedCookies,
        headers: {},
        incognito: item.incognito,
        source: "determining-filename",
        autoStart: false,
        topLevelSite,
      };

      const ack =
        matchedRefresh !== null
          ? await deps.bridge.sendLinkRefreshCandidate(
              { downloadId: matchedRefresh.downloadId, candidate: handoff },
              traceId,
            )
          : await deps.bridge.sendDownloadHandoff(handoff, traceId);

      if (guard.isSettled()) return;

      if (!ack.accepted || ack.fallbackToBrowser) {
        deps.ring.push(
          "WARN",
          traceId,
          `${logPrefix}.fallback_to_browser`,
          `reason=${ack.fallbackReason || "declined"} url=${item.url}`,
        );
        guard.releaseToBrowser();
        return;
      }

      // Re-check live browser progress right before cancelling normal downloads (`< 80%` guard)
      if (matchedRefresh === null) {
        const latest = (await deps.downloadsApi.search({ id: item.id }))[0];
        if (
          latest !== undefined &&
          (latest.state === "complete" ||
            (latest.totalBytes > 0 &&
              latest.bytesReceived / latest.totalBytes >= NEARLY_DONE_RATIO))
        ) {
          deps.ring.push("INFO", traceId, "handoff.browser_finished_during_probe", item.url);
          guard.releaseToBrowser();
          return;
        }
      }

      if (guard.markTakenOverByVortex()) {
        if (matchedRefresh !== null) {
          deps.linkRefreshRegistry?.cancel(matchedRefresh.downloadId);
          deps.onLinkRefreshChanged?.();
        }
        await deps.downloadsApi.cancel(item.id);
        await deps.downloadsApi.erase({ id: item.id });
        deps.ring.push(
          "INFO",
          traceId,
          `${logPrefix}.accepted`,
          `downloadId=${matchedRefresh?.downloadId ?? ack.downloadId} url=${item.url}`,
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", traceId, `${logPrefix}.error_fallback`, `${msg} url=${item.url}`);
      guard.releaseToBrowser();
    } finally {
      if (!guard.isSettled()) guard.releaseToBrowser();
    }
  })();

  return true;
}

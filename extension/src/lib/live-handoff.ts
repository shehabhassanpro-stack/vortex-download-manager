/**
 * Native Messaging Client (`com.vortex.bridge`) & Live-Stream Handoff Coordinator (`P1-T28` / `C4-044` / `C4-047`).
 *
 * Implements:
 * - Handshake (`hello` -> `hello.ack`) with negotiated capability tracking & runtime `isValidCaptureRules` guard
 * - Stale-port (`this.port === p`) disconnect/heartbeat guards + heartbeat deferral during `20s` media RPCs
 * - Shared `1,700ms` `AbortSignal` deadline & automatic `download.discardStaged` cleanup on late Core accepts
 * - End-to-end `download.batch` with `"batch-grabber"` capability check & `VTX-IPC-003` envelope ceiling
 * - Re-exports Chromium `handleDeterminingFilename` from `./chromium-handoff`
 */

import {
  PROTOCOL_VERSION,
  PROBE_BUDGET_MS,
  isValidCaptureRules,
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
import { detectExtensionClientKind, raceWithAbortSignal } from "./chromium-handoff";
import { ExtensionRingBuffer, generateUuidV7 } from "./ring-buffer";

export {
  HANDOFF_SHARED_DEADLINE_MS,
  NEARLY_DONE_RATIO,
  detectExtensionClientKind,
  handleDeterminingFilename,
  type DownloadsApiLike,
  type LiveHandoffBridgeLike,
  type LiveHandoffDeps,
} from "./chromium-handoff";

export const NATIVE_HOST_ID = "com.vortex.bridge";
const MAX_TIMED_OUT_HANDOFF_IDS = 32;
const TIMED_OUT_HANDOFF_TTL_MS = 30_000;

interface PendingRpc {
  readonly resolve: (env: Envelope) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
  readonly cleanupAbort?: () => void;
}

export interface NativeBridgeTransport {
  connect(): chrome.runtime.Port;
}

export class NativeBridgeClient {
  private port: chrome.runtime.Port | undefined;
  private hsP: Promise<HelloAck> | undefined;
  private readonly pending = new Map<string, PendingRpc>();
  private readonly toIds = new Map<string, number>();
  private caps = new Set<string>();
  private pendSync: {
    readonly captureRules: CaptureRules;
    readonly language: UiLanguage | undefined;
  } | null = null;
  private longRpcs = 0;
  private hbT: ReturnType<typeof setInterval> | undefined;
  private connected = false;
  private readonly tx: NativeBridgeTransport;
  private readonly eng: CaptureDecisionEngine;
  private readonly ring: ExtensionRingBuffer;
  private readonly onRules: ((rules: CaptureRules) => void) | undefined;
  private readonly onLang: ((language: UiLanguage) => void) | undefined;
  private readonly onRef: ((req: LinkRefreshBegin, traceId: string) => void) | undefined;
  private readonly kind: HelloRequest["clientKind"];

  public constructor(
    transport: NativeBridgeTransport,
    engine: CaptureDecisionEngine,
    ring: ExtensionRingBuffer,
    onRulesUpdated?: (rules: CaptureRules) => void,
    onLanguageUpdated?: (language: UiLanguage) => void,
    onLinkRefreshBegin?: (req: LinkRefreshBegin, traceId: string) => void,
    clientKind: HelloRequest["clientKind"] = detectExtensionClientKind(),
  ) {
    this.tx = transport;
    this.eng = engine;
    this.ring = ring;
    this.onRules = onRulesUpdated;
    this.onLang = onLanguageUpdated;
    this.onRef = onLinkRefreshBegin;
    this.kind = clientKind;
  }

  public isConnected(): boolean {
    return this.connected;
  }

  public hasCapability(cap: string): boolean {
    return this.caps.has(cap);
  }

  public async ensureHandshake(traceId: string, signal?: AbortSignal): Promise<HelloAck> {
    if (this.hsP !== undefined) {
      return raceWithAbortSignal(this.hsP, signal);
    }

    const promise = (async (): Promise<HelloAck> => {
      const port = this.openPort();
      const helloEnv = this.mkEnv("hello", traceId, {
        clientKind: this.kind,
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
          "settings-sync",
        ],
      });

      const ack = await this.awaitReply(port, helloEnv, "hello.ack", 1_600);
      if (this.port !== port) {
        throw new Error("VTX-IPC-001: Native port replaced during handshake");
      }
      this.connected = true;
      this.caps = new Set(
        Array.isArray(ack.capabilities)
          ? ack.capabilities.filter((c): c is string => typeof c === "string")
          : [],
      );
      if (this.pendSync !== null) {
        // `C4-041`: Flush local offline user edits to Core BEFORE applying stale `HelloAck`!
        const pending = this.pendSync;
        this.pendSync = null;
        this.eng.updateRules(pending.captureRules);
        const env = this.mkEnv("settings.changed", traceId, {
          captureRules: pending.captureRules,
          ...(pending.language !== undefined ? { language: pending.language } : {}),
        });
        try {
          port.postMessage(env);
        } catch {
          this.pendSync = pending;
        }
      } else {
        if (isValidCaptureRules(ack.captureRules)) {
          this.eng.updateRules(ack.captureRules);
          this.onRules?.(ack.captureRules);
        } else {
          this.ring.push("WARN", traceId, "hello.invalid_rules", "Ignored malformed captureRules");
        }
        if (ack.language === "en" || ack.language === "ar") {
          this.onLang?.(ack.language);
        }
      }
      this.startHb(port);
      return ack;
    })();

    this.hsP = promise;
    const managed = promise.catch((err: unknown) => {
      if (this.hsP === promise) {
        this.teardown(err instanceof Error ? err : new Error(String(err)));
      }
      throw err;
    });
    // Prevent unhandled rejection when caller aborts via `signal` before `hello` finishes
    void managed.catch(() => undefined);
    return raceWithAbortSignal(managed, signal);
  }

  public async sendDownloadHandoff(
    handoff: DownloadHandoff,
    traceId: string,
    timeoutMs: number = PROBE_BUDGET_MS + 350,
    signal?: AbortSignal,
  ): Promise<DownloadHandoffAck> {
    return this.rpc(
      "download.handoff",
      handoff,
      "download.handoffAck",
      traceId,
      timeoutMs,
      signal,
      true,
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
    if (!this.caps.has("batch-grabber")) {
      throw new Error("VTX-IPC-003: Core did not negotiate batch-grabber capability");
    }
    const env = this.mkEnv("download.batch", traceId, { items });
    const serializedBytes = new TextEncoder().encode(JSON.stringify(env)).byteLength;
    if (serializedBytes > MAX_BATCH_ENVELOPE_BYTES) {
      throw new Error(
        `VTX-IPC-003: Batch envelope (${serializedBytes} bytes) exceeds 900 KiB ceiling`,
      );
    }
    return this.awaitReply(this.port, env, "download.handoffAck", timeoutMs);
  }

  public async sendLinkRefreshCandidate(
    candidate: LinkRefreshCandidate,
    traceId: string,
    timeoutMs: number = PROBE_BUDGET_MS + 350,
    signal?: AbortSignal,
  ): Promise<DownloadHandoffAck> {
    return this.rpc(
      "linkRefresh.candidate",
      candidate,
      "download.handoffAck",
      traceId,
      timeoutMs,
      signal,
      true,
    );
  }

  /**
   * Sends a fire-and-forget `download.discardStaged` notification when a Core probe resolves
   * `accepted: true` after `SafeSuggestGuard` already released the download to the browser (`C4-044`).
   */
  public discardStagedQuietly(downloadId: string, traceId: string): void {
    const cleanId = downloadId.trim();
    if (!this.connected || this.port === undefined || cleanId.length === 0) {
      return;
    }
    try {
      this.port.postMessage({
        v: PROTOCOL_VERSION,
        id: generateUuidV7(),
        replyTo: "",
        traceId,
        timestampMs: Date.now(),
        type: "download.discardStaged",
        payload: { downloadId: cleanId },
      });
    } catch {
      // Best-effort cleanup over disconnected port
    }
  }

  public queuePendingSettingsSync(
    captureRules: CaptureRules,
    language: UiLanguage | undefined,
  ): void {
    this.pendSync = { captureRules, language };
  }

  public hasPendingSettingsSync(): boolean {
    return this.pendSync !== null;
  }

  public sendSettingsChangedIfConnected(
    captureRules: CaptureRules,
    language: UiLanguage | undefined,
    traceId: string = generateUuidV7(),
  ): boolean {
    if (!this.connected || this.port === undefined) {
      this.pendSync = { captureRules, language };
      return false;
    }
    const env = this.mkEnv("settings.changed", traceId, {
      captureRules,
      ...(language !== undefined ? { language } : {}),
    });
    try {
      this.port.postMessage(env);
      this.pendSync = null;
      return true;
    } catch {
      this.pendSync = { captureRules, language };
      return false;
    }
  }

  public sendLinkRefreshCancelIfConnected(
    downloadId: string,
    traceId: string = generateUuidV7(),
  ): boolean {
    const cleanId = downloadId.trim();
    if (!this.connected || this.port === undefined || cleanId.length === 0) {
      return false;
    }
    try {
      this.port.postMessage({
        v: PROTOCOL_VERSION,
        id: generateUuidV7(),
        replyTo: "",
        traceId,
        timestampMs: Date.now(),
        type: "linkRefresh.cancel",
        payload: { downloadId: cleanId },
      });
      return true;
    } catch {
      return false;
    }
  }

  public notifyMediaDetectedIfConnected(detected: MediaDetected, traceId: string): void {
    if (!this.connected || this.port === undefined) {
      return;
    }
    try {
      this.port.postMessage(this.mkEnv("media.detected", traceId, detected));
    } catch {
      // Ignore transient disconnected port for passive notifications
    }
  }

  public async sendMediaInspect(
    request: MediaInspectRequest,
    traceId: string,
    timeoutMs = 20_000,
  ): Promise<MediaInspectResp> {
    this.longRpcs += 1;
    try {
      return await this.rpc("media.inspect", request, "media.inspectResp", traceId, timeoutMs);
    } finally {
      this.longRpcs = Math.max(0, this.longRpcs - 1);
    }
  }

  public async sendMediaDownload(
    request: MediaDownloadRequest,
    traceId: string,
    timeoutMs = 15_000,
  ): Promise<MediaDownloadAck> {
    this.longRpcs += 1;
    try {
      return await this.rpc("media.download", request, "media.downloadAck", traceId, timeoutMs);
    } finally {
      this.longRpcs = Math.max(0, this.longRpcs - 1);
    }
  }

  private async rpc<TReq extends ProtocolMessageType, TResp extends ProtocolMessageType>(
    reqType: TReq,
    payload: ProtocolMessageMap[TReq],
    expectedRespType: TResp,
    traceId: string,
    timeoutMs: number,
    signal?: AbortSignal,
    trackLateDiscard = false,
  ): Promise<ProtocolMessageMap[TResp]> {
    await this.ensureHandshake(traceId, signal);
    if (this.port === undefined) {
      throw new Error("VTX-IPC-001: Native port unavailable");
    }
    const env = this.mkEnv(reqType, traceId, payload);
    return this.awaitReply(this.port, env, expectedRespType, timeoutMs, signal, trackLateDiscard);
  }

  private async awaitReply<TResp extends ProtocolMessageType>(
    port: chrome.runtime.Port,
    env: Envelope,
    expectedRespType: TResp,
    timeoutMs: number,
    signal?: AbortSignal,
    trackLateDiscard = false,
  ): Promise<ProtocolMessageMap[TResp]> {
    const reply = await this.rpcPort(port, env, timeoutMs, signal, trackLateDiscard);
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
    const p = this.tx.connect();
    p.onMessage.addListener((raw: unknown) => {
      if (this.port === p) this.onMsg(raw);
    });
    p.onDisconnect.addListener(() => {
      // Stale-port guard (`C4-044`): ignore late disconnect from a previously replaced Port
      if (this.port !== p) return;
      const portErr = (p as { readonly error?: { readonly message?: string } }).error?.message;
      const runtimeErr =
        typeof chrome !== "undefined" ? chrome.runtime?.lastError?.message : undefined;
      this.teardown(
        new Error(`VTX-IPC-001: ${portErr ?? runtimeErr ?? "Native host disconnected"}`),
      );
    });
    this.port = p;
    return p;
  }

  private onMsg(raw: unknown): void {
    if (typeof raw !== "object" || raw === null) return;
    const env = raw as Envelope;
    if (env.type === "settings.changed") {
      const payload = env.payload as ProtocolMessageMap["settings.changed"];
      if (isValidCaptureRules(payload?.captureRules)) {
        this.eng.updateRules(payload.captureRules);
        this.onRules?.(payload.captureRules);
      } else {
        this.ring.push(
          "WARN",
          env.traceId,
          "settings.invalid",
          "Ignored malformed settings.changed",
        );
      }
      if (payload?.language === "en" || payload?.language === "ar") {
        this.onLang?.(payload.language);
      }
      this.ring.push("INFO", env.traceId, "settings.changed", "Updated live CaptureRules");
      return;
    }
    if (env.type === "linkRefresh.begin") {
      const payload = env.payload as ProtocolMessageMap["linkRefresh.begin"];
      this.onRef?.(payload, env.traceId);
      this.ring.push("INFO", env.traceId, "linkRefresh.begin", `downloadId=${payload.downloadId}`);
      return;
    }
    if (env.type === "diagnostics.dumpReq" && this.port !== undefined) {
      const req = env.payload as ProtocolMessageMap["diagnostics.dumpReq"];
      try {
        this.port.postMessage(
          this.mkEnv(
            "diagnostics.dumpResp",
            env.traceId,
            { extensionLogsJsonl: this.ring.toJsonl(req.maxEntries) },
            env.id,
          ),
        );
      } catch {
        // Ignore broken port
      }
      return;
    }

    if (typeof env.replyTo === "string" && env.replyTo.length > 0) {
      const waiter = this.pending.get(env.replyTo);
      if (waiter !== undefined) {
        clearTimeout(waiter.timer);
        waiter.cleanupAbort?.();
        this.pending.delete(env.replyTo);
        waiter.resolve(env);
        return;
      }

      // Late Core `accepted: true` after `SafeSuggestGuard`/deadline release -> discard staged probe!
      if (this.toIds.has(env.replyTo) && env.type === "download.handoffAck") {
        this.toIds.delete(env.replyTo);
        const ack = env.payload as DownloadHandoffAck;
        if (ack.accepted && typeof ack.downloadId === "string" && ack.downloadId.length > 0) {
          this.discardStagedQuietly(ack.downloadId, env.traceId);
        }
      }
    }
  }

  private markTo(messageId: string): void {
    const now = Date.now();
    for (const [id, exp] of this.toIds.entries()) {
      if (exp <= now) this.toIds.delete(id);
    }
    this.toIds.set(messageId, now + TIMED_OUT_HANDOFF_TTL_MS);
    while (this.toIds.size > MAX_TIMED_OUT_HANDOFF_IDS) {
      const oldest = this.toIds.keys().next().value;
      if (oldest === undefined) break;
      this.toIds.delete(oldest);
    }
  }

  private rpcPort(
    port: chrome.runtime.Port,
    env: Envelope,
    timeoutMs: number,
    signal?: AbortSignal,
    trackLateDiscard = false,
  ): Promise<Envelope> {
    if (signal?.aborted) {
      return Promise.reject(new Error("VTX-IPC-001: Native Messaging operation aborted"));
    }
    return new Promise<Envelope>((resolve, reject) => {
      let settled = false;
      const fail = (err: Error): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        cleanupAbort();
        this.pending.delete(env.id);
        if (trackLateDiscard) this.markTo(env.id);
        reject(err);
      };
      const onAbort = (): void => fail(new Error("VTX-IPC-001: Native Messaging deadline aborted"));
      const cleanupAbort = (): void => signal?.removeEventListener("abort", onAbort);
      const timer = setTimeout(
        () => fail(new Error(`VTX-IPC-001: Native Messaging timeout after ${timeoutMs}ms`)),
        timeoutMs,
      );

      signal?.addEventListener("abort", onAbort, { once: true });
      this.pending.set(env.id, {
        resolve: (reply) => {
          settled = true;
          resolve(reply);
        },
        reject: (err) => {
          settled = true;
          reject(err);
        },
        timer,
        cleanupAbort,
      });

      try {
        port.postMessage(env);
      } catch (err) {
        settled = true;
        clearTimeout(timer);
        cleanupAbort();
        this.pending.delete(env.id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private startHb(activePort: chrome.runtime.Port): void {
    if (this.hbT !== undefined) clearInterval(this.hbT);
    this.hbT = setInterval(() => {
      if (!this.connected || this.port !== activePort || this.longRpcs > 0) return;
      const ping = this.mkEnv("ping", generateUuidV7(), { sentAtMs: Date.now() });
      void this.rpcPort(activePort, ping, 5_000).catch(() => {
        if (this.port === activePort && this.longRpcs === 0) {
          this.teardown(new Error("Heartbeat ping timed out"));
        }
      });
    }, 30_000);
  }

  private teardown(reason: Error): void {
    this.connected = false;
    this.hsP = undefined;
    this.caps.clear();
    if (this.hbT !== undefined) {
      clearInterval(this.hbT);
      this.hbT = undefined;
    }
    if (this.port !== undefined) {
      const closing = this.port;
      this.port = undefined;
      try {
        closing.disconnect();
      } catch {
        // Already disconnected
      }
    }
    for (const [id, waiter] of this.pending.entries()) {
      clearTimeout(waiter.timer);
      waiter.cleanupAbort?.();
      waiter.reject(reason);
      this.pending.delete(id);
    }
  }

  private mkEnv<T extends ProtocolMessageType>(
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

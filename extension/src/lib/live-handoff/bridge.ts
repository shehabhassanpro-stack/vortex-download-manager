/**
 * Native Messaging Client (`com.vortex.bridge`) (`P1-T28` / `C4-044` / `C4-047` / `C4-048`).
 *
 * Implements handshake capability negotiation, stale-port guards, heartbeat deferral during
 * `20s` media RPCs, `download.discardStaged` late-accept cleanup, and `VTX-IPC-003` batch guard.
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
import { MAX_BATCH_ENVELOPE_BYTES } from "../batch-grabber";
import type { CaptureDecisionEngine } from "../capture-engine";
import { ExtensionRingBuffer, generateUuidV7 } from "../ring-buffer";
import {
  getPortErrorMessage,
  isDiagnosticsDumpReqPayload,
  isDownloadHandoffAck,
  isEnvelopeLike,
  isLinkRefreshBeginPayload,
  isSettingsChangedPayload,
} from "../runtime-guards";
import { detectExtensionClientKind, raceWithAbortSignal } from "./filename-hook";
import {
  buildProtocolEnvelope,
  decodeExpectedReply,
  postControlNotice,
  sendPortRpc,
  type PendingRpc,
} from "./rpc-transport";

export const NATIVE_HOST_ID = "com.vortex.bridge";

interface NativeBridgeTransport {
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
    if (this.hsP !== undefined) return raceWithAbortSignal(this.hsP, signal);

    const promise = this.runHandshake(traceId);
    this.hsP = promise;
    const managed = promise.catch((err: unknown) => {
      if (this.hsP === promise) {
        this.teardown(err instanceof Error ? err : new Error(String(err)));
      }
      throw err;
    });
    void managed.catch(() => undefined);
    return raceWithAbortSignal(managed, signal);
  }

  private async runHandshake(traceId: string): Promise<HelloAck> {
    const port = this.openPort();
    const helloEnv = buildProtocolEnvelope("hello", traceId, {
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
    if (this.port !== port) throw new Error("VTX-IPC-001: Native port replaced during handshake");
    this.applyHandshakeAck(port, ack, traceId);
    return ack;
  }

  private applyHandshakeAck(port: chrome.runtime.Port, ack: HelloAck, traceId: string): void {
    this.connected = true;
    this.caps = new Set(
      Array.isArray(ack.capabilities)
        ? ack.capabilities.filter((c): c is string => typeof c === "string")
        : [],
    );
    if (this.pendSync !== null) {
      const pending = this.pendSync;
      this.pendSync = null;
      this.eng.updateRules(pending.captureRules);
      const env = buildProtocolEnvelope("settings.changed", traceId, {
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
      if (ack.language === "en" || ack.language === "ar") this.onLang?.(ack.language);
    }
    this.startHb(port);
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
    if (this.port === undefined) throw new Error("VTX-IPC-001: Native port unavailable");
    if (!this.caps.has("batch-grabber")) {
      throw new Error("VTX-IPC-003: Core did not negotiate batch-grabber capability");
    }
    const env = buildProtocolEnvelope("download.batch", traceId, { items });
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

  public discardStagedQuietly(downloadId: string, traceId: string): void {
    postControlNotice(this.port, this.connected, "download.discardStaged", downloadId, traceId);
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
    const env = buildProtocolEnvelope("settings.changed", traceId, {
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
    return postControlNotice(this.port, this.connected, "linkRefresh.cancel", downloadId, traceId);
  }

  public notifyMediaDetectedIfConnected(detected: MediaDetected, traceId: string): void {
    if (!this.connected || this.port === undefined) return;
    try {
      this.port.postMessage(buildProtocolEnvelope("media.detected", traceId, detected));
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
    if (this.port === undefined) throw new Error("VTX-IPC-001: Native port unavailable");
    const env = buildProtocolEnvelope(reqType, traceId, payload);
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
    const reply = await sendPortRpc(
      this.pending,
      this.toIds,
      port,
      env,
      timeoutMs,
      signal,
      trackLateDiscard,
    );
    return decodeExpectedReply(env.type, reply, expectedRespType);
  }

  private openPort(): chrome.runtime.Port {
    if (this.port !== undefined) return this.port;
    const p = this.tx.connect();
    p.onMessage.addListener((raw: unknown) => {
      if (this.port === p) this.onMsg(raw);
    });
    p.onDisconnect.addListener(() => {
      if (this.port !== p) return;
      const portErr = getPortErrorMessage(p);
      const runtimeErr =
        typeof chrome !== "undefined" ? chrome.runtime?.lastError?.message : undefined;
      this.teardown(
        new Error(`VTX-IPC-001: ${portErr ?? runtimeErr ?? "Native host disconnected"}`),
      );
    });
    this.port = p;
    return p;
  }

  private handleServerPush(env: Envelope): boolean {
    if (env.type === "settings.changed") {
      if (isSettingsChangedPayload(env.payload)) {
        if (isValidCaptureRules(env.payload.captureRules)) {
          this.eng.updateRules(env.payload.captureRules);
          this.onRules?.(env.payload.captureRules);
        } else {
          this.ring.push(
            "WARN",
            env.traceId,
            "settings.invalid",
            "Ignored malformed settings.changed",
          );
        }
        if (env.payload.language === "en" || env.payload.language === "ar") {
          this.onLang?.(env.payload.language);
        }
      }
      this.ring.push("INFO", env.traceId, "settings.changed", "Updated live CaptureRules");
      return true;
    }
    if (env.type === "linkRefresh.begin" && isLinkRefreshBeginPayload(env.payload)) {
      this.onRef?.(env.payload, env.traceId);
      this.ring.push(
        "INFO",
        env.traceId,
        "linkRefresh.begin",
        `downloadId=${env.payload.downloadId}`,
      );
      return true;
    }
    if (
      env.type === "diagnostics.dumpReq" &&
      this.port !== undefined &&
      isDiagnosticsDumpReqPayload(env.payload)
    ) {
      try {
        this.port.postMessage(
          buildProtocolEnvelope(
            "diagnostics.dumpResp",
            env.traceId,
            { extensionLogsJsonl: this.ring.toJsonl(env.payload.maxEntries) },
            env.id,
          ),
        );
      } catch {
        // Ignore broken port
      }
      return true;
    }
    return false;
  }

  private onMsg(raw: unknown): void {
    if (!isEnvelopeLike(raw)) return;
    if (this.handleServerPush(raw)) return;
    if (typeof raw.replyTo !== "string" || raw.replyTo.length === 0) return;

    const waiter = this.pending.get(raw.replyTo);
    if (waiter !== undefined) {
      clearTimeout(waiter.timer);
      waiter.cleanupAbort?.();
      this.pending.delete(raw.replyTo);
      waiter.resolve(raw);
      return;
    }
    if (
      this.toIds.has(raw.replyTo) &&
      raw.type === "download.handoffAck" &&
      isDownloadHandoffAck(raw.payload)
    ) {
      this.toIds.delete(raw.replyTo);
      if (raw.payload.accepted && raw.payload.downloadId.length > 0) {
        this.discardStagedQuietly(raw.payload.downloadId, raw.traceId);
      }
    }
  }

  private startHb(activePort: chrome.runtime.Port): void {
    if (this.hbT !== undefined) clearInterval(this.hbT);
    this.hbT = setInterval(() => {
      if (!this.connected || this.port !== activePort || this.longRpcs > 0) return;
      const ping = buildProtocolEnvelope("ping", generateUuidV7(), { sentAtMs: Date.now() });
      void sendPortRpc(this.pending, this.toIds, activePort, ping, 5_000).catch(() => {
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
}

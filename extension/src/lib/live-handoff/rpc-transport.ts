/**
 * Native Messaging Port RPC Multiplexer, Envelope Builder & Late-Timeout Tracker (`C4-044` / `C4-048`).
 *
 * Extracted from `bridge.ts` so every module under `live-handoff/` remains compact (`<= 420` LOC).
 */

import {
  PROTOCOL_VERSION,
  type Envelope,
  type ProtocolMessageMap,
  type ProtocolMessageType,
} from "@vortex/protocol";
import { generateUuidV7 } from "../ring-buffer";
import { isApiErrorPayload, isTypedEnvelopePayload } from "../runtime-guards";

const MAX_TIMED_OUT_HANDOFF_IDS = 32;
const TIMED_OUT_HANDOFF_TTL_MS = 30_000;

export interface PendingRpc {
  readonly resolve: (env: Envelope) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
  readonly cleanupAbort?: () => void;
}

export function buildProtocolEnvelope<T extends ProtocolMessageType>(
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

function recordTimedOutHandoffId(toIds: Map<string, number>, messageId: string): void {
  const now = Date.now();
  for (const [id, exp] of toIds.entries()) {
    if (exp <= now) toIds.delete(id);
  }
  toIds.set(messageId, now + TIMED_OUT_HANDOFF_TTL_MS);
  while (toIds.size > MAX_TIMED_OUT_HANDOFF_IDS) {
    const oldest = toIds.keys().next().value;
    if (oldest === undefined) break;
    toIds.delete(oldest);
  }
}

export function sendPortRpc(
  pending: Map<string, PendingRpc>,
  toIds: Map<string, number>,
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
      pending.delete(env.id);
      if (trackLateDiscard) recordTimedOutHandoffId(toIds, env.id);
      reject(err);
    };
    const onAbort = (): void => fail(new Error("VTX-IPC-001: Native Messaging deadline aborted"));
    const cleanupAbort = (): void => signal?.removeEventListener("abort", onAbort);
    const timer = setTimeout(
      () => fail(new Error(`VTX-IPC-001: Native Messaging timeout after ${timeoutMs}ms`)),
      timeoutMs,
    );
    signal?.addEventListener("abort", onAbort, { once: true });
    pending.set(env.id, {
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
      pending.delete(env.id);
      reject(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

export function postControlNotice(
  port: chrome.runtime.Port | undefined,
  connected: boolean,
  type: "download.discardStaged" | "linkRefresh.cancel",
  downloadId: string,
  traceId: string,
): boolean {
  const cleanId = downloadId.trim();
  if (!connected || port === undefined || cleanId.length === 0) return false;
  try {
    port.postMessage({
      v: PROTOCOL_VERSION,
      id: generateUuidV7(),
      replyTo: "",
      traceId,
      timestampMs: Date.now(),
      type,
      payload: { downloadId: cleanId },
    });
    return true;
  } catch {
    return false;
  }
}

export function decodeExpectedReply<TResp extends ProtocolMessageType>(
  reqType: string,
  reply: Envelope,
  expectedRespType: TResp,
): ProtocolMessageMap[TResp] {
  if (reply.type === "error") {
    if (isApiErrorPayload(reply.payload)) {
      throw new Error(`${reply.payload.code}: ${reply.payload.technicalDetail}`);
    }
    throw new Error("VTX-IPC-003: Malformed error payload");
  }
  if (reply.type !== expectedRespType || !isTypedEnvelopePayload<TResp>(reply.payload)) {
    throw new Error(`Unexpected ${reqType} reply: ${reply.type}`);
  }
  return reply.payload;
}

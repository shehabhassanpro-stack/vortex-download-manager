/**
 * Runtime-Validated IPC Actions for Floating Video Pill (`C4-056`).
 */

import type { MediaDownloadAck, MediaInspectResp, MediaStreamOption } from "@vortex/protocol";
import { isMediaDownloadAckLike, isMediaInspectRespLike, isRecord } from "../../runtime-guards";

export interface PillMessageTransport {
  readonly sendMessage: (message: unknown) => Promise<unknown>;
}

interface PillInspectReply {
  readonly ok: boolean;
  readonly result?: MediaInspectResp;
  readonly error?: string;
}

interface PillDownloadReply {
  readonly ok: boolean;
  readonly ack?: MediaDownloadAck;
  readonly error?: string;
}

function parsePillInspectReply(raw: unknown): PillInspectReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean") return undefined;
  return {
    ok: raw["ok"],
    ...(isMediaInspectRespLike(raw["result"]) ? { result: raw["result"] } : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
  };
}

function parsePillDownloadReply(raw: unknown): PillDownloadReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean") return undefined;
  return {
    ok: raw["ok"],
    ...(isMediaDownloadAckLike(raw["ack"]) ? { ack: raw["ack"] } : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
  };
}

export function requestPillInspect(
  tx: PillMessageTransport,
  pageUrl: string,
  title: string,
  videoSrc?: string,
): Promise<PillInspectReply | undefined> {
  return tx
    .sendMessage({
      kind: "vortex.pillInspect",
      pageUrl,
      title,
      ...(videoSrc !== undefined ? { videoSrc } : {}),
    })
    .then(parsePillInspectReply);
}

export function requestPillDownload(
  tx: PillMessageTransport,
  inspected: MediaInspectResp,
  option: MediaStreamOption,
  subtitleLangs: readonly string[],
): Promise<PillDownloadReply | undefined> {
  return tx
    .sendMessage({
      kind: "vortex.pillDownload",
      pageUrl: inspected.pageUrl,
      mediaUrl: inspected.mediaUrl,
      formatId: option.formatId,
      subtitleLangs,
      title: inspected.title,
      mediaKind: inspected.resolvedKind,
      isPlaylist: inspected.isPlaylist,
    })
    .then(parsePillDownloadReply);
}

export function requestPillExcludeSite(tx: PillMessageTransport): Promise<unknown> {
  return tx.sendMessage({ kind: "vortex.pillExcludeSite" });
}

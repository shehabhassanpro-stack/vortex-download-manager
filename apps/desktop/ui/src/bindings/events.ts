/**
 * Typed `tauri-specta` desktop event subscription wrappers (`C4-010`, `C4-011`).
 *
 * Routes all `13` desktop events exclusively through `generated.ts::events.*` with zero
 * hand-written channel strings or unsafe payload casts, and fails closed in production
 * builds if Tauri WebView2 IPC is unavailable.
 */

import type { UnlistenFn } from "@tauri-apps/api/event";
import {
  createIpcUnavailableError,
  normalizeApiError,
  normalizeProgressSnapshot,
  type ProgressSnapshotDto,
} from "./errors.js";
import {
  events as generatedEvents,
  type AppConfig,
  type ClipboardUrlDetectedDto,
  type ConnectivityChangedEvent,
  type DomainChangedEvent,
  type LowDiskSpaceEvent,
  type MediaDetectedNoticeDto,
  type MeteredNetworkChangedEvent,
  type PostActionCountdownDto,
  type StagedChangedEventPayload,
  type StateResyncRequiredEvent,
} from "./generated.js";

/** Returns `true` when executing inside a live Tauri v2 WebView2 host. */
export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function subscribeTyped(
  eventName: string,
  listenFn: () => Promise<UnlistenFn>,
): Promise<UnlistenFn> {
  if (isTauriRuntime()) {
    try {
      return await listenFn();
    } catch (err) {
      throw normalizeApiError(err);
    }
  }
  if (import.meta.env.DEV) {
    return () => undefined;
  }
  throw createIpcUnavailableError(eventName);
}

/** All `13` typed `tauri-specta` desktop event listeners. */
export const vortexEvents = {
  onProgressBatch(handler: (batch: readonly ProgressSnapshotDto[]) => void): Promise<UnlistenFn> {
    return subscribeTyped("progressBatchEvent", () =>
      generatedEvents.progressBatchEvent.listen((ev) =>
        handler(ev.payload.map(normalizeProgressSnapshot)),
      ),
    );
  },

  onDomainEvent(handler: (event: DomainChangedEvent) => void): Promise<UnlistenFn> {
    return subscribeTyped("domainChangedEvent", () =>
      generatedEvents.domainChangedEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onStagedDownloadsChanged(
    handler: (payload: StagedChangedEventPayload) => void,
  ): Promise<UnlistenFn> {
    return subscribeTyped("stagedChangedEvent", () =>
      generatedEvents.stagedChangedEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onOpenUrl(handler: (url: string) => void): Promise<UnlistenFn> {
    return subscribeTyped("openUrlEvent", () =>
      generatedEvents.openUrlEvent.listen((ev) => handler(ev.payload.url)),
    );
  },

  onPostActionCountdown(handler: (payload: PostActionCountdownDto) => void): Promise<UnlistenFn> {
    return subscribeTyped("postActionCountdownEvent", () =>
      generatedEvents.postActionCountdownEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onPostActionCancelled(handler: (queueId: string) => void): Promise<UnlistenFn> {
    return subscribeTyped("postActionCancelledEvent", () =>
      generatedEvents.postActionCancelledEvent.listen((ev) => handler(ev.payload.queueId)),
    );
  },

  onMeteredNetworkChanged(
    handler: (payload: MeteredNetworkChangedEvent) => void,
  ): Promise<UnlistenFn> {
    return subscribeTyped("meteredNetworkChangedEvent", () =>
      generatedEvents.meteredNetworkChangedEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onClipboardUrlDetected(handler: (payload: ClipboardUrlDetectedDto) => void): Promise<UnlistenFn> {
    return subscribeTyped("clipboardUrlDetectedEvent", () =>
      generatedEvents.clipboardUrlDetectedEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onStateResyncRequired(handler: (payload: StateResyncRequiredEvent) => void): Promise<UnlistenFn> {
    return subscribeTyped("stateResyncRequiredEvent", () =>
      generatedEvents.stateResyncRequiredEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onLowDiskSpace(handler: (payload: LowDiskSpaceEvent) => void): Promise<UnlistenFn> {
    return subscribeTyped("lowDiskSpaceEvent", () =>
      generatedEvents.lowDiskSpaceEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onConnectivityChanged(handler: (payload: ConnectivityChangedEvent) => void): Promise<UnlistenFn> {
    return subscribeTyped("connectivityChangedEvent", () =>
      generatedEvents.connectivityChangedEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onConfigChanged(handler: (payload: AppConfig) => void): Promise<UnlistenFn> {
    return subscribeTyped("configChangedEvent", () =>
      generatedEvents.configChangedEvent.listen((ev) => handler(ev.payload)),
    );
  },

  onMediaDetected(handler: (payload: MediaDetectedNoticeDto) => void): Promise<UnlistenFn> {
    return subscribeTyped("mediaDetectedEvent", () =>
      generatedEvents.mediaDetectedEvent.listen((ev) => handler(ev.payload)),
    );
  },
};

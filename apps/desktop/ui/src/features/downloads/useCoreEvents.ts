/**
 * React 19 `<StrictMode>`-Safe Core Event Subscription & Cold-Boot Handshake Hook (`C4-019`).
 *
 * - Guards every async `listen()` promise with a local `disposed` flag, invoking `unlisten()`
 *   immediately if the component unmounted before the Promise resolved (0 listener leaks).
 * - Drains buffered cold-boot open URLs via `vortexApi.takePendingOpenUrls()` on `"main"` mount.
 * - Subscribes to `StateResyncRequiredEvent` (`DualPlaneEventBus` lag recovery) + `PostActionCountdown`.
 */

import type { UnlistenFn } from "@tauri-apps/api/event";
import { useEffect, useRef } from "react";
import {
  vortexApi,
  type AppConfigDto,
  type ClipboardUrlDetectedDto,
  type PostActionCountdownDto,
} from "../../bindings/client.js";
import { useCaptureStore } from "../capture/index.js";
import { useSettingsStore } from "../settings/index.js";
import { useDownloadsStore } from "./store.js";

/** Attaches a Tauri event listener safely under React 19 `<StrictMode>` double-mount. */
export function subscribeSafe<T>(
  subscribe: (cb: (payload: T) => void) => Promise<UnlistenFn>,
  cb: (payload: T) => void,
  cleanups: Array<() => void>,
  isDisposed: () => boolean,
): void {
  void subscribe((payload) => {
    if (!isDisposed()) {
      cb(payload);
    }
  })
    .then((unlisten) => {
      if (isDisposed()) {
        unlisten();
      } else {
        cleanups.push(unlisten);
      }
    })
    .catch(() => {
      // IPC unavailable or window closed during mount
    });
}

export interface CoreEventsOptions {
  readonly isConfirmPopupMode: boolean;
  readonly onIncomingUrl: (url: string) => void;
  readonly onClipboardDetected: (payload: ClipboardUrlDetectedDto) => void;
  readonly onPostActionCountdown: (payload: PostActionCountdownDto) => void;
  readonly onPostActionCancelled: (queueId: string) => void;
  readonly onConfigChanged: (cfg: AppConfigDto) => void;
  readonly onConfirmStagedLoaded?: (count: number) => void;
}

const TRANSFER_URL_RE = /^(?:https?|ftps?):\/\//i;

export function useCoreEvents(options: CoreEventsOptions): void {
  const callbacksRef = useRef(options);
  callbacksRef.current = options;

  const isConfirmPopupMode = options.isConfirmPopupMode;

  useEffect(() => {
    let disposed = false;
    const isDisposed = (): boolean => disposed;
    const cleanups: Array<() => void> = [];

    const store = useDownloadsStore.getState();
    const captureStore = useCaptureStore.getState();
    const settingsStore = useSettingsStore.getState();

    void captureStore.refreshStagedQueue().then((queue) => {
      if (!disposed) {
        callbacksRef.current.onConfirmStagedLoaded?.(queue.length);
      }
    });
    void settingsStore.loadSettings();

    subscribeSafe(
      vortexApi.onStagedDownloadsChanged,
      () => {
        void useCaptureStore.getState().refreshStagedQueue();
      },
      cleanups,
      isDisposed,
    );

    if (!isConfirmPopupMode) {
      void store.refresh();

      const handleIncomingUrl = (incoming: string): void => {
        const trimmed = incoming.trim();
        if (TRANSFER_URL_RE.test(trimmed)) {
          callbacksRef.current.onIncomingUrl(trimmed);
        } else if (trimmed.startsWith("vortex://staged/")) {
          void useCaptureStore.getState().refreshStagedQueue();
        } else if (trimmed.length > 0) {
          void useDownloadsStore.getState().refresh();
        }
      };

      void vortexApi
        .takePendingOpenUrls()
        .then((urls) => {
          if (disposed) return;
          for (const u of urls) {
            handleIncomingUrl(u);
          }
        })
        .catch(() => undefined);

      subscribeSafe(
        vortexApi.onProgressBatch,
        (batch) => useDownloadsStore.getState().applyProgressBatch(batch),
        cleanups,
        isDisposed,
      );
      subscribeSafe(
        vortexApi.onDomainEvent,
        () => {
          void useDownloadsStore.getState().refresh();
        },
        cleanups,
        isDisposed,
      );
      subscribeSafe(
        vortexApi.onStateResyncRequired,
        () => {
          void useDownloadsStore.getState().refresh();
          void useCaptureStore.getState().refreshStagedQueue();
        },
        cleanups,
        isDisposed,
      );
      subscribeSafe(vortexApi.onOpenUrl, handleIncomingUrl, cleanups, isDisposed);
      subscribeSafe(
        vortexApi.onClipboardUrlDetected,
        (payload) => callbacksRef.current.onClipboardDetected(payload),
        cleanups,
        isDisposed,
      );
      subscribeSafe(
        vortexApi.onPostActionCountdown,
        (payload) => callbacksRef.current.onPostActionCountdown(payload),
        cleanups,
        isDisposed,
      );
      subscribeSafe(
        vortexApi.onPostActionCancelled,
        (queueId) => callbacksRef.current.onPostActionCancelled(queueId),
        cleanups,
        isDisposed,
      );
      subscribeSafe(
        vortexApi.onConfigChanged,
        (cfg) => callbacksRef.current.onConfigChanged(cfg),
        cleanups,
        isDisposed,
      );
    }

    return () => {
      disposed = true;
      for (const fn of cleanups) {
        fn();
      }
      cleanups.length = 0;
    };
  }, [isConfirmPopupMode]);
}

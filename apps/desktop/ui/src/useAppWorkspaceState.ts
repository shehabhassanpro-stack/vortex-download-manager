/**
 * Root Workspace State, Event Lifecycle & Shortcut Orchestration Hook (`apps/desktop/ui/src/useAppWorkspaceState.ts` — `C4-026`).
 *
 * Strictly zero `10 Hz` telemetry subscriptions so high-frequency progress batches trigger `0`
 * root `<App />` re-renders (`C4-020`).
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { ActiveModal } from "./AppModals.js";
import type { ConfirmBootState } from "./AppStandaloneConfirm.js";
import {
  vortexApi,
  type ClipboardUrlDetectedDto,
  type DownloadSummaryDto,
  type PostActionCountdownDto,
  type ThemePreference,
} from "./bindings/client.js";
import { useCaptureStore } from "./features/capture/index.js";
import {
  syncBootPrefsStorage,
  useCoreEvents,
  useDownloadsStore,
  useResolvedTheme,
  useWorkspaceShortcuts,
} from "./features/downloads/index.js";
import { useSettingsStore } from "./features/settings/index.js";
import { isExecutableFilename } from "./shared/security/executable-policy.js";

const DROP_URL_RE = /^(?:https?|ftps?):\/\//i;

function readConfirmParams(): { readonly confirmMode: boolean; readonly forceManual: boolean } {
  if (typeof window === "undefined") {
    return { confirmMode: false, forceManual: false };
  }
  const params = new URLSearchParams(window.location.search);
  return {
    confirmMode: params.get("mode") === "confirm",
    forceManual: params.get("manual") === "1",
  };
}

export function useAppWorkspaceState() {
  const { i18n } = useTranslation();
  const { confirmMode: isConfirmPopupMode, forceManual } = useMemo(() => readConfirmParams(), []);

  const [themePref, setThemePref] = useState<ThemePreference>("dark");
  const resolvedTheme = useResolvedTheme(themePref);
  const [activeModal, setActiveModal] = useState<ActiveModal>("none");
  const [diagAutoPreview, setDiagAutoPreview] = useState(false);
  const [manualAddOpen, setManualAddOpen] = useState(false);
  const [droppedUrl, setDroppedUrl] = useState("");
  const [mediaClipboardNotice, setMediaClipboardNotice] = useState<ClipboardUrlDetectedDto | null>(
    null,
  );
  const [clipboardNotice, setClipboardNotice] = useState<ClipboardUrlDetectedDto | null>(null);
  const [postActionCountdown, setPostActionCountdown] = useState<PostActionCountdownDto | null>(
    null,
  );
  const [linkRefreshRequest, setLinkRefreshRequest] = useState<{
    readonly downloadId: string;
    readonly nonce: number;
  } | null>(null);
  const [isDraggingOver, setIsDraggingOver] = useState(false);
  const [pendingExecOpen, setPendingExecOpen] = useState<DownloadSummaryDto | null>(null);
  const [pendingPermDelete, setPendingPermDelete] = useState<readonly DownloadSummaryDto[]>([]);
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(() => new Set());
  const [searchInput, setSearchInput] = useState("");
  const [confirmBootState, setConfirmBootState] = useState<ConfirmBootState>(
    forceManual ? "manual" : "loading",
  );
  const [sawStagedInPopup, setSawStagedInPopup] = useState(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);
  const dismissedClipboardUrlRef = useRef<string | null>(null);
  const confirmOpenRef = useRef(false);

  const items = useDownloadsStore((s) => s.items);
  const allItems = useDownloadsStore((s) => s.allItems);
  const selectedId = useDownloadsStore((s) => s.selectedId);
  const activeStateFilter = useDownloadsStore((s) => s.activeStateFilter);
  const activeCategoryFilter = useDownloadsStore((s) => s.activeCategoryFilter);
  const undoStack = useDownloadsStore((s) => s.undoStack);
  const lastActionError = useDownloadsStore((s) => s.lastActionError);
  const degradedMode = useDownloadsStore((s) => s.degradedMode);
  const inspectorOpen = useDownloadsStore((s) => s.inspectorOpen);
  const stagedQueue = useCaptureStore((s) => s.stagedQueue);
  const settings = useSettingsStore((s) => s.settings);
  const freeDiskBytes = useSettingsStore((s) => s.freeDiskBytes);

  const refresh = useDownloadsStore((s) => s.refresh);
  const setFilters = useDownloadsStore((s) => s.setFilters);
  const selectDownload = useDownloadsStore((s) => s.selectDownload);
  const setInspectorOpen = useDownloadsStore((s) => s.setInspectorOpen);
  const togglePauseResumeById = useDownloadsStore((s) => s.togglePauseResumeById);
  const pauseOrResumeSelected = useDownloadsStore((s) => s.pauseOrResumeSelected);
  const pauseAll = useDownloadsStore((s) => s.pauseAll);
  const removeWithUndo = useDownloadsStore((s) => s.removeWithUndo);
  const removePermanent = useDownloadsStore((s) => s.removePermanent);
  const undoRemoveById = useDownloadsStore((s) => s.undoRemoveById);
  const pauseUndoTimers = useDownloadsStore((s) => s.pauseUndoTimers);
  const resumeUndoTimers = useDownloadsStore((s) => s.resumeUndoTimers);
  const dismissActionError = useDownloadsStore((s) => s.dismissActionError);
  const reportActionError = useDownloadsStore((s) => s.reportActionError);

  const refreshStagedQueue = useCaptureStore((s) => s.refreshStagedQueue);
  const discardStaged = useCaptureStore((s) => s.discardStaged);
  const discardAllStaged = useCaptureStore((s) => s.discardAllStaged);
  const blockHostAndDiscard = useCaptureStore((s) => s.blockHostAndDiscard);

  const saveSettings = useSettingsStore((s) => s.saveSettings);

  const isAr = i18n.language === "ar";
  const showConfirmModal = manualAddOpen || stagedQueue.length > 0;
  confirmOpenRef.current = showConfirmModal;

  useEffect(() => {
    document.documentElement.lang = isAr ? "ar" : "en";
    document.documentElement.dir = isAr ? "rtl" : "ltr";
    document.documentElement.setAttribute("data-theme", resolvedTheme);
  }, [isAr, resolvedTheme]);

  useCoreEvents({
    isConfirmPopupMode,
    onIncomingUrl: (incoming) => {
      setMediaClipboardNotice(null);
      setDroppedUrl(incoming);
      setManualAddOpen(true);
    },
    onClipboardDetected: (payload) => {
      if (confirmOpenRef.current) return;
      if (dismissedClipboardUrlRef.current === payload.display_url) return;
      setClipboardNotice(payload);
    },
    onPostActionCountdown: (payload) => {
      setPostActionCountdown(payload.seconds_remaining > 0 ? payload : null);
    },
    onPostActionCancelled: (queueId) => {
      setPostActionCountdown((prev) => (prev?.queue_id === queueId ? null : prev));
    },
    onConfigChanged: (cfg) => {
      useSettingsStore.getState().setSettings(cfg);
    },
    onConfirmStagedLoaded: (count) => {
      if (!isConfirmPopupMode || forceManual) return;
      if (count > 0) {
        setSawStagedInPopup(true);
        setConfirmBootState("staged");
      } else {
        void vortexApi.closeCurrentWindow();
      }
    },
  });

  useEffect(() => {
    if (settings === null) return;
    if (settings.theme === "light" || settings.theme === "dark" || settings.theme === "system") {
      setThemePref(settings.theme);
    }
    if (settings.language !== i18n.language) {
      void i18n.changeLanguage(settings.language);
    }
    syncBootPrefsStorage(settings.theme, settings.language);
  }, [settings?.theme, settings?.language, i18n]);

  const didMountSearchRef = useRef(false);
  useEffect(() => {
    if (!didMountSearchRef.current) {
      didMountSearchRef.current = true;
      return undefined;
    }
    const timer = window.setTimeout(() => {
      void setFilters({ searchQuery: searchInput });
    }, 150);
    return () => window.clearTimeout(timer);
  }, [searchInput, setFilters]);

  useEffect(() => {
    if (!isConfirmPopupMode || forceManual) return;
    if (stagedQueue.length > 0) {
      setSawStagedInPopup(true);
      setConfirmBootState("staged");
    } else if (sawStagedInPopup) {
      void vortexApi.closeCurrentWindow();
    }
  }, [forceManual, isConfirmPopupMode, sawStagedInPopup, stagedQueue.length]);

  const anyModalOpen =
    showConfirmModal ||
    activeModal !== "none" ||
    pendingExecOpen !== null ||
    pendingPermDelete.length > 0;

  const targetIdsForDelete = useCallback((): readonly string[] => {
    if (selectedIds.size > 0) return Array.from(selectedIds);
    return selectedId !== null ? [selectedId] : [];
  }, [selectedId, selectedIds]);

  useWorkspaceShortcuts({
    enabled: !isConfirmPopupMode,
    anyModalOpen,
    onNewUrl: () => {
      setMediaClipboardNotice(null);
      setDroppedUrl("");
      setManualAddOpen(true);
    },
    onFocusSearch: () => {
      setActiveModal("none");
      searchInputRef.current?.focus();
    },
    onPauseAll: () => void pauseAll(),
    onOpenSettings: () => setActiveModal("settings"),
    onOpenDiagnostics: () => {
      setDiagAutoPreview(false);
      setActiveModal("diagnostics");
    },
    onTogglePauseSelected: () => void pauseOrResumeSelected(),
    onSoftDeleteSelected: () => {
      for (const id of targetIdsForDelete()) {
        void removeWithUndo(id);
      }
    },
    onPermanentDeleteSelected: () => {
      const idSet = new Set(targetIdsForDelete());
      const targets = items.filter((r) => idSet.has(r.id));
      if (targets.length > 0) setPendingPermDelete(targets);
    },
    onEscape: () => {
      if (pendingExecOpen !== null) {
        setPendingExecOpen(null);
      } else if (pendingPermDelete.length > 0) {
        setPendingPermDelete([]);
      } else if (activeModal !== "none") {
        setActiveModal("none");
      } else if (clipboardNotice !== null) {
        dismissedClipboardUrlRef.current = clipboardNotice.display_url;
        setClipboardNotice(null);
      } else if (inspectorOpen) {
        setInspectorOpen(false);
      } else if (selectedIds.size > 1) {
        setSelectedIds(selectedId !== null ? new Set([selectedId]) : new Set());
      }
    },
  });

  const counts = useMemo(() => {
    const byState: Record<string, number> = {
      all: allItems.length,
      downloading: 0,
      completed: 0,
      paused: 0,
      needs_attention: 0,
    };
    const byCat: Record<string, number> = {
      video: 0,
      audio: 0,
      compressed: 0,
      programs: 0,
      documents: 0,
      images: 0,
    };
    for (const d of allItems) {
      if (d.state_slug === "downloading" || d.state_slug === "probing") {
        byState["downloading"] = (byState["downloading"] ?? 0) + 1;
      } else if (d.state_slug === "completed") {
        byState["completed"] = (byState["completed"] ?? 0) + 1;
      } else if (d.state_slug === "paused" || d.state_slug === "queued") {
        byState["paused"] = (byState["paused"] ?? 0) + 1;
      } else if (d.state_slug === "needs_attention" || d.state_slug === "failed") {
        byState["needs_attention"] = (byState["needs_attention"] ?? 0) + 1;
      }
      if (d.category_id in byCat) {
        byCat[d.category_id] = (byCat[d.category_id] ?? 0) + 1;
      }
    }
    return { byState, byCat };
  }, [allItems]);

  const selectedItem = useMemo(
    () => items.find((i) => i.id === selectedId) ?? null,
    [items, selectedId],
  );

  const handleOpenCompletedFile = useCallback(
    (item: DownloadSummaryDto): void => {
      if (isExecutableFilename(item.file_name)) {
        setPendingExecOpen(item);
        return;
      }
      void vortexApi.openDownloadedFile(item.id, false).catch(reportActionError);
    },
    [reportActionError],
  );

  const handleToggleTheme = (): void => {
    const next: ThemePreference = resolvedTheme === "dark" ? "light" : "dark";
    setThemePref(next);
    syncBootPrefsStorage(next, i18n.language);
    if (settings !== null) {
      void saveSettings({ ...settings, theme: next }).catch(reportActionError);
    }
  };

  const handleToggleLang = (): void => {
    const nextLang: "ar" | "en" = isAr ? "en" : "ar";
    void i18n.changeLanguage(nextLang);
    syncBootPrefsStorage(themePref, nextLang);
    if (settings !== null) {
      void saveSettings({ ...settings, language: nextLang }).catch(reportActionError);
    }
  };

  const handleDragEnter = (ev: React.DragEvent<HTMLDivElement>): void => {
    ev.preventDefault();
    dragDepthRef.current += 1;
    setIsDraggingOver(true);
  };

  const handleDragLeave = (): void => {
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setIsDraggingOver(false);
  };

  const handleDrop = (ev: React.DragEvent<HTMLDivElement>): void => {
    ev.preventDefault();
    dragDepthRef.current = 0;
    setIsDraggingOver(false);
    const text = ev.dataTransfer.getData("text/uri-list") || ev.dataTransfer.getData("text/plain");
    const firstUrl = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => DROP_URL_RE.test(l));
    if (firstUrl !== undefined) {
      setMediaClipboardNotice(null);
      setDroppedUrl(firstUrl);
      setManualAddOpen(true);
    }
  };

  const dismissClipboardNotice = (): void => {
    if (clipboardNotice !== null) {
      dismissedClipboardUrlRef.current = clipboardNotice.display_url;
      setClipboardNotice(null);
    }
  };

  return {
    i18n,
    isConfirmPopupMode,
    confirmBootState,
    themePref,
    setThemePref,
    resolvedTheme,
    activeModal,
    setActiveModal,
    diagAutoPreview,
    setDiagAutoPreview,
    manualAddOpen,
    setManualAddOpen,
    droppedUrl,
    setDroppedUrl,
    mediaClipboardNotice,
    setMediaClipboardNotice,
    clipboardNotice,
    setClipboardNotice,
    postActionCountdown,
    setPostActionCountdown,
    linkRefreshRequest,
    setLinkRefreshRequest,
    isDraggingOver,
    pendingExecOpen,
    setPendingExecOpen,
    pendingPermDelete,
    setPendingPermDelete,
    selectedIds,
    setSelectedIds,
    searchInput,
    setSearchInput,
    searchInputRef,
    items,
    selectedId,
    selectedItem,
    activeStateFilter,
    activeCategoryFilter,
    undoStack,
    lastActionError,
    degradedMode,
    stagedQueue,
    settings,
    freeDiskBytes,
    inspectorOpen,
    showConfirmModal,
    counts,
    activeCount: counts.byState["downloading"] ?? 0,
    refresh,
    refreshStagedQueue,
    saveSettings,
    setFilters,
    selectDownload,
    setInspectorOpen,
    togglePauseResumeById,
    pauseAll,
    removeWithUndo,
    removePermanent,
    undoRemoveById,
    pauseUndoTimers,
    resumeUndoTimers,
    dismissActionError,
    reportActionError,
    discardStaged,
    discardAllStaged,
    blockHostAndDiscard,
    handleOpenCompletedFile,
    handleToggleTheme,
    handleToggleLang,
    handleDragEnter,
    handleDragLeave,
    handleDrop,
    dismissClipboardNotice,
  };
}

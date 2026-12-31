/** Public FSD barrel for `features/downloads` (`INV-MOD03`, `C4-026`). */

export { VirtualizedDownloadsTable } from "./VirtualizedDownloadsTable.js";
export { WorkspaceHeader, WorkspaceSidebar } from "./WorkspaceChrome.js";
export {
  ActionErrorToast,
  PermanentDeleteDialog,
  PostActionBanner,
  UndoToastStack,
} from "./WorkspaceDialogs.js";
export { useDownloadsStore, type FilterPatch, type RowTelemetry, type UndoState } from "./store.js";
export {
  useDownloadRowTelemetry,
  useDownloadSpeedHistory,
  useGlobalSpeedTelemetry,
} from "./telemetrySelectors.js";
export { useCoreEvents } from "./useCoreEvents.js";
export {
  syncBootPrefsStorage,
  useResolvedTheme,
  useWorkspaceShortcuts,
} from "./useWorkspaceShortcuts.js";

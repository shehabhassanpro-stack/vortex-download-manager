/** Public FSD barrel for `features/downloads` (`eslint.config.mjs`). */

export { useDownloadsStore, type FilterPatch, type RowTelemetry, type UndoState } from "./store.js";
export {
  useDownloadRowTelemetry,
  useDownloadSpeedHistory,
  useGlobalSpeedTelemetry,
} from "./telemetrySelectors.js";

/**
 * Visual Canvas Stack (`SegmentBarCanvas` + `SpeedChartCanvas`) & Live Telemetry Metrics Grid
 * for `LiveInspectorDrawer` (`features/progress/InspectorMetricsGrid.tsx` — `C4-026`).
 */

import { useTranslation } from "react-i18next";
import { formatEta, formatSpeed } from "../../shared/lib/format.js";
import { SegmentBarCanvas } from "../../shared/ui/SegmentBarCanvas.js";
import { SpeedChartCanvas } from "../../shared/ui/SpeedChartCanvas.js";

export interface InspectorMetricsGridProps {
  readonly binsArray: Uint8Array;
  readonly chartSamples: readonly number[];
  readonly theme: "dark" | "light";
  readonly speedBps: number;
  readonly etaSecs: number | null;
  readonly workers: number;
  readonly concurrencyMode?: string;
  readonly protocol?: string;
  readonly supportsRange: boolean;
}

export function InspectorMetricsGrid({
  binsArray,
  chartSamples,
  theme,
  speedBps,
  etaSecs,
  workers,
  concurrencyMode,
  protocol,
  supportsRange,
}: InspectorMetricsGridProps) {
  const { t } = useTranslation();

  return (
    <div className="vtx-inspector-grid">
      <div className="vtx-inspector-visuals">
        <SegmentBarCanvas
          bins={binsArray}
          theme={theme}
          ariaLabel={t("progress.segmentBarLabel")}
        />
        <SpeedChartCanvas
          samplesBps={chartSamples}
          theme={theme}
          ariaLabel={t("progress.speedChartLabel")}
        />
      </div>

      <div className="vtx-inspector-metrics">
        <div className="vtx-metric-tile">
          <span className="vtx-metric-label">{t("progress.speed")}</span>
          <strong className="vtx-tabular vtx-status-text-cyan">{formatSpeed(speedBps)}</strong>
        </div>
        <div className="vtx-metric-tile">
          <span className="vtx-metric-label">{t("progress.eta")}</span>
          <strong className="vtx-tabular">{formatEta(etaSecs)}</strong>
        </div>
        <div className="vtx-metric-tile">
          <span className="vtx-metric-label">{t("progress.workers")}</span>
          <strong className="vtx-tabular">
            {workers}
            {concurrencyMode !== undefined && (
              <span
                className={
                  concurrencyMode === "capped"
                    ? "vtx-worker-mode vtx-worker-mode-capped"
                    : "vtx-worker-mode"
                }
              >
                (
                {concurrencyMode === "capped"
                  ? t("progress.modeCapped")
                  : concurrencyMode === "auto"
                    ? t("progress.modeAuto")
                    : t("progress.modeFixed")}
                )
              </span>
            )}
          </strong>
        </div>
        <div className="vtx-metric-tile">
          <span className="vtx-metric-label">
            {protocol !== undefined ? t("progress.protocol") : t("progress.resumeCap")}
          </span>
          <strong
            className={`vtx-ltr-isolate ${protocol === "HTTP/2" ? "vtx-status-text-cyan" : "vtx-status-text-success"}`}
            dir="ltr"
          >
            {protocol !== undefined
              ? protocol
              : supportsRange
                ? t("progress.supported")
                : t("progress.singleStream")}
          </strong>
        </div>
      </div>
    </div>
  );
}

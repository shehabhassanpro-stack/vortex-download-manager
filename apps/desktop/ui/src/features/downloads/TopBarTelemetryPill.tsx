/**
 * Isolated `10 Hz` Top-Bar Live Telemetry Pill (`C4-020` / `W4-R4-10`).
 *
 * Subscribes exclusively to `useGlobalSpeedTelemetry()` so `<App />` executes `0` re-renders
 * during 10 Hz transfer bursts.
 */

import { useTranslation } from "react-i18next";
import { formatSpeed } from "../../shared/lib/format.js";
import { SpeedSparkline } from "../../shared/ui/SpeedSparkline.js";
import { VortexLogo } from "../../shared/ui/VortexLogo.js";
import { useGlobalSpeedTelemetry } from "./telemetrySelectors.js";

export function TopBarBrandTelemetry() {
  const { t } = useTranslation();
  const { history, activeBps, activeCount } = useGlobalSpeedTelemetry();

  return (
    <div className="vtx-brand-cluster">
      <VortexLogo size={32} spinning={activeCount > 0} />
      <div className="vtx-brand-text">
        <strong className="vtx-brand-name">{t("app.title")}</strong>
        <span className="vtx-brand-sub">{t("app.brandSub")}</span>
      </div>

      <div
        className={`vtx-telemetry-pill ${activeCount > 0 ? "vtx-telemetry-active" : ""}`}
        aria-live="off"
      >
        <span className="vtx-telemetry-speed vtx-tabular">
          {activeCount > 0 ? formatSpeed(activeBps) : t("app.idle")}
        </span>
        <SpeedSparkline samples={history} />
      </div>
    </div>
  );
}

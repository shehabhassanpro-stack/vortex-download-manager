/**
 * Self-Health Status Card Grid for `DiagnosticsPanel` (`features/diagnostics/HealthGrid.tsx` — `C4-026`).
 */

import { useTranslation } from "react-i18next";
import type { HealthStatusDto } from "../../bindings/client.js";
import { formatBytes } from "../../shared/lib/format.js";
import {
  IconAlertTriangle,
  IconCable,
  IconCheckCircle,
  IconDatabase,
  IconGlobe,
  IconHardDrive,
  IconShieldAlert,
} from "../../shared/ui/icons.js";

export function HealthGrid({ health }: { readonly health: HealthStatusDto }) {
  const { t } = useTranslation();
  const coreHealthy = health.core_ok && health.db_ok;

  return (
    <div className="vtx-health-grid">
      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <IconDatabase size={14} /> {t("diagnostics.coreSqliteLabel")}
        </div>
        <strong
          data-testid="diag-core-status"
          className={`vtx-health-value ${coreHealthy ? "vtx-status-text-success" : "vtx-status-text-danger"}`}
        >
          {coreHealthy ? (
            <>
              <IconCheckCircle size={15} /> {t("diagnostics.healthyWal")}
            </>
          ) : (
            <>
              <IconAlertTriangle size={15} /> {t("diagnostics.degradedStatus")}
            </>
          )}
        </strong>
      </div>

      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <IconCable size={14} /> {t("diagnostics.pipeLabel")}
        </div>
        <strong
          className={`vtx-health-value ${health.pipe_ok ? "vtx-status-text-success" : "vtx-status-text-warning"}`}
        >
          {health.pipe_ok ? (
            <>
              <IconCheckCircle size={15} /> {t("diagnostics.pipeActive")}
            </>
          ) : (
            <>
              <IconAlertTriangle size={15} /> {t("diagnostics.pipeOffline")}
            </>
          )}
        </strong>
      </div>

      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <IconHardDrive size={14} /> {t("diagnostics.freeDiskLabel")}
        </div>
        <strong className="vtx-health-value vtx-tabular">
          {formatBytes(health.free_disk_bytes)}
        </strong>
      </div>

      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <IconShieldAlert size={14} /> {t("diagnostics.quarantinedLabel")}
        </div>
        <strong
          data-testid="diag-quarantined-records"
          className={`vtx-health-value vtx-tabular ${health.quarantined_records > 0 ? "vtx-status-text-warning" : "vtx-status-text-success"}`}
        >
          {health.quarantined_records > 0
            ? t("diagnostics.quarantinedCount", { count: health.quarantined_records })
            : t("diagnostics.quarantinedNone")}
        </strong>
      </div>

      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <IconGlobe size={14} /> {t("diagnostics.browsersLabel")}
        </div>
        <div className="vtx-browser-badges">
          {health.browsers.map((b) => (
            <span
              key={b.browser}
              className={`vtx-pill ${b.registered ? "vtx-pill-success" : "vtx-pill-warning"}`}
            >
              {b.browser}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}

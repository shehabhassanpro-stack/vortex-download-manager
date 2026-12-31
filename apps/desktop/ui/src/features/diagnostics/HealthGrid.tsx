/**
 * Self-Health Status Card Grid for `DiagnosticsPanel` (`features/diagnostics/HealthGrid.tsx` — `C4-026`).
 */

import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Cable,
  CheckCircle2,
  Database,
  Globe,
  HardDrive,
  ShieldAlert,
} from "lucide-react";
import type { HealthStatusDto } from "../../bindings/client.js";
import { formatBytes } from "../../shared/lib/format.js";

export function HealthGrid({ health }: { readonly health: HealthStatusDto }) {
  const { t } = useTranslation();
  const coreHealthy = health.core_ok && health.db_ok;

  return (
    <div className="vtx-health-grid">
      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <Database size={14} aria-hidden="true" /> {t("diagnostics.coreSqliteLabel")}
        </div>
        <strong
          data-testid="diag-core-status"
          className={`vtx-health-value ${coreHealthy ? "vtx-status-text-success" : "vtx-status-text-danger"}`}
        >
          {coreHealthy ? (
            <>
              <CheckCircle2 size={15} aria-hidden="true" /> {t("diagnostics.healthyWal")}
            </>
          ) : (
            <>
              <AlertTriangle size={15} aria-hidden="true" /> {t("diagnostics.degradedStatus")}
            </>
          )}
        </strong>
      </div>

      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <Cable size={14} aria-hidden="true" /> {t("diagnostics.pipeLabel")}
        </div>
        <strong
          className={`vtx-health-value ${health.pipe_ok ? "vtx-status-text-success" : "vtx-status-text-warning"}`}
        >
          {health.pipe_ok ? (
            <>
              <CheckCircle2 size={15} aria-hidden="true" /> {t("diagnostics.pipeActive")}
            </>
          ) : (
            <>
              <AlertTriangle size={15} aria-hidden="true" /> {t("diagnostics.pipeOffline")}
            </>
          )}
        </strong>
      </div>

      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <HardDrive size={14} aria-hidden="true" /> {t("diagnostics.freeDiskLabel")}
        </div>
        <strong className="vtx-health-value vtx-tabular">
          {formatBytes(health.free_disk_bytes)}
        </strong>
      </div>

      <div className="vtx-health-card">
        <div className="vtx-health-label">
          <ShieldAlert size={14} aria-hidden="true" /> {t("diagnostics.quarantinedLabel")}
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
          <Globe size={14} aria-hidden="true" /> {t("diagnostics.browsersLabel")}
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

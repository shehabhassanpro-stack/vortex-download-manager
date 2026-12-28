/**
 * Memoized WAI-ARIA 1.2 `role="row"` with `5` `role="gridcell"` columns & `10 Hz` leaf isolation
 * (`C4-020`, `C4-021`, `C4-018`).
 *
 * Subscribes exclusively to `useDownloadRowTelemetry(item.id)` so non-downloading rows perform
 * `0` re-renders during 10 Hz bursts, and separates all action `<button>`s inside their own
 * `role="gridcell"` (`0` `nested-interactive` violations).
 */

import { memo, type KeyboardEvent, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { Activity, ExternalLink, FolderOpen, Pause, Play, RefreshCw, Trash2 } from "lucide-react";
import type { DownloadSummaryDto } from "../../bindings/client.js";
import { formatBytes, formatEta, formatSpeed } from "../../shared/lib/format.js";
import { isExecutableFilename } from "../../shared/security/executable-policy.js";
import { FileTypeBadge } from "../../shared/ui/FileTypeBadge.js";
import { useDownloadRowTelemetry } from "./telemetrySelectors.js";

export interface DownloadGridRowProps {
  readonly item: DownloadSummaryDto;
  readonly index: number;
  readonly startPx: number;
  readonly isSelected: boolean;
  readonly isFocused: boolean;
  readonly onRowClick: (
    index: number,
    item: DownloadSummaryDto,
    ev: MouseEvent<HTMLDivElement>,
  ) => void;
  readonly onRowKeyDown: (
    index: number,
    item: DownloadSummaryDto,
    ev: KeyboardEvent<HTMLDivElement>,
  ) => void;
  readonly onInspectProgress: (id: string) => void;
  readonly onTogglePauseResume: (item: DownloadSummaryDto) => void;
  readonly onRefreshLink?: (item: DownloadSummaryDto) => void;
  readonly onRevealInFolder?: (id: string) => void;
  readonly onOpenFile?: (item: DownloadSummaryDto) => void;
  readonly onDelete: (id: string) => void;
}

function statusToneSuffix(stateSlug: string): "success" | "warning" | "danger" | "active" {
  if (stateSlug === "completed") return "success";
  if (stateSlug === "needs_attention" || stateSlug === "paused") return "warning";
  if (stateSlug === "failed") return "danger";
  return "active";
}

export const DownloadGridRow = memo(function DownloadGridRow({
  item,
  index,
  startPx,
  isSelected,
  isFocused,
  onRowClick,
  onRowKeyDown,
  onInspectProgress,
  onTogglePauseResume,
  onRefreshLink,
  onRevealInFolder,
  onOpenFile,
  onDelete,
}: DownloadGridRowProps) {
  const { t } = useTranslation();
  const live = useDownloadRowTelemetry(item.id);

  const stateSlug = live?.state_slug ?? item.state_slug;
  const downloadedBytes = live?.downloaded_bytes ?? item.downloaded_bytes;
  const totalSize = live?.total_size ?? item.total_size;
  const speedBps = live?.speed_fast_bps ?? item.speed_bps;
  const etaSecs = live !== undefined ? live.eta_secs : item.eta_secs;

  const isCompleted = stateSlug === "completed";
  const isDownloading = stateSlug === "downloading";
  const isExecCompleted = isCompleted && isExecutableFilename(item.file_name);
  const canRefreshLink =
    stateSlug === "needs_attention" ||
    item.error?.suggestedActions.includes("RefreshLink") === true;

  const pct = isCompleted
    ? 100
    : totalSize !== null && totalSize > 0
      ? Math.min(100, Math.round((downloadedBytes / totalSize) * 100))
      : 0;

  const tone = statusToneSuffix(stateSlug);
  const stateLabel = t(`states.${stateSlug}`, { defaultValue: stateSlug });

  return (
    <div
      role="row"
      aria-rowindex={index + 1}
      aria-selected={isSelected}
      tabIndex={isFocused ? 0 : -1}
      data-row-index={index}
      className={`vtx-row vtx-row-virtual ${isSelected ? "vtx-row-selected" : ""}`}
      ref={(el) => {
        if (el !== null) {
          el.style.transform = `translateY(${startPx}px)`;
        }
      }}
      onClick={(ev) => onRowClick(index, item, ev)}
      onDoubleClick={() => {
        if (isCompleted && onOpenFile !== undefined) {
          onOpenFile(item);
        } else {
          onInspectProgress(item.id);
        }
      }}
      onKeyDown={(ev) => onRowKeyDown(index, item, ev)}
    >
      {/* Col 1: Semantic File Badge + Filename + URL/Error */}
      <div role="gridcell" className="vtx-row-file">
        <FileTypeBadge categoryId={item.category_id} fileName={item.file_name} size="md" />
        <div className="vtx-min-w-0">
          <div className="vtx-row-filename" title={item.file_name}>
            {item.file_name}
          </div>
          <div className="vtx-row-meta">
            {item.error !== null ? (
              <span className="vtx-ltr-isolate vtx-status-text-warning" dir="ltr">
                {item.error.code}
              </span>
            ) : (
              <span className="vtx-ltr-isolate" dir="ltr">
                {item.display_url}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Col 2: Size */}
      <div role="gridcell" className="vtx-tabular vtx-row-size">
        {formatBytes(totalSize)}
      </div>

      {/* Col 3: Glowing Progress + Status */}
      <div role="gridcell" className="vtx-row-progress">
        <div className="vtx-progress-track">
          <div
            className={`vtx-progress-fill vtx-progress-fill-${tone} ${isDownloading ? "vtx-progress-glow" : ""}`}
            ref={(el) => {
              if (el !== null) {
                el.style.inlineSize = `${pct}%`;
              }
            }}
          />
        </div>
        <div className="vtx-row-progress-meta vtx-tabular">
          <span className={`vtx-status-text-${tone}`}>{stateLabel}</span>
          <span>{pct}%</span>
        </div>
      </div>

      {/* Col 4: Speed & ETA */}
      <div role="gridcell" className="vtx-row-telemetry vtx-tabular">
        <div
          className={`vtx-row-speed ${isDownloading ? "vtx-status-text-cyan" : "vtx-status-text-muted"}`}
        >
          {isDownloading ? formatSpeed(speedBps) : "—"}
        </div>
        <div className="vtx-row-eta">{isDownloading ? formatEta(etaSecs) : ""}</div>
      </div>

      {/* Col 5: Interactive Actions (isolated in gridcell — 0 nested-interactive violations) */}
      <div role="gridcell" className="vtx-row-actions">
        {canRefreshLink && onRefreshLink !== undefined && (
          <button
            type="button"
            className="vtx-icon-btn"
            data-testid="btn-row-refresh-link"
            title={t("errors.actions.RefreshLink")}
            aria-label={t("errors.actions.RefreshLink")}
            onClick={(ev) => {
              ev.stopPropagation();
              onRefreshLink(item);
            }}
          >
            <RefreshCw size={14} aria-hidden="true" />
          </button>
        )}

        {!isCompleted && (
          <button
            type="button"
            className="vtx-icon-btn"
            title={isDownloading ? t("toolbar.pause") : t("toolbar.resume")}
            aria-label={isDownloading ? t("toolbar.pause") : t("toolbar.resume")}
            onClick={(ev) => {
              ev.stopPropagation();
              onTogglePauseResume(item);
            }}
          >
            {isDownloading ? (
              <Pause size={14} aria-hidden="true" />
            ) : (
              <Play size={14} aria-hidden="true" />
            )}
          </button>
        )}

        {/* TH-23 (`C4-018`): Completed executables promote [Reveal in Folder] FIRST as primary CTA */}
        {isExecCompleted && onRevealInFolder !== undefined && (
          <button
            type="button"
            className="vtx-icon-btn vtx-icon-btn-primary"
            title={t("toolbar.openFolder")}
            aria-label={t("toolbar.openFolder")}
            onClick={(ev) => {
              ev.stopPropagation();
              onRevealInFolder(item.id);
            }}
          >
            <FolderOpen size={14} aria-hidden="true" />
          </button>
        )}

        {isCompleted && onOpenFile !== undefined && (
          <button
            type="button"
            className="vtx-icon-btn"
            title={t("toolbar.openFile")}
            aria-label={t("toolbar.openFile")}
            onClick={(ev) => {
              ev.stopPropagation();
              onOpenFile(item);
            }}
          >
            <ExternalLink size={14} aria-hidden="true" />
          </button>
        )}

        {!isExecCompleted && onRevealInFolder !== undefined && (
          <button
            type="button"
            className="vtx-icon-btn"
            title={t("toolbar.openFolder")}
            aria-label={t("toolbar.openFolder")}
            onClick={(ev) => {
              ev.stopPropagation();
              onRevealInFolder(item.id);
            }}
          >
            <FolderOpen size={14} aria-hidden="true" />
          </button>
        )}

        <button
          type="button"
          className="vtx-icon-btn"
          title={t("toolbar.inspect")}
          aria-label={t("toolbar.inspect")}
          onClick={(ev) => {
            ev.stopPropagation();
            onInspectProgress(item.id);
          }}
        >
          <Activity size={14} aria-hidden="true" />
        </button>

        <button
          type="button"
          className="vtx-icon-btn vtx-icon-btn-danger"
          title={t("toolbar.delete")}
          aria-label={t("toolbar.delete")}
          onClick={(ev) => {
            ev.stopPropagation();
            onDelete(item.id);
          }}
        >
          <Trash2 size={14} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
});

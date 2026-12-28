/**
 * `60 FPS` WAI-ARIA 1.2 `role="grid"` Virtualized Downloads Table (`@tanstack/react-virtual`)
 * (`C4-021` / `W4-R4-11`, `C4-033`).
 *
 * - Uses `DOWNLOAD_ROW_HEIGHT_PX` (`56`) from `@vortex/design-tokens`.
 * - WAI-ARIA `role="grid"` -> `role="rowgroup"` -> `role="row"` -> `5` `role="gridcell"`s.
 * - Single roving `tabIndex={0}` with `ArrowDown`/`ArrowUp`/`Home`/`End`, `Ctrl+Click`/`Shift+Click`/
 *   `Ctrl+A` multi-selection, and `target === currentTarget`-guarded `Enter` (`Design-System.md §5.2`).
 */

import { useVirtualizer } from "@tanstack/react-virtual";
import { DOWNLOAD_ROW_HEIGHT_PX } from "@vortex/design-tokens";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
} from "react";
import { useTranslation } from "react-i18next";
import { Plus, ShieldCheck } from "lucide-react";
import type { DownloadSummaryDto } from "../../bindings/client.js";
import { VortexLogo } from "../../shared/ui/VortexLogo.js";
import { DownloadGridRow } from "./DownloadGridRow.js";

interface VirtualizedDownloadsTableProps {
  readonly items: readonly DownloadSummaryDto[];
  readonly selectedId: string | null;
  readonly selectedIds?: ReadonlySet<string>;
  readonly onSelect: (id: string) => void;
  readonly onSelectionChange?: (ids: ReadonlySet<string>, primaryId: string | null) => void;
  readonly onInspectProgress: (id: string) => void;
  readonly onTogglePauseResume: (item: DownloadSummaryDto) => void;
  readonly onRefreshLink?: (item: DownloadSummaryDto) => void;
  readonly onRevealInFolder?: (id: string) => void;
  readonly onOpenFile?: (item: DownloadSummaryDto) => void;
  readonly onDelete: (id: string) => void;
  readonly onAddFirstUrl?: () => void;
}

export function VirtualizedDownloadsTable({
  items,
  selectedId,
  selectedIds: controlledSelectedIds,
  onSelect,
  onSelectionChange,
  onInspectProgress,
  onTogglePauseResume,
  onRefreshLink,
  onRevealInFolder,
  onOpenFile,
  onDelete,
  onAddFirstUrl,
}: VirtualizedDownloadsTableProps) {
  const { t } = useTranslation();
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [internalSelected, setInternalSelected] = useState<ReadonlySet<string>>(() =>
    selectedId !== null ? new Set([selectedId]) : new Set(),
  );
  const [focusedIndex, setFocusedIndex] = useState(0);
  const anchorIndexRef = useRef(0);

  const activeSelectedIds: ReadonlySet<string> =
    controlledSelectedIds !== undefined && controlledSelectedIds.size > 0
      ? controlledSelectedIds
      : internalSelected.size > 0
        ? internalSelected
        : selectedId !== null
          ? new Set([selectedId])
          : new Set();

  useEffect(() => {
    if (items.length === 0) {
      setFocusedIndex(0);
    } else if (focusedIndex >= items.length) {
      setFocusedIndex(items.length - 1);
    }
  }, [focusedIndex, items.length]);

  const commitSelection = useCallback(
    (nextSet: ReadonlySet<string>, primaryId: string | null): void => {
      setInternalSelected(nextSet);
      if (onSelectionChange !== undefined) {
        onSelectionChange(nextSet, primaryId);
      } else if (primaryId !== null) {
        onSelect(primaryId);
      }
    },
    [onSelect, onSelectionChange],
  );

  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => DOWNLOAD_ROW_HEIGHT_PX,
    overscan: 6,
  });

  const focusRowAt = useCallback(
    (nextIndex: number, extendRange: boolean): void => {
      if (items.length === 0) return;
      const clamped = Math.max(0, Math.min(items.length - 1, nextIndex));
      const targetItem = items[clamped];
      if (targetItem === undefined) return;

      setFocusedIndex(clamped);
      virtualizer.scrollToIndex(clamped, { align: "auto" });

      if (extendRange) {
        const start = Math.min(anchorIndexRef.current, clamped);
        const end = Math.max(anchorIndexRef.current, clamped);
        const nextSet = new Set<string>();
        for (let i = start; i <= end; i += 1) {
          const row = items[i];
          if (row !== undefined) nextSet.add(row.id);
        }
        commitSelection(nextSet, targetItem.id);
      } else {
        anchorIndexRef.current = clamped;
        commitSelection(new Set([targetItem.id]), targetItem.id);
      }

      const focusEl = (): void => {
        const rowEl = scrollRef.current?.querySelector<HTMLElement>(
          `[data-row-index="${clamped}"]`,
        );
        rowEl?.focus();
      };
      if (typeof queueMicrotask === "function") {
        queueMicrotask(focusEl);
      } else {
        focusEl();
      }
    },
    [commitSelection, items, virtualizer],
  );

  const handleRowClick = useCallback(
    (index: number, item: DownloadSummaryDto, ev: MouseEvent<HTMLDivElement>): void => {
      setFocusedIndex(index);
      if (ev.shiftKey) {
        const start = Math.min(anchorIndexRef.current, index);
        const end = Math.max(anchorIndexRef.current, index);
        const rangeSet = new Set<string>(activeSelectedIds);
        for (let i = start; i <= end; i += 1) {
          const row = items[i];
          if (row !== undefined) rangeSet.add(row.id);
        }
        commitSelection(rangeSet, item.id);
      } else if (ev.ctrlKey || ev.metaKey) {
        const toggled = new Set<string>(activeSelectedIds);
        if (toggled.has(item.id)) {
          toggled.delete(item.id);
        } else {
          toggled.add(item.id);
        }
        anchorIndexRef.current = index;
        commitSelection(toggled, item.id);
      } else {
        anchorIndexRef.current = index;
        commitSelection(new Set([item.id]), item.id);
      }
    },
    [activeSelectedIds, commitSelection, items],
  );

  const handleRowKeyDown = useCallback(
    (index: number, item: DownloadSummaryDto, ev: KeyboardEvent<HTMLDivElement>): void => {
      if (ev.key === "Enter") {
        // Strictly ignore Enter fired on nested action buttons inside gridcell (`C4-021`)!
        if (ev.target !== ev.currentTarget) return;
        ev.preventDefault();
        if (item.state_slug === "completed" && onOpenFile !== undefined) {
          onOpenFile(item);
        } else {
          onInspectProgress(item.id);
        }
        return;
      }

      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        focusRowAt(index + 1, ev.shiftKey);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        focusRowAt(index - 1, ev.shiftKey);
      } else if (ev.key === "Home") {
        ev.preventDefault();
        focusRowAt(0, ev.shiftKey);
      } else if (ev.key === "End") {
        ev.preventDefault();
        focusRowAt(items.length - 1, ev.shiftKey);
      } else if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "a") {
        ev.preventDefault();
        const allIds = new Set(items.map((r) => r.id));
        commitSelection(allIds, item.id);
      }
    },
    [commitSelection, focusRowAt, items, onInspectProgress, onOpenFile],
  );

  if (items.length === 0) {
    return (
      <div className="vtx-empty-state" role="status">
        <div className="vtx-empty-orbital" aria-hidden="true">
          <div className="vtx-empty-ring vtx-empty-ring-outer" />
          <div className="vtx-empty-ring vtx-empty-ring-inner" />
          <VortexLogo size={64} />
        </div>
        <h2 className="vtx-empty-title">{t("empty.title")}</h2>
        <p className="vtx-empty-subtitle">{t("empty.subtitle")}</p>
        {onAddFirstUrl !== undefined && (
          <button type="button" className="vtx-btn vtx-btn-primary" onClick={onAddFirstUrl}>
            <Plus size={16} aria-hidden="true" />
            <span>{t("empty.ctaAdd")}</span>
          </button>
        )}
        <div className="vtx-empty-pill">
          <ShieldCheck size={14} aria-hidden="true" />
          <span>{t("empty.braveHint")}</span>
        </div>
      </div>
    );
  }

  const virtualRows = virtualizer.getVirtualItems();
  const totalHeightPx = Math.max(
    virtualizer.getTotalSize(),
    items.length * DOWNLOAD_ROW_HEIGHT_PX,
    DOWNLOAD_ROW_HEIGHT_PX,
  );
  // SSR / unmeasured fallback: render capped top 20 rows until viewport geometry is measured
  const renderedIndices: readonly { readonly index: number; readonly start: number }[] =
    virtualRows.length > 0
      ? virtualRows.map((v) => ({ index: v.index, start: v.start }))
      : items.slice(0, 20).map((_, idx) => ({ index: idx, start: idx * DOWNLOAD_ROW_HEIGHT_PX }));

  return (
    <div
      ref={scrollRef}
      role="grid"
      aria-label={t("nav.all")}
      aria-multiselectable="true"
      aria-rowcount={items.length}
      aria-colcount={5}
      className="vtx-table-viewport"
    >
      <div
        role="rowgroup"
        className="vtx-virtual-track"
        ref={(el) => {
          if (el !== null) {
            el.style.blockSize = `${totalHeightPx}px`;
          }
        }}
      >
        {renderedIndices.map(({ index, start }) => {
          const item = items[index];
          if (item === undefined) return null;
          return (
            <DownloadGridRow
              key={item.id}
              item={item}
              index={index}
              startPx={start}
              isSelected={activeSelectedIds.has(item.id)}
              isFocused={index === focusedIndex}
              onRowClick={handleRowClick}
              onRowKeyDown={handleRowKeyDown}
              onInspectProgress={onInspectProgress}
              onTogglePauseResume={onTogglePauseResume}
              {...(onRefreshLink !== undefined ? { onRefreshLink } : {})}
              {...(onRevealInFolder !== undefined ? { onRevealInFolder } : {})}
              {...(onOpenFile !== undefined ? { onOpenFile } : {})}
              onDelete={onDelete}
            />
          );
        })}
      </div>
    </div>
  );
}

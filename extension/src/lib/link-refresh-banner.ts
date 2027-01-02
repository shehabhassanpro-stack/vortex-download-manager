/**
 * Calm Bilingual (`en` LTR / `ar` RTL) Link-Refresh Popup Banner Renderer (`P2-T11` / `C4-052`).
 *
 * Security & WCAG 2.2 AA guarantees:
 * - Strict `document.createElement` + `textContent` (zero `innerHTML`)
 * - Strips `TH-30` bidi override/isolate controls (`\u202A-\u202E`, `\u2066-\u2069`)
 * - Wraps filenames/URLs in `<bdi dir="auto">` with isolated directionality
 * - Gives every Cancel button a contextual `aria-label` & enforces `event.isTrusted`
 * - Restores keyboard focus cleanly when a row is cancelled
 */

import { isHtmlElement } from "./dom-guards";
import type { ExtensionMessages } from "./i18n";
import type { PendingLinkRefreshEntry } from "./link-refresh-state";

const BIDI_CONTROL_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;

function stripBidiControls(input: string): string {
  return input.replace(BIDI_CONTROL_RE, "");
}

export function renderLinkRefreshBanner(
  doc: Document,
  cardEl: HTMLElement | null,
  listEl: HTMLElement | null,
  entries: readonly PendingLinkRefreshEntry[],
  msg: Pick<ExtensionMessages, "linkRefreshCancelBtn" | "linkRefreshCancelAria">,
  onCancel: (downloadId: string) => void,
  focusRestoreIndex?: number,
): void {
  if (cardEl === null || listEl === null) {
    return;
  }
  if (entries.length === 0) {
    cardEl.hidden = true;
    listEl.replaceChildren();
    if (focusRestoreIndex !== undefined) {
      const fallback = doc.getElementById?.("capture-toggle");
      if (isHtmlElement(fallback)) fallback.focus?.();
    }
    return;
  }
  cardEl.hidden = false;
  const frag = doc.createDocumentFragment();
  const cancelButtons: HTMLButtonElement[] = [];

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry === undefined) continue;

    const row = doc.createElement("div");
    row.className = "refresh-row";

    const safeName = stripBidiControls(entry.expectedName || entry.referrerUrl || entry.downloadId);
    const nameEl = doc.createElement("bdi");
    nameEl.dir = "auto";
    nameEl.className = "refresh-name";
    nameEl.textContent = safeName;
    nameEl.title = stripBidiControls(entry.referrerUrl);

    const cancelBtn = doc.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn-refresh-cancel";
    cancelBtn.textContent = msg.linkRefreshCancelBtn;
    cancelBtn.setAttribute("aria-label", msg.linkRefreshCancelAria(safeName));
    cancelBtn.addEventListener("click", (ev) => {
      if (!ev.isTrusted) {
        return;
      }
      onCancel(entry.downloadId);
    });
    cancelButtons.push(cancelBtn);

    row.append(nameEl, cancelBtn);
    frag.append(row);
  }
  listEl.replaceChildren(frag);

  if (focusRestoreIndex !== undefined && cancelButtons.length > 0) {
    const targetIdx = Math.min(Math.max(0, focusRestoreIndex), cancelButtons.length - 1);
    cancelButtons[targetIdx]?.focus?.();
  }
}

/**
 * Calm Bilingual (`en` LTR / `ar` RTL) Link-Refresh Popup Banner Renderer (`P2-T11`).
 *
 * Uses strict `document.createElement` + `textContent` (zero `innerHTML`) and enforces
 * `event.isTrusted` on every Cancel button click.
 */

import type { ExtensionMessages } from "./i18n";
import type { PendingLinkRefreshEntry } from "./link-refresh-state";

export function renderLinkRefreshBanner(
  doc: Document,
  cardEl: HTMLElement | null,
  listEl: HTMLElement | null,
  entries: readonly PendingLinkRefreshEntry[],
  msg: Pick<ExtensionMessages, "linkRefreshCancelBtn">,
  onCancel: (downloadId: string) => void,
): void {
  if (cardEl === null || listEl === null) {
    return;
  }
  if (entries.length === 0) {
    cardEl.hidden = true;
    listEl.replaceChildren();
    return;
  }
  cardEl.hidden = false;
  const frag = doc.createDocumentFragment();
  for (const entry of entries) {
    const row = doc.createElement("div");
    row.className = "refresh-row";

    const nameEl = doc.createElement("span");
    nameEl.className = "refresh-name";
    nameEl.textContent = entry.expectedName || entry.referrerUrl || entry.downloadId;
    nameEl.title = entry.referrerUrl;

    const cancelBtn = doc.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn-refresh-cancel";
    cancelBtn.textContent = msg.linkRefreshCancelBtn;
    cancelBtn.addEventListener("click", (ev) => {
      if (!ev.isTrusted) {
        return;
      }
      onCancel(entry.downloadId);
    });

    row.append(nameEl, cancelBtn);
    frag.append(row);
  }
  listEl.replaceChildren(frag);
}

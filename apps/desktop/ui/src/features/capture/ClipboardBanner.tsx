/**
 * Calm Clipboard URL Detection Banner (`P2-T15`, `ADR-019`, `SADD §15.6`).
 *
 * Non-intrusive, OKLCH-styled, 100% Logical Properties bilingual EN (LTR) / AR (RTL) notice.
 * Displays ONLY the redacted `displayUrl` (never raw query tokens) and requires explicit user
 * confirmation via `[Add Download]` (prefilling the Add-Download modal) or `[Dismiss]`.
 */

import { useTranslation } from "react-i18next";
import { Clipboard, Film, Plus, X } from "lucide-react";
import type { ClipboardMediaKind, ClipboardUrlDetectedDto } from "../../bindings/client.js";

export interface ClipboardBannerProps {
  readonly item: ClipboardUrlDetectedDto;
  readonly onAddDownload: (item: ClipboardUrlDetectedDto) => void;
  readonly onDismiss: () => void;
}

function mediaBadgeKey(mediaKind: ClipboardMediaKind | null): string {
  switch (mediaKind) {
    case "youtube_video":
      return "clipboard.badgeYoutube";
    case "youtube_shorts":
      return "clipboard.badgeYoutubeShorts";
    case "youtube_playlist":
      return "clipboard.badgeYoutubePlaylist";
    case "youtube_music":
      return "clipboard.badgeYoutubeMusic";
    case "hls_manifest":
      return "clipboard.badgeHls";
    case "dash_manifest":
      return "clipboard.badgeDash";
    default:
      return "clipboard.badgeFile";
  }
}

export function ClipboardBanner({ item, onAddDownload, onDismiss }: ClipboardBannerProps) {
  const { t } = useTranslation();
  const isMedia = item.kind === "media_url";
  const titleKey = isMedia ? "clipboard.titleMedia" : "clipboard.titleFile";
  const badgeText = isMedia ? t(mediaBadgeKey(item.mediaKind)) : t("clipboard.badgeFile");

  return (
    <section
      role="region"
      aria-label={t("clipboard.bannerAria")}
      aria-live="polite"
      className="vtx-clipboard-banner"
      data-testid="clipboard-banner"
    >
      <div className="vtx-clipboard-banner-main">
        <span className="vtx-clipboard-banner-icon" aria-hidden="true">
          {isMedia ? <Film size={16} /> : <Clipboard size={16} />}
        </span>

        <div className="vtx-clipboard-banner-copy">
          <div className="vtx-clipboard-banner-head">
            <span className="vtx-clipboard-banner-title">{t(titleKey)}</span>
            <span className="vtx-clipboard-banner-badge">{badgeText}</span>
          </div>
          <div className="vtx-clipboard-banner-meta">
            {item.suggestedFilename !== null && item.suggestedFilename.length > 0 && (
              <span className="vtx-clipboard-banner-filename vtx-ltr-isolate">
                {item.suggestedFilename}
              </span>
            )}
            <span className="vtx-clipboard-banner-url vtx-ltr-isolate" title={item.displayUrl}>
              {item.displayUrl}
            </span>
          </div>
        </div>
      </div>

      <div className="vtx-clipboard-banner-actions">
        <button
          type="button"
          className="vtx-btn vtx-btn-primary"
          data-testid="clipboard-add-download"
          onClick={() => onAddDownload(item)}
        >
          <Plus size={14} aria-hidden="true" />
          <span>{t("clipboard.addDownload")}</span>
        </button>
        <button
          type="button"
          className="vtx-btn"
          data-testid="clipboard-dismiss"
          onClick={onDismiss}
        >
          <X size={14} aria-hidden="true" />
          <span>{t("clipboard.dismiss")}</span>
        </button>
      </div>
    </section>
  );
}

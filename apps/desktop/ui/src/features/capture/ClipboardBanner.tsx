/**
 * Calm Clipboard URL Detection Banner (`P2-T15`, `ADR-019`, `SADD §15.6`, `C4-023`).
 *
 * Non-intrusive, OKLCH-styled, 100% Logical Properties bilingual EN (LTR) / AR (RTL) notice.
 * Displays ONLY the redacted `display_url` (`dir="ltr"` isolated) and requires explicit user
 * confirmation via `[Add Download]` or `[Dismiss]`.
 */

import { useTranslation } from "react-i18next";
import type { ClipboardMediaKind, ClipboardUrlDetectedDto } from "../../bindings/client.js";
import { IconClipboard, IconClose, IconFileVideo, IconPlus } from "../../shared/ui/icons.js";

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
  const badgeText = isMedia ? t(mediaBadgeKey(item.media_kind)) : t("clipboard.badgeFile");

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
          {isMedia ? <IconFileVideo size={16} /> : <IconClipboard size={16} />}
        </span>

        <div className="vtx-clipboard-banner-copy">
          <div className="vtx-clipboard-banner-head">
            <span className="vtx-clipboard-banner-title">{t(titleKey)}</span>
            <span className="vtx-clipboard-banner-badge">{badgeText}</span>
          </div>
          <div className="vtx-clipboard-banner-meta">
            {item.suggested_filename !== null && item.suggested_filename.length > 0 && (
              <span className="vtx-clipboard-banner-filename vtx-ltr-isolate" dir="ltr">
                {item.suggested_filename}
              </span>
            )}
            <span
              className="vtx-clipboard-banner-url vtx-ltr-isolate"
              dir="ltr"
              title={item.display_url}
            >
              {item.display_url}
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
          <IconPlus size={14} />
          <span>{t("clipboard.addDownload")}</span>
        </button>
        <button
          type="button"
          className="vtx-btn"
          data-testid="clipboard-dismiss"
          onClick={onDismiss}
        >
          <IconClose size={14} />
          <span>{t("clipboard.dismiss")}</span>
        </button>
      </div>
    </section>
  );
}

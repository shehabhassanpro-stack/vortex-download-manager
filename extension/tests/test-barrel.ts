/**
 * Test-only barrel relocated from `extension/src/index.ts` (`C4-049`).
 *
 * Keeps production `extension/src/` free of zero-production-caller barrel exports while giving
 * `extension/tests/*.test.ts` ergonomic access to internal modules under test.
 */

export { createBackgroundMessageHandler } from "../src/lib/background-router";
export { buildOriginSafeBatchItems, dispatchOriginSafeBatch } from "../src/lib/batch-dispatch";
export {
  AhoCorasickMatcher,
  MAX_BATCH_ENVELOPE_BYTES,
  MAX_BATCH_LINKS,
  createBatchLinkMatcher,
  extractPlainTextDownloadUrls,
  scanLinksInScope,
} from "../src/lib/batch-grabber";
export {
  CaptureDecisionEngine,
  DEFAULT_CAPTURE_RULES,
  ReversedLabelRadixTrie,
} from "../src/lib/capture-engine";
export { parseContentDisposition } from "../src/lib/content-disposition";
export {
  CONTEXT_MENU_GRAB_ALL_ID,
  CONTEXT_MENU_GRAB_SELECTED_ID,
  CONTEXT_MENU_LINK_ID,
  buildVortexContextMenuSpecs,
  registerVortexContextMenus,
  updateVortexContextMenuTitles,
  type ContextMenusApiLike,
} from "../src/lib/context-menus";
export { collectMergedCookies, deriveTopLevelSite } from "../src/lib/cookies";
export {
  FIREFOX_CAPTURE_EXTRA_INFO,
  FIREFOX_CAPTURE_TYPES,
  FIREFOX_CAPTURE_URLS,
  handleFirefoxHeadersReceived,
  registerFirefoxBlockingCapture,
  type FirefoxCaptureDeps,
  type FirefoxHeadersReceivedDetails,
  type FirefoxWebRequestApiLike,
} from "../src/lib/firefox-capture";
export {
  formatFriendlyError,
  formatOptionSize,
  formatVideoDuration,
  getCachedExcludedHostTrie,
  isUrlEligibleForCaptureRules,
  mediaKindLabel,
  normalizeMime,
} from "../src/lib/format-utils";
export {
  DEFAULT_LOCALE,
  applyDocumentLocale,
  getMessages,
  localeDirection,
  normalizeLocale,
  type ExtensionLocale,
} from "../src/lib/i18n";
export { renderLinkRefreshBanner } from "../src/lib/link-refresh-banner";
export {
  LINK_REFRESH_TTL_MS,
  LinkRefreshRegistry,
  MAX_PENDING_LINK_REFRESHES,
  openOrFocusReferrerTab,
  type TabsApiLike,
} from "../src/lib/link-refresh-state";
export { NativeBridgeClient } from "../src/lib/live-handoff/bridge";
export {
  detectExtensionClientKind,
  handleDeterminingFilename,
} from "../src/lib/live-handoff/filename-hook";
export {
  TabMediaCatalog,
  classifyWebRequestMedia,
  detectPageMedia,
  formatMediaBadgeText,
} from "../src/lib/media-detector";
export { selectBestTabMediaTarget } from "../src/lib/media-target-selector";
export {
  HOST_PERMISSION_BADGE_BG,
  HOST_PERMISSION_BADGE_TEXT,
  REQUIRED_HOST_ORIGINS,
  hasRequiredHostPermissions,
  requestRequiredHostPermissions,
  syncHostPermissionBadge,
} from "../src/lib/permissions";
export { ExtensionRingBuffer, generateUuidV7, redactForExtensionLog } from "../src/lib/ring-buffer";
export { SafeSuggestGuard } from "../src/lib/safe-suggest-guard";
export { isAuthenticatedExtensionUiSender } from "../src/lib/sender-guard";
export {
  CONFIRM_COLLAPSE_MS,
  IDLE_AUTO_HIDE_MS,
  VideoPillController,
} from "../src/lib/video-pill/pill-controller";
export { computePillAnchorCoords, type VideoRectLike } from "../src/lib/video-pill/pill-geometry";
export { VIDEO_PILL_HOST_CSS, VIDEO_PILL_SHADOW_CSS } from "../src/lib/video-pill/pill-styles";
export { ClosedShadowPillUi } from "../src/lib/video-pill/pill-ui";

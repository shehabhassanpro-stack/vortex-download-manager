/**
 * Lightweight zero-dependency Bilingual (`en` default LTR + `ar` RTL) dictionary (`P2-T09`).
 *
 * Syncs with Core `hello.ack` / `settings.changed` (`language: "en" | "ar"`) while defaulting
 * strictly to English (`"en"`, `dir="ltr"`). Never uses `innerHTML` (textContent-only XSS safety).
 */

import type { UiLanguage } from "@vortex/protocol";

export type ExtensionLocale = UiLanguage;
export const DEFAULT_LOCALE: ExtensionLocale = "en";

export interface ExtensionMessages {
  readonly contextMenuTitle: string;
  readonly contextMenuGrabAllTitle: string;
  readonly contextMenuGrabSelectedTitle: string;
  readonly grabPageLinksBtn: string;
  readonly grabScanning: string;
  readonly grabSentFeedback: (count: number) => string;
  readonly grabEmptyFeedback: string;
  readonly linkRefreshHeading: string;
  readonly linkRefreshHint: string;
  readonly linkRefreshCancelBtn: string;
  readonly popupBrandSub: string;
  readonly statusChecking: string;
  readonly statusConnected: string;
  readonly statusFallback: string;
  readonly captureToggleLabel: string;
  readonly hintBeforeAlt: string;
  readonly hintAfterAlt: string;
  readonly currentSiteLabel: string;
  readonly excludeSiteBtn: string;
  readonly reenableSiteBtn: string;
  readonly siteExcludedFeedback: (host: string) => string;
  readonly siteReenabledFeedback: (host: string) => string;
  readonly mediaSectionTitle: string;
  readonly mediaInspectBtn: string;
  readonly mediaInspecting: string;
  readonly mediaDownloadBtn: string;
  readonly mediaDownloading: string;
  readonly mediaQueued: (title: string, format: string) => string;
  readonly mediaPlaylistNotice: (count: number) => string;
  readonly mediaSubtitlesLabel: string;
  readonly mediaNoSubtitles: string;
  readonly mediaDrmBlocked: string;
  readonly mediaToolchainMissing: string;
  readonly mediaKindHls: string;
  readonly mediaKindDash: string;
  readonly mediaKindYoutube: string;
  readonly mediaKindPlaylist: string;
  readonly mediaKindDirect: string;
  readonly quickUrlAria: string;
  readonly quickSubmitBtn: string;
  readonly quickSending: string;
  readonly quickSentOk: string;
  readonly quickSendFailed: (err: string) => string;
  readonly coreDisconnectedErr: string;
  readonly openOptionsBtn: string;
  readonly langToggleLabel: string;
  readonly optionsPageTitle: string;
  readonly optionsHeading: string;
  readonly optionsSubtitle: string;
  readonly optionsLanguageLabel: string;
  readonly optionsLangEnglish: string;
  readonly optionsLangArabic: string;
  readonly optionsMinSizeLabel: string;
  readonly optionsExtensionsLabel: string;
  readonly optionsExcludedHostsLabel: string;
  readonly optionsIncognitoLabel: string;
  readonly optionsSaveBtn: string;
  readonly optionsSavedStatus: string;
  readonly optionsLogsHeading: string;
  readonly optionsRefreshLogsBtn: string;
  readonly optionsNoLogs: string;
  readonly pillTriggerLabel: string;
  readonly pillPopoverAria: string;
  readonly pillCloseAria: string;
  readonly pillInspecting: string;
  readonly pillRetryBtn: string;
  readonly pillAddedToast: string;
  readonly pillAudioOnlyBadge: string;
  readonly pillNoFormats: string;
  readonly pillAutoSubTag: string;
}

export const CONTEXT_MENU_LABELS: Record<
  ExtensionLocale,
  {
    readonly contextMenuTitle: string;
    readonly contextMenuGrabAllTitle: string;
    readonly contextMenuGrabSelectedTitle: string;
  }
> = {
  en: {
    contextMenuTitle: "Download with Vortex",
    contextMenuGrabAllTitle: "Download all links with Vortex",
    contextMenuGrabSelectedTitle: "Download selected links with Vortex",
  },
  ar: {
    contextMenuTitle: "تحميل بـ Vortex",
    contextMenuGrabAllTitle: "تحميل كل الروابط بـ Vortex",
    contextMenuGrabSelectedTitle: "تحميل الروابط المحددة بـ Vortex",
  },
};

const EN_MESSAGES: ExtensionMessages = {
  ...CONTEXT_MENU_LABELS.en,
  grabPageLinksBtn: "Grab Page Links",
  grabScanning: "Scanning page links...",
  grabSentFeedback: (count) =>
    count === 1 ? "Sent 1 link to Vortex." : `Sent ${count} links to Vortex.`,
  grabEmptyFeedback: "No downloadable links found on this page.",
  linkRefreshHeading: "Link Refresh Active",
  linkRefreshHint: "Click the download link on the source page to resume.",
  linkRefreshCancelBtn: "Cancel",
  popupBrandSub: "Smart capture & ad-burst shield",
  statusChecking: "Checking...",
  statusConnected: "Connected to Vortex",
  statusFallback: "Browser fallback mode",
  captureToggleLabel: "Smart download capture",
  hintBeforeAlt: "Captured links open in Vortex for confirmation. Hold",
  hintAfterAlt: "while clicking to bypass Vortex temporarily.",
  currentSiteLabel: "Current site",
  excludeSiteBtn: "Exclude this site",
  reenableSiteBtn: "Re-enable site",
  siteExcludedFeedback: (host) => `Excluded ${host} from automatic capture`,
  siteReenabledFeedback: (host) => `Re-enabled automatic capture on ${host}`,
  mediaSectionTitle: "Detected media on this tab",
  mediaInspectBtn: "Inspect",
  mediaInspecting: "Inspecting...",
  mediaDownloadBtn: "Download",
  mediaDownloading: "Starting...",
  mediaQueued: (title, format) => `Queued "${title}" (${format}) in Vortex`,
  mediaPlaylistNotice: (count) => `Playlist detected (${count} videos). Open a video to download.`,
  mediaSubtitlesLabel: "Subtitles",
  mediaNoSubtitles: "None",
  mediaDrmBlocked: "DRM-protected stream cannot be downloaded (VTX-SEC-002).",
  mediaToolchainMissing: "Install yt-dlp & FFmpeg in Vortex Settings to inspect this site.",
  mediaKindHls: "HLS",
  mediaKindDash: "DASH",
  mediaKindYoutube: "YouTube",
  mediaKindPlaylist: "Playlist",
  mediaKindDirect: "Stream",
  quickUrlAria: "Download URL",
  quickSubmitBtn: "Send to Vortex",
  quickSending: "Sending link to Vortex confirmation window...",
  quickSentOk: "Link sent to Vortex confirmation window.",
  quickSendFailed: (err) => `Failed to send: ${err}`,
  coreDisconnectedErr: "Vortex Desktop is not connected",
  openOptionsBtn: "Settings & Event Log",
  langToggleLabel: "AR",
  optionsPageTitle: "Vortex Extension Settings",
  optionsHeading: "Vortex Browser Capture Settings",
  optionsSubtitle:
    "Control which downloads Vortex intercepts for smart confirmation without breaking active browser connections or single-use tokens.",
  optionsLanguageLabel: "Extension language",
  optionsLangEnglish: "English (LTR)",
  optionsLangArabic: "العربية (RTL)",
  optionsMinSizeLabel: "Minimum file size (MB)",
  optionsExtensionsLabel: "Captured file extensions (comma-separated)",
  optionsExcludedHostsLabel: "Excluded hosts (one per line, supports *.domain.com)",
  optionsIncognitoLabel: "Capture downloads in Incognito windows (disabled by default for privacy)",
  optionsSaveBtn: "Save rules",
  optionsSavedStatus: "Settings saved",
  optionsLogsHeading: "Redacted Local Event Log (last 500 events)",
  optionsRefreshLogsBtn: "Refresh log",
  optionsNoLogs: "No events recorded yet.",
  pillTriggerLabel: "Download with Vortex",
  pillPopoverAria: "Vortex video quality picker",
  pillCloseAria: "Close quality picker",
  pillInspecting: "Inspecting video qualities...",
  pillRetryBtn: "Retry",
  pillAddedToast: "Added to Vortex ✓",
  pillAudioOnlyBadge: "Audio",
  pillNoFormats: "No downloadable formats found for this video.",
  pillAutoSubTag: "auto",
};

const AR_MESSAGES: ExtensionMessages = {
  ...CONTEXT_MENU_LABELS.ar,
  grabPageLinksBtn: "التقاط روابط الصفحة",
  grabScanning: "جارٍ فحص روابط الصفحة...",
  grabSentFeedback: (count) => `تم إرسال ${count} رابطاً إلى Vortex.`,
  grabEmptyFeedback: "لم يتم العثور على روابط قابلة للتحميل في هذه الصفحة.",
  linkRefreshHeading: "تحديث الرابط نشط",
  linkRefreshHint: "اضغط رابط التحميل في صفحة المصدر للاستكمال.",
  linkRefreshCancelBtn: "إلغاء",
  popupBrandSub: "تأكيد ذكي وحماية من الإعلانات",
  statusChecking: "جارٍ الفحص...",
  statusConnected: "متصل بـ Vortex",
  statusFallback: "وضع المتصفح الاحتياطي",
  captureToggleLabel: "الالتقاط الذكي للتحميلات",
  hintBeforeAlt: "كل رابط ملتقَط يُعرض لتأكيدك أولاً. اضغط",
  hintAfterAlt: "أثناء النقر لتجاوز Vortex مؤقتاً.",
  currentSiteLabel: "الموقع الحالي",
  excludeSiteBtn: "استثناء هذا الموقع",
  reenableSiteBtn: "إعادة تفعيل الموقع",
  siteExcludedFeedback: (host) => `تم استثناء ${host} من الالتقاط التلقائي`,
  siteReenabledFeedback: (host) => `تم إعادة تفعيل الالتقاط على ${host}`,
  mediaSectionTitle: "الوسائط المكتشفة في هذا التبويب",
  mediaInspectBtn: "فحص الجودات",
  mediaInspecting: "جارٍ الفحص...",
  mediaDownloadBtn: "تحميل",
  mediaDownloading: "جارٍ الإرسال...",
  mediaQueued: (title, format) => `تم إرسال "${title}" (${format}) إلى Vortex`,
  mediaPlaylistNotice: (count) => `قائمة تشغيل (${count} فيديو). افتح فيديو محدداً للتحميل.`,
  mediaSubtitlesLabel: "الترجمة",
  mediaNoSubtitles: "بدون ترجمة",
  mediaDrmBlocked: "الوسائط المحمية بـ DRM غير مدعومة (VTX-SEC-002).",
  mediaToolchainMissing: "ثبّت أدوات yt-dlp وFFmpeg من إعدادات Vortex لفحص هذا الموقع.",
  mediaKindHls: "HLS",
  mediaKindDash: "DASH",
  mediaKindYoutube: "يوتيوب",
  mediaKindPlaylist: "قائمة",
  mediaKindDirect: "بث مباشر",
  quickUrlAria: "رابط التحميل",
  quickSubmitBtn: "إرسال إلى نافذة Vortex",
  quickSending: "جارٍ إرسال الرابط إلى نافذة تأكيد Vortex...",
  quickSentOk: "تم إرسال الرابط إلى نافذة تأكيد Vortex بنجاح.",
  quickSendFailed: (err) => `تعذر الإرسال: ${err}`,
  coreDisconnectedErr: "تطبيق Vortex غير متصل",
  openOptionsBtn: "الإعدادات وسجل الأحداث",
  langToggleLabel: "EN",
  optionsPageTitle: "إعدادات إضافة Vortex",
  optionsHeading: "إعدادات التقاط Vortex للمتصفح",
  optionsSubtitle:
    "تتحكم هذه القواعد في التحميلات التي يعرضها Vortex للتأكيد الذكي بدون قطع اتصال المتصفح أو إضاعة روابط التحميل المؤقتة.",
  optionsLanguageLabel: "لغة الإضافة",
  optionsLangEnglish: "English (LTR)",
  optionsLangArabic: "العربية (RTL)",
  optionsMinSizeLabel: "الحد الأدنى لحجم الملف (ميجابايت)",
  optionsExtensionsLabel: "الامتدادات الملتقطة (مفصولة بفاصلة)",
  optionsExcludedHostsLabel: "النطاقات المستثناة (سطر لكل نطاق، يدعم *.domain.com)",
  optionsIncognitoLabel: "التقاط التحميلات في نوافذ التصفح الخفي (مغلق افتراضياً للخصوصية)",
  optionsSaveBtn: "حفظ القواعد",
  optionsSavedStatus: "تم حفظ الإعدادات بنجاح",
  optionsLogsHeading: "سجل الأحداث المحلي المنظّف (آخر 500 حدث)",
  optionsRefreshLogsBtn: "تحديث السجل",
  optionsNoLogs: "لا توجد أحداث مسجلة بعد.",
  pillTriggerLabel: "تحميل بـ Vortex",
  pillPopoverAria: "اختيار جودة الفيديو في Vortex",
  pillCloseAria: "إغلاق قائمة الجودات",
  pillInspecting: "جارٍ فحص جودات الفيديو...",
  pillRetryBtn: "إعادة المحاولة",
  pillAddedToast: "تمت الإضافة إلى Vortex ✓",
  pillAudioOnlyBadge: "صوت",
  pillNoFormats: "لم يتم العثور على صيغ قابلة للتحميل لهذا الفيديو.",
  pillAutoSubTag: "تلقائي",
};

const DICTIONARY: Record<ExtensionLocale, ExtensionMessages> = {
  en: EN_MESSAGES,
  ar: AR_MESSAGES,
};

export function normalizeLocale(raw: unknown): ExtensionLocale {
  return raw === "ar" ? "ar" : "en";
}

export function localeDirection(locale: ExtensionLocale): "ltr" | "rtl" {
  return locale === "ar" ? "rtl" : "ltr";
}

export function getMessages(locale: ExtensionLocale): ExtensionMessages {
  return DICTIONARY[locale];
}

type StringMessageKey = {
  [K in keyof ExtensionMessages]: ExtensionMessages[K] extends string ? K : never;
}[keyof ExtensionMessages];

interface LocaleElementLike {
  readonly dataset?: Readonly<Record<string, string | undefined>>;
  textContent: string | null;
  title?: string;
  setAttribute(name: string, value: string): void;
}

interface LocaleDocumentLike {
  readonly documentElement: { lang: string; dir: string };
  querySelectorAll(selectors: string): ArrayLike<LocaleElementLike>;
}

/**
 * Applies `lang`, `dir` (`ltr` / `rtl`), and static `data-i18n*` text labels to an Extension UI document.
 */
export function applyDocumentLocale(
  doc: LocaleDocumentLike,
  locale: ExtensionLocale,
): ExtensionMessages {
  const dict = getMessages(locale);
  doc.documentElement.lang = locale;
  doc.documentElement.dir = localeDirection(locale);

  const lookup = (key: string | null): string | undefined => {
    if (key === null || !(key in dict)) {
      return undefined;
    }
    const val = dict[key as StringMessageKey];
    return typeof val === "string" ? val : undefined;
  };

  const textEls = doc.querySelectorAll("[data-i18n]");
  for (let i = 0; i < textEls.length; i += 1) {
    const el = textEls[i];
    if (el === undefined) {
      continue;
    }
    const text = lookup(el.dataset?.["i18n"] ?? null);
    if (text !== undefined) {
      el.textContent = text;
    }
  }
  const ariaEls = doc.querySelectorAll("[data-i18n-aria]");
  for (let i = 0; i < ariaEls.length; i += 1) {
    const el = ariaEls[i];
    if (el === undefined) {
      continue;
    }
    const text = lookup(el.dataset?.["i18nAria"] ?? null);
    if (text !== undefined) {
      el.setAttribute("aria-label", text);
    }
  }
  const titleEls = doc.querySelectorAll("[data-i18n-title]");
  for (let i = 0; i < titleEls.length; i += 1) {
    const el = titleEls[i];
    if (el === undefined) {
      continue;
    }
    const text = lookup(el.dataset?.["i18nTitle"] ?? null);
    if (text !== undefined) {
      el.title = text;
    }
  }
  return dict;
}

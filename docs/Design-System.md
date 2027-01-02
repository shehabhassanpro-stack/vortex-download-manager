# 🎨 Vortex Download Manager — نظام التصميم وتجربة المستخدم (Design System & UI/UX Spec)

> **الإصدار:** `2.0 (Post-Wave-5 Hardened — Phase 1.5..1.8 + Wave 4/5 Shipped ✅; Remaining v1.0 Visual Overhaul Scoped to Stage PR-2 / P2-T17)` — **الإلهام:** Microsoft Fluent 2 × دقة Linear/Raycast × بساطة IDM الأيقونية.
> **اللغة الافتراضية والقاعدة الذهبية:** لغة الواجهة الافتراضية في التطبيق والإضافة الثنائية (`chrome-mv3` & `firefox-mv3`) هي **الإنجليزية (`"en"` LTR — `P1.8-T11`)** مع دعم أصيل كامل وتبديل حي فوري للعربية (**`"ar"` RTL** بـ `100%` CSS Logical Properties) وسلاسة **60 FPS** لقائمة من `10,000+` تحميل.
> **حدود `v0.1.1` المُنجَزة مقابل `Stage PR-2 (P2-T17)`:**
> - **مُنجَز ومُتحقَّق منه حالياً (`Post-Wave-5` ✅):** `11` ملف CSS معياري (Vanilla CSS Logical Properties بديلاً عن الملف الموحّد السابق) + براميل FSD (`features/*/index.ts`) + React 19 `useId()` + صفر أنماط مضمّنة (`style-src 'self'`) + تباين **WCAG 2.2 AA `>= 4.5:1`** + ارتفاع صف موحّد **`56px`** (`--vtx-row-height` / `DOWNLOAD_ROW_HEIGHT_PX`) + زوايا موحّدة `8/10/14px` + جدول WAI-ARIA `role="grid"` باختيار متعدد و`tabIndex` متنقل + حوار الحذف الدائم `Shift+Delete` (`PermanentDeleteDialog`) + `LinkRefreshPanel` + `ClipboardBanner` + `InspectorIntegrityPanel` + `ExecutableLaunchDialog` (`56` امتداداً) + مظهر `"system"` / `"dark"` / `"light"` + الكبسولة العائمة (`Closed Shadow DOM`) في Chromium وFirefox.
> - **مخطط لـ `Stage PR-2 (Charcoal/Copper Visual Overhaul + P2-T17)`:** تحديث لوحة الألوان Charcoal/Copper، خامات `Mica Alt` (`Effect::Tabbed`) / `Acrylic` وتتبع لون Accent لنظام Windows *(حالياً `Effect::Mica` فقط مع بديل صلب)*، نافذة تحميل YouTube/Playlist المكتبية، نافذة الدفعات بالأنماط (`Ctrl+Shift+N`)، صفحة الإعدادات الكاملة القابلة للبحث، معالج الترحيب (3 خطوات)، وكبسولة التقدم المكتبية المصغرة.
> **المراجع المرتبطة:** [Creative-UI-And-Brand-Overhaul-Spec.md](./Creative-UI-And-Brand-Overhaul-Spec.md) · [Smart-Capture-And-Anti-Abuse-Spec.md](./Smart-Capture-And-Anti-Abuse-Spec.md) · [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md).

---

## 1. مبادئ تجربة المستخدم (UX Principles)

1. **Zero-Config Default:** كل شيء يعمل بأفضل أداء افتراضياً.
2. **Progressive Disclosure:** النافذة الأساسية نظيفة وهادئة؛ الخيارات المتقدمة (Hash، طابور، بيانات دخول، تفاصيل `VTX-*`) مخفية خلف قسم قابل للطي.
3. **Undo over Confirmation:** حذف تحميل من القائمة ينفَّذ فوراً مع شريط **"تم الحذف — [تراجع]"** لمدة 6 ثوانٍ (الاستثناء الوحيد: حذف الملف الفعلي من القرص يطلب تأكيداً صريحاً).
4. **Immediate Feedback (< 100ms):** كل نقرة أو اختصار يعطي استجابة بصرية فورية.
5. **Actionable Errors:** لا نعرض للمستخدم رسالة تقنية غامضة أبداً؛ كل خطأ يعرض سبباً مفهوماً + زر حل مباشر (مثل **[تحديث الرابط]** أو **[اختيار مجلد آخر]**).

---

## 2. رموز التصميم والراحة البصرية (OKLCH Calm Design Tokens — `packages/design-tokens`)

### 2.1 فلسفة الألوان المريحة للعين (Anti-Halation & Perceptual Uniformity)
- **تجنب الإجهاد البصري:** ممنوع استخدام الأسود الفاحم `#000000` في الوضع الداكن أو الأبيض المبهر النقي للخلفيات الواسعة؛ نعتمد درجات رمادية-زرقاء دافئة وناعمة تمنع توهّج الحروف (Halation) على شاشات OLED وIPS.
- **توحيد السطوع الإدراكي عبر فضاء `OKLCH`:** تُعرَّف جميع ألوان الحالات بسطوع إدراكي متوازن حتى لا يصرخ أي لون في عين المستخدم، مع تحقيق تباين **WCAG 2.2 AA (≥ 4.5:1 للنصوص و≥ 3:1 للعناصر)**.
- **الهدوء البصري (Single Focal Point & Progressive Action Reveal):** زر واحد فقط يحمل اللون الأساسي المشبع في كل نافذة؛ وصفوف التحميل غير النشطة تخفي أزرار الإجراءات الثانوية حتى مرور الماوس أو التركيز بلوحة المفاتيح.

| Token | الوضع الفاتح (Light — `tokens.css` الحي) | الوضع الداكن (Dark — `tokens.css` الحي) | الاستخدام |
|---|---|---|---|
| `--vtx-brand-primary` | `#4F46E5` (`oklch(0.51 0.23 277)` عبر `@supports`) | `#8D8CFF` (`oklch(0.68 0.18 277)` عبر `@supports`؛ النص `--vtx-brand-on-primary: #0F1117`) | الزر الأساسي، مؤشر التحديد، شعار الإعصار |
| `--vtx-brand-hover` | `#4338CA` (`oklch(0.46 0.22 277)`) | `#A09FFF` (`oklch(0.73 0.16 277)`) | حالة التحويم (Hover) |
| `--vtx-brand-subtle` | `rgba(79,70,229,0.10)` | `rgba(141,140,255,0.15)` | خلفية العنصر النشط في القائمة الجانبية |
| `--vtx-bg-canvas` | `#F5F6F8` (أو شفاف مع Mica) | `#13151A` (أو شفاف مع Mica) | خلفية النافذة الرئيسية المريحة للعين |
| `--vtx-bg-surface` | `#FFFFFF` | `#1B1E26` | البطاقات، جدول التحميلات، النوافذ المنبثقة |
| `--vtx-bg-rail` | `#EEF1F6` | `#161922` | الشريط الجانبي وشريط الحالة السفلي بتكامل ناعم مع Mica |
| `--vtx-surface-glass` | `rgba(255,255,255,0.84)` + `blur(18px)` | `rgba(27,30,38,0.82)` + `blur(18px)` | النوافذ الحوارية (`SmartConfirmModal` / `SettingsModal`) والكبسولات العائمة |
| `--vtx-bg-elevated` | `#F9FAFB` | `#232732` | القوائم المنسدلة، شريط الأدوات، Hover الصفوف |
| `--vtx-border-subtle` | `rgba(15,23,42,0.08)` | `rgba(255,255,255,0.08)` | الفواصل الدقيقة |
| `--vtx-border-strong` | `rgba(15,23,42,0.16)` | `rgba(255,255,255,0.16)` | حقول الإدخال وحواف الأزرار الثانوية |
| `--vtx-text-primary` | `#111827` | `#ECEFF4` | العناوين وأسماء الملفات (تباين > 12:1، ناعم على OLED) |
| `--vtx-text-secondary` | `#475569` | `#A3ACB9` | الأحجام، النطاقات، التفاصيل الفرعية (تباين > 5.5:1) |
| `--vtx-text-muted` | `#4E5B6E` | `#8B95A5` | العلامات الثانوية (تباين WCAG 2.2 AA `≥ 4.5:1` على كل الأسطح) |
| `--vtx-status-active` | `#1D4ED8` | `#60A5FA` | جاري التحميل (`≥ 4.5:1`) |
| `--vtx-status-success` | `#146C35` | `#4ADE80` | مكتمل / التحقق ناجح (`≥ 4.5:1`) |
| `--vtx-status-warning` | `#9A4408` | `#FBBF24` | متوقف مؤقتاً / يحتاج تحديث رابط (`≥ 4.5:1`) |
| `--vtx-status-danger` | `#C81E1E` (`on-danger: #FFFFFF`) | `#F87171` (`on-danger: #0F1117`) | فشل / خطأ قرص / حذف دائم (`≥ 4.5:1`) |
| `--vtx-status-queued` | `#7C3AED` | `#C084FC` | في الطابور / مجدول (`≥ 4.5:1`) |

- **مواد Windows 11:** يُفعّل التطبيق حالياً **`Effect::Mica`** (`apps/desktop/src-tauri/src/webview_policy.rs`) على نافذتي `main` و`confirm` مع تدهور نظيف إلى `--vtx-bg-canvas` الصلب على Windows 10 أو عند تعطيل الشفافية؛ بينما تُستكمل ترقيات **`Mica Alt` (`Effect::Tabbed`) و`Acrylic` وتتبع لون Windows Accent** ضمن **`Stage PR-2 (P2-T17)`**.

### 2.2 الطباعة والخطوط (Typography)

| النمط | الإنجليزية (LTR) | العربية (RTL) | الحجم / الارتفاع | الوزن |
|---|---|---|---|---|
| `font-family` | `'Segoe UI Variable', 'Inter', system-ui` | `'IBM Plex Sans Arabic', 'Segoe UI', sans-serif` | — | — |
| `font-mono` | `'Cascadia Mono', 'JetBrains Mono', monospace` | نفس الخط (تُعرض `dir="ltr"`) | `12px / 18px` | `400` |
| `title-lg` | عنوان النوافذ / الإعدادات | — | `20px / 28px` | `600` |
| `title-sm` | عناوين الأقسام / Dialogs | — | `15px / 22px` | `600` |
| `body` | أسماء الملفات والنصوص | — | `13px / 20px` | `400 / 500` |
| `caption` | الحجم، السرعة، المتبقي، الشارات | — | `12px / 16px` | `400` |

> **قاعدة إلزامية للأرقام المتغيرة ووضوح الأحجام (`UX-M09`):**
> 1. كل عرض للسرعة (`18.4 MB/s`) أو النسبة (`72.4%`) أو الوقت المتبقي (`01:04`) أو الحجم يجب أن يحمل `font-variant-numeric: tabular-nums` حتى لا تهتز الأعمدة يميناً ويساراً مع كل تحديث.
> 2. لمنع التباس الحجم الثنائي (`GiB`) مع العشري (`GB`) المعروض في مواقع الرفع (مثل `1.04 GiB` مقابل `1.12 GB` لملف `1,117,448,674` بايت)، تعرض نافذة التأكيد ولوحة التقدم الوحدات بدقة غير مضللة مع إظهار القيمة المكافئة أو البايتات الدقيقة في التلميح/التفاصيل.

### 2.3 الشبكة، المسافات، الأيقونات الشعاعية، والزوايا (Spacing, Vector Icons & Radius)
- وحدة الأساس: **4px** (`4, 8, 12, 16, 20, 24, 32`).
- انحناء الزوايا الموحّد (`packages/design-tokens/tokens.css`): أزرار وحقول إدخال `8px` (`--vtx-radius-control`)، بطاقات وشريط التقدم `10px` (`--vtx-radius-card`)، نوافذ منبثقة زجاجية `14px` (`--vtx-radius-modal`)، شارات الحالة `9999px` (`--vtx-radius-pill`).
- **الأيقونات الشعاعية الموحدة (`lucide-react`):** يُمنع استخدام رموز الـ Emoji النصية داخل واجهة الإنتاج؛ تُستخدم حصراً أيقونات `lucide-react` بسماكة `strokeWidth={1.75}` وشارات أنواع الملفات الملونة (`apps/desktop/ui/src/shared/ui/FileTypeBadge.tsx` بأولوية أمنية لسجل الـ `56` امتداداً تنفيذياً: `Cpu`, `Film`, `Music`, `FileArchive`, `FileText`, `ImageIcon`, `FileBox`) مع شعار `VortexLogo.tsx` الشعاعي المتطابق 1:1 مع `assets/vortex-logo.svg`.
- ارتفاع صف التحميل الموحّد في الجدول: **`56px`** (`--vtx-row-height: 56px` في `tokens.css` و`DOWNLOAD_ROW_HEIGHT_PX = 56` في `packages/design-tokens/src/index.ts` والمستهلك في `VirtualizedDownloadsTable.tsx`).

---

## 3. قواعد الإنجليزية (الافتراضية LTR) والعربية (RTL — First-Class Bidirectional Spec)

1. **اللغة الافتراضية والتبديل الحي:** تبدأ الواجهة والإضافة افتراضياً بـ **الإنجليزية (`"en"` LTR)** مع تبديل حي فوري إلى **العربية (`"ar"` RTL)** (`shared/i18n/locales/{en,ar}.ts` و`extension/src/lib/i18n.ts`).
2. **Logical Properties فقط (مفروضة آلياً في CI):** كل الهوامش والحشوات والحدود تُكتب بـ `inline-start` / `inline-end` (ممنوع `left`/`right` في `.ts`/`.tsx`/`.css` على كامل `apps/desktop/ui/` و`extension/` عبر `eslint.config.mjs` و`scripts/check-css-logical.mjs`!).
3. **ماذا ينعكس في العربية (RTL) وماذا لا ينعكس:**
   - ✅ **ينعكس:** الشريط الجانبي (يصبح يميناً)، ترتيب الأعمدة، أيقونات الاتجاه (الأسهم، "رجوع/تالي"، شريط التقدم يمتد من اليمين لليسار).
   - ❌ **لا ينعكس (`dir="ltr"` معزول بـ `.vtx-ltr-isolate`):** عناوين URLs، مسارات الملفات (`D:\Downloads\file.zip`)، أكواد الأخطاء (`VTX-DISK-001`)، قيم Hash (`sha256:...`)، `trace_id`، ومخطط السرعة الزمني.
4. **صيغ الجمع العربية (ICU MessageFormat):** دعم كل الصيغ الست في `i18next`.

---

## 4. مواصفات المكونات الرئيسية (Component Specifications)

### 4.1 صف التحميل والجدول الافتراضي (`VirtualizedDownloadsTable.tsx` — WAI-ARIA `role="grid"`)
- **الحالات البصرية:** Default · Hover · Selected · Active Downloading (شريط تقدم ناعم مدمج) · Paused · NeedsAttention (زر **[تحديث الرابط]** المرتبط بـ `LinkRefreshPanel.tsx`) · Failed (يعرض السبب المختصر + إجراءات `VtxErrorCard`).
- **اختيار متعدد وتنقّل لوحة المفاتيح (`C4-021` ✅):** `role="grid"` / `aria-multiselectable="true"` مع `tabIndex` متنقل واحد (`ArrowDown`/`ArrowUp`/`Home`/`End`)، `Ctrl+Click`، `Shift+Click`، `Ctrl+A`، و`Enter` محمي ضد الأزرار المتداخلة، بالإضافة لشريط `ClipboardBanner.tsx` ومفتش التحقق التشفيري `InspectorIntegrityPanel.tsx` (`BLAKE3`/`SHA-256`).

### 4.2 خريطة الأجزاء المرئية (`apps/desktop/ui/src/shared/ui/SegmentBarCanvas.tsx` — 512-Bin Canvas)
- المحرك يرسل مصفوفة `512` خانة (`SEGMENT_MAP_BINS = 512`) تُرسم على `<canvas>` بارتفاع `14px` وزوايا مستديرة بدقة `60 FPS`.

### 4.3 نظام عرض الأخطاء (3-Tier Error UX)

| المستوى | متى يُستخدم | الشكل |
|---|---|---|
| **Inline / Row Action** | خطأ مرتبط بتحميل واحد (`VTX-RES-002` رابط منتهي، `VTX-DISK-001` قرص ممتلئ) | شارة ملونة + رسالة قصيرة + زر الحل المباشر + سهم "تفاصيل تقنية" (`code` + `trace_id` + زر نسخ `CopyDiagnostics`). |
| **Toast Notification** | أحداث عابرة أو نتائج أوامر (`UndoToastStack` حتى `5` عناصر يتوقف مؤقتها عند التحويم/التركيز، `ActionErrorToast`) | يظهر في الزاوية السفلية مع تراجع فوري وحماية `PermanentDeleteDialog` (`Shift+Delete`) للحذف من القرص. |
| **Persistent Banner** | حالة عامة للنظام (`DegradedModeBanner`, `PostActionBanner` للعدّ التنازلي `30s`, `ClipboardBanner`) | شريط علوي هادئ أعلى الجدول مع زر إجراء مباشر. |

### 4.4 شاشة التشخيص والسجلات وحراس منع الارتباك (`DiagnosticsPanel.tsx` & `SmartConfirmModal.tsx`)
- بطاقات صحة فورية (`HealthGrid.tsx`): `Vortex Core` · `SQLite DB` · `Named Pipe` · `Browser Extension (Chrome/Brave/Edge & Firefox)` · `Disk Space`.
- زر **[إصلاح ربط المتصفح]**، مفتاح **[وضع التشخيص المفصّل (30 دقيقة)]**، عارض سجلات حي يتحدث كل `2s` (يتوقف عند التحويم/التمرير)، ومعاينة حزمة التشخيص (`BundlePreviewRegion.tsx`) قبل اختيار مجلد التصدير عبر `pickFolder`.
- **حراس منع أخطاء الاستخدام (`ConfirmPathControls.tsx` & `useGraceLock.ts`):** تظليل جذر الاسم دون الامتداد (شاملاً `.tar.gz`/`.tar.zst`) مع زر استعادة فوري (`UX-M04`)، وقفل حماية النقرة `350ms` ضد النوافذ الإعلانية المباغتة (`TH-20`)، ومعرّفات React 19 `useId()`.

### 4.5 كبسولة الفيديو العائمة ونافذة تحميل YouTube (Video UX)
- **الكبسولة العائمة في المتصفح (`P2-T10` + `P2-T12` — مُنفَّذة ومُشحونة ✅ في `chrome-mv3` و`firefox-mv3`):** تعمل داخل `Closed Shadow DOM` (`extension/src/lib/video-pill/`) بـ `event.isTrusted` و`100%` CSS Logical Properties واختيار الجودات والترجمات (`en`/`ar`) مع إخفاء تلقائي بعد `2.5s` وعند ملء الشاشة.
- **نافذة اختيار جودة الفيديو وقوائم التشغيل المكتبية (`Stage PR-2 / P2-T17` — مخططة):** تعرض الصورة المصغّرة، العنوان، المدة، بطاقات الجودة، ومحدد عناصر قائمة التشغيل داخل تطبيق سطح المكتب (بينما البنية الخلفية `vortex-media` و`media.*` IPC مكتملة وجاهزة في `P2-T08`/`P2-T09` ✅).

---

## 5. الحركة وإتاحة الوصول واختصارات لوحة المفاتيح

### 5.1 الحركة (Motion System)
- **سريع (Micro):** `120ms` (`cubic-bezier(0.2, 0, 0, 1)`) — أزرار، Hover، Checkboxes.
- **متوسط (UI):** `180ms` — فتح قوائم منسدلة، Toasts، تبديل التبويبات.
- **توكيدي (Modal):** `220ms` — نوافذ الحوار.
- عند تفعيل `prefers-reduced-motion: reduce` في Windows ← تُختصر كل الانتقالات إلى `0ms`.

### 5.2 اختصارات لوحة المفاتيح (`useWorkspaceShortcuts.ts` & `VirtualizedDownloadsTable.tsx`)

| الاختصار | الإجراء | الحالة |
|---|---|---|
| `Ctrl+N` | إضافة رابط جديد | مُنفّذ ✅ |
| `Ctrl+Shift+N` | تحميل مجمّع بالأنماط (Batch Pattern Dialog) | مخطط (`Stage PR-2 / P2-T17`) |
| `Space` | إيقاف مؤقت / استئناف العناصر المحددة | مُنفّذ ✅ |
| `Ctrl+Shift+P` | إيقاف الكل | مُنفّذ ✅ |
| `Enter` | فتح الملف (للمكتمل مع حارس `TH-23`) / فتح مفتش التقدم (للجاري) | مُنفّذ ✅ |
| `Delete` | حذف من القائمة فقط (مع `UndoToastStack`) | مُنفّذ ✅ |
| `Shift+Delete` | حذف دائم من القائمة والقرص (`PermanentDeleteDialog` الأحمر — `UX-M11`) | مُنفّذ ✅ |
| `Ctrl+F` | التركيز على مربع البحث | مُنفّذ ✅ |
| `Ctrl+,` | فتح الإعدادات (`SettingsModal`) | مُنفّذ ✅ |
| `Ctrl+Shift+D` | فتح شاشة التشخيص والسجلات (`DiagnosticsPanel`) | مُنفّذ ✅ |
| `Ctrl+A` / `Arrows` / `Home` / `End` | تحديد الكل والتنقل بالـ Roving Tabindex داخل الجدول | مُنفّذ ✅ |
| `Escape` | إغلاق النافذة المنبثقة / إلغاء التحديد | مُنفّذ ✅ |

### 5.3 عقد إتاحة الوصول (WCAG 2.2 AA)
- كل عنصر تفاعلي قابل للوصول بـ `Tab` / الأسهم (Roving `tabIndex` داخل `role="grid"` + `useFocusTrap` داخل جميع الحوارات).
- إعلانات قارئ الشاشة (`aria-live="polite"` لانتهاء التحميل، و`aria-live="assertive"` للأخطاء الحرجة).
- اختبارات آلية بـ **`axe-core`** (`a11y.test.tsx`, `clipboardBanner.test.tsx`, `settingsAndDiagnostics.test.tsx`) في CI تمنع دمج أي واجهة تحتوي مخالفة حرجة أو خطيرة.

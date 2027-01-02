# 🎨 Vortex Download Manager — مواصفة الهوية البصرية الإبداعية وإعادة تصميم الواجهة الشاملة
**(Creative UI Architecture, Bespoke Brand Identity & Visual Craftsmanship Spec)**

> **الإصدار:** `2.0 (Post-Wave-5 Hardened — Phase 1.5/1.6/1.8 + Wave 4/5 Shipped ✅; Charcoal/Copper Visual Overhaul & Remaining v1.0 Screens Scoped to Stage PR-2 / P2-T17)`
> **الأرقام الحية المُتحقَّق منها (`Post-Wave-5`):** حزمة الواجهة المكتبية **`176.06 KiB`** gzip (`< 200 KiB`) · إضافة `chrome-mv3` **`194.27 KiB`** و`firefox-mv3` **`196.15 KiB`** (`< 200 KiB`) · أيقونة `icon.ico` **`43.53 KiB`** (`<= 45 KiB`) · مثبّت NSIS **`7.71 MiB`** وWiX MSI بلا UAC **`11.01 MiB`** (`< 15 MiB`) · اللغة الافتراضية **الإنجليزية (`"en"` LTR)** مع دعم عربي كامل (**`"ar"` RTL**) · وصفر مخالفات `axe-core`.
> **الفلسفة التصميمية:** **Fluent 2 Windows 11 Materiality × Linear/Raycast Precision × Calm OKLCH Ergonomics**
> **المراجع المرتبطة:** [Design-System.md](./Design-System.md) · [Smart-Capture-And-Anti-Abuse-Spec.md](./Smart-Capture-And-Anti-Abuse-Spec.md) · [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md) · [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md)

---

## 1. السياق التاريخي: لماذا أُعيد تصميم واجهة الـ MVP الأولية (ما قبل `Phase 1.5` — مكتمل ✅)

قبل `Phase 1.5`، كانت واجهة الـ MVP الأولية تبدو كنموذج مطوّرين بدائي لثلاثة أسباب تم حلها بالكامل:
1. **غياب الشعار والأيقونات الحقيقية سابقاً:** كانت الأيقونات الأولية مربعات مصغّرة (`32x32.png` بـ `104 B` و`icon.ico` بـ `126 B`) وتعتمد الواجهة على رموز Emoji نصية — واستُبدلت بالكامل بشعار `assets/vortex-logo.svg` / `VortexLogo.tsx` وحزمة الأيقونات متعددة الدقة ومكتبة `lucide-react` الشعاعية.
2. **تخطيط 4 تبويبات متبادلة سابقاً:** كان التطبيق يعمل بـ `max-width: 1220px` وأربعة تبويبات — وحُوِّل بالكامل إلى مساحة عمل مكتبية ممتدة من الحافة للحافة (`100vw × 100vh`) مع نافذة تأكيد عائمة (`SmartConfirmModal`) ومفتش تدفق حي قابل للطي (`LiveInspectorDrawer`).
3. **غياب العمق البصري والتمييز اللوني للملفات سابقاً:** أُضيفت شارات أنواع الملفات الشعاعية (`FileTypeBadge.tsx`)، كبسولة القياس الحي (`TopBarTelemetryPill.tsx`)، وهندسة `11` ملف CSS معياري (`apps/desktop/ui/src/styles/*` + `shared/ui/shared-ui.css` + `features/*/*.css`) مع براميل FSD (`features/*/index.ts`).

---

## 2. الهوية البصرية المبتكرة وشعار Vortex الرسمي (Brand Identity & Iconography)

### 2.1 تصميم شعار Vortex الهندسي (`The Kinetic Vortex Mark`)
- **التكوين الهندسي والمصدر الواحد للحقيقة (`assets/vortex-logo.svg` ↔ `VortexLogo.tsx`):** ثلاث شفرات ديناميكية منحنية بزاوية ذهبية تلتف حول نواة مضيئة وسهم تدفّق مركزي؛ الملف المصدري المتتبَّع **`assets/vortex-logo.svg`** (`3.44 KiB`) متطابق 1:1 مع مكوّن **`apps/desktop/ui/src/shared/ui/VortexLogo.tsx`** (الذي يستخدم React 19 `useId()` لمنع تصادم معرّفات SVG `<defs>` ويربط الألوان بـ CSS custom properties المتوافقة مع `forced-colors` و`prefers-reduced-motion`).
- **حزمة الأيقونات الفعلية المتتبَّعة في المستودع (التحقّق الآلي في `scripts/verify-installers.ps1`):**
  - `apps/desktop/src-tauri/icons/`: **`32x32.png`** (`1.61 KiB`)، **`128x128.png`** (`9.63 KiB`)، **`128x128@2x.png`** (`23.44 KiB`)، **`icon.png`** (`56.41 KiB`)، وملف **`icon.ico`** متعدد الطبقات (**`43.53 KiB <= 45 KiB`**) لشريط مهام Windows 11 ومثبّتي NSIS/MSI والـ System Tray.
  - `extension/public/icon/`: أيقونات `16.png`, `32.png`, `48.png`, `128.png` مرتبطة في `extension/wxt.config.ts` لإضافتي `chrome-mv3` (Brave/Chrome/Edge) و`firefox-mv3` (Firefox).

### 2.2 نظام الأيقونات الشعاعية الموحّد (`Lucide Vector Iconography` — `FileTypeBadge.tsx`)
- اعتماد مكتبة **`lucide-react`** (`ISC`, متوافقة 100% مع `GPL-3.0-or-later`) بسماكة خطوط موحدة **`strokeWidth={1.75}`** وصفر رموز Emoji في واجهة الإنتاج.
- **شارات أنواع الملفات الملونة بأولوية أمنية (`apps/desktop/ui/src/shared/ui/FileTypeBadge.tsx`):**
  تستدعي `isExecutableFilename` (`56` امتداداً عالي الخطورة) أولاً قبل تصنيفات الوسائط، وتعرض شارة بـ `lucide-react` وأصناف CSS معيارية (صفر أنماط مضمّنة):
  - برامج وتطبيقات وامتدادات عالية الخطورة: `Cpu` (`--vtx-tint-program`)
  - فيديو (`MP4, MKV, WEBM, AVI, MOV`): `Film` (`--vtx-tint-video`)
  - مضغوطات وصور أقراص (`ZIP, RAR, 7Z, TAR, GZ, ZST, ISO, IMG`): `FileArchive` (`--vtx-tint-archive`)
  - صوتيات (`MP3, FLAC, M4A, WAV, OPUS`): `Music` (`--vtx-tint-audio`)
  - مستندات (`PDF, EPUB, DOC, DOCX, TXT`): `FileText` (`--vtx-tint-document`)
  - صور (`PNG, JPG, WEBP, SVG`): `ImageIcon` (`--vtx-tint-image`) · وافتراضي: `FileBox`

---

## 3. معمارية مساحة العمل المكتبية (`Edge-to-Edge 100vw × 100vh`) وحدود `Stage PR-2`

> **خريطة الحدود الصريحة (`v0.1.1 Post-Wave-5 Shipped ✅` مقابل `Stage PR-2 / P2-T17`):**
> - **مُنفَّذ ومشحون حالياً (`v0.1.1` ✅):** مساحة عمل `Edge-to-Edge` من `11` ملف CSS معياري (`styles/{index,base,layout,controls,badges,overlays}.css` + `shared/ui/shared-ui.css` + `features/{downloads,capture,progress,settings,diagnostics}/*.css`)، الشريط العلوي (`WorkspaceHeader` + `TopBarTelemetryPill` بـ `SpeedSparkline`)، الشريط الجانبي (`WorkspaceSidebar` مع بطاقة القرص الحر)، جدول WAI-ARIA `role="grid"` بارتفاع صف موحّد **`56px`** (`VirtualizedDownloadsTable` + `DownloadGridRow`)، مفتش التدفق الحي (`LiveInspectorDrawer` + `SegmentBarCanvas` + `SpeedChartCanvas` + `InspectorIntegrityPanel` + `LinkRefreshPanel`)، `ClipboardBanner`، نافذة التأكيد الذكية (`SmartConfirmModal` + `ConfirmPathControls` + `SecurityShieldBanner` + `useGraceLock`)، `SettingsModal` (تبويبات General/Performance/Capture ومظهر `system`/`dark`/`light` ولغة `en` LTR افتراضياً / `ar` RTL)، `DiagnosticsPanel` (`HealthGrid`, `BundlePreviewRegion`, عارض سجلات يتحدث كل `2s`)، `ExecutableLaunchDialog` (`TH-23`), و`PermanentDeleteDialog` (`Shift+Delete`, `UX-M11`).
> - **مخطط لـ `Stage PR-2 (Charcoal/Copper Visual Overhaul + P2-T17)`:** تحديث لوحة الألوان Charcoal/Copper، خامات `Mica Alt`/`Acrylic` وتتبع لون Accent، قائمة الفرز في شريط الأدوات، أزرار لصق الحافظة/فحص المتصفح في الحالة الفارغة، تحديث مسار الحفظ تلقائياً حسب التصنيف، شريط بحث ونسخ داخل عارض السجلات، إشعار GPLv3 §5(d) في التذييل/حول التطبيق، نافذة تحميل YouTube/Playlist المكتبية، نافذة التحميل المجمّع بالأنماط، ومعالج الترحيب ذو الخطوات الثلاث.

### 3.1 الطبقات والجماليات البصرية الدقيقة (`Micro-Aesthetics & Depth`)
1. **تدرجات السطوع والطبقات (`packages/design-tokens/tokens.css`):**
   - `--vtx-bg-rail` (`#161922` في الداكن، `#EEF1F6` في الفاتح)، `--vtx-surface-glass` (`rgba(27,30,38,0.82)` داكن / `rgba(255,255,255,0.84)` فاتح مع `backdrop-filter: blur(18px)`), `--vtx-glow-brand`, و`--vtx-row-height: 56px` — جميعها مُتحقَّق من تباينها وفق **WCAG 2.2 AA (`>= 4.5:1`)** مع دعم `Effect::Mica` على Windows 11.
2. **كبسولة القياس الحي في الشريط العلوي (`TopBarTelemetryPill.tsx`):**
   - معزولة باشتراكات Zustand ورقية (صفر إعادة رسم لـ `App.tsx` عند `10 Hz` — مُثبت في `telemetryIsolation.test.tsx`) وتعرض السرعة الإجمالية + `SpeedSparkline` + عدد الاتصالات النشطة.
3. **الحالة الفارغة ومنطقة السحب والإفلات (`VirtualizedDownloadsTable.tsx` & `AppModals.tsx`):**
   - شعار `VortexLogo` مداري مع زر الإضافة الأولية وبوابة سحب وإفلات الروابط على كامل مساحة العمل.

---

## 4. النوافذ المنبثقة التفاعلية وتوحيد هوية الإضافة الثنائية

### 4.1 نافذة تأكيد التحميل الذكية (`SmartConfirmModal.tsx` / `ConfirmPathControls.tsx` / `SecurityShieldBanner.tsx`)
- بطاقة هوية الملف + اسم الملف مع تظليل جذر الاسم دون الامتداد (`UX-M04`) + شريط `SecurityShieldBanner` لنتيجة فحص أول `512` بايت وسجل الـ `56` امتداداً + منتقي المجلدات الأصلي `cmd_pick_folder` وفحص المساحة الحرة الحي `cmd_free_disk_bytes` + قسم الخيارات المتقدمة القابل للطي (لصق Hash `SHA-256`/`BLAKE3` أو خيار الاستبدال) + قفل النقرة `350ms` (`useGraceLock`) + زر **[حظر هذا الموقع]** (`cmd_block_capture_host`).

### 4.2 نافذتا الإعدادات والتشخيص (`SettingsModal.tsx` & `DiagnosticsPanel.tsx`)
- **`SettingsModal.tsx` (`GeneralSettingsTab`, `PerformanceSettingsTab`, `CaptureSettingsTab`):** المجلد الافتراضي، عدد الاتصالات (`1..=32`)، التوسع التكيّفي وHTTP/2، فاصل التثبيت (`5..=120s`, افتراضي `20s`)، حد السرعة العام، التوقف على الشبكة المحدودة (`pause_on_metered_network`)، مراقب الحافظة (`clipboard_monitor_enabled`)، قواعد الالتقاط والمواقع المستثناة، المظهر (`System` / `Dark` / `Light`)، واللغة (`English LTR` افتراضياً / `العربية RTL`).
- **`DiagnosticsPanel.tsx` (`HealthGrid`, `BundlePreviewRegion`):** بطاقات الصحة الحية، إصلاح ربط المتصفحات، وضع `DEBUG` (30 دقيقة)، عارض السجلات الحي (`2s`، يتوقف عند التحويم/التمرير)، ومعاينة وتصدير حزمة التشخيص المنظفة.

### 4.3 واجهة الإضافة الثنائية (`chrome-mv3` & `firefox-mv3` — `extension/src/entrypoints/{popup,options}/` & `video-pill/`)
- موحّدة الهوية البصرية مع سطح المكتب عبر شعار Vortex الشعاعي، اللغة الثنائية (`en` LTR افتراضياً / `ar` RTL المتزامنة عبر `hello.ack`/`settings.changed`)، زر تعطيل الالتقاط على الموقع الحالي، قائمة الوسائط المكتشفة في التبويب مع اختيار الجودة والترجمة، شريط وضع تحديث الرابط (`link-refresh-banner.ts`)، وزر التقاط روابط الصفحة (`Aho-Corasick` Batch Grabber) — تعمل بتطابق كامل على **Brave / Chrome / Edge (`chrome-mv3`)** و**Firefox (`firefox-mv3`)**.

---

## 5. معايير الأداء وإتاحة الوصول غير القابلة للمساومة (Performance & Quality Invariants)

الجمال البصري في Vortex **لا يأتي أبداً على حساب الخفة أو السرعة**:
1. **أحجام الحزم والمثبّتات الحية (`Post-Wave-5` Verified ✅):**
   - حزمة الواجهة المكتبية: **`176.06 KiB`** gzip (`< 200 KiB`)
   - إضافة المتصفح: `chrome-mv3` **`194.27 KiB`** و`firefox-mv3` **`196.15 KiB`** (`< 200 KiB`)
   - أيقونة التطبيق `icon.ico`: **`43.53 KiB`** (`<= 45 KiB`)
   - مثبّتا Windows بلا UAC: NSIS **`7.71 MiB`** وWiX MSI وقت الترجمة **`11.01 MiB`** (`< 15 MiB`)
2. **الأداء الرسومي (`60 FPS`):** جميع الحركات تقتصر على `transform` و`opacity` مع احترام `prefers-reduced-motion: reduce`، وبقاء رسم `10,000` عنصر بارتفاع صف **`56px`** تحت `< 16.67ms` مع صفر إعادة رسم لـ `App.tsx` عند `10 Hz`.
3. **التوافق التام مع RTL/LTR (`100% CSS Logical Properties`) ومعيار `WCAG 2.2 AA`:** منع الخصائص الفيزيائية (`left`/`right`) آلياً في CI عبر **`eslint.config.mjs`** و**`scripts/check-css-logical.mjs`** على كامل `.ts`/`.tsx`/`.css` في `apps/desktop/ui/` و`extension/`، تباين ألوان `>= 4.5:1` مُثبت آلياً في `packages/design-tokens`، صفر أنماط مضمّنة (`style-src 'self'`)، وصفر مخالفات في `axe-core`!

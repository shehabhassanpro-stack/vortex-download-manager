# ADR-002: استخدام Tauri 2 + React 19 + TypeScript لواجهة سطح المكتب

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
نريد واجهة حديثة ثنائية اللغة (الإنجليزية `"en"` LTR افتراضياً مع دعم كامل للعربية `"ar"` RTL) بجمال Fluent 2 والثيمين (`system`/`light`/`dark`) وسهولة IDM، دون التضحية بخفة البرنامج أو قابلية دعم macOS وLinux لاحقاً (`Phase 4`).

## Decision Drivers
- حجم المثبّت `< 15 MiB` وحزمة الواجهة `< 200 KiB` مضغوطة وذاكرة الخلفية `< 60 MiB`.
- تكامل مباشر وآمن مع المحرك المكتوب بـ Rust بصفر انحراف في العقود.
- دعم قوي للـ RTL (Vanilla CSS Logical Properties) وإتاحة الوصول (WCAG 2.2 AA) وسرعة تطوير الواجهة.

## Considered Options
1. **Tauri 2 + React 19 + TypeScript (Strict) + `11` ملف Vanilla CSS Logical Properties + Design Tokens + `lucide-react`** — يستخدم WebView2 المثبّت في Windows، أحجام فعلية موثّقة بعد `Wave 5` (`7.71 MiB` لمثبّت NSIS و`11.01 MiB` لمثبّت WiX MSI بلا UAC وقت الترجمة و`176.06 KiB` مضغوطة للواجهة)، تكامل Rust أصلي عبر `tauri-specta` (`=2.0.0-rc.29`) مع **`SafeJsUint`** / **`SafeJsInt`** (`0..=2^53-1`) لمنع تلوث الأنواع الصحيحة في TypeScript، وحارس التطابق الصارم وقت الترجمة `AssertExact<A, B>` في `apps/desktop/ui/src/bindings/errors.ts`، وصلاحيات مقسّمة (`capabilities/{main,confirm}.json`) + Strict CSP (`style-src 'self'`, `freezePrototype: true`) + قفل `on_navigation` الدقيق للأصل والمنفذ (`TH-33`).
2. **Electron** — يضمّن Chromium وNode كاملين (~100 MB حجم و150+ MB ذاكرة)، يخالف هدف الخفة.
3. **WinUI 3 / Native Win32** — أصلي لـ Windows فقط، تطوير أبطأ، لا يعمل على macOS/Linux.
4. **Qt (C++)** — تعقيد ترخيص وتكامل أصعب مع Rust.

## Decision
اعتماد **Tauri 2** كغلاف مكتبي و**React 19 + TypeScript (Strict) + Vanilla CSS Logical Properties** للواجهة مع توليد الأنواع آلياً عبر `tauri-specta` (`SafeJsUint`/`SafeJsInt`).

## Consequences
- **إيجابيات:** خفة عالية، أمان بـ Strict CSP وصلاحيات مقسّمة (`main.json`/`confirm.json`) وقفل `on_navigation`، تشارك منظومة TypeScript (`4` حزم في `pnpm-workspace.yaml`) مع إضافتَي المتصفح (`chrome-mv3` و`firefox-mv3`)، وقابلية النقل لـ macOS/Linux.
- **سلبيات ومقايضات:** WebView2 يستهلك 50–80 MB أثناء فتح النافذة — نُعالج ذلك بتدمير WebView عند الإغلاق للـ Tray (انظر [ADR-005](./0005-process-isolation-webview-lifecycle.md)).
- **التحقق والفرض:** بوابات CI الفعلية في `.github/workflows/ci.yml`: وظيفة `typescript` (تفرض `< 200 KiB` gzipped UI و`pnpm lint` شاملة `scripts/check-css-logical.mjs` و`pnpm typecheck` واختبارات `Vitest`/`axe-core`)، ووظيفة `rust-windows` (`just check-bindings` و`capabilities_and_csp_audit.rs`)، ووظيفة `mvp-budgets` و`windows-installer-gate` (`< 15 MiB`).

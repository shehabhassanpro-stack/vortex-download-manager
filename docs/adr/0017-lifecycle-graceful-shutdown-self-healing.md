# ADR-017: دورة الحياة والتعافي الذاتي والإعدادات الذرية

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
برامج سطح المكتب تتعرض يومياً لإعادة تشغيل Windows، وانقطاع الكهرباء، وتشغيل نسخ متعددة بالخطأ، وتلف ملفات الإعدادات أو قاعدة البيانات. وكشف التدقيق الجنائي (`C3-072`) أن نافذة الرسائل فقط (`HWND_MESSAGE`) لا تستقبل إطلاقاً رسائل البث العام `WM_QUERYENDSESSION`/`WM_ENDSESSION` من نظام Windows، مما استدعى استبدالها بنافذة عليا مخفية حقيقية في `Wave 3`.

## Decision Drivers
- عدم تشغيل نسختين متعارضتين من البرنامج على نفس القاعدة والملفات.
- استقبال مضمون لإشعارات إغلاق Windows (`WM_QUERYENDSESSION`/`WM_ENDSESSION`) وعدم فقدان التقدم عند إعادة التشغيل.
- قدرة البرنامج على التعافي ذاتياً دون الحاجة لإعادة تثبيت أو مسح البيانات.

## Considered Options
1. **Single-Instance OS Mutex + Startup Self-Healing (`PRAGMA quick_check(1)` + `.bak` + `.vortex.meta`) + Graceful Shutdown ذو 6 مراحل مكرّرة الآمان (`OnceCell` `GracefulShutdownCoordinator`, `<= 5s`: إلغاء المراقبين ← ضم المهام الخلفية ← تفريغ المحرك `<= 4.4s` ← خطافات ما قبل WAL ← `PRAGMA wal_checkpoint(TRUNCATE)` ← تفريغ `ObservabilityHandle::flush()` وإطلاق حاجز `Condvar` لـ `4.8s`) + نافذة عليا مخفية `WS_POPUP` (`WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`, `hWndParent == NULL`) تُثبَّت من الموقع المعتمد `crates/vortex-platform/src/lifecycle.rs:267-280` وتُدار في `crates/vortex-platform/src/shutdown_window.rs` مع `ShutdownBlockReasonCreate`/`Destroy` وتجاهل الإغلاق الملغى `WM_ENDSESSION(wparam == 0)` + Atomic Config (`temp→fsync→.bak→rename` + Hot-Reload).**
2. **اعتماد إغلاق عادي أو نافذة `HWND_MESSAGE` معزولة** — يفوّت رسائل إغلاق Windows ويسبب تلف الإعدادات وفقدان آخر التقدم عند إعادة التشغيل.

## Decision
اعتماد بروتوكول دورة الحياة والتعافي الذاتي الكامل الموصوف في §24 من [Vortex-Architecture-Design.md](../Vortex-Architecture-Design.md)، مع ربط مستمع `WM_QUERYENDSESSION`/`WM_ENDSESSION` ذي النافذة العليا المخفية (`WS_POPUP`) انطلاقاً من `crates/vortex-platform/src/lifecycle.rs:267-280` و`crates/vortex-platform/src/shutdown_window.rs` وتوحيد مسار خروج `Tray`/النظام في `GracefulShutdownCoordinator` بدون سباقات خروج (`C3-072`/`C4-004`).

## Consequences
- **إيجابيات:** صمود استثنائي أمام أعطال النظام وانقطاع الكهرباء وتحديثات وإعادة تشغيل Windows المفاجئة، مع تنظيف حتمي للـ `HWND` (`WM_QUIT` → `DestroyWindow` → `UnregisterClassW`).
- **سلبيات ومقايضات:** كود Win32 FFI مقيّد في `vortex-platform` و`vortex-storage` — معزول تماماً خلف Traits مع تعليقات `// SAFETY:` فردية.
- **التحقق والفرض:** اختبارات `w3_t08_top_level_hidden_window_handles_aborted_and_confirmed_endsession_and_tears_down` في `crates/vortex-platform/src/shutdown_window.rs` و`crates/vortex-platform/tests/r3_t10_remediation_harness.rs` واختبارات تعافي قاعدة البيانات والإعدادات في `vortex-storage` (`r2_t01_remediation_harness.rs`).

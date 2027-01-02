# ADR-015: تصنيف الأخطاء الموحّد (VTX-*) + Zero-Panic + React Error Boundaries

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
معالجة الأخطاء العشوائية (نصوص حرة، `.unwrap()`، ابتلاع أخطاء، أو تعطل شاشة React بيضاء) هي السبب الأول لتدني موثوقية التطبيقات المكتبية وصعوبة دعم المستخدمين.

## Decision Drivers
- Crash-free sessions ≥ 99.9%.
- رسائل واضحة ومترجمة وقابلة للتصرف للمستخدم + تفاصيل تقنية دقيقة ومنظّفة من الأسرار للمطور (`<= 2,048 B` UTF-8).
- عزل الأعطال بحيث لا يُسقط خطأ في تحميل واحد أو لوحة واجهة التطبيق بالكامل.

## Considered Options
1. **وحدة `vortex-error` بسجل وحيد المصدر (`define_error_codes!` في `crates/vortex-error/src/codes.rs` يضم `29` كود `VTX-*` دائماً و`16` إجراء `SuggestedAction`) + `ApiError` موحّد بين Channel A وChannel C (حقول `camelCase` و`Recoverability` داخلي الوسم `{ kind: ... }` و`SafeJsUint` الآمن لحد `2^53 - 1`) + فرض Clippy Zero-Panic (`deny(unwrap_used, expect_used, panic, indexing_slicing)`) + عزل Actors (`panic = "unwind"`) + React Error Boundaries (`cmd_log_frontend_error`) + Fallback آمن في الإضافة.**
2. **استخدام `anyhow::Error` كسلسلة نصية في كل مكان** — يفقد البنية والتصنيف والترجمة الآلية والإجراءات المقترحة.

## Decision
اعتماد معمارية الأخطاء الصارمة الموصوفة في §23 و§30.3 من [Vortex-Architecture-Design.md](../Vortex-Architecture-Design.md) و[Engineering-Standards.md](../Engineering-Standards.md).

## Consequences
- **إيجابيات:** موثوقية بمستوى المؤسسات، تشخيص فوري، تطابق تام بين Rust وTypeScript وNative Messaging، وتجربة مستخدم سلسة حتى عند الأعطال.
- **سلبيات ومقايضات:** يتطلب انضباطاً إضافياً في معالجة كل `Result`/`Option` — يفرضه المترجم تلقائياً بدون مجهود ذهني لاحق.
- **التحقق والفرض:** `[workspace.lints.clippy]` + فحص `ZERO_PANIC_WAIVER` في `tools/arch-check` + اختبارات `vortex-error` (`29/29` كوداً) + **توحيد `ApiError` باستخدام `SafeJsUint` (`specta-typescript = "=0.0.15"` / `tauri-specta = "=2.0.0-rc.29"`) مع بوابة تطابق وقت الترجمة `AssertExact<A, B>` في `apps/desktop/ui/src/bindings/errors.ts` وفحص `just check-bindings` (`git diff --exit-code generated.ts`) وبوابة `scripts/check-docs-truth.ps1` لمطابقة جدول §30.3 مع `codes.rs` في CI**.

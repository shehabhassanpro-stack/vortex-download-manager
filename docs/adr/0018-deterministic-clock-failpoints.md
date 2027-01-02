# ADR-018: تجريد الوقت (Clock Trait) وحقن الأعطال (Failpoints)

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
اختبار Exponential Backoff، والجدولة الزمنية، وEWMA، ومحدد السرعة، وانقطاع الكهرباء بين `FlushFileBuffers` و`SQLite COMMIT` باستخدام وقت حقيقي (`sleep`) يؤدي لاختبارات بطيئة وهشّة (Flaky) وغير قادرة على إصابة اللحظات الحرجة بدقة.

## Decision Drivers
- اختبارات حتمية 100% (Zero Flakiness) وسريعة (< 10 ثوانٍ لمئات الاختبارات).
- قدرة مؤكدة على اختبار أكثر حالات الفشل ندرة وخطورة بصفر تكلفة أو رموز حقن أعطال في بناء `Release`.

## Considered Options
1. **سمة `Clock` Trait (`SystemClock` في الإنتاج / `FakeClock` المقيّد بـ `#[cfg(any(test, feature = "test-utils"))]` في الاختبارات) + نقاط Failpoints مشروطة حقيقياً بميزة `#[cfg(feature = "failpoints")]` (صفر حالة ثابتة وصفر كلفة في الإنتاج عبر `const fn eval` فارغة، وحراس `ScopedFailpointGuard` آمنون بالتوازي في الاختبارات).**
2. **استخدام `tokio::time::sleep` واختبارات عشوائية فقط** — بطيئة، متقطعة الفشل، وتفوت حالات السباق الدقيقة.

## Decision
اعتماد **`Clock` Trait (`Clock::monotonic_ns()` و`now_unix_ms()`)** في `vortex-domain` و`vortex-engine` و`vortex-application` (مع التخلص من استدعاءات `Instant::now()` المباشرة في مسارات القرار الزمني)، واعتماد نقاط **Failpoints المشروطة بميزة `#[cfg(feature = "failpoints")]`** في **`vortex-io`** (`crates/vortex-io/src/failpoints.rs`) و**`vortex-engine`** (`crates/vortex-engine/src/failpoints.rs` مع إزالة `MidCheckpointHook` من بناء الإنتاج — `C2-040`/`C2-050`)، فيما تُختبر أعطال `vortex-storage` (تلف SQLite والترحيل والنسخ الاحتياطي) مباشرةً عبر اختبارات `test-utils` دون شحن أي سجل حقن أعطال في الإنتاج.

## Consequences
- **إيجابيات:** تغطية اختبارية دقيقة جداً، وCI سريع وموثوق (`--all-features`), وبرهان فعلي على Crash-Safety بدون أي تسرب لأدوات حقن الأعطال داخل ثنائيات الإصدار النهائي.
- **سلبيات ومقايضات:** تمرير `Arc<dyn Clock>` للخدمات الزمنية — نمط بسيط ونظيف تماماً مع Dependency Injection.
- **التحقق والفرض:** فرض حظر `std::time::{Instant,SystemTime}` و`std::thread` داخل `vortex-domain` عبر `tools/arch-check` + اختبارات `FakeClock` و`tokio::time::pause()` و`#[cfg(feature = "failpoints")]` (`r2_t06_remediation_harness.rs`, `steady_line_rate.rs`, `vortex-io` failpoints) الإلزامية في CI.

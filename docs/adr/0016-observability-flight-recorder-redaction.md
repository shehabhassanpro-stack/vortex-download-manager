# ADR-016: التتبع الموزّع (trace_id) + JSONL + Flight Recorder + Zero-Leakage Redaction

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
النظام يعمل عبر 4 عمليات (`Extension → Bridge → Core → UI`). بدون ربط موحّد للسجلات وسياق قبل الخطأ، يصبح تشخيص الأعطال النادرة مستحيلاً، بينما التسجيل غير المنضبط قد يسرّب الكوكيز والتوكنز أو مسارات Windows الشخصية أو يبطئ التحميل.

## Decision Drivers
- إمكانية تتبع أي حادثة من نقرة المتصفح حتى كتابة القرص بسهولة.
- عدم التأثير على سرعة التحميل (Zero Hot-Path Blocking).
- استحالة تسريب أي سر أو بيان خاص للمستخدم في السجلات (بما فيها مسارات JSON المهرّبة `C:\\Users\\...` وURL fragments).

## Considered Options
1. **وحدة `vortex-observability` من Phase 0 (ومحصَّنة في `Wave 1`):** `tracing` + `trace_id` (UUIDv7) عبر العمليات + كاتب `NonBlockingLogSink` مبني على `Condvar` + `SizeRotatingFile` المخصّص الآمن ضد `ENOSPC` في `crates/vortex-observability/src/rotation.rs` (`10 MiB × 5 = 50 MiB` مع ضغط `flate2` مقيّد بميزة `full` فلا يضخّم `vortex-bridge.exe`) + Dynamic Reload (`30m` auto-revert) + **In-Memory `FlightRecorder`** (آخر `2,000` سجل `DEBUG` بسقف ذاكرة صارم `< 2 MiB` ومربوط إنتاجياً عبر `dump_sanitized_jsonl_async`) + محرك التعتيم `crates/vortex-observability/src/redaction/*` (`secrecy`/`zeroize`/`RedactedUrl`/تعتيم مسارات Windows وJSON والترويسات).
2. **سجلات نصية بسيطة عند الحاجة** — تعجز عن تشخيص الأخطاء العابرة للعمليات وعرضة لتسريب الأسرار.

## Decision
اعتماد بنية المراقبة والتشخيص الكاملة الموصوفة في §22 من [Vortex-Architecture-Design.md](../Vortex-Architecture-Design.md)، وبناؤها في **Phase 0** قبل كتابة المحرك مع إغلاق فجوات مسارات Windows وحدود الذاكرة في `Wave 1`.

## Consequences
- **إيجابيات:** سرعة هائلة في إصلاح الأخطاء، أمان كامل للأسرار عبر JSONL والـ Flight Recorder وحزم التشخيص، ومقاومة كاملة لامتلاء القرص أثناء التدوير.
- **سلبيات ومقايضات:** استهلاك `< 2 MiB` RAM مقيدة صارماً للـ `FlightRecorder` — ضمن الميزانية تماماً.
- **التحقق والفرض:** **Zero-Leakage CI Test** الإلزامي (`crates/vortex-observability/tests/zero_leakage.rs` و`crates/vortex-platform/tests/diagnostic_bundle_zero_leakage.rs`) يفشل البناء فوراً عند أي تسرب لسر أو مسار Windows مهرّب في السجلات.

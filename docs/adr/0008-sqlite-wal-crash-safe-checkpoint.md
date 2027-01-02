# ADR-008: SQLite WAL ونموذج المتانة ثنائي المستوى (Two-Tier Crash-Safe Durability)

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)
- **Extended by:** [ADR-022](./0022-zero-stall-pipelined-io-and-steady-line-rate.md)

## Context
لضمان استكمال 100% خالٍ من التلف، لا يجوز أن يسجل SQLite بايتات لم تُحفظ على القرص. لكن استدعاء `FlushFileBuffers` كل ثانيتين أو كل 32 MiB على خط 1–10 Gbps يعني تفريغ كاش القرص الفيزيائي عشرات المرات في الدقيقة، مما يخنق الأداء ويهلك أقراص SSD دون مبرر لأن **OS Kernel Page Cache يعيش أصلاً بعد تعطل البرنامج أو `kill -9`**.

## Decision Drivers
- استحالة إنتاج ملف تالف بعد أي انقطاع كهرباء أو BSOD أو `kill -9` (100% Corruption-Free).
- عدم خنق سرعات 1–10 Gbps والحفاظ على عمر الـ SSD.

## Considered Options
1. **SQLite 3 (WAL mode) + متانة ثنائية المستوى:**
   - **ضد انهيار العملية (`kill -9`):** البايتات المكتوبة عبر `WriteFile` محفوظة في OS Page Cache.
   - **ضد انقطاع الكهرباء / BSOD:** دورة **Durable Checkpoint** (`FlushFileBuffers` أولاً ← ثم `.vortex.meta` ذري محكوم بحقبة رتيبة `S_bg <= S_final` ← ثم `SQLite COMMIT`) وفق إيقاع تكيّفي يحترم `cfg.checkpoint_interval_secs` (الافتراضي **`20s`**، قابل للضبط **`5..=120s`** في `AppConfig` دون قيد `10s` اصطناعي وفق `C2-035`) أو عند بلوغ **`128 MiB`** من الصفحات المتسخة (بعد `min(4s, T_cfg)`)، **وإلزامياً** بحاجز تفريغ حصري عند `Pause`، و`Graceful Shutdown` (`WM_QUERYENDSESSION`/`WM_ENDSESSION`)، والاكتمال `100%`.
2. **`FlushFileBuffers` كل ثانيتين / 32 MiB** — عنيف جداً على القرص ويخلق عنق زجاجة للسرعات العالية.
3. **عدم استدعاء `FlushFileBuffers` إطلاقاً** — يعرّض الملف للتلف الصامت عند انقطاع الكهرباء المفاجئ.

## Decision
اعتماد **نموذج المتانة ثنائي المستوى** بقاعدة `FlushFileBuffers` الصارمة قبل `.vortex.meta` و`SQLite COMMIT`، مع خوارزمية `If-Range` المتوافقة مع RFC 9110 (رفض إرسال Weak ETag `W/"..."` في `If-Range`). ووفق [ADR-022](./0022-zero-stall-pipelined-io-and-steady-line-rate.md) و[Steady-Line-Rate-And-Zero-Stall-Spec.md](../Steady-Line-Rate-And-Zero-Stall-Spec.md) (المحصَّنة في `Wave 2 / C2-035`)، تُنفَّذ نقاط التثبيت الدورية عبر **`AbortOnDrop` `CheckpointCoordinator`** في مهمة خلفية منفردة الطيران تستخدم قفل القراءة المشترك `RwLock::read()` في `FileSink::flush_durable_fenced(..., concurrent = true)` وحقباً رتيبة (`S_bg <= S_final`) بإيقاع **`128 MiB` متسخة (`min 4s`) أو انقضاء `cfg.checkpoint_interval_secs` (الافتراضي `20s`, النطاق `5..=120s`)** لإلغاء توقفات التدفق مع الحفاظ على `100%` من ترتيب المتانة الصارم، بينما تبقى نقاط `Pause` و`Graceful Shutdown` و`Finalize (100%)` متزامنة بحاجز تفريغ حصري (`RwLock::write()`), ويُنفَّذ `abort_and_fence_for_cancel` فوراً عند `Cancel`.

## Consequences
- **إيجابيات:** أقصى سرعة قرص ممكنة بصفر تجميد للتدفق، حماية عمر SSD، وصحة ملفات مضمونة 100% (أقصى ما يُعاد تحميله عند انقطاع الكهرباء محصور بنافذة `cfg.checkpoint_interval_secs` المضبوطة — افتراضياً `<= 20s`، أو أبكر عند تراكم `128 MiB` متسخة — مع `0%` تلف).
- **سلبيات ومقايضات:** يتطلب التزاماً صارماً بترتيب `FlushFileBuffers` ← `.vortex.meta` ← `SQLite COMMIT` وبحجب المهام الخلفية المتأخرة عند الإلغاء.
- **التحقق والفرض:** نقاط `#[cfg(feature = "failpoints")]` مشروطة بالترجمة في `vortex-io` و`vortex-engine` (صفر كلفة في `Release` — `C2-040`/`C2-050`) + اختبارات `100×` crash-torture الفعلية و`r2_t06_remediation_harness.rs` و`steady_line_rate.rs` مع مطابقة SHA-256 في CI.

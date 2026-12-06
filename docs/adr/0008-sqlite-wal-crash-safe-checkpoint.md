# ADR-008: SQLite WAL ونموذج المتانة ثنائي المستوى (Two-Tier Crash-Safe Durability)

- **Status:** Accepted
- **Date:** 2026-11-25

## Context
لضمان استكمال 100% خالٍ من التلف، لا يجوز أن يسجل SQLite بايتات لم تُحفظ على القرص. لكن استدعاء `FlushFileBuffers` كل ثانيتين أو كل 32 MiB على خط 1–10 Gbps يعني تفريغ كاش القرص الفيزيائي عشرات المرات في الدقيقة، مما يخنق الأداء ويهلك أقراص SSD دون مبرر لأن **OS Kernel Page Cache يعيش أصلاً بعد تعطل البرنامج أو `kill -9`**.

## Decision Drivers
- استحالة إنتاج ملف تالف بعد أي انقطاع كهرباء أو BSOD أو `kill -9` (100% Corruption-Free).
- عدم خنق سرعات 1–10 Gbps والحفاظ على عمر الـ SSD.

## Considered Options
1. **SQLite 3 (WAL mode) + متانة ثنائية المستوى:**
   - **ضد انهيار العملية (`kill -9`):** البايتات المكتوبة عبر `WriteFile` محفوظة في OS Page Cache.
   - **ضد انقطاع الكهرباء / BSOD:** دورة **Durable Checkpoint** (`FlushFileBuffers` أولاً ← ثم `SQLite COMMIT` + `.vortex.meta` ذري) كل **20 ثانية** (قابلة للضبط 15–30s) **وإلزامياً** عند `Pause`، و`Graceful Shutdown` (`WM_QUERYENDSESSION`)، والاكتمال `100%`.
2. **`FlushFileBuffers` كل ثانيتين / 32 MiB** — عنيف جداً على القرص ويخلق عنق زجاجة للسرعات العالية.
3. **عدم استدعاء `FlushFileBuffers` إطلاقاً** — يعرّض الملف للتلف الصامت عند انقطاع الكهرباء المفاجئ.

## Decision
اعتماد **نموذج المتانة ثنائي المستوى** بقاعدة `FlushFileBuffers` الصارمة قبل `SQLite COMMIT` و`.vortex.meta`، مع خوارزمية `If-Range` المتوافقة مع RFC 9110 (رفض إرسال Weak ETag `W/"..."` في `If-Range`). وفي `Phase 1.8` ([ADR-022](./0022-zero-stall-pipelined-io-and-steady-line-rate.md) و[Steady-Line-Rate-And-Zero-Stall-Spec.md](../Steady-Line-Rate-And-Zero-Stall-Spec.md))، تُنفَّذ نقاط التثبيت الدورية عبر **لقطة زمنية خلفية غير حاجبة (`Epoch-Snapshot Non-Blocking Background Checkpointer`)** باستخدام قفل قراءة مشترك `inner.read()` في `SparseFileSink::flush_durable_concurrent` وإيقاع تفريغ مكيّف (`10s` أو `128 MiB` بفاصل أدنى `4s`) لإلغاء توقفات الـ `20s` مع الحفاظ على `100%` من ترتيب المتانة الصارم، بينما تبقى نقاط `Pause` و`Graceful Shutdown` و`Finalize (100%)` متزامنة بحاجز تفريغ حصري.

## Consequences
- **إيجابيات:** أقصى سرعة قرص ممكنة، حماية عمر SSD، وصحة ملفات مضمونة 100% (أقصى ما يُعاد تحميله عند انقطاع الكهرباء هو آخر ≤ 20 ثانية).
- **سلبيات ومقايضات:** يتطلب التزاماً صارماً بعدم تحديث جدول `segments` في SQLite إلا بعد نجاح `FlushFileBuffers`.
- **التحقق والفرض:** اختبارات Failpoints بين `Flush` و`COMMIT` + اختبار تعذيب 100× `kill -9` + مطابقة SHA-256.

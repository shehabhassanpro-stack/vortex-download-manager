# ADR-010: Protobuf v3 لبروتوكول IPC الداخلي بنهج Contract-First

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
الاتصال بين `vortex-bridge` (ولاحقاً `vortex-cli` في `Phase 3`) و`Vortex Core` (`vortex-desktop.exe`) عبر Named Pipe يحتاج عقداً صارماً وسريعاً يضمن عدم كسر التوافق عندما تتحدث إضافة المتصفح من المتجر قبل تحديث التطبيق المكتبي أو العكس.

## Decision Drivers
- أداء عالٍ وتغليف ثنائي مدمج وآمن.
- قواعد تطور وتوافق خلفي مثبتة عالمياً (`N / N-1 / N-2`).
- توليد تلقائي للأنواع من مصدر واحد (`proto/vortex_ipc.proto`).

## Considered Options
1. **Protobuf v3 (`prost`) على Named Pipe + JSON مطابق (`camelCase` عبر `JsonObj` codecs الخفيفة في `crates/vortex-ipc/src/json_bridge/*` بصفر حقول `null` للحقول الاختيارية وتوحيد `ApiError` مع Channel C) على Native Messaging (قيد المتصفح) + Capability Negotiation.**
2. **JSON خام على Named Pipe** — أسهل للفحص اليدوي، لكنه أضعف في فرض قواعد التطور والتوافق الثنائي وأثقل في التحليل.
3. **bincode / postcard** — أسرع، لكنه يفتقر للتوافق المرن بين الإصدارات المختلفة.

## Decision
اعتماد **Protobuf v3** مع Length-Delimited Framing على Named Pipe (بحد أقصى `4 MiB`، وميزة `client` المستقلة لـ `vortex-bridge.exe` بوزن `701.50 KiB` / `718 KB`) وفق [Protocol-Spec.md](../Protocol-Spec.md)، مع حفظ Golden Wire Tests (`21` زوج `.bin` + `.json`) للتحقق من التوافق الخلفي وتطابق Channel A/C في CI.

## Consequences
- **إيجابيات:** عقد وحيد، توافق مضمون بين الإصدارات، ومناعة عالية ضد انحراف المخطط، وتقليص حجم `vortex-bridge.exe` بفضل ميزة `client` و`JsonObj` codecs.
- **سلبيات ومقايضات:** يتطلب توفير أداة `protoc` كجزء من متطلبات سلسلة البناء (مُثبّتة آلياً عبر `taiki-e/install-action` في `.github/workflows/ci.yml` وموثّقة في `README.md` و`CONTRIBUTING.md`).
- **التحقق والفرض:** `21/21` زوج Golden Binary + JSON في `crates/vortex-ipc/tests/golden/` (`golden_wire.rs`) + `just proto-gen` + بوابة تجميع العميل المستقل `cargo check -p vortex-ipc --no-default-features --features client --locked` في CI.

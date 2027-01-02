# ADR-012: WebAssembly Component Model (wasmtime) لنظام الإضافات

- **Status:** Proposed (Phase 3 — Not Yet Implemented)
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
نريد تمكين المجتمع مستقبلاً في **`Phase 3` (`P3-T05`/`P3-T06`)** من توسيع Vortex (دعم مواقع، معالجات ما بعد التحميل، إشعارات مخصصة) دون تعريض جهاز المستخدم لثغرات تنفيذ كود عشوائي (RCE) كما يحدث مع إضافات DLL أو سكربتات Python غير المعزولة. *(ملاحظة: لا توجد حزمة `crates/vortex-plugin-host` ولا اعتمادية `wasmtime` في `Cargo.toml` الحالي في `v0.1.1`، ويُحفظ علم `FeatureFlags::enable_wasm_plugins = false` مغلقاً حتى تنفيذ `Phase 3`.)*

## Decision Drivers
- عزل أمني حقيقي (Sandboxing) وصلاحيات صريحة (Capability-based).
- تعدد لغات التطوير للمجتمع (Rust, JS, Go, Python).
- حماية الأداء (تقييد CPU والذاكرة والوقت لكل Plugin).

## Considered Options
1. **WASM Component Model عبر `wasmtime` `(Phase 3)` + واجهات WIT + صلاحيات Capability-based + Fuel/Memory Limits.**
2. **مكتبات ديناميكية (DLL / SO)** — خطيرة جداً أمنياً، غير متوافقة بين الأنظمة، وعطلها يسقط التطبيق كله.
3. **Lua / QuickJS مضمّن** — أضعف عزلاً أو محصور بلغة واحدة.

## Decision
اقتراح واعتماد التصميم المستهدف لـ **`Phase 3` (`P3-T05`)**: **WebAssembly Component Model (`wasmtime`)** داخل حزمة مستقبلية `crates/vortex-plugin-host (Phase 3)` كمنصة وحيدة للإضافات الداخلية، مع استثناء أدوات الوسائط (`yt-dlp` و`FFmpeg` المصغّر) التي تُدار حالياً كعمليات جانبية منفصلة عند الطلب (**Managed On-Demand Sidecars**) بتوثيق مزدوج (`Ed25519` + `SHA-256`) وفق [ADR-020](./0020-youtube-hybrid-media-engine.md).

## Consequences
- **إيجابيات:** أمان على مستوى المتصفح، استقرار تام، ومجتمع واسع متعدد اللغات عند التفعيل في `Phase 3`.
- **سلبيات ومقايضات:** زيادة بسيطة في حجم الـ Binary (~3–5 MB) — تُعالج بتأجيل إدراجه إلى `Phase 3` (`P3-T05`) بعد إطلاق `v1.0`.
- **التحقق والفرض:** يُنقل هذا السجل إلى `Accepted & Implemented` فقط بعد تنفيذ `P3-T05` واجتياز اختبار Plugin خبيث يثبت حجب الوصول غير المصرح به في CI (`Phase 3`).

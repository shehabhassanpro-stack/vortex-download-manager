# ADR-003: معمارية Hexagonal + Layered + DDD مع فرض الاعتماديات آلياً

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
الاعتماد على Layered Architecture تقليدية فقط يؤدي لتسرب تفاصيل HTTP وSQLite ونظام الملفات إلى منطق الأعمال، مما يصعّب الاختبار وإضافة بروتوكولات جديدة (FTP/FTPS، HLS/DASH، ولاحقاً HTTP/3 وBitTorrent).

## Decision Drivers
- قابلية اختبار 100% لمنطق التحميل بدون شبكة أو قرص.
- إضافة بروتوكولات ومنصات جديدة دون تعديل المحرك (Open/Closed Principle).
- وضوح الحدود ومنع التدهور المعماري مع نمو المشروع.

## Considered Options
1. **Hexagonal (Ports & Adapters) + Layered + DDD** — `vortex-domain` في المركز بصفر اعتماديات I/O، و`vortex-application` يعرّف ISP Traits (Ports)، وطبقة البنية التحتية (`vortex-engine`, `vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-storage`, `vortex-io`, `vortex-ipc`, `vortex-platform`) تنفّذها من الخارج للداخل.
2. **Classic 3-Tier Layered** — أبسط في البداية لكنه يربط منطق الأعمال بالبنية التحتية ويُضعف القابلية للاختبار.
3. **Microservices** — تعقيد توزيعي وشبكي غير مبرر لتطبيق سطح مكتب محلي.

## Decision
اعتماد **Hexagonal + Layered + DDD** مقسمة إلى `17` عضواً في Cargo Workspace (`14` production crates/binaries + `3` tools) بـ `5` مستويات طوبولوجية (`L0 → L4`) مع Composition Root وحيد في `apps/desktop/src-tauri/src/bootstrap/`.

## Consequences
- **إيجابيات:** عزل كامل، اختبارات فائقة السرعة، سهولة استبدال أي Adapter (مثل `vortex-proto-ftp` و`vortex-media` المنفّذَين في Phase 2، أو `io_uring`/`HTTP/3` في Phases 3–4).
- **سلبيات ومقايضات:** قدر أكبر من الـ Traits والتجريد المبدئي — مبرر تماماً بطول عمر المشروع وحجمه.
- **التحقق والفرض:** أداة **`tools/arch-check`** (`cargo run -p vortex-arch-check --locked` و`cargo test -p vortex-arch-check --locked` في كل PR) بمحلل Tokens فعلي (`lexer.rs`, `manifest.rs`, `rules.rs`, `size_gate.rs`) تفشل البناء عند أي اعتمادية معاكسة للـ DAG (بما فيها `package = "..."` وجداول `[target.*.dependencies]`)، أو تسرب ميزة `vortex-ipc/server` إلى `apps/bridge`، أو أي استثناء `unsafe` خارج القائمة البيضاء أو بدون `// SAFETY:` فريد، أو أي تجاوز لسقف `<= 650` Prod LOC (`GOD_FILE_ALLOWLIST = &[]` — `0` استثناءات)، مع فرض حدود Feature-Sliced Design عبر `eslint.config.mjs`.

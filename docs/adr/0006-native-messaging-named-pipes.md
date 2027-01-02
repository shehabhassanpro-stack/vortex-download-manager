# ADR-006: Native Messaging + Named Pipes ومنع أي منفذ TCP محلي

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
كثير من مديري التحميل يفتحون خادم HTTP/WebSocket محلي على `127.0.0.1:PORT` للتواصل مع إضافة المتصفح، مما يفتح ثغرات CSRF / DNS Rebinding / اختطاف محلي من أي صفحة ويب أو مستخدم آخر على الجهاز.

## Decision Drivers
- تقليص سطح الهجوم إلى الصفر على الشبكة المحلية.
- عدم إثارة جدار الحماية (Windows Firewall popups).
- التوافق الرسمي طويل الأمد مع Manifest V3 على Chromium وFirefox.

## Considered Options
1. **Browser Native Messaging (`Extension ↔ vortex-bridge.exe`) + Windows Named Pipe (`\\.\pipe\vortex-core-<USER_SID>`) بـ Owner-SID DACL** *(مع دعم عميل Unix `0600` UDS في `crates/vortex-ipc/src/client.rs` الذي يرفض `(mode & 0o077) != 0`؛ واستكمال خادم UDS عند دعم سطح مكتب Linux/macOS في `Phase 4`)* — المعيار الرسمي والأكثر أماناً، بدون أي منفذ شبكة.
2. **Localhost HTTP/WebSocket Server** — أسهل في الإعداد، لكنه يفتح سطح هجوم شبكي ويتطلب إدارة Tokens معقدة ويثير جدار الحماية أحياناً.

## Decision
اعتماد **Native Messaging + Windows Named Pipes** (`D:P(A;;GA;;;<USER_SID>)` Owner-SID DACL + `PIPE_REJECT_REMOTE_CLIENTS` + التحقق من Owner-SID بجانب العميل عبر `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` + سقف **`16`** عميلاً متزامناً + مهلة مصافحة تراكمية `2.0s` + محدد معدل `TokenBucket` سابق للتحقق بـ `100 msg/s` لكل عميل و`400 msg/s` إجمالياً وفق `TH-32`)، ومنع فتح أي منفذ TCP/UDP محلي في التطبيق.

## Consequences
- **إيجابيات:** أمان عالٍ (مفصّل في [Threat-Model.md](../Threat-Model.md) `TH-05` و`TH-32`)، لا نوافذ جدار حماية، وتقييد صارم بمعرّفات الإضافة عبر **`allowed_origins`** لمتصفحات Chromium (`com.vortex.bridge.json` لـ Brave/Chrome/Edge) و**`allowed_extensions`** (`["vortex@vortex-dm.org"]`) لمتصفح Firefox MV3 (`com.vortex.bridge.firefox.json` — `P2-T12`).
- **سلبيات ومقايضات:** يتطلب تسجيل Native Host Manifests الموحّدة في `HKCU` للمتصفحات الأربعة أثناء التثبيت (بلا صلاحيات Admin عبر NSIS ومثبّت WiX MSI المترجَم بـ `ALLUSERS=2`/`MSIINSTALLPERUSER=1`) مع زر "إصلاح الربط" في شاشة التشخيص.
- **التحقق والفرض:** اختبارات الأمان الفعلية في `crates/vortex-ipc/tests/{pipe_sqos_and_sid_security,handshake_and_rate_limit_dos}.rs` و`crates/vortex-platform/tests/{win32_security_invariants,native_host_manifest_tamper}.rs` و`apps/desktop/src-tauri/tests/installer_and_brand_audit.rs` مع انعدام أي اعتمادية خادم TCP في `apps/desktop/src-tauri` و`apps/bridge`.

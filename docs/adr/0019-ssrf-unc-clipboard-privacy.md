# ADR-019: الحماية من SSRF / UNC NTLM Leak وخصوصية مراقبة الحافظة

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)

## Context
توجد فئتان من الثغرات الشائعة جداً والمُهملة في مديري التحميل على Windows:
1. استغلال الروابط أو التحويلات أو أوامر `PASV` في FTP لإجبار Windows على إرسال NTLM Hash لمسار UNC (`\\attacker\share`) أو استهداف خدمات محلية (`127.0.0.1` / `169.254.169.254` / NAT64/6to4/Teredo) مع تسريب كوكيز عبر الأصول.
2. قراءة مراقب الحافظة لكلمات المرور المنسوخة من مديري كلمات المرور (1Password، Bitwarden، KeePass).

## Decision Drivers
- حماية استباقية بمستوى Microsoft SDL من اليوم الأول.
- احترام كامل لخصوصية المستخدم وأدواته الأمنية مع حجب فشل-مغلق (`Fail-Closed`).

## Considered Options
1. **Allowlist صارم للبروتوكولات (`http`/`https`/`ftp`/`ftps`) + فحص IP القانوني (`vortex_domain::is_forbidden_ssrf_ip` لـ RFC 6890 وNAT64/SIIT/6to4/Teredo) بعد DNS داخل `TransportPool` و`vortex-proto-ftp` (`PASV 227` Anti-FTP-Bounce) + عزل مجمّع الاتصالات الدافئ لكل أصل وتجريد `Cookie`/`Authorization`/`Referer`/الترويسات المخصصة ورفض الهبوط الصامت `https → http` عند Cross-Origin Redirect + بوابة الخصوصية الثلاثية في Windows Clipboard (`ExcludeClipboardContentFromMonitorProcessing`, **`ClipboardViewerIgnore`**, و`CanIncludeInClipboardHistory` بفحص `< 4B`/`0` فشل-مغلق قبل قراءة `CF_UNICODETEXT` إلى `Zeroizing` `SecretString` بسقف `<= 8 KiB` وتكرار مضمون عبر `blake3::keyed_hash` بدون احتفاظ خام).**
2. **التعامل مع الروابط والحافظة بشكل ساذج** — يعرض المستخدم لثغرات خطيرة وتقارير CVE محرجة.

## Decision
اعتماد الضوابط الكاملة الموثقة في [Threat-Model.md](../Threat-Model.md) (`TH-03`, `TH-04`, `TH-09`, `TH-26`, و`TH-28`: فحص العناوين المحلولة داخل **`TransportPool`** في `crates/vortex-net/src/connector/*` وداخل **`crates/vortex-proto-ftp`** قبل كل `TcpStream::connect` لمنع `DNS Rebinding` و`PASV` FTP-Bounce، وربط الكوكيز في DPAPI بالأصل المسجّل `Origin-Pinned Secret Vault`، وتنفيذ بوابة الحافظة الثلاثية في `crates/vortex-platform/src/clipboard/` و`crates/vortex-application/src/clipboard_monitor.rs`) كمتطلبات إلزامية في `vortex-net` و`vortex-proto-ftp` و`vortex-storage` و`vortex-ipc` و`vortex-platform`.

## Consequences
- **إيجابيات:** حصانة أمنية متفوقة على أغلب مديري التحميل المنافسين، وخصوصية حقيقية لمراقب الحافظة بضمان عدم قراءة أو تسجيل أي كلمة مرور.
- **سلبيات ومقايضات:** قد يظهر للمستخدم سؤال تأكيد أو رفض أمني (`VTX-SEC-001`) إذا حاول موقع عام التحويل نحو خادم محلي (سلوك مرغوب وأمني).
- **التحقق والفرض:** اختبارات أمنية آلية في `tools/test-lab` (`TH-03`, `TH-04`, `TH-26`, `TH-28`), واختبارات `vortex-net`, و`vortex-proto-ftp` (`PASV 227`), و`vortex-platform/src/clipboard/` + `vortex-application/src/clipboard_monitor.rs` (`TH-09` / `P2-T15`).

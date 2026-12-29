//! Filename & URL sanitization (`TH-01`..`TH-03`), RFC 6890/IPv6-transition SSRF IP policy
//! (`TH-26`), canonical URL/origin guards (`C1-065`), and file categorization (`P1-T05`).

mod category;
mod filename;
mod naming;
mod ssrf;
mod url_guard;

pub use category::{CategorizationPolicy, CategoryRule};
#[cfg(any(test, feature = "test-utils"))]
pub use filename::MAX_FILENAME_BYTES;
pub(crate) use filename::is_bidi_or_zero_width_spoof;
pub use filename::{
    DEFAULT_FALLBACK_FILENAME, FilenameSanitizer, MAX_COLLISION_PROBES, MAX_FILENAME_UTF16_UNITS,
};
pub(crate) use naming::percent_decode_tail_into_stack;
pub use ssrf::{is_forbidden_ssrf_ip, is_forbidden_v4, is_forbidden_v6};
pub use url_guard::{CanonicalUrl, MAX_URL_BYTES, OriginKey};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashSet;
    use std::path::Path;

    use proptest::prelude::*;

    use super::*;
    use crate::value_objects::CategoryId;

    #[test]
    fn blocks_path_traversal_unc_and_forbidden_schemes() {
        assert!(FilenameSanitizer::validate_strict_filename("../evil.dll").is_err());
        assert!(FilenameSanitizer::validate_strict_filename(r"..\..\Windows\evil.exe").is_err());
        assert!(FilenameSanitizer::validate_strict_filename("C:\\evil.exe").is_err());
        assert!(FilenameSanitizer::validate_download_url(r"\\attacker\share\a.exe").is_err());
        assert!(FilenameSanitizer::validate_download_url("file:////attacker/share/a").is_err());
        assert!(FilenameSanitizer::validate_download_url("javascript:alert(1)").is_err());
        assert!(FilenameSanitizer::validate_download_url("data:text/plain;base64,QQ==").is_err());
        assert!(FilenameSanitizer::validate_download_url("https://example.com/a.zip").is_ok());
        assert!(
            FilenameSanitizer::validate_download_url("ftp://mirror.example.org/pub/a.iso").is_ok()
        );
        assert!(
            FilenameSanitizer::validate_download_url("ftps://user:pass@files.example.org/b.tar.gz")
                .is_ok()
        );
        assert!(
            FilenameSanitizer::validate_http_url("ftp://mirror.example.org/pub/a.iso").is_err()
        );
        assert!(FilenameSanitizer::validate_http_url("https://example.com/a.zip").is_ok());
        assert_eq!(
            FilenameSanitizer::origin_key_from_url("ftp://mirror.example.org/pub/a.iso").as_deref(),
            Some("ftp://mirror.example.org:21")
        );
        assert_eq!(
            FilenameSanitizer::origin_key_from_url("ftps://files.example.org:2121/b.bin")
                .as_deref(),
            Some("ftps://files.example.org:2121")
        );
        assert_eq!(
            FilenameSanitizer::origin_key_from_url("ftps://files.example.org/b.bin").as_deref(),
            Some("ftps://files.example.org:990")
        );

        assert_eq!(
            FilenameSanitizer::sanitize_untrusted("../../Startup/evil.exe"),
            "evil.exe"
        );
    }

    #[test]
    fn neutralizes_all_windows_reserved_devices_and_rtlo_spoofing() {
        for dev in [
            "CON",
            "prn",
            "Aux",
            "NUL",
            "CONIN$",
            "CONOUT$",
            "CLOCK$",
            "COM1",
            "COM9",
            "LPT1",
            "LPT9",
            "COM\u{00B9}",
            "LPT\u{00B3}",
        ] {
            let clean = FilenameSanitizer::sanitize_untrusted(&format!("{dev}.txt"));
            assert!(
                clean.starts_with('_'),
                "Failed to prefix reserved name: {dev} -> {clean}"
            );
        }
        assert_eq!(
            FilenameSanitizer::sanitize_untrusted("invoice_\u{202E}fdp.exe"),
            "invoice_fdp.exe"
        );
        assert_eq!(
            FilenameSanitizer::sanitize_untrusted("report.pdf...   "),
            "report.pdf"
        );
    }

    #[test]
    fn resolves_collisions_and_categorizes_arabic_and_compound_files() {
        let mut existing = HashSet::from([
            "كتاب التصميم.pdf".to_owned(),
            "كتاب التصميم (1).pdf".to_owned(),
            "backup.tar.gz".to_owned(),
        ]);

        let next_pdf = FilenameSanitizer::resolve_collision("كتاب التصميم.pdf", |n| {
            existing.contains(n)
        });
        assert_eq!(next_pdf, "كتاب التصميم (2).pdf");
        existing.insert(next_pdf);

        let next_tar =
            FilenameSanitizer::resolve_collision("backup.tar.gz", |n| existing.contains(n));
        assert_eq!(next_tar, "backup (1).tar.gz");

        assert_eq!(
            CategorizationPolicy::classify("كتاب التصميم.pdf", None)
                .id
                .as_str(),
            CategoryId::DOCUMENTS
        );
        assert_eq!(
            CategorizationPolicy::classify("ubuntu-26.04.iso", None)
                .id
                .as_str(),
            CategoryId::COMPRESSED
        );
        assert_eq!(
            CategorizationPolicy::classify("stream", Some("video/mp4; codecs=av01"))
                .id
                .as_str(),
            CategoryId::VIDEO
        );
    }

    #[test]
    fn c1_070_categorization_supports_vhd_vhdx_rar_ooxml_and_sanitizer_emits_distinct_i18n_keys() {
        assert_eq!(
            CategorizationPolicy::classify("vm.vhd", None).id.as_str(),
            CategoryId::COMPRESSED
        );
        assert_eq!(
            CategorizationPolicy::classify("vm.vhdx", None).id.as_str(),
            CategoryId::COMPRESSED
        );
        assert_eq!(
            CategorizationPolicy::classify("archive", Some("application/x-rar-compressed"))
                .id
                .as_str(),
            CategoryId::COMPRESSED
        );
        assert_eq!(
            CategorizationPolicy::classify(
                "report",
                Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            )
            .id
            .as_str(),
            CategoryId::DOCUMENTS
        );

        let unc_err = FilenameSanitizer::validate_download_url(r"\\srv\share\a.exe").unwrap_err();
        assert_eq!(
            unc_err.as_api_error().user_message_key(),
            "errors.security.forbidden_url"
        );
        let invalid_err = FilenameSanitizer::validate_download_url("not-a-url").unwrap_err();
        assert_eq!(
            invalid_err.as_api_error().user_message_key(),
            "errors.security.invalid_url"
        );
        let scheme_err =
            FilenameSanitizer::validate_download_url("javascript:alert(1)").unwrap_err();
        assert_eq!(
            scheme_err.as_api_error().user_message_key(),
            "errors.security.forbidden_scheme"
        );
        let trav_err = FilenameSanitizer::validate_strict_filename("../evil.exe").unwrap_err();
        assert_eq!(
            trav_err.as_api_error().user_message_key(),
            "errors.security.path_traversal"
        );
    }

    proptest! {
        #[test]
        fn proptest_sanitized_filename_is_always_safe_single_child_within_budget(
            raw in "[\\PC\\s/\\\\:<>\"|?*.\u{202E}\u{2060}\u{00AD}\u{034F}]{0,350}"
        ) {
            let clean = FilenameSanitizer::sanitize_untrusted(&raw);
            prop_assert!(!clean.is_empty());
            prop_assert!(clean.len() <= MAX_FILENAME_BYTES);
            prop_assert!(clean.encode_utf16().count() <= MAX_FILENAME_UTF16_UNITS);
            prop_assert!(!clean.ends_with('.'));
            prop_assert!(!clean.ends_with(' '));
            prop_assert!(!clean.contains('/'));
            prop_assert!(!clean.contains('\\'));
            prop_assert!(!clean.contains(':'));
            prop_assert!(!FilenameSanitizer::contains_bidi_or_spoofing_chars(&clean));

            let joined = FilenameSanitizer::safe_join(Path::new("D:/Downloads"), &clean).unwrap();
            prop_assert_eq!(joined.parent(), Some(Path::new("D:/Downloads")));
        }
    }
}

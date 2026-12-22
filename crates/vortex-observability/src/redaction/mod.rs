//! Zero-Leakage secret redaction facade (`P0-T10`, `R1-T02`, `ADR-016`, `TH-08`).
//!
//! Ensures credentials, cookies, signed query parameters, `#fragment` payloads, and personal OS
//! user/UNC paths never appear in structured logs, Flight Recorder dumps, or diagnostic bundles.

mod header_scrub;
mod path_scrub;
mod scanner;
mod url_scrub;

use secrecy::SecretString;
use zeroize::Zeroize;

pub use path_scrub::sanitize_path_for_export;
pub use scanner::{
    SensitiveKeyScope, contains_residual_unredacted_secret, is_sensitive_key,
    is_sensitive_key_in_scope, might_contain_unredacted_secret,
};
pub use url_scrub::RedactedUrl;

/// Scrubs URLs anywhere in text, `Bearer`/`Basic`/`Digest`/`AWS4-HMAC-SHA256` credentials,
/// HTTP auth/cookie headers, and sensitive JSON object fields.
///
/// When `input` is valid JSON (such as a `core.jsonl` line), performs exact AST-level redaction
/// over [`serde_json::Value`] using [`SensitiveKeyScope::StructuredJsonKey`] so `ApiError.code`
/// (`"VTX-*"`), `"policy"`, `"expires"`, and JSON escaping can never be corrupted (`C1-027`).
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        redact_json_value(&mut json_val);
        if let Ok(mut serialized) = serde_json::to_string(&json_val) {
            if input.ends_with("\r\n") {
                serialized.push_str("\r\n");
            } else if input.ends_with('\n') {
                serialized.push('\n');
            }
            return serialized;
        }
    }

    redact_plain_text(input)
}

/// Lossy-UTF-8 wrapper around [`redact_sensitive_text`] for arbitrary byte slices (`C1-023`).
#[must_use]
pub fn redact_sensitive_bytes(bytes: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(bytes);
    redact_sensitive_text(&lossy)
}

/// Converts owned UTF-8 secret bytes into a [`SecretString`], zeroizing the buffer if UTF-8
/// validation fails so invalid secret material is never retained on the heap.
///
/// # Errors
/// Returns [`std::str::Utf8Error`] if `bytes` is not valid UTF-8.
pub fn secret_string_from_exact_utf8(bytes: Vec<u8>) -> Result<SecretString, std::str::Utf8Error> {
    match String::from_utf8(bytes) {
        Ok(valid) => Ok(SecretString::from(valid)),
        Err(err) => {
            let utf8_err = err.utf8_error();
            let mut raw = err.into_bytes();
            raw.zeroize();
            Err(utf8_err)
        }
    }
}

fn redact_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if is_sensitive_key_in_scope(key, SensitiveKeyScope::StructuredJsonKey) {
                    *val = serde_json::Value::String("[REDACTED]".to_owned());
                } else {
                    redact_json_value(val);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(text) => {
            if might_contain_unredacted_secret(text.as_bytes()) {
                *text = redact_plain_text(text);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn redact_plain_text(input: &str) -> String {
    let urls_scrubbed = url_scrub::redact_embedded_urls(input);
    header_scrub::redact_headers_and_tokens(&urls_scrubbed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn redacted_url_removes_credentials_and_sensitive_params_while_keeping_safe_params() {
        let raw = "https://alice:TopSecret99@cdn.example.com:8443/dl/file.zip?X-Amz-Signature=deadbeef&token=abc123&page=2&lang=ar#access_token=fragsecret";
        let redacted = RedactedUrl::parse(raw);
        let disp = redacted.to_string();
        let dbg = format!("{redacted:?}");

        assert!(!disp.contains("alice"));
        assert!(!disp.contains("TopSecret99"));
        assert!(!disp.contains("deadbeef"));
        assert!(!disp.contains("abc123"));
        assert!(!disp.contains("fragsecret"));
        assert!(disp.contains("https://cdn.example.com:8443/dl/file.zip"));
        assert!(disp.contains("page=2"));
        assert!(disp.contains("lang=ar"));
        assert!(disp.contains("X-Amz-Signature=[REDACTED]"));
        assert!(disp.contains("token=[REDACTED]"));
        assert!(disp.contains("#[REDACTED]"));

        assert!(!dbg.contains("TopSecret99"));
        assert!(!dbg.contains("deadbeef"));

        let ftp_redacted =
            RedactedUrl::parse("ftp://ftpuser:FtpSecret42@files.example.org/pub/a.iso");
        assert_eq!(ftp_redacted.as_str(), "ftp://files.example.org/pub/a.iso");
        assert!(!ftp_redacted.as_str().contains("FtpSecret42"));

        let ftps_text = redact_sensitive_text(
            "connecting to ftps://admin:UltraSecret99@secure.example.org:990/backup.tar.gz failed",
        );
        assert!(!ftps_text.contains("UltraSecret99"));
        assert!(!ftps_text.contains("admin"));
        assert!(ftps_text.contains("ftps://secure.example.org:990/backup.tar.gz"));
    }

    #[test]
    fn redact_sensitive_text_handles_quoted_json_urls_and_sensitive_fields() {
        let json_line = r#"{"level":"ERROR","fields":{"cookies":"cf_clearance=SECRET_CF_1","url":"https://bob:SECRET_PW_2@cdn.test/a.zip?sig=SECRET_SIG_3","auth":"Bearer SECRET_JWT_4","note":"(https://u:SECRET_PW_5@example.com/x)"}}"#;
        let clean = redact_sensitive_text(json_line);

        for secret in [
            "SECRET_CF_1",
            "SECRET_PW_2",
            "SECRET_SIG_3",
            "SECRET_JWT_4",
            "SECRET_PW_5",
        ] {
            assert!(!clean.contains(secret), "leaked `{secret}` in `{clean}`");
        }
        let parsed: serde_json::Value = serde_json::from_str(&clean).unwrap();
        assert_eq!(parsed.get("level"), Some(&serde_json::json!("ERROR")));
        assert!(!contains_residual_unredacted_secret(clean.as_bytes()));
    }

    #[test]
    fn sanitize_path_replaces_windows_and_unix_profiles_and_arabic_names() {
        let win =
            sanitize_path_for_export(r"C:\Users\أحمد\Downloads\ملف.zip", Some(r"C:\Users\أحمد"));
        assert_eq!(win, r"<USERPROFILE>\Downloads\ملف.zip");

        let generic_win = sanitize_path_for_export(r"D:\Users\OtherPerson\file.iso", None);
        assert_eq!(generic_win, r"<USERPROFILE>\file.iso");

        let unix = sanitize_path_for_export("/home/secretuser/Downloads/a.bin", None);
        assert_eq!(unix, "<USERPROFILE>/Downloads/a.bin");
    }

    #[test]
    fn secret_string_from_exact_utf8_rejects_invalid_bytes() {
        assert!(secret_string_from_exact_utf8(b"valid".to_vec()).is_ok());
        assert!(secret_string_from_exact_utf8(vec![0xFF, 0xFE]).is_err());
    }

    proptest! {
        #[test]
        fn prop_redacted_url_never_leaks_credentials_or_tokens(
            user in "[a-zA-Z]{6,12}",
            pass in "[a-zA-Z0-9]{8,16}",
            tok in "[a-zA-Z0-9]{10,20}",
            sig in "[a-zA-Z0-9]{10,20}",
            frag in "[a-zA-Z0-9]{8,16}",
        ) {
            let raw = format!(
                "https://{user}:{pass}@cdn.example.com/archive.bin?token={tok}&X-Amz-Signature={sig}&safe=ok#{frag}"
            );
            let redacted = RedactedUrl::parse(&raw);
            let display = redacted.to_string();
            let debug = format!("{redacted:?}");

            prop_assert!(!display.contains(&pass));
            prop_assert!(!display.contains(&tok));
            prop_assert!(!display.contains(&sig));
            prop_assert!(!display.contains(&frag));
            prop_assert!(!debug.contains(&pass));
            prop_assert!(!debug.contains(&tok));
            prop_assert!(!debug.contains(&sig));
            prop_assert!(!debug.contains(&frag));
            prop_assert!(display.contains("safe=ok"));
        }
    }
}

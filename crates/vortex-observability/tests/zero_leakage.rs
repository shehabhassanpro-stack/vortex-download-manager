//! Mandatory Zero-Leakage CI & Adversarial Regression Suite (`P0-T12`, `R1-T02`, `C1-022..032`).
//!
//! Verifies BOTH default (`full`) and `--no-default-features` profiles across:
//! - Type-level protection (`SecretString`, `RedactedUrl`, `sanitize_path_for_export`)
//! - Sink-level Defense-in-Depth (`might_contain_unredacted_secret`, `redact_sensitive_text`)
//! - JSON-escaped / UNC / verbatim / spaced / Unicode paths (`C1-022`, `C1-026`)
//! - All 36+ sensitive keys, `Bearer\t`, non-UTF-8 slices, zero-alloc prefilter (`C1-023`, `C1-030`)
//! - URL `#fragment`s, `%`-encoded keys, `;` params, nested URLs, proxy/WS/RTSP schemes (`C1-024`)
//! - Quoted/mid-line headers, whitespace/newline preservation, `&`/`;` `k=v` chains (`C1-025`)
//! - Scoped JSON/tracing keys preserving `ApiError.code`/`policy`/`expires` (`C1-027`)
//! - Panic-hook path/secret redaction and idempotency (`C1-032`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "full")]
use std::fs;

#[cfg(feature = "full")]
use vortex_error::{ErrorCode, TraceId};
#[cfg(feature = "full")]
use vortex_observability::{
    ExposeSecret, FlightEvent, FlightRecorder, ObservabilityConfig, SecretString,
    install_panic_hook,
};
use vortex_observability::{
    RedactedUrl, SensitiveKeyScope, contains_residual_unredacted_secret, is_sensitive_key_in_scope,
    might_contain_unredacted_secret, redact_sensitive_bytes, redact_sensitive_text,
    sanitize_path_for_export,
};

#[cfg(feature = "full")]
#[test]
fn zero_secret_leakage_across_jsonl_flight_recorder_and_export() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "core");
    cfg.install_panic_hook = false;

    let canary_cookie = "CANARY_CF_CLEARANCE_998177";
    let canary_session = "CANARY_SESSION_SID_442190";
    let canary_bearer = "CANARY_JWT_BEARER_883104";
    let canary_url_pass = "CANARY_URL_PASS_551923";
    let canary_amz_sig = "CANARY_AMZ_SIG_772819";
    let canary_query_tok = "CANARY_ACCESS_TOKEN_331942";
    let canary_accidental_raw = "CANARY_ACCIDENTAL_RAW_PW_112233";
    let canary_username = "CanaryPrivateUser";

    let raw_cookie = SecretString::from(format!(
        "cf_clearance={canary_cookie}; session={canary_session}"
    ));
    let raw_auth = SecretString::from(format!("Bearer {canary_bearer}"));
    let raw_signed_url = format!(
        "https://alice:{canary_url_pass}@cdn.example.com/dl/video.mkv?X-Amz-Signature={canary_amz_sig}&access_token={canary_query_tok}&itag=313"
    );
    let raw_local_path = format!(r"C:\Users\{canary_username}\Downloads\video.mkv");

    assert!(raw_cookie.expose_secret().contains(canary_cookie));
    assert!(raw_auth.expose_secret().contains(canary_bearer));

    let (subscriber, handle) = vortex_observability::build_subscriber(&cfg).unwrap();
    let trace_id = TraceId::new();

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!(
            "download.probe",
            trace_id = %trace_id,
            download_id = "0192f3a4-0000-7000-8000-000000000001"
        );
        let _entered = span.enter();

        tracing::info!(
            url = %RedactedUrl::parse(&raw_signed_url),
            cookie = ?raw_cookie,
            auth = ?raw_auth,
            "starting probe against remote server"
        );

        tracing::debug!(
            url = %RedactedUrl::parse(&raw_signed_url),
            header_dump = %redact_sensitive_text(&format!(
                "Cookie: {}\nAuthorization: {}",
                raw_cookie.expose_secret(),
                raw_auth.expose_secret()
            )),
            "prepared probe headers"
        );

        tracing::error!(
            error_code = %ErrorCode::ResLinkExpired,
            cookies = %raw_cookie.expose_secret(),
            "probe failed for \"https://bob:{canary_accidental_raw}@cdn.example.com/raw.zip?token={canary_query_tok}\" with Authorization: Bearer {canary_bearer}"
        );
    });

    handle.flush();

    let jsonl_output = fs::read_to_string(handle.active_log_path()).unwrap();
    let flight_dump_path = tmp.path().join("core-flight-recorder.jsonl");
    assert!(
        flight_dump_path.is_file(),
        "ERROR event must flush Flight Recorder dump"
    );
    let flight_output = fs::read_to_string(&flight_dump_path).unwrap();

    let export_payload = sanitize_path_for_export(
        &format!("{jsonl_output}\n{flight_output}\nsave_path={raw_local_path}"),
        Some(&format!(r"C:\Users\{canary_username}")),
    );

    let all_canaries = [
        canary_cookie,
        canary_session,
        canary_bearer,
        canary_url_pass,
        canary_amz_sig,
        canary_query_tok,
        canary_accidental_raw,
        canary_username,
    ];

    for canary in all_canaries {
        assert!(
            !jsonl_output.contains(canary),
            "SECRET LEAK in core.jsonl: found `{canary}` in:\n{jsonl_output}"
        );
        assert!(
            !flight_output.contains(canary),
            "SECRET LEAK in flight-recorder dump: found `{canary}` in:\n{flight_output}"
        );
        assert!(
            !export_payload.contains(canary),
            "SECRET LEAK in diagnostic export: found `{canary}`"
        );
    }

    for line in jsonl_output.lines() {
        let _: serde_json::Value = serde_json::from_str(line).unwrap();
    }

    assert!(jsonl_output.contains(&trace_id.to_string()));
    assert!(jsonl_output.contains("VTX-RES-002"));
    assert!(jsonl_output.contains("itag=313"));
    assert!(export_payload.contains(r"<USERPROFILE>\Downloads\video.mkv"));
}

#[test]
fn sanitize_path_scrubs_json_double_escaped_windows_user_paths() {
    let raw_json = r#"{"save_path":"C:\\Users\\Alice\\Downloads\\file.zip"}"#;
    let explicit = sanitize_path_for_export(raw_json, Some(r"C:\Users\Alice"));
    let heuristic = sanitize_path_for_export(raw_json, None);

    let expected = r#"{"save_path":"<USERPROFILE>\\Downloads\\file.zip"}"#;
    assert_eq!(explicit, expected);
    assert_eq!(heuristic, expected);
    assert!(!explicit.contains("Alice"));
    assert!(!heuristic.contains("Alice"));
    assert!(!explicit.contains(r"C:\\Users"));
    assert!(!heuristic.contains(r"C:\\Users"));
    let _: serde_json::Value = serde_json::from_str(&explicit).unwrap();
    let _: serde_json::Value = serde_json::from_str(&heuristic).unwrap();
}

const ALL_37_SENSITIVE_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth",
    "authorization",
    "proxy_authorization",
    "proxy-authorization",
    "sig",
    "signature",
    "key",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "x-auth-token",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "pass",
    "session",
    "session_id",
    "sid",
    "cookie",
    "cookies",
    "set-cookie",
    "set_cookie",
    "jwt",
    "bearer",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-credential",
    "hdnts",
];

#[test]
fn prefilter_catches_all_36_sensitive_keys_tab_bearer_and_non_utf8_lines() {
    for key in ALL_37_SENSITIVE_KEYS {
        let json_line = format!(r#"{{"fields":{{"{key}":"SEC_VAL_99"}}}}"#);
        assert!(
            might_contain_unredacted_secret(json_line.as_bytes()),
            "prefilter missed sensitive key `{key}` in `{json_line}`"
        );
    }

    let json_bundle = br#"{"fields":{"api_key":"AK_99","jwt":"EYJ_1","pwd":"PW_2","sig":"SIG_3","session_id":"SID_4","hdnts":"HMAC_5","x-amz-credential":"AKIA_6"}}"#;
    assert!(might_contain_unredacted_secret(json_bundle));
    let scrubbed_bundle = redact_sensitive_text(std::str::from_utf8(json_bundle).unwrap());
    for secret in [
        "AK_99", "EYJ_1", "PW_2", "SIG_3", "SID_4", "HMAC_5", "AKIA_6",
    ] {
        assert!(
            !scrubbed_bundle.contains(secret),
            "leaked `{secret}` in `{scrubbed_bundle}`"
        );
    }

    let tab_bearer = b"header: Bearer\tSUPER_SECRET_JWT";
    assert!(might_contain_unredacted_secret(tab_bearer));
    let scrubbed_tab = redact_sensitive_text(std::str::from_utf8(tab_bearer).unwrap());
    assert!(
        !scrubbed_tab.contains("SUPER_SECRET_JWT"),
        "leaked tab bearer in `{scrubbed_tab}`"
    );

    let mut non_utf8 = vec![0xFF, b' '];
    non_utf8.extend_from_slice(b"Authorization: Bearer RAW_SEC");
    assert!(
        might_contain_unredacted_secret(&non_utf8),
        "non-UTF-8 bytes must fail closed in prefilter"
    );
    let scrubbed_lossy = redact_sensitive_bytes(&non_utf8);
    assert!(
        !scrubbed_lossy.contains("RAW_SEC"),
        "leaked RAW_SEC in `{scrubbed_lossy}`"
    );
    assert!(
        !contains_residual_unredacted_secret(scrubbed_bundle.as_bytes()),
        "residual leak reported on clean scrubbed bundle: `{scrubbed_bundle}`"
    );
    assert!(
        contains_residual_unredacted_secret(json_bundle),
        "residual verifier missed unredacted JSON bundle"
    );

    // End-to-end subscriber/SinkLineWriter verification for UTF-8 keys and tab-delimited Bearer (`C1-023`)
    #[cfg(feature = "full")]
    {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "c1023");
        cfg.install_panic_hook = false;
        let (subscriber, handle) = vortex_observability::build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(
                api_key = "AK_99",
                jwt = "EYJ_1",
                pwd = "PW_2",
                sig = "SIG_3",
                session_id = "SID_4",
                hdnts = "HMAC_5",
                "header: Bearer\tSUPER_SECRET_JWT"
            );
        });
        handle.flush();
        let out = fs::read_to_string(handle.active_log_path()).unwrap();
        for secret in [
            "AK_99",
            "EYJ_1",
            "PW_2",
            "SIG_3",
            "SID_4",
            "HMAC_5",
            "SUPER_SECRET_JWT",
        ] {
            assert!(
                !out.contains(secret),
                "SinkLineWriter leaked `{secret}` in `{out}`"
            );
        }
        assert!(!contains_residual_unredacted_secret(out.as_bytes()));
    }
}

#[test]
fn url_redactor_scrubs_fragments_percent_keys_semicolons_nested_urls_and_proxy_schemes() {
    let cases = [
        (
            "https://app.test/cb#access_token=SEC_F1",
            vec!["SEC_F1"],
            Some("#[REDACTED]"),
        ),
        (
            "https://mega.nz/file/ID#BARE_DEC_KEY",
            vec!["BARE_DEC_KEY"],
            Some("#[REDACTED]"),
        ),
        (
            "https://cdn.test/f?%74oken=SEC_P1;secret=SEC_S1&next=https%3A%2F%2Fu%3APW_N%40o.test%2Fx%3Fkey%3DSEC_N",
            vec!["SEC_P1", "SEC_S1", "PW_N", "SEC_N"],
            Some("[REDACTED]"),
        ),
        (
            "socks5://u:PW_S@127.0.0.1:1080",
            vec!["PW_S", "u:"],
            Some("socks5://127.0.0.1:1080"),
        ),
        (
            "socks5h://u:PW_SH@proxy.local:1080",
            vec!["PW_SH", "u:"],
            Some("socks5h://proxy.local:1080"),
        ),
        (
            "wss://u:PW_W@h.test/ws?token=SEC_W",
            vec!["PW_W", "SEC_W", "u:"],
            Some("wss://h.test/ws?token=[REDACTED]"),
        ),
        (
            "rtsp://cam:PW_R@media.test:554/live?sig=SEC_R",
            vec!["PW_R", "SEC_R", "cam:"],
            Some("rtsp://media.test:554/live?sig=[REDACTED]"),
        ),
    ];

    for (raw, forbidden, expected_substr) in cases {
        let parsed = RedactedUrl::parse(raw);
        let disp = parsed.to_string();
        let embedded = redact_sensitive_text(&format!("upstream ({raw}) failed"));
        for secret in &forbidden {
            assert!(
                !disp.contains(secret),
                "RedactedUrl leaked `{secret}` in `{disp}`"
            );
            assert!(
                !embedded.contains(secret),
                "redact_sensitive_text leaked `{secret}` in `{embedded}`"
            );
        }
        if let Some(sub) = expected_substr {
            assert!(
                disp.contains(sub),
                "expected `{sub}` in RedactedUrl `{disp}`"
            );
        }
        // Idempotence check
        assert_eq!(RedactedUrl::parse(&disp).as_str(), disp);
    }
}

#[test]
fn header_and_token_redactor_preserves_whitespace_and_scrubs_quoted_and_midline_secrets() {
    let raw = "  frame 1:\tfailed auth=\"Bearer SUPER_JWT\" upstream Cookie: cf_clearance=SEC_CF;session=SEC_SESS X-Api-Key: SEC_API Authorization: AWS4-HMAC-SHA256 Credential=AKIA_99 body user=bob&password=SEC_PW\n";
    let clean = redact_sensitive_text(raw);

    assert!(
        clean.starts_with("  frame 1:\tfailed "),
        "whitespace lost: `{clean}`"
    );
    assert!(clean.ends_with('\n'), "trailing newline lost: `{clean}`");
    for secret in [
        "SUPER_JWT",
        "SEC_CF",
        "SEC_SESS",
        "SEC_API",
        "AKIA_99",
        "SEC_PW",
    ] {
        assert!(!clean.contains(secret), "leaked `{secret}` in `{clean}`");
    }
    assert!(
        clean.contains("user=bob"),
        "safe param clobbered in `{clean}`"
    );
    // Idempotence check
    assert_eq!(redact_sensitive_text(&clean), clean);
}

#[test]
fn path_scrubber_handles_spaces_unc_verbatim_forward_slash_and_unicode_case_folding() {
    let spaced = sanitize_path_for_export(r"D:\Users\John Doe\Downloads\a.zip", None);
    assert_eq!(spaced, r"<USERPROFILE>\Downloads\a.zip");
    assert!(!spaced.contains("John Doe"));

    let unc_users = sanitize_path_for_export(r"\\ALICE-PC\Users\Alice\a.zip", None);
    assert!(
        !unc_users.contains("ALICE-PC"),
        "leaked UNC host: {unc_users}"
    );
    assert!(!unc_users.contains("Alice"), "leaked UNC user: {unc_users}");

    let verbatim_unc = sanitize_path_for_export(r"\\?\UNC\CORP-SRV\Finance\q4.xlsx", None);
    assert!(
        !verbatim_unc.contains("CORP-SRV"),
        "leaked verbatim UNC host: {verbatim_unc}"
    );
    assert!(
        !verbatim_unc.contains("Finance"),
        "leaked verbatim UNC share: {verbatim_unc}"
    );

    let verbatim_drive = sanitize_path_for_export(r"\\?\C:\Users\Alice\a.zip", None);
    assert_eq!(verbatim_drive, r"<USERPROFILE>\a.zip");
    assert!(!verbatim_drive.contains("Alice"));

    let fwd_drive = sanitize_path_for_export("D:/Users/Other/a.iso", None);
    assert_eq!(fwd_drive, "<USERPROFILE>/a.iso");
    assert!(!fwd_drive.contains("Other"));
    assert!(!fwd_drive.contains("D:<USERPROFILE>"));

    let unicode = sanitize_path_for_export(r"C:\Users\ömer\a.zip", Some(r"C:\Users\Ömer"));
    assert_eq!(unicode, r"<USERPROFILE>\a.zip");
    assert!(!unicode.contains("ömer"));
}

#[test]
fn json_and_flight_recorder_preserve_api_error_code_while_redacting_url_query_code() {
    let json_line = r#"{"code":"VTX-RES-002","policy":"exponential","expires":1700000000,"url":"https://auth.test/cb?code=OAUTH_AUTH_CODE_99&token=SEC_T"}"#;
    let clean = redact_sensitive_text(json_line);
    let parsed: serde_json::Value = serde_json::from_str(&clean).unwrap();

    assert_eq!(parsed.get("code"), Some(&serde_json::json!("VTX-RES-002")));
    assert_eq!(
        parsed.get("policy"),
        Some(&serde_json::json!("exponential"))
    );
    assert_eq!(
        parsed.get("expires"),
        Some(&serde_json::json!(1_700_000_000))
    );
    let url_val = parsed
        .get("url")
        .and_then(serde_json::Value::as_str)
        .unwrap();
    assert!(!url_val.contains("OAUTH_AUTH_CODE_99"));
    assert!(!url_val.contains("SEC_T"));
    assert!(url_val.contains("code=[REDACTED]"));
    assert!(url_val.contains("token=[REDACTED]"));

    #[cfg(feature = "full")]
    {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = ObservabilityConfig::production(tmp.path().to_path_buf(), "scope_flight");
        cfg.install_panic_hook = false;
        let (subscriber, handle) = vortex_observability::build_subscriber(&cfg).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(
                code = "VTX-RES-002",
                policy = "exponential",
                expires = 1_700_000_000_u64,
                url = "https://auth.test/cb?code=OAUTH_AUTH_CODE_99&token=SEC_T",
                "structured error"
            );
        });
        let snap = handle.flight_recorder().snapshot();
        assert_eq!(snap.len(), 1);
        let evt = snap.first().unwrap();
        assert_eq!(
            evt.fields.get("code").map(String::as_str),
            Some("VTX-RES-002")
        );
        assert_eq!(
            evt.fields.get("policy").map(String::as_str),
            Some("exponential")
        );
        assert_eq!(
            evt.fields.get("expires").map(String::as_str),
            Some("1700000000")
        );
        let recorded_url = evt.fields.get("url").unwrap();
        assert!(!recorded_url.contains("OAUTH_AUTH_CODE_99"));
        assert!(!recorded_url.contains("SEC_T"));
    }
}

#[test]
fn clean_log_line_prefilter_performs_zero_heap_allocations() {
    // Compile-time `const` evaluation proves mathematically (with zero `unsafe` code)
    // that `might_contain_unredacted_secret` cannot perform any heap allocation (`C1-030`).
    const CLEAN_LINE: &[u8] =
        br#"{"level":"INFO","target":"vortex_engine","msg":"chunk lease committed","bytes":2097152}"#;
    const COMPILE_TIME_CLEAN: bool = might_contain_unredacted_secret(CLEAN_LINE);
    const COMPILE_TIME_DIRTY: bool = might_contain_unredacted_secret(b"Bearer\tSECRET_JWT");
    const COMPILE_TIME_NON_UTF8: bool = might_contain_unredacted_secret(&[0xFF, b' ', b'a']);

    const {
        assert!(!COMPILE_TIME_CLEAN);
        assert!(COMPILE_TIME_DIRTY);
        assert!(COMPILE_TIME_NON_UTF8);
    }
    assert!(!is_sensitive_key_in_scope(
        "code",
        SensitiveKeyScope::StructuredJsonKey
    ));
    assert!(is_sensitive_key_in_scope(
        "code",
        SensitiveKeyScope::UrlQueryOrFragment
    ));

    for _ in 0..10_000 {
        assert!(!might_contain_unredacted_secret(CLEAN_LINE));
    }
}

#[cfg(feature = "full")]
#[test]
fn panic_hook_scrubs_paths_secrets_and_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let recorder = FlightRecorder::new(16, None);
    recorder.record(FlightEvent {
        timestamp: "2026-12-22T20:00:00Z".to_owned(),
        level: "ERROR".to_owned(),
        target: "vortex::panic_test".to_owned(),
        message: r"failed C:\Users\Alice\Downloads\secret.zip?token=FLIGHT_SEC_1".to_owned(),
        fields: std::collections::BTreeMap::new(),
    });

    // Installing twice must remain idempotent (Once guard)
    install_panic_hook(recorder.clone(), tmp.path().to_path_buf());
    install_panic_hook(recorder, tmp.path().to_path_buf());

    let res = std::panic::catch_unwind(|| {
        panic!(
            "{}",
            r"crash at C:\Users\Alice\Downloads\a.zip?token=PANIC_SEC_99 Bearer PANIC_JWT_88"
        );
    });
    assert!(res.is_err());

    let report_path = tmp.path().join("panic-report.jsonl");
    assert!(report_path.is_file());
    let report = fs::read_to_string(&report_path).unwrap();
    assert_eq!(
        report.lines().count(),
        1,
        "idempotent panic hook must write exactly 1 record per panic"
    );
    assert!(!report.contains("Alice"), "leaked Alice in panic report");
    assert!(
        !report.contains("PANIC_SEC_99"),
        "leaked token in panic report"
    );
    assert!(
        !report.contains("PANIC_JWT_88"),
        "leaked JWT in panic report"
    );
    assert!(report.contains("<USERPROFILE>"));

    let flight_path = tmp.path().join("panic-flight-latest.jsonl");
    assert!(
        flight_path.is_file(),
        "panic hook must write bounded panic-flight-latest.jsonl"
    );
    let flight = fs::read_to_string(&flight_path).unwrap();
    assert!(!flight.contains("Alice"));
    assert!(!flight.contains("FLIGHT_SEC_1"));
}

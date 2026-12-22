//! External public-API and wire-contract regression tests for `vortex-error` (`R1-T01`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use uuid::Uuid;
use vortex_error::{
    ApiError, ErrorCategory, ErrorCode, InvalidTraceIdError, Recoverability, SafeJsInt, SafeJsUint,
    SuggestedAction, TraceId, UnknownEnumValueError,
};

#[test]
fn unknown_enum_value_error_is_nameable_at_crate_root() {
    // W1-R4-02 / C1-002
    let err: UnknownEnumValueError = "BOGUS".parse::<ErrorCode>().unwrap_err();
    assert_eq!(err.kind, "ErrorCode");
    assert_eq!(err.value, "BOGUS");

    let cat_err: UnknownEnumValueError = "NOPE".parse::<ErrorCategory>().unwrap_err();
    assert_eq!(cat_err.kind, "ErrorCategory");

    let rec_err: UnknownEnumValueError = Recoverability::from_wire("Bogus", None).unwrap_err();
    assert_eq!(rec_err.kind, "Recoverability");
}

#[test]
fn error_code_count_all_and_ordinal_bijection_with_static_actions() {
    // C1-005 & C1-008
    assert_eq!(ErrorCode::COUNT, 29);
    assert_eq!(ErrorCode::ALL.len(), ErrorCode::COUNT);

    let mut seen = [false; ErrorCode::COUNT];
    for (idx, &code) in ErrorCode::ALL.iter().enumerate() {
        let ord = code.ordinal();
        assert_eq!(ord, idx);
        let slot = seen.get_mut(ord).unwrap();
        assert!(!*slot);
        *slot = true;

        let actions: &'static [SuggestedAction] = code.default_actions();
        let err = ApiError::new(code, TraceId::new());
        assert_eq!(err.code(), code);
        assert_eq!(err.category(), code.category());
        assert_eq!(err.user_message_key(), format!("errors.{}", code.as_str()));
        assert_eq!(err.suggested_actions(), actions);
        // Zero-alloc Cow::Borrowed shares the exact &'static slice pointer!
        assert_eq!(err.suggested_actions().as_ptr(), actions.as_ptr());
    }
    assert!(seen.into_iter().all(|v| v));
}

#[test]
fn trace_id_rejects_nil_uuid_and_embeds_unix_ms() {
    // C1-007
    let nil_err: InvalidTraceIdError = TraceId::try_from_uuid(Uuid::nil()).unwrap_err();
    assert_eq!(nil_err, InvalidTraceIdError::NilUuid);
    assert!(
        "00000000-0000-0000-0000-000000000000"
            .parse::<TraceId>()
            .is_err()
    );
    assert!(serde_json::from_str::<TraceId>("\"00000000-0000-0000-0000-000000000000\"").is_err());

    let ts_ms: i64 = 1_764_094_000_123;
    let from_ts = TraceId::from_unix_ms(ts_ms);
    assert_eq!(from_ts.as_uuid().get_version_num(), 7);
    assert!(!from_ts.as_uuid().is_nil());
    let (secs, subsec_nanos) = from_ts.as_uuid().get_timestamp().unwrap().to_unix();
    let decoded_ms = secs * 1_000 + u64::from(subsec_nanos / 1_000_000);
    assert_eq!(decoded_ms, 1_764_094_000_123);

    let clamped = TraceId::from_unix_ms(-42_000);
    assert_eq!(clamped.as_uuid().get_version_num(), 7);
    assert!(!clamped.as_uuid().is_nil());
    let (z_secs, z_nanos) = clamped.as_uuid().get_timestamp().unwrap().to_unix();
    assert_eq!(z_secs, 0);
    assert_eq!(z_nanos, 0);
}

#[test]
fn safe_js_integers_enforce_ieee754_safe_bounds() {
    // C1-006
    assert_eq!(SafeJsUint::MAX, (1_u64 << 53) - 1);
    assert_eq!(SafeJsInt::MAX, (1_i64 << 53) - 1);
    assert_eq!(SafeJsInt::MIN, -((1_i64 << 53) - 1));

    let max_u = SafeJsUint::try_new(SafeJsUint::MAX).unwrap();
    assert_eq!(max_u.get(), SafeJsUint::MAX);
    assert!(SafeJsUint::try_new(SafeJsUint::MAX + 1).is_none());

    let json_u = serde_json::to_string(&max_u).unwrap();
    assert_eq!(serde_json::from_str::<SafeJsUint>(&json_u).unwrap(), max_u);
    assert!(serde_json::from_str::<SafeJsUint>("null").is_err());
    assert!(serde_json::from_str::<SafeJsUint>("1.5").is_err());
    assert!(serde_json::from_str::<SafeJsUint>("-1").is_err());
    assert!(serde_json::from_str::<SafeJsUint>("9007199254740992").is_err());

    let min_i = SafeJsInt::try_new(SafeJsInt::MIN).unwrap();
    let max_i = SafeJsInt::try_new(SafeJsInt::MAX).unwrap();
    assert_eq!(min_i.get(), SafeJsInt::MIN);
    assert_eq!(max_i.get(), SafeJsInt::MAX);
    assert!(SafeJsInt::try_new(SafeJsInt::MAX + 1).is_none());
    assert!(SafeJsInt::try_new(SafeJsInt::MIN - 1).is_none());

    assert_eq!(
        serde_json::from_str::<SafeJsInt>(&serde_json::to_string(&min_i).unwrap()).unwrap(),
        min_i
    );
    assert!(serde_json::from_str::<SafeJsInt>("null").is_err());
    assert!(serde_json::from_str::<SafeJsInt>("1.5").is_err());
    assert!(serde_json::from_str::<SafeJsInt>("9007199254740992").is_err());
    assert!(serde_json::from_str::<SafeJsInt>("-9007199254740992").is_err());
}

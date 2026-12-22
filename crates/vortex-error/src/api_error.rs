//! Boundary error contract (`ApiError`) and core [`VortexError`] wrapper (`C1-003`, `C1-008`, `C1-009`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};
use uuid::Uuid;

use crate::codes::{ErrorCategory, ErrorCode, Recoverability, SuggestedAction};
use crate::sanitize::{sanitize_message_key, sanitize_param_key, scrub_and_truncate_l0};
use crate::trace_id::TraceId;

/// Maximum number of i18n interpolation parameters accepted on an [`ApiError`].
pub const MAX_API_ERROR_PARAMS: usize = 16;
/// Maximum UTF-8 byte length of a single `ApiError.message_params` key.
pub const MAX_API_ERROR_PARAM_KEY_BYTES: usize = 64;
/// Maximum UTF-8 byte length of a single `ApiError.message_params` value.
pub const MAX_API_ERROR_PARAM_VAL_BYTES: usize = 512;
/// Maximum UTF-8 byte length of `ApiError.technical_detail` (`BP01 §2.1.3`).
pub const MAX_API_ERROR_DETAIL_BYTES: usize = 2_048;
/// Maximum number of suggested actions attached to an [`ApiError`].
pub const MAX_API_ERROR_ACTIONS: usize = 8;

/// Unified, serializable error contract crossing IPC, Tauri, and UI boundaries (`ADR-015`).
///
/// All fields are private and invariant-validated on both builder mutation and deserialization:
/// - `category == code.category()`
/// - `trace_id` is strictly non-nil
/// - `user_message_key` is non-empty and control-char free
/// - `suggested_actions.len() <= MAX_API_ERROR_ACTIONS`
/// - `message_params` and `technical_detail` are Level 0 scrubbed and UTF-8 byte-capped.
///
/// Serializes and deserializes strictly in canonical `camelCase` (`C1-009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ApiError {
    /// Permanent error code (e.g. `VTX-DISK-001`).
    code: ErrorCode,
    /// Domain category matching `code`.
    category: ErrorCategory,
    /// Recovery classification guiding retries vs. user prompts.
    recoverability: Recoverability,
    /// Localization lookup key (e.g. `"errors.VTX-DISK-001"`).
    #[cfg_attr(feature = "specta", specta(type = String))]
    user_message_key: Cow<'static, str>,
    /// Safe interpolation parameters for i18n formatting (never secrets).
    message_params: BTreeMap<String, String>,
    /// Actionable remediation buttons shown to the user.
    #[cfg_attr(feature = "specta", specta(type = Vec<SuggestedAction>))]
    suggested_actions: Cow<'static, [SuggestedAction]>,
    /// Sanitized technical details revealed inside the expandable "Details" section.
    technical_detail: String,
    /// End-to-end trace identifier correlating logs across all 4 processes.
    trace_id: TraceId,
}

impl ApiError {
    /// Creates an [`ApiError`] pre-populated with canonical defaults for `code` (`0` heap allocs).
    #[must_use]
    pub fn new(code: ErrorCode, trace_id: TraceId) -> Self {
        let trace_id = if trace_id.is_nil() {
            TraceId::new()
        } else {
            trace_id
        };
        Self {
            code,
            category: code.category(),
            recoverability: code.default_recoverability(),
            user_message_key: Cow::Borrowed(code.default_message_key()),
            message_params: BTreeMap::new(),
            suggested_actions: Cow::Borrowed(code.default_actions()),
            technical_detail: String::new(),
            trace_id,
        }
    }

    /// Returns the permanent [`ErrorCode`].
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the owning [`ErrorCategory`].
    #[must_use]
    pub const fn category(&self) -> ErrorCategory {
        self.category
    }

    /// Returns the [`Recoverability`] classification.
    #[must_use]
    pub const fn recoverability(&self) -> Recoverability {
        self.recoverability
    }

    /// Returns the localization message lookup key (e.g. `"errors.VTX-DISK-001"`).
    #[must_use]
    pub fn user_message_key(&self) -> &str {
        &self.user_message_key
    }

    /// Returns the sanitized i18n interpolation parameters.
    #[must_use]
    pub const fn message_params(&self) -> &BTreeMap<String, String> {
        &self.message_params
    }

    /// Returns the actionable remediation buttons for this error.
    #[must_use]
    pub fn suggested_actions(&self) -> &[SuggestedAction] {
        &self.suggested_actions
    }

    /// Returns the Level 0 scrubbed technical diagnostic detail (`<= 2,048` UTF-8 bytes).
    #[must_use]
    pub fn technical_detail(&self) -> &str {
        &self.technical_detail
    }

    /// Returns the non-nil end-to-end [`TraceId`].
    #[must_use]
    pub const fn trace_id(&self) -> TraceId {
        self.trace_id
    }

    /// Overrides the recoverability classification (e.g. attaching `retry_after_ms` from `429`).
    #[must_use]
    pub const fn with_recoverability(mut self, recoverability: Recoverability) -> Self {
        self.recoverability = recoverability;
        self
    }

    /// Overrides the localization lookup key if the sanitized key is non-empty.
    #[must_use]
    pub fn with_user_message_key(mut self, key: impl AsRef<str>) -> Self {
        let cleaned = sanitize_message_key(key.as_ref());
        if !cleaned.is_empty() {
            self.user_message_key = if cleaned == self.code.default_message_key() {
                Cow::Borrowed(self.code.default_message_key())
            } else {
                Cow::Owned(cleaned)
            };
        }
        self
    }

    /// Inserts a Level 0 scrubbed localized message interpolation parameter (capped at 16 params).
    #[must_use]
    pub fn with_param(mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        let k = sanitize_param_key(key.as_ref());
        if !k.is_empty()
            && (self.message_params.contains_key(&k)
                || self.message_params.len() < MAX_API_ERROR_PARAMS)
        {
            let v = scrub_and_truncate_l0(value.as_ref(), MAX_API_ERROR_PARAM_VAL_BYTES);
            self.message_params.insert(k, v);
        }
        self
    }

    /// Sets the Level 0 scrubbed and UTF-8 bounded (`<= 2,048` B) technical diagnostic detail.
    #[must_use]
    pub fn with_technical_detail(mut self, detail: impl AsRef<str>) -> Self {
        self.technical_detail = scrub_and_truncate_l0(detail.as_ref(), MAX_API_ERROR_DETAIL_BYTES);
        self
    }

    /// Replaces the suggested user actions (capped at [`MAX_API_ERROR_ACTIONS`]).
    #[must_use]
    pub fn with_actions(mut self, actions: impl Into<Cow<'static, [SuggestedAction]>>) -> Self {
        let mut cow = actions.into();
        if cow.len() > MAX_API_ERROR_ACTIONS {
            match &mut cow {
                Cow::Borrowed(slice) => {
                    if let Some(capped) = slice.get(..MAX_API_ERROR_ACTIONS) {
                        *slice = capped;
                    }
                }
                Cow::Owned(vec) => vec.truncate(MAX_API_ERROR_ACTIONS),
            }
        }
        self.suggested_actions = if cow.as_ref() == self.code.default_actions() {
            Cow::Borrowed(self.code.default_actions())
        } else {
            cow
        };
        self
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApiErrorWire {
    code: ErrorCode,
    category: ErrorCategory,
    recoverability: Recoverability,
    user_message_key: String,
    message_params: BTreeMap<String, String>,
    suggested_actions: Vec<SuggestedAction>,
    technical_detail: String,
    trace_id: Uuid,
}

impl TryFrom<ApiErrorWire> for ApiError {
    type Error = String;

    fn try_from(wire: ApiErrorWire) -> Result<Self, Self::Error> {
        let expected_cat = wire.code.category();
        if wire.category != expected_cat {
            return Err(format!(
                "ApiError.category `{}` does not match code `{}` (expected `{expected_cat}`)",
                wire.category, wire.code
            ));
        }
        let trace_id = TraceId::try_from_uuid(wire.trace_id).map_err(|e| e.to_string())?;
        let cleaned_key = sanitize_message_key(&wire.user_message_key);
        if cleaned_key.is_empty() {
            return Err("ApiError.userMessageKey cannot be empty".to_owned());
        }
        if wire.suggested_actions.len() > MAX_API_ERROR_ACTIONS {
            return Err(format!(
                "ApiError.suggestedActions count {} exceeds maximum {MAX_API_ERROR_ACTIONS}",
                wire.suggested_actions.len()
            ));
        }
        if wire.message_params.len() > MAX_API_ERROR_PARAMS {
            return Err(format!(
                "ApiError.messageParams count {} exceeds maximum {MAX_API_ERROR_PARAMS}",
                wire.message_params.len()
            ));
        }

        let mut err = Self::new(wire.code, trace_id)
            .with_recoverability(wire.recoverability)
            .with_user_message_key(cleaned_key)
            .with_actions(wire.suggested_actions)
            .with_technical_detail(wire.technical_detail);
        for (k, v) in wire.message_params {
            err = err.with_param(k, v);
        }
        Ok(err)
    }
}

impl<'de> Deserialize<'de> for ApiError {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ApiErrorWire::deserialize(deserializer)?;
        Self::try_from(wire).map_err(de::Error::custom)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.user_message_key)?;
        if !self.message_params.is_empty() {
            f.write_str(" {")?;
            for (idx, (k, v)) in self.message_params.iter().enumerate() {
                if idx > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{k}={v}")?;
            }
            f.write_str("}")?;
        }
        if !self.technical_detail.is_empty() {
            write!(f, " — {}", self.technical_detail)?;
        }
        write!(f, " (trace_id={})", self.trace_id)
    }
}

/// Canonical error type returned by Vortex application and infrastructure layers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{api}")]
pub struct VortexError {
    api: Box<ApiError>,
}

impl VortexError {
    /// Creates a [`VortexError`] from an [`ApiError`].
    #[must_use]
    pub fn new(api: ApiError) -> Self {
        Self { api: Box::new(api) }
    }

    /// Convenience constructor for a coded error with trace ID and Level 0 scrubbed detail.
    #[must_use]
    pub fn coded(code: ErrorCode, trace_id: TraceId, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        Self::new(ApiError::new(code, trace_id).with_technical_detail(detail))
    }

    /// Accesses the underlying [`ApiError`] contract.
    #[must_use]
    pub fn as_api_error(&self) -> &ApiError {
        &self.api
    }

    /// Consumes `self` and yields the owned [`ApiError`].
    #[must_use]
    pub fn into_api_error(self) -> ApiError {
        *self.api
    }

    /// Returns the stable [`ErrorCode`].
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.api.code
    }

    /// Returns the [`TraceId`].
    #[must_use]
    pub const fn trace_id(&self) -> TraceId {
        self.api.trace_id
    }
}

impl From<ApiError> for VortexError {
    fn from(api: ApiError) -> Self {
        Self::new(api)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::safe_int::SafeJsUint;

    #[test]
    fn api_error_builder_and_json_round_trip() {
        let trace = TraceId::new();
        let err = ApiError::new(ErrorCode::DiskInsufficientSpace, trace)
            .with_param("drive", "D:")
            .with_param("needed", "4.2 GB")
            .with_technical_detail("GetDiskFreeSpaceExW returned 128 MiB free");

        assert_eq!(err.code(), ErrorCode::DiskInsufficientSpace);
        assert_eq!(err.category(), ErrorCategory::Disk);
        assert_eq!(err.recoverability(), Recoverability::UserActionRequired);
        assert_eq!(err.trace_id(), trace);
        assert_eq!(err.user_message_key(), "errors.VTX-DISK-001");
        assert!(
            err.suggested_actions()
                .contains(&SuggestedAction::ChangeFolder)
        );

        let json = serde_json::to_string(&err).unwrap();
        assert!(
            json.contains("\"suggestedActions\""),
            "must emit camelCase: {json}"
        );
        assert!(json.contains("\"technicalDetail\""));
        assert!(json.contains("\"traceId\""));
        let decoded: ApiError = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, err);

        let wrapped = VortexError::from(err.clone());
        assert_eq!(wrapped.code(), ErrorCode::DiskInsufficientSpace);
        assert_eq!(wrapped.trace_id(), trace);
        assert_eq!(wrapped.as_api_error(), &err);
        assert!(wrapped.to_string().contains("VTX-DISK-001"));
        assert_eq!(wrapped.into_api_error(), err);

        let no_detail = ApiError::new(ErrorCode::ResNotFound, trace)
            .with_actions(vec![SuggestedAction::InspectUrl]);
        assert!(no_detail.to_string().contains("VTX-RES-001"));
        let coded = VortexError::coded(ErrorCode::IpcFrameInvalid, trace, "frame too big");
        assert_eq!(coded.code(), ErrorCode::IpcFrameInvalid);

        #[cfg(feature = "specta")]
        {
            let mut types = specta::Types::default();
            let _api_dt = <ApiError as specta::Type>::definition(&mut types);
            let _code_dt = <ErrorCode as specta::Type>::definition(&mut types);
            let _cat_dt = <ErrorCategory as specta::Type>::definition(&mut types);
            let _rec_dt = <Recoverability as specta::Type>::definition(&mut types);
            let _act_dt = <SuggestedAction as specta::Type>::definition(&mut types);
            let _tid_dt = <TraceId as specta::Type>::definition(&mut types);
        }
    }

    #[test]
    fn transient_error_carries_retry_after() {
        let trace = TraceId::new();
        let err = ApiError::new(ErrorCode::NetRateLimited, trace).with_recoverability(
            Recoverability::Transient {
                retry_after_ms: SafeJsUint::try_new(30_000),
            },
        );
        assert!(err.recoverability().is_retryable());
        assert_eq!(err.recoverability().retry_after_ms(), Some(30_000));
    }

    #[test]
    fn api_error_deserialization_enforces_category_and_redacts_secrets() {
        let valid_trace = TraceId::new();

        // C1-003: Contradictory category must fail deserialization.
        let bad_cat = format!(
            r#"{{"code":"VTX-DISK-001","category":"Network","recoverability":{{"kind":"UserActionRequired"}},"userMessageKey":"errors.VTX-DISK-001","messageParams":{{}},"suggestedActions":["ChangeFolder"],"technicalDetail":"ok","traceId":"{valid_trace}"}}"#
        );
        assert!(serde_json::from_str::<ApiError>(&bad_cat).is_err());

        // C1-003: Empty userMessageKey must fail deserialization.
        let empty_key = format!(
            r#"{{"code":"VTX-DISK-001","category":"Disk","recoverability":{{"kind":"UserActionRequired"}},"userMessageKey":"   ","messageParams":{{}},"suggestedActions":["ChangeFolder"],"technicalDetail":"ok","traceId":"{valid_trace}"}}"#
        );
        assert!(serde_json::from_str::<ApiError>(&empty_key).is_err());

        // C1-003: Nil traceId must fail deserialization.
        let nil_tid = r#"{"code":"VTX-DISK-001","category":"Disk","recoverability":{"kind":"UserActionRequired"},"userMessageKey":"errors.VTX-DISK-001","messageParams":{},"suggestedActions":["ChangeFolder"],"technicalDetail":"ok","traceId":"00000000-0000-0000-0000-000000000000"}"#;
        assert!(serde_json::from_str::<ApiError>(nil_tid).is_err());

        // C1-003: > MAX_API_ERROR_ACTIONS must fail deserialization.
        let too_many_actions = format!(
            r#"{{"code":"VTX-DISK-001","category":"Disk","recoverability":{{"kind":"UserActionRequired"}},"userMessageKey":"errors.VTX-DISK-001","messageParams":{{}},"suggestedActions":["Retry","Retry","Retry","Retry","Retry","Retry","Retry","Retry","Retry"],"technicalDetail":"ok","traceId":"{valid_trace}"}}"#
        );
        assert!(serde_json::from_str::<ApiError>(&too_many_actions).is_err());

        // C1-003: Valid wire payload scrubs embedded secrets on deserialization too.
        let wire_secret = format!(
            r#"{{"code":"VTX-DISK-001","category":"Disk","recoverability":{{"kind":"UserActionRequired"}},"userMessageKey":"errors.VTX-DISK-001","messageParams":{{"url":"https://u:pw@ex.test/f?token=WIRE_SEC"}},"suggestedActions":["ChangeFolder"],"technicalDetail":"Authorization: Bearer WIRE_JWT","traceId":"{valid_trace}"}}"#
        );
        let decoded: ApiError = serde_json::from_str(&wire_secret).unwrap();
        assert!(!decoded.technical_detail().contains("WIRE_JWT"));
        assert!(
            !decoded
                .message_params()
                .get("url")
                .unwrap()
                .contains("WIRE_SEC")
        );

        // C1-003: Builder scrubs secrets/URLs/paths and caps technical_detail <= 2,048 UTF-8 bytes.
        let over_detail = format!(
            "Authorization: Bearer SECRET_JWT C:\\Users\\Alice\\Downloads\\a.zip {}",
            "é".repeat(1_500)
        );
        let built = ApiError::new(ErrorCode::DiskInsufficientSpace, valid_trace)
            .with_param("url", "https://u:pw@ex.test/f?token=SEC#FRAG_KEY")
            .with_technical_detail(over_detail);

        let url_param = built.message_params().get("url").unwrap();
        assert!(!url_param.contains("u:pw"), "leaked userinfo: {url_param}");
        assert!(
            !url_param.contains("SEC"),
            "leaked query token: {url_param}"
        );
        assert!(
            !url_param.contains("FRAG_KEY"),
            "leaked fragment: {url_param}"
        );
        assert!(url_param.contains("[REDACTED]"));

        assert!(!built.technical_detail().contains("SECRET_JWT"));
        assert!(!built.technical_detail().contains("Alice"));
        assert!(built.technical_detail().len() <= MAX_API_ERROR_DETAIL_BYTES);
    }

    #[test]
    fn api_error_rejects_legacy_snake_case_and_formats_message_params_in_display() {
        let trace = TraceId::new();
        // C1-009: Legacy snake_case payload must be rejected on canonical ApiError.
        let legacy_json = format!(
            r#"{{"code":"VTX-RES-002","category":"Resource","recoverability":{{"kind":"UserActionRequired"}},"user_message_key":"errors.VTX-RES-002","message_params":{{}},"suggested_actions":["RefreshLink"],"technical_detail":"old row","trace_id":"{trace}"}}"#
        );
        assert!(serde_json::from_str::<ApiError>(&legacy_json).is_err());

        // C1-009: Missing required fields (no implicit #[serde(default)]) must be rejected.
        let missing_fields = format!(
            r#"{{"code":"VTX-RES-002","category":"Resource","recoverability":{{"kind":"UserActionRequired"}},"userMessageKey":"errors.VTX-RES-002","traceId":"{trace}"}}"#
        );
        assert!(serde_json::from_str::<ApiError>(&missing_fields).is_err());

        // C1-008: Display must include redacted message_params.
        let err = ApiError::new(ErrorCode::DiskInsufficientSpace, trace)
            .with_param("drive", "D:")
            .with_param("needed", "4.2 GB")
            .with_technical_detail("disk full");
        let rendered = err.to_string();
        assert!(
            rendered.contains("{drive=D:, needed=4.2 GB}"),
            "missing formatted params in Display: {rendered}"
        );
        assert!(
            rendered.contains("— disk full"),
            "missing detail: {rendered}"
        );
    }

    #[test]
    fn api_error_bounds_params_and_actions() {
        let trace = TraceId::new();
        let mut err = ApiError::new(ErrorCode::NetConnectionLost, trace);
        for i in 0..25 {
            err = err.with_param(format!("k{i:02}"), format!("v{i}"));
        }
        assert_eq!(err.message_params().len(), MAX_API_ERROR_PARAMS);

        let too_many = vec![SuggestedAction::Retry; 12];
        let capped = err.with_actions(too_many);
        assert_eq!(capped.suggested_actions().len(), MAX_API_ERROR_ACTIONS);
    }
}

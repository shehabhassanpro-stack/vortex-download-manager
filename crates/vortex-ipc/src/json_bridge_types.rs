//! Typed Channel A (`camelCase`) JSON wire structs bridging to `proto::*` (`C4-034`, `C3-062`).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::proto;

/// Rejects explicit JSON `null` on optional properties while allowing absent keys (`#[serde(default)]`).
pub(crate) fn deserialize_present_non_null<'de, T, D>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

macro_rules! define_bi_json {
    ($(#[$meta:meta])* $vis:vis struct $name:ident <=> $proto:ty {
        $($(#[$fmeta:meta])* $field:ident: $ty:ty),+ $(,)?
    }) => {
        #[derive(Debug, Serialize, Deserialize)]
        $(#[$meta])*
        $vis struct $name { $($(#[$fmeta])* $field: $ty,)+ }
        impl From<$proto> for $name {
            fn from(v: $proto) -> Self { Self { $($field: v.$field,)+ } }
        }
        impl From<$name> for $proto {
            fn from(v: $name) -> Self { Self { $($field: v.$field,)+ } }
        }
    };
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawJsonEnvelope {
    pub(crate) v: u32,
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) reply_to: String,
    pub(crate) trace_id: String,
    pub(crate) timestamp_ms: i64,
    #[serde(rename = "type")]
    pub(crate) msg_type: String,
    pub(crate) payload: Value,
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    pub(crate) struct CaptureRulesJson <=> proto::CaptureRules {
        enabled: bool,
        min_file_size_bytes: u64,
        extensions: Vec<String>,
        mime_types: Vec<String>,
        excluded_hosts: Vec<String>,
        capture_in_incognito: bool,
    }
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    pub(crate) struct HelloRequestJson <=> proto::HelloRequest {
        client_kind: String,
        client_version: String,
        min_supported_v: u32,
        max_supported_v: u32,
        #[serde(default)]
        capabilities: Vec<String>,
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HelloAckJson {
    pub(crate) negotiated_version: u32,
    pub(crate) core_version: String,
    #[serde(default)]
    pub(crate) capabilities: Vec<String>,
    pub(crate) capture_rules: CaptureRulesJson,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    pub(crate) language: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PingJson {
    pub(crate) sent_at_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PongJson {
    pub(crate) echo_sent_at_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SettingsChangedJson {
    pub(crate) capture_rules: CaptureRulesJson,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    pub(crate) language: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BringToFrontJson {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_non_null"
    )]
    pub(crate) open_url: Option<String>,
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    pub(crate) struct DownloadHandoffJson <=> proto::DownloadHandoff {
        url: String,
        final_url: String,
        referrer: String,
        suggested_name: String,
        mime_type: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_present_non_null"
        )]
        size_bytes: Option<u64>,
        user_agent: String,
        cookies: String,
        headers: BTreeMap<String, String>,
        incognito: bool,
        source: String,
        auto_start: bool,
        top_level_site: String,
    }
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    pub(crate) struct DownloadHandoffAckJson <=> proto::DownloadHandoffAck {
        download_id: String,
        accepted: bool,
        duplicate_found: bool,
        fallback_to_browser: bool,
        fallback_reason: String,
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DownloadBatchJson {
    pub(crate) items: Vec<DownloadHandoffJson>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DiagnosticsDumpReqJson {
    pub(crate) max_entries: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DiagnosticsDumpRespJson {
    pub(crate) extension_logs_jsonl: String,
}

define_bi_json! {
    #[serde(rename_all = "camelCase")]
    pub(crate) struct HealthCheckRespJson <=> proto::HealthCheckResp {
        core_ok: bool,
        db_ok: bool,
        pipe_ok: bool,
        free_disk_bytes: u64,
    }
}

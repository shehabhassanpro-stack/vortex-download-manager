//! Authenticated post-handshake IPC RPC dispatch, capability gating, `DownloadBatch`,
//! `DiagnosticsDumpReq`, and inbound `SettingsChanged` sync (`C3-061`, `C3-062`, `C3-063`, `C3-066`).

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::json;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppEvent, ApplicationService, BrowserHandoffCommand, CaptureRulesConfig, EventBus,
};
use vortex_error::{ApiError, ErrorCode, SafeJsUint, TraceId};
use vortex_observability::{redact_sensitive_text, sanitize_path_for_export};

use super::{make_error_reply, make_reply, unix_now_ms};
use crate::link_refresh_rpc::handle_link_refresh_candidate;
use crate::media_rpc::{handle_media_detected, handle_media_download, handle_media_inspect};
use crate::proto;
use crate::validation::fields::{
    extract_sensitive_headers, zeroize_envelope_secrets, zeroize_handoff_secrets,
};
use crate::validation::{
    validate_bring_to_front, validate_download_batch, validate_download_handoff,
    validate_settings_changed,
};

/// Maximum JSONL payload bytes returned in `DiagnosticsDumpResp` (`900 KiB`, safe `< 1 MiB` bridge).
const MAX_DIAGNOSTICS_JSONL_BYTES: usize = 900 * 1024;

/// Maximum log entries requested by a single `DiagnosticsDumpReq`.
const MAX_DIAGNOSTICS_ENTRIES: u32 = 2_000;

/// Immutable authenticated per-connection context shared by multiplexed RPC tasks (`C3-062`, `C3-063`).
#[derive(Clone)]
pub(crate) struct IpcConnectionContext {
    pub(crate) negotiated_version: u32,
    pub(crate) negotiated_caps: Arc<BTreeSet<String>>,
    pub(crate) app: Arc<ApplicationService>,
    pub(crate) event_bus: Arc<dyn EventBus>,
}

impl IpcConnectionContext {
    pub(crate) fn has_cap(&self, cap: &str) -> bool {
        self.negotiated_caps.contains(cap)
    }

    pub(crate) fn can_receive_settings_push(&self) -> bool {
        self.has_cap("handoff") || self.has_cap("settings-sync")
    }
}

pub(crate) fn rpc_kind_label(body: &proto::envelope::Body) -> &'static str {
    match body {
        proto::envelope::Body::Ping(_) => "ping",
        proto::envelope::Body::DownloadHandoff(_) => "download.handoff",
        proto::envelope::Body::DownloadBatch(_) => "download.batch",
        proto::envelope::Body::MediaDetected(_) => "media.detected",
        proto::envelope::Body::MediaInspect(_) => "media.inspect",
        proto::envelope::Body::MediaDownload(_) => "media.download",
        proto::envelope::Body::LinkRefreshCand(_) => "linkRefresh.candidate",
        proto::envelope::Body::DiagnosticsReq(_) => "diagnostics.dumpReq",
        proto::envelope::Body::SettingsChanged(_) => "settings.changed",
        proto::envelope::Body::HealthReq(_) => "health.checkReq",
        proto::envelope::Body::BringToFront(_) => "bringToFront",
        _ => "unsupported",
    }
}

fn require_cap(
    ctx: &IpcConnectionContext,
    required: &[&str],
    req_msg_id: &str,
    trace_id: TraceId,
) -> Option<proto::Envelope> {
    if required.iter().any(|c| ctx.has_cap(c)) {
        return None;
    }
    let api = ApiError::new(ErrorCode::IpcFrameInvalid, trace_id)
        .with_technical_detail("Requested RPC requires a capability not negotiated in Hello");
    Some(make_error_reply(req_msg_id, &api))
}

/// Dispatches a single validated post-handshake RPC envelope while enforcing capability gates (`C3-062`).
pub(crate) async fn dispatch_rpc_envelope(
    mut env: proto::Envelope,
    trace_id: TraceId,
    ctx: IpcConnectionContext,
    cancel: CancellationToken,
) -> proto::Envelope {
    let req_msg_id = env.message_id.clone();
    let Some(body) = env.body.take() else {
        zeroize_envelope_secrets(&mut env);
        let api = ApiError::new(ErrorCode::IpcFrameInvalid, trace_id)
            .with_technical_detail("Envelope.body must be populated");
        return make_error_reply(&req_msg_id, &api);
    };

    match body {
        proto::envelope::Body::Ping(ping) => make_reply(
            &req_msg_id,
            trace_id,
            proto::envelope::Body::Pong(proto::Pong {
                echo_sent_at_ms: ping.sent_at_ms,
            }),
        ),
        proto::envelope::Body::DownloadHandoff(handoff) => {
            if let Some(err) = require_cap(&ctx, &["handoff"], &req_msg_id, trace_id) {
                let mut h = handoff;
                zeroize_handoff_secrets(&mut h);
                return err;
            }
            handle_download_handoff(&req_msg_id, trace_id, handoff, &ctx.app).await
        }
        proto::envelope::Body::DownloadBatch(batch) => {
            if let Some(err) = require_cap(&ctx, &["batch-grabber"], &req_msg_id, trace_id) {
                for mut item in batch.items {
                    zeroize_handoff_secrets(&mut item);
                }
                return err;
            }
            handle_download_batch(&req_msg_id, trace_id, batch, &ctx.app, &cancel).await
        }
        proto::envelope::Body::DiagnosticsReq(req) => {
            if let Some(err) = require_cap(&ctx, &["diag-dump"], &req_msg_id, trace_id) {
                return err;
            }
            handle_diagnostics_req(&req_msg_id, trace_id, req, &ctx.app)
        }
        proto::envelope::Body::SettingsChanged(settings) => {
            if let Some(err) =
                require_cap(&ctx, &["handoff", "settings-sync"], &req_msg_id, trace_id)
            {
                return err;
            }
            handle_settings_changed(&req_msg_id, trace_id, settings, &ctx.app).await
        }
        proto::envelope::Body::HealthReq(_) => {
            handle_health_req(&req_msg_id, trace_id, &ctx.app).await
        }
        proto::envelope::Body::BringToFront(b) => {
            handle_bring_to_front(&req_msg_id, trace_id, b, &ctx.event_bus)
        }
        other => dispatch_media_or_link_rpc(&req_msg_id, trace_id, other, &ctx).await,
    }
}

async fn dispatch_media_or_link_rpc(
    req_msg_id: &str,
    trace_id: TraceId,
    body: proto::envelope::Body,
    ctx: &IpcConnectionContext,
) -> proto::Envelope {
    match body {
        proto::envelope::Body::MediaDetected(detected) => {
            if let Some(err) = require_cap(ctx, &["media"], req_msg_id, trace_id) {
                return err;
            }
            handle_media_detected(req_msg_id, trace_id, detected, &ctx.app)
        }
        proto::envelope::Body::MediaInspect(inspect) => {
            if let Some(err) = require_cap(ctx, &["media"], req_msg_id, trace_id) {
                let mut wrapped = proto::Envelope {
                    body: Some(proto::envelope::Body::MediaInspect(inspect)),
                    ..proto::Envelope::default()
                };
                zeroize_envelope_secrets(&mut wrapped);
                return err;
            }
            handle_media_inspect(req_msg_id, trace_id, inspect, &ctx.app).await
        }
        proto::envelope::Body::MediaDownload(download_req) => {
            if let Some(err) = require_cap(ctx, &["media"], req_msg_id, trace_id) {
                let mut wrapped = proto::Envelope {
                    body: Some(proto::envelope::Body::MediaDownload(download_req)),
                    ..proto::Envelope::default()
                };
                zeroize_envelope_secrets(&mut wrapped);
                return err;
            }
            handle_media_download(req_msg_id, trace_id, download_req, &ctx.app).await
        }
        proto::envelope::Body::LinkRefreshCand(cand) => {
            if let Some(err) = require_cap(ctx, &["link-refresh"], req_msg_id, trace_id) {
                if let Some(mut h) = cand.candidate {
                    zeroize_handoff_secrets(&mut h);
                }
                return err;
            }
            handle_link_refresh_candidate(req_msg_id, trace_id, cand, &ctx.app).await
        }
        _ => {
            let api = ApiError::new(ErrorCode::IpcFrameInvalid, trace_id)
                .with_technical_detail("Unsupported RPC request variant");
            make_error_reply(req_msg_id, &api)
        }
    }
}

fn handoff_to_command(
    mut handoff: proto::DownloadHandoff,
    force_manual: bool,
) -> BrowserHandoffCommand {
    let secrets = extract_sensitive_headers(&mut handoff.cookies, &mut handoff.headers);
    drop(secrets.proxy_authorization);

    BrowserHandoffCommand {
        url: handoff.url,
        final_url: (!handoff.final_url.is_empty()).then_some(handoff.final_url),
        referrer: (!handoff.referrer.is_empty()).then_some(handoff.referrer),
        suggested_name: (!handoff.suggested_name.is_empty()).then_some(handoff.suggested_name),
        mime_type: (!handoff.mime_type.is_empty()).then_some(handoff.mime_type),
        size_bytes: handoff.size_bytes,
        user_agent: (!handoff.user_agent.is_empty()).then_some(handoff.user_agent),
        cookies: secrets.cookies,
        authorization: secrets.authorization,
        headers: handoff.headers,
        incognito: handoff.incognito,
        source: handoff.source,
        auto_start: if force_manual {
            false
        } else {
            handoff.auto_start
        },
        top_level_site: (!handoff.top_level_site.is_empty()).then_some(handoff.top_level_site),
    }
}

async fn handle_download_handoff(
    req_msg_id: &str,
    trace_id: TraceId,
    mut handoff: proto::DownloadHandoff,
    app: &ApplicationService,
) -> proto::Envelope {
    if let Err(val_err) = validate_download_handoff(&handoff, trace_id) {
        zeroize_handoff_secrets(&mut handoff);
        return make_error_reply(req_msg_id, val_err.as_api_error());
    }
    let cmd = handoff_to_command(handoff, false);
    match app.handoff_from_browser(cmd, trace_id).await {
        Ok(res) => make_reply(
            req_msg_id,
            trace_id,
            proto::envelope::Body::DownloadHandoffAck(proto::DownloadHandoffAck {
                download_id: res.download_id.unwrap_or_default(),
                accepted: res.accepted,
                duplicate_found: res.duplicate_found,
                fallback_to_browser: res.fallback_to_browser,
                fallback_reason: res.fallback_reason.unwrap_or_default(),
            }),
        ),
        Err(err) => make_error_reply(req_msg_id, err.as_api_error()),
    }
}

async fn handle_download_batch(
    req_msg_id: &str,
    trace_id: TraceId,
    mut batch: proto::DownloadBatch,
    app: &ApplicationService,
    cancel: &CancellationToken,
) -> proto::Envelope {
    if let Err(val_err) = validate_download_batch(&batch, trace_id) {
        for item in &mut batch.items {
            zeroize_handoff_secrets(item);
        }
        return make_error_reply(req_msg_id, val_err.as_api_error());
    }

    let mut accepted_count = 0_usize;
    let mut duplicate_found = false;
    let mut first_download_id = String::new();
    let mut last_reason = String::new();

    let mut items = batch.items.into_iter();
    while let Some(mut item) = items.next() {
        if cancel.is_cancelled() {
            zeroize_handoff_secrets(&mut item);
            for mut remaining in items {
                zeroize_handoff_secrets(&mut remaining);
            }
            break;
        }
        let cmd = handoff_to_command(item, true);
        match app.handoff_from_browser(cmd, trace_id).await {
            Ok(res) => {
                if res.accepted {
                    accepted_count = accepted_count.saturating_add(1);
                    if first_download_id.is_empty()
                        && let Some(id) = res.download_id
                    {
                        first_download_id = id;
                    }
                }
                duplicate_found |= res.duplicate_found;
                if let Some(reason) = res.fallback_reason {
                    last_reason = reason;
                }
            }
            Err(err) => {
                err.code().as_str().clone_into(&mut last_reason);
            }
        }
    }

    let fallback_reason = if accepted_count == 0 && !last_reason.is_empty() {
        last_reason
    } else {
        String::new()
    };
    make_reply(
        req_msg_id,
        trace_id,
        proto::envelope::Body::DownloadHandoffAck(proto::DownloadHandoffAck {
            download_id: first_download_id,
            accepted: accepted_count > 0,
            duplicate_found,
            fallback_to_browser: false,
            fallback_reason,
        }),
    )
}

fn handle_diagnostics_req(
    req_msg_id: &str,
    trace_id: TraceId,
    req: proto::DiagnosticsDumpReq,
    app: &ApplicationService,
) -> proto::Envelope {
    let clamped = req.max_entries.clamp(1, MAX_DIAGNOSTICS_ENTRIES);
    let limit = usize::try_from(clamped).unwrap_or(500);
    let entries = app.recent_logs(limit);

    let mut out = String::new();
    for entry in entries {
        let scrubbed_msg = redact_sensitive_text(&sanitize_path_for_export(&entry.message, None));
        let line_val = json!({
            "timestamp": entry.timestamp,
            "level": entry.level,
            "target": entry.target,
            "message": scrubbed_msg,
            "traceId": entry.trace_id,
        });
        let Ok(line) = serde_json::to_string(&line_val) else {
            continue;
        };
        let needed = line.len().saturating_add(1);
        if out.len().saturating_add(needed) > MAX_DIAGNOSTICS_JSONL_BYTES {
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }

    make_reply(
        req_msg_id,
        trace_id,
        proto::envelope::Body::DiagnosticsResp(proto::DiagnosticsDumpResp {
            extension_logs_jsonl: out,
        }),
    )
}

async fn handle_settings_changed(
    req_msg_id: &str,
    trace_id: TraceId,
    settings: proto::SettingsChanged,
    app: &ApplicationService,
) -> proto::Envelope {
    if let Err(err) = validate_settings_changed(&settings, trace_id) {
        return make_error_reply(req_msg_id, err.as_api_error());
    }
    let Some(rules) = settings.capture_rules else {
        let api = ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
            .with_technical_detail("SettingsChanged.capture_rules missing");
        return make_error_reply(req_msg_id, &api);
    };

    let mut next_cfg = (*app.current_config()).clone();
    next_cfg.capture_rules = CaptureRulesConfig {
        enabled: rules.enabled,
        min_file_size_bytes: SafeJsUint::saturating_new(rules.min_file_size_bytes),
        extensions: rules.extensions,
        mime_types: rules.mime_types,
        excluded_hosts: rules.excluded_hosts,
        capture_in_incognito: rules.capture_in_incognito,
    };
    if let Some(lang) = settings.language {
        next_cfg.language = lang;
    }

    match app.update_settings(next_cfg, trace_id).await {
        Ok(_) => make_reply(
            req_msg_id,
            trace_id,
            proto::envelope::Body::Pong(proto::Pong {
                echo_sent_at_ms: unix_now_ms(),
            }),
        ),
        Err(err) => make_error_reply(req_msg_id, err.as_api_error()),
    }
}

async fn handle_health_req(
    req_msg_id: &str,
    trace_id: TraceId,
    app: &ApplicationService,
) -> proto::Envelope {
    match app.get_health_status(trace_id).await {
        Ok(health) => make_reply(
            req_msg_id,
            trace_id,
            proto::envelope::Body::HealthResp(proto::HealthCheckResp {
                core_ok: health.core_ok,
                db_ok: health.db_ok,
                pipe_ok: health.pipe_ok,
                free_disk_bytes: health.free_disk_bytes.get(),
            }),
        ),
        Err(err) => make_error_reply(req_msg_id, err.as_api_error()),
    }
}

fn handle_bring_to_front(
    req_msg_id: &str,
    trace_id: TraceId,
    b: proto::BringToFront,
    event_bus: &Arc<dyn EventBus>,
) -> proto::Envelope {
    if let Err(err) = validate_bring_to_front(&b, trace_id) {
        return make_error_reply(req_msg_id, err.as_api_error());
    }
    event_bus.publish(AppEvent::BringToFront {
        open_url: b.open_url,
    });
    make_reply(
        req_msg_id,
        trace_id,
        proto::envelope::Body::Pong(proto::Pong {
            echo_sent_at_ms: unix_now_ms(),
        }),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::BTreeMap;

    use vortex_observability::ExposeSecret;

    use super::*;

    #[test]
    fn rpc_kind_label_and_handoff_to_command_strip_proxy_auth_and_force_manual() {
        assert_eq!(
            rpc_kind_label(&proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 1 })),
            "ping"
        );
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_owned(), "Bearer tok1".to_owned());
        headers.insert("Proxy-Authorization".to_owned(), "Basic p1".to_owned());
        headers.insert("X-Custom".to_owned(), "ok".to_owned());
        let h = proto::DownloadHandoff {
            url: "https://example.com/a.bin".to_owned(),
            final_url: String::new(),
            referrer: String::new(),
            suggested_name: "a.bin".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
            size_bytes: Some(1024),
            user_agent: "UA".to_owned(),
            cookies: "sid=1".to_owned(),
            headers,
            incognito: false,
            source: "context-menu".to_owned(),
            auto_start: true,
            top_level_site: String::new(),
        };
        let cmd = handoff_to_command(h, true);
        assert!(!cmd.auto_start);
        assert_eq!(
            cmd.authorization.as_ref().map(ExposeSecret::expose_secret),
            Some("Bearer tok1")
        );
        assert!(!cmd.headers.contains_key("Proxy-Authorization"));
        assert!(!cmd.headers.contains_key("Authorization"));
        assert_eq!(cmd.headers.get("X-Custom").map(String::as_str), Some("ok"));
    }
}

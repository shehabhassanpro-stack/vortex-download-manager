//! Server-side `linkRefresh.*` IPC RPC push & candidate handler (`SADD §8.7` / `P2-T14`).
//!
//! Pushes `linkRefresh.begin` over connected Named Pipe clients and validates/dispatches incoming
//! `linkRefresh.candidate` messages with correlated `DownloadHandoffAck` replies inside Extension's
//! `2.0s` `SafeSuggestGuard` budget.

use vortex_application::{
    ApplicationService, DownloadId, LinkRefreshBeginPayload, LinkRefreshCandidateCommand,
};
use vortex_error::TraceId;
use vortex_observability::SecretString;

use crate::framing::PROTOCOL_VERSION;
use crate::proto;
use crate::server::{make_error_reply, make_reply, unix_now_ms};
use crate::validation::validate_link_refresh_candidate;

/// Builds a server-to-extension `linkRefresh.begin` push [`proto::Envelope`].
#[must_use]
pub(crate) fn build_link_refresh_begin_push(req: &LinkRefreshBeginPayload) -> proto::Envelope {
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: uuid::Uuid::now_v7().to_string(),
        reply_to: String::new(),
        trace_id: req.trace_id.to_string(),
        timestamp_ms: unix_now_ms(),
        body: Some(proto::envelope::Body::LinkRefreshBegin(
            proto::LinkRefreshBegin {
                download_id: req.download_id.to_string(),
                referrer_url: req.referrer_url.clone(),
                expected_name: req.expected_name.clone(),
                expected_mime: req.expected_mime.clone(),
                expected_size_bytes: req.expected_size_bytes,
            },
        )),
    }
}

/// Validates an inbound `linkRefresh.candidate` envelope, runs the `64 KiB` byte-prefix sanity
/// check via [`ApplicationService::submit_ipc_link_refresh_candidate`], and returns a correlated
/// `DownloadHandoffAck` (or `ApiError` on `VTX-SEC-001` policy violations).
pub(crate) async fn handle_link_refresh_candidate(
    req_msg_id: &str,
    trace_id: TraceId,
    cand: proto::LinkRefreshCandidate,
    app: &ApplicationService,
) -> proto::Envelope {
    let download_uuid = match validate_link_refresh_candidate(&cand, trace_id)
        .and_then(|validated| validated.to_uuid(trace_id))
    {
        Ok(id) => id,
        Err(err) => return make_error_reply(req_msg_id, trace_id, err.as_api_error()),
    };

    let Some(handoff) = cand.candidate else {
        let api =
            vortex_error::ApiError::new(vortex_error::ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("link_refresh_candidate.candidate payload missing");
        return make_error_reply(req_msg_id, trace_id, &api);
    };

    // Immediately wrap `cookies` (`normal + CHIPS`) in zeroized `SecretString` (`TH-28`)!
    let secret_cookies = (!handoff.cookies.is_empty()).then(|| SecretString::from(handoff.cookies));

    let download_id = match DownloadId::try_from_uuid(download_uuid) {
        Ok(id) => id,
        Err(err) => return make_error_reply(req_msg_id, trace_id, err.as_api_error()),
    };

    let cmd = LinkRefreshCandidateCommand {
        download_id,
        url: handoff.url,
        final_url: (!handoff.final_url.is_empty()).then_some(handoff.final_url),
        referrer: (!handoff.referrer.is_empty()).then_some(handoff.referrer),
        user_agent: (!handoff.user_agent.is_empty()).then_some(handoff.user_agent),
        cookies: secret_cookies,
        authorization: None,
        headers: handoff.headers,
        top_level_site: (!handoff.top_level_site.is_empty()).then_some(handoff.top_level_site),
        is_browser_candidate: true,
    };

    match app.submit_ipc_link_refresh_candidate(cmd, trace_id).await {
        Ok(res) => {
            let ack = proto::DownloadHandoffAck {
                download_id: res.download_id.unwrap_or_default(),
                accepted: res.accepted,
                duplicate_found: res.duplicate_found,
                fallback_to_browser: res.fallback_to_browser,
                fallback_reason: res.fallback_reason.unwrap_or_default(),
            };
            make_reply(
                req_msg_id,
                trace_id,
                proto::envelope::Body::DownloadHandoffAck(ack),
            )
        }
        Err(err) => make_error_reply(req_msg_id, trace_id, err.as_api_error()),
    }
}

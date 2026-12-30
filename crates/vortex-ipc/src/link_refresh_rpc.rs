//! Server-side `linkRefresh.*` IPC RPC push & candidate handler (`SADD §8.7`, `P2-T14`, `C3-061`).

use vortex_application::{
    ApplicationService, DownloadId, LinkRefreshBeginPayload, LinkRefreshCandidateCommand,
};
use vortex_error::{ApiError, ErrorCode, TraceId};

use crate::framing::PROTOCOL_VERSION;
use crate::proto;
use crate::server::{make_error_reply, make_reply, unix_now_ms};
use crate::validation::fields::{extract_sensitive_headers, zeroize_handoff_secrets};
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

/// Validates an inbound `linkRefresh.candidate` envelope, extracts sensitive headers into
/// zeroized `SecretString`s (`C3-061`), runs the `64 KiB` byte-prefix check, and replies.
pub(crate) async fn handle_link_refresh_candidate(
    req_msg_id: &str,
    trace_id: TraceId,
    mut cand: proto::LinkRefreshCandidate,
    app: &ApplicationService,
) -> proto::Envelope {
    let download_uuid = match validate_link_refresh_candidate(&cand, trace_id)
        .and_then(|validated| validated.to_uuid(trace_id))
    {
        Ok(id) => id,
        Err(err) => {
            if let Some(h) = &mut cand.candidate {
                zeroize_handoff_secrets(h);
            }
            return make_error_reply(req_msg_id, err.as_api_error());
        }
    };

    let Some(mut handoff) = cand.candidate else {
        let api = ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
            .with_technical_detail("link_refresh_candidate.candidate payload missing");
        return make_error_reply(req_msg_id, &api);
    };

    let secrets = extract_sensitive_headers(&mut handoff.cookies, &mut handoff.headers);
    // P0 #3 (CWE-200): Never promote Proxy-Authorization into origin Authorization headers!
    drop(secrets.proxy_authorization);
    let download_id = match DownloadId::try_from_uuid(download_uuid) {
        Ok(id) => id,
        Err(err) => return make_error_reply(req_msg_id, err.as_api_error()),
    };

    let cmd = LinkRefreshCandidateCommand {
        download_id,
        url: handoff.url,
        final_url: (!handoff.final_url.is_empty()).then_some(handoff.final_url),
        referrer: (!handoff.referrer.is_empty()).then_some(handoff.referrer),
        user_agent: (!handoff.user_agent.is_empty()).then_some(handoff.user_agent),
        cookies: secrets.cookies,
        authorization: secrets.authorization,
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
        Err(err) => make_error_reply(req_msg_id, err.as_api_error()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn build_link_refresh_begin_push_populates_expected_wire_fields() {
        let dl_id = DownloadId::new();
        let tid = TraceId::new();
        let payload = LinkRefreshBeginPayload {
            download_id: dl_id,
            referrer_url: "https://example.com/page".to_owned(),
            expected_name: "movie.mp4".to_owned(),
            expected_mime: "video/mp4".to_owned(),
            expected_size_bytes: Some(4_096),
            trace_id: tid,
        };
        let env = build_link_refresh_begin_push(&payload);
        assert_eq!(env.protocol_version, PROTOCOL_VERSION);
        assert_eq!(env.reply_to, "");
        assert_eq!(env.trace_id, tid.to_string());
        match env.body {
            Some(proto::envelope::Body::LinkRefreshBegin(b)) => {
                assert_eq!(b.download_id, dl_id.to_string());
                assert_eq!(b.expected_name, "movie.mp4");
                assert_eq!(b.expected_size_bytes, Some(4_096));
            }
            other => panic!("expected LinkRefreshBegin push, got {other:?}"),
        }
    }
}

//! FTP/FTPS probe and bounded ranged transfer assembly (`P2-T06`, `R3-T03`, `C3-026`).

use vortex_application::{
    AppResult, ByteStream, ProbeOutcome, ResourceInfo, ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::FtpByteSource;
use crate::handshake::verify_range_validators;
use crate::pool::ControlSession;
use crate::protocol::{
    FtpUrlTarget, MdtmTimestamp, map_ftp_reply_error, parse_mdtm_from_reply, parse_size_from_reply,
};
use crate::tls_session::open_transfer_data_stream;
use crate::transfer_stream::{FtpByteStream, FtpStreamInit, FtpStreamMode};

impl FtpByteSource {
    pub(super) async fn probe_with_session(
        &self,
        mut session: ControlSession,
        target: &FtpUrlTarget,
        trace_id: TraceId,
    ) -> AppResult<ProbeOutcome> {
        let allow_private = self.config.allow_private_network;
        let remote_arg = session.ensure_cwd(target, &self.pool).await?;
        let total_size = {
            let reply = session
                .send_command(&format!("SIZE {remote_arg}"), Some(&self.pool))
                .await?;
            (reply.code == 213)
                .then(|| parse_size_from_reply(&reply))
                .flatten()
        };
        let mdtm = {
            let reply = session
                .send_command(&format!("MDTM {remote_arg}"), Some(&self.pool))
                .await?;
            (reply.code == 213)
                .then(|| parse_mdtm_from_reply(&reply))
                .flatten()
        };
        let supports_range = session.send_command("REST 0", Some(&self.pool)).await?.code == 350;

        let data_tcp = self
            .open_passive_data_tcp(&mut session, target, allow_private, trace_id)
            .await?;
        session
            .write_command_only(&format!("RETR {remote_arg}"))
            .await?;
        let data_stream = open_transfer_data_stream(
            &mut session,
            data_tcp,
            self.config.connect_timeout,
            trace_id,
        )
        .await?;

        let metrics = session.transport_metrics();
        let validators = ResumeValidators {
            etag: mdtm.as_ref().map(MdtmTimestamp::strong_etag),
            last_modified: mdtm.map(|ts| ts.validator),
            content_length: total_size,
        };
        let info = ResourceInfo {
            final_url: target.redacted_url.clone(),
            total_size,
            supports_range,
            mime_type: None,
            suggested_filename: Some(target.suggested_filename.clone()),
            raw_suggested_filename: target.raw_filename.clone(),
            validators,
            server_checksum: None,
            transport_metrics: metrics,
        };
        let stream = FtpByteStream::new(FtpStreamInit {
            data: data_stream,
            control: session,
            pool_return: self.pool.downgrade(),
            mode: FtpStreamMode::ToEof {
                expected_bytes: total_size,
            },
            stall_timeout: self.config.stall_timeout,
            metrics,
            trace_id,
        });
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(stream),
        })
    }

    pub(super) async fn open_range_with_session(
        &self,
        mut session: ControlSession,
        target: &FtpUrlTarget,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let allow_private = self.config.allow_private_network;
        let remote_arg = session.ensure_cwd(target, &self.pool).await?;
        let actual_size =
            verify_range_validators(&mut session, &remote_arg, req, range, &self.pool).await?;

        let data_tcp = self
            .open_passive_data_tcp(&mut session, target, allow_private, req.trace_id)
            .await?;
        let rest_reply = session
            .send_command(&format!("REST {}", range.start()), Some(&self.pool))
            .await?;
        if rest_reply.code != 350 {
            drop(data_tcp);
            if matches!(rest_reply.code, 500 | 502 | 504) {
                return Err(VortexError::coded(
                    ErrorCode::ResRangeUnsupported,
                    req.trace_id,
                    format!(
                        "FTP server rejected `REST {}` with {}",
                        range.start(),
                        rest_reply.code
                    ),
                ));
            }
            return Err(map_ftp_reply_error("REST", &rest_reply, req.trace_id));
        }

        session
            .write_command_only(&format!("RETR {remote_arg}"))
            .await?;
        let data_stream = open_transfer_data_stream(
            &mut session,
            data_tcp,
            self.config.connect_timeout,
            req.trace_id,
        )
        .await?;

        let metrics = session.transport_metrics();
        let mode = if actual_size == Some(range.end()) {
            FtpStreamMode::ToEof {
                expected_bytes: Some(range.len()),
            }
        } else {
            FtpStreamMode::BoundedLease {
                lease_len: range.len(),
            }
        };
        let stream = FtpByteStream::new(FtpStreamInit {
            data: data_stream,
            control: session,
            pool_return: self.pool.downgrade(),
            mode,
            stall_timeout: self.config.stall_timeout,
            metrics,
            trace_id: req.trace_id,
        });
        Ok((Box::new(stream), metrics))
    }
}

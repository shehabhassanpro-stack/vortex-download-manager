//! Control-channel authentication, CVE-2011-0411 Explicit `AUTH TLS` upgrade, and mandatory
//! `SIZE` + fractional `MDTM` resume validator verification (`C3-018`, `C3-020`, `C3-023`).

use std::time::Duration;

use tokio::io::BufReader;
use vortex_application::{AppResult, ResourceRequest};
use vortex_domain::ByteRange;
use vortex_error::{ErrorCode, VortexError};

use crate::pool::{ControlSession, FtpControlPool};
use crate::protocol::{
    FtpSecurityMode, FtpUrlTarget, encode_pass_command, encode_user_command,
    extract_mdtm_etag_token, map_ftp_reply_error, parse_mdtm_from_reply, parse_size_from_reply,
};
use crate::transport::ControlStream;

/// Runs greeting (`220`), Explicit `AUTH TLS` (with CVE-2011-0411 buffer purity), `USER`/`PASS`,
/// `PBSZ 0`/`PROT P`, and `TYPE I` on a newly dialed [`ControlSession`].
pub(crate) async fn handshake_and_login(
    session: &mut ControlSession,
    target: &FtpUrlTarget,
    security_mode: FtpSecurityMode,
    pool: &FtpControlPool,
    connect_timeout: Duration,
) -> AppResult<()> {
    let trace_id = session.trace_id;
    let greeting = session.read_reply().await?;
    if greeting.code != 220 {
        return Err(map_ftp_reply_error("GREETING", &greeting, trace_id));
    }

    if security_mode == FtpSecurityMode::ExplicitTls {
        upgrade_explicit_auth_tls(session, pool, connect_timeout).await?;
    }

    let user_buf = encode_user_command(&target.credentials.username);
    let user_reply = session.send_raw_secret(&user_buf, "USER").await?;
    drop(user_buf);
    match user_reply.code {
        230 => {}
        331 => {
            let pass_buf = encode_pass_command(&target.credentials.password);
            let pass_reply = session.send_raw_secret(&pass_buf, "PASS").await?;
            drop(pass_buf);
            if pass_reply.code != 230 {
                return Err(map_ftp_reply_error("PASS", &pass_reply, trace_id));
            }
        }
        _ => return Err(map_ftp_reply_error("USER", &user_reply, trace_id)),
    }

    if security_mode.uses_tls() {
        let pbsz = session.send_command("PBSZ 0", Some(pool)).await?;
        if pbsz.code != 200 {
            return Err(VortexError::coded(
                ErrorCode::NetTlsCertificate,
                trace_id,
                format!("FTPS server rejected `PBSZ 0` with status {}", pbsz.code),
            ));
        }
        let prot = session.send_command("PROT P", Some(pool)).await?;
        if prot.code != 200 {
            return Err(VortexError::coded(
                ErrorCode::NetTlsCertificate,
                trace_id,
                format!("FTPS server rejected `PROT P` with status {}", prot.code),
            ));
        }
        session.data_tls_protected = true;
    }

    let type_reply = session.send_command("TYPE I", Some(pool)).await?;
    if type_reply.code != 200 {
        return Err(map_ftp_reply_error("TYPE I", &type_reply, trace_id));
    }
    Ok(())
}

/// Executes RFC 4217 Explicit `AUTH TLS` with strict CVE-2011-0411 empty-buffer guards (`C3-018`).
async fn upgrade_explicit_auth_tls(
    session: &mut ControlSession,
    pool: &FtpControlPool,
    connect_timeout: Duration,
) -> AppResult<()> {
    let trace_id = session.trace_id;
    session.assert_empty_buffer_before_tls("pre-AUTH-TLS")?;
    let auth_reply = session.send_command("AUTH TLS", Some(pool)).await?;
    if auth_reply.code != 234 {
        return Err(VortexError::coded(
            ErrorCode::NetTlsCertificate,
            trace_id,
            format!(
                "FTPS server rejected `AUTH TLS` with status {}",
                auth_reply.code
            ),
        ));
    }
    // CRITICAL (`C3-018` / CVE-2011-0411): Abort fail-closed BEFORE `into_inner()` if ANY
    // trailing plaintext byte was pipelined after `234`!
    session.assert_empty_buffer_before_tls("AUTH TLS")?;

    let tls_cfg = session.tls_session.clone().ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetTlsCertificate,
            trace_id,
            "Missing isolated FTPS TLS config during AUTH TLS upgrade",
        )
    })?;

    let old_reader = std::mem::replace(&mut session.reader, BufReader::new(ControlStream::Closed));
    let ControlStream::Plain(tcp_inner) = old_reader.into_inner() else {
        return Err(VortexError::coded(
            ErrorCode::NetTlsCertificate,
            trace_id,
            "Unexpected TLS state during AUTH TLS upgrade",
        ));
    };
    let tls = tls_cfg
        .connect(tcp_inner, connect_timeout, trace_id)
        .await?;
    session.reader = BufReader::new(ControlStream::Tls(Box::new(tls)));
    Ok(())
}

/// Re-verifies mandatory `SIZE` and fractional `MDTM` continuity before ranged `REST` (`C3-023`).
pub(crate) async fn verify_range_validators(
    session: &mut ControlSession,
    remote_arg: &str,
    req: &ResourceRequest,
    range: ByteRange,
    pool: &FtpControlPool,
) -> AppResult<Option<u64>> {
    let actual_size = verify_range_size(session, remote_arg, req, range, pool).await?;
    verify_range_mdtm(session, remote_arg, req, pool).await?;
    Ok(actual_size)
}

async fn verify_range_size(
    session: &mut ControlSession,
    remote_arg: &str,
    req: &ResourceRequest,
    range: ByteRange,
    pool: &FtpControlPool,
) -> AppResult<Option<u64>> {
    let size_reply = session
        .send_command(&format!("SIZE {remote_arg}"), Some(pool))
        .await?;
    let actual_size = if size_reply.code == 213 {
        parse_size_from_reply(&size_reply)
    } else if matches!(size_reply.code, 550 | 553) {
        return Err(map_ftp_reply_error("SIZE", &size_reply, req.trace_id));
    } else {
        None
    };

    let must_have_size = range.start() > 0 || req.validators.content_length.is_some();
    if must_have_size && actual_size.is_none() {
        return Err(VortexError::coded(
            ErrorCode::ResResourceChanged,
            req.trace_id,
            "FTP server failed to confirm file SIZE on ranged resume (C3-023)",
        ));
    }
    if let Some(sz) = actual_size {
        if let Some(expected_sz) = req.validators.content_length
            && sz != expected_sz
        {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                req.trace_id,
                format!("FTP remote file size changed during resume ({expected_sz} -> {sz})"),
            ));
        }
        if sz < range.end() {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                req.trace_id,
                format!(
                    "FTP remote file truncated below range end ({sz} < {})",
                    range.end()
                ),
            ));
        }
    }
    Ok(actual_size)
}

async fn verify_range_mdtm(
    session: &mut ControlSession,
    remote_arg: &str,
    req: &ResourceRequest,
    pool: &FtpControlPool,
) -> AppResult<()> {
    let expected_mdtm_token = req
        .validators
        .etag
        .as_ref()
        .and_then(extract_mdtm_etag_token);
    if expected_mdtm_token.is_none() && req.validators.last_modified.is_none() {
        return Ok(());
    }
    let mdtm_reply = session
        .send_command(&format!("MDTM {remote_arg}"), Some(pool))
        .await?;
    let actual_mdtm = (mdtm_reply.code == 213)
        .then(|| parse_mdtm_from_reply(&mdtm_reply))
        .flatten()
        .ok_or_else(|| {
            VortexError::coded(
                ErrorCode::ResResourceChanged,
                req.trace_id,
                "FTP remote MDTM validator unavailable during resume (C3-023)",
            )
        })?;
    if let Some(exp_tok) = expected_mdtm_token
        && actual_mdtm.canonical_raw != exp_tok
    {
        return Err(VortexError::coded(
            ErrorCode::ResResourceChanged,
            req.trace_id,
            "FTP remote fractional MDTM timestamp changed during resume",
        ));
    }
    if let Some(exp_lm) = &req.validators.last_modified
        && (actual_mdtm.validator.last_modified_epoch_secs != exp_lm.last_modified_epoch_secs
            || actual_mdtm.validator.raw_http_date != exp_lm.raw_http_date)
    {
        return Err(VortexError::coded(
            ErrorCode::ResResourceChanged,
            req.trace_id,
            "FTP remote MDTM modification timestamp changed during resume",
        ));
    }
    Ok(())
}

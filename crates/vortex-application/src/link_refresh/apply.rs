//! Phase B cancel-safe atomic Link Refresh commit & compensating `SecretStore` rollback (`C1-087`).
//!
//! Executes strictly OUTSIDE cancellation timeouts under the per-`DownloadId` mutex:
//! 1. Snapshots existing `SecretStore` credentials.
//! 2. Pins any new credentials strictly to `cmd.url`'s `OriginKey` (`INV-TH28-01`), retaining
//!    prior credentials on same-origin redirects to a CDN when no new secrets were supplied.
//! 3. Commits SQLite `Download` state FIRST (`download_repo.save`), then rotates `SecretStore`,
//!    appends domain events, and resumes the engine — rolling back SQLite and `SecretStore`
//!    atomically if any post-save step returns `Err`.

use vortex_domain::{Download, LinkRefreshUpdate, OriginKey};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{RedactedUrl, SecretString};

use crate::AppResult;
use crate::dto::DownloadSummaryDto;
use crate::link_refresh::verification::VerifiedRefreshCandidate;
use crate::ports::{AppEvent, OriginPinnedCredentials};
use crate::use_cases::ApplicationService;

enum SecretRotationPlan {
    Keep {
        has_secrets: Option<bool>,
    },
    Delete {
        has_secrets: Option<bool>,
    },
    Rotate {
        delete_first: bool,
        creds: OriginPinnedCredentials,
    },
}

impl SecretRotationPlan {
    const fn has_secret_credentials(&self) -> Option<bool> {
        match self {
            Self::Keep { has_secrets } | Self::Delete { has_secrets } => *has_secrets,
            Self::Rotate { .. } => Some(true),
        }
    }
}

struct RefreshCommitBatch<'a> {
    original_download: Download,
    updated_download: Download,
    prev_creds: Option<&'a OriginPinnedCredentials>,
    rotation: SecretRotationPlan,
    events: Vec<vortex_domain::DomainEventEnvelope>,
    info: Box<crate::ports::ResourceInfo>,
    warm_stream: Box<dyn crate::ports::ByteStream>,
}

impl ApplicationService {
    pub(super) async fn apply_verified_candidate(
        &self,
        verified: VerifiedRefreshCandidate,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let download_id = verified.original_download.id();
        let prev_creds = self.secret_store.load(download_id, trace_id).await?;
        let old_origin = resolve_previous_origin(&verified.original_download, prev_creds.as_ref());
        let rotation = plan_secret_rotation(
            old_origin.as_ref(),
            &verified.cmd_url_origin,
            &verified.probe_origin,
            prev_creds.as_ref(),
            verified.cmd.cookies.clone(),
            verified.cmd.authorization.clone(),
            trace_id,
        )?;

        let now_ms = self.clock.now_unix_ms();
        let update = build_refresh_update(&verified, rotation.has_secret_credentials());
        let mut updated_download = verified.original_download.clone();
        let events = updated_download.apply_link_refresh(update, now_ms, trace_id)?;
        let summary = DownloadSummaryDto::from_domain(&updated_download);

        self.commit_refresh_atomically(
            RefreshCommitBatch {
                original_download: verified.original_download,
                updated_download,
                prev_creds: prev_creds.as_ref(),
                rotation,
                events,
                info: verified.info,
                warm_stream: verified.warm_stream,
            },
            trace_id,
        )
        .await?;
        Ok(summary)
    }

    async fn commit_refresh_atomically(
        &self,
        batch: RefreshCommitBatch<'_>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let RefreshCommitBatch {
            original_download,
            updated_download,
            prev_creds,
            rotation,
            events,
            info,
            warm_stream,
        } = batch;
        let download_id = original_download.id();
        let secrets_mutated = !matches!(rotation, SecretRotationPlan::Keep { .. });
        // Step 1 (Authoritative SQLite FIRST): if save fails, SecretStore was NEVER mutated!
        self.download_repo.save(&updated_download, trace_id).await?;

        // Step 2 (SecretStore rotation with compensating rollback on failure).
        if let Err(err) = self
            .execute_secret_rotation(download_id, rotation, trace_id)
            .await
        {
            self.rollback_refresh_commit(&original_download, prev_creds, secrets_mutated, trace_id)
                .await;
            return Err(err);
        }

        // Step 3 (Event log append with compensating rollback).
        if let Err(err) = self.event_repo.append(&events, trace_id).await {
            self.rollback_refresh_commit(&original_download, prev_creds, secrets_mutated, trace_id)
                .await;
            return Err(err);
        }

        // Step 4 (Engine auto-resume with compensating rollback).
        if let Err(err) = self
            .engine
            .start_download(updated_download, Some((info, warm_stream)), trace_id)
            .await
        {
            self.rollback_refresh_commit(&original_download, prev_creds, secrets_mutated, trace_id)
                .await;
            return Err(err);
        }

        for ev in events {
            self.event_bus.publish(AppEvent::Domain(Box::new(ev)));
        }
        let _ = self.link_refresh.cancel(download_id).await;
        Ok(())
    }

    async fn execute_secret_rotation(
        &self,
        download_id: vortex_domain::DownloadId,
        plan: SecretRotationPlan,
        trace_id: TraceId,
    ) -> AppResult<()> {
        match plan {
            SecretRotationPlan::Keep { .. } => Ok(()),
            SecretRotationPlan::Delete { .. } => {
                self.secret_store.delete(download_id, trace_id).await
            }
            SecretRotationPlan::Rotate {
                delete_first,
                creds,
            } => {
                if delete_first {
                    self.secret_store.delete(download_id, trace_id).await?;
                }
                self.secret_store.store(download_id, &creds, trace_id).await
            }
        }
    }

    async fn rollback_refresh_commit(
        &self,
        original_download: &Download,
        prev_creds: Option<&OriginPinnedCredentials>,
        secrets_modified: bool,
        trace_id: TraceId,
    ) {
        if secrets_modified {
            match prev_creds {
                Some(prev) => {
                    if let Err(rb_err) = self
                        .secret_store
                        .store(original_download.id(), prev, trace_id)
                        .await
                    {
                        tracing::warn!(
                            %trace_id,
                            download_id = %original_download.id(),
                            error_code = %rb_err.code(),
                            "Rollback failed restoring previous SecretStore credentials"
                        );
                    }
                }
                None => {
                    if let Err(rb_err) = self
                        .secret_store
                        .delete(original_download.id(), trace_id)
                        .await
                    {
                        tracing::warn!(
                            %trace_id,
                            download_id = %original_download.id(),
                            error_code = %rb_err.code(),
                            "Rollback failed deleting rotated SecretStore credentials"
                        );
                    }
                }
            }
        }
        if let Err(rb_err) = self.download_repo.save(original_download, trace_id).await {
            tracing::warn!(
                %trace_id,
                download_id = %original_download.id(),
                error_code = %rb_err.code(),
                "Rollback failed restoring original Download row after refresh failure"
            );
        }
    }
}

fn resolve_previous_origin(
    original_download: &Download,
    prev_creds: Option<&OriginPinnedCredentials>,
) -> Option<OriginKey> {
    prev_creds
        .map(|c| c.pinned_origin().clone())
        .or_else(|| OriginPinnedCredentials::origin_key_from_url(&original_download.resource().url))
        .or_else(|| {
            OriginPinnedCredentials::origin_key_from_url(
                original_download.resource().effective_url(),
            )
        })
}

fn build_refresh_update(
    verified: &VerifiedRefreshCandidate,
    has_secret_credentials: Option<bool>,
) -> LinkRefreshUpdate {
    LinkRefreshUpdate {
        new_url_redacted: RedactedUrl::parse(&verified.cmd.url).to_string(),
        new_url: verified.cmd.url.clone(),
        final_url: Some(verified.info.final_url.clone()),
        referrer: verified
            .cmd
            .referrer
            .clone()
            .filter(|s| !s.trim().is_empty()),
        top_level_site: verified
            .cmd
            .top_level_site
            .clone()
            .filter(|s| !s.trim().is_empty()),
        user_agent: verified
            .cmd
            .user_agent
            .clone()
            .filter(|s| !s.trim().is_empty()),
        headers: (!verified.cmd.headers.is_empty()).then(|| verified.cmd.headers.clone()),
        has_secret_credentials,
        validators: verified.info.validators.clone(),
        supports_range: verified.info.supports_range,
        total_size: verified
            .info
            .total_size
            .or_else(|| verified.original_download.total_size()),
    }
}

fn plan_secret_rotation(
    old_origin: Option<&OriginKey>,
    cmd_url_origin: &OriginKey,
    probe_origin: &OriginKey,
    prev_creds: Option<&OriginPinnedCredentials>,
    new_cookies: Option<SecretString>,
    new_auth: Option<SecretString>,
    trace_id: TraceId,
) -> AppResult<SecretRotationPlan> {
    if new_cookies.is_some() || new_auth.is_some() {
        // INV-TH28-01: Pin new credentials strictly to `cmd.url`'s `OriginKey` (never post-redirect CDN!).
        let Some(creds) = OriginPinnedCredentials::with_verified_origin(
            cmd_url_origin.clone(),
            new_cookies,
            new_auth,
        ) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Cannot persist Link Refresh credentials without a valid OriginKey (TH-28)",
            ));
        };
        let delete_first = old_origin != Some(cmd_url_origin);
        return Ok(SecretRotationPlan::Rotate {
            delete_first,
            creds,
        });
    }

    // No replacement credentials supplied:
    // C1-087: If candidate `cmd.url` (and pre-redirect probe target) remain on `old_origin`,
    // keep existing credentials intact even if the HTTP probe redirected to a CDN `final_url`!
    if old_origin == Some(cmd_url_origin) && probe_origin == cmd_url_origin {
        return Ok(SecretRotationPlan::Keep {
            has_secrets: Some(prev_creds.is_some()),
        });
    }

    if prev_creds.is_some() || old_origin != Some(cmd_url_origin) {
        Ok(SecretRotationPlan::Delete {
            has_secrets: Some(false),
        })
    } else {
        Ok(SecretRotationPlan::Keep { has_secrets: None })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn secret_rotation_pins_to_cmd_url_origin_and_keeps_same_origin_cdn_redirect() {
        let tid = TraceId::new();
        let origin_a = OriginKey::from_url("https://origin-a.test/dl").unwrap();
        let cdn_b = OriginKey::from_url("https://cdn-b.test/f.bin").unwrap();
        let prev = OriginPinnedCredentials::with_verified_origin(
            origin_a.clone(),
            Some(SecretString::from("sid=OLD")),
            None,
        )
        .unwrap();

        // New creds with cross-origin `final_url` still pin to `origin_a` (`cmd_url_origin`).
        let rotated = plan_secret_rotation(
            Some(&origin_a),
            &origin_a,
            &cdn_b,
            Some(&prev),
            Some(SecretString::from("sid=NEW")),
            None,
            tid,
        )
        .unwrap();
        assert!(matches!(
            rotated,
            SecretRotationPlan::Rotate {
                delete_first: false,
                ref creds,
            } if creds.pinned_origin() == &origin_a
        ));

        // No new creds on same-origin `cmd.url` keeps `prev` intact.
        let kept = plan_secret_rotation(
            Some(&origin_a),
            &origin_a,
            &origin_a,
            Some(&prev),
            None,
            None,
            tid,
        )
        .unwrap();
        assert!(matches!(
            kept,
            SecretRotationPlan::Keep {
                has_secrets: Some(true)
            }
        ));

        // No new creds when moving to a genuinely new origin deletes `prev`.
        let deleted = plan_secret_rotation(
            Some(&origin_a),
            &cdn_b,
            &cdn_b,
            Some(&prev),
            None,
            None,
            tid,
        )
        .unwrap();
        assert!(matches!(
            deleted,
            SecretRotationPlan::Delete {
                has_secrets: Some(false)
            }
        ));
    }
}

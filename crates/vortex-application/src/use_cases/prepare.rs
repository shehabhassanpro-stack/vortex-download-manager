//! Manual Add-Download warm pre-probe (`prepare_add_download`) with `TH-28` initial-origin
//! credential pinning and cross-origin canonicalizer stripping (`C1-079`, `C1-081`, `C1-082`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use vortex_domain::{
    CanonicalUrl, CategorizationPolicy, CategoryId, ContentSecurityAssessment,
    ContentSecurityInspector, DEFAULT_FALLBACK_FILENAME, DownloadId, FilenameSanitizer, OriginKey,
    UrlCanonicalizer,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::AppResult;
use crate::dto::{AddDownloadPreviewDto, DuplicateMatchDto};
use crate::ports::{
    ByteStream, OriginPinnedCredentials, ProbeOutcome, ResourceInfo, ResourceRequest,
};
use crate::use_cases::filename_reservation::{
    FilenameReservationGuard, SpaceReservationGuard, reserve_staged_space,
};
use crate::use_cases::staging::{MANUAL_PREVIEW_SOURCE, StagedProbeEntry};
use crate::use_cases::{
    ApplicationService, MAGIC_PEEK_BYTES, MAGIC_PEEK_TIMEOUT, MAX_STAGED_PROBES, PrepareAddInput,
    STAGED_PROBE_TTL_MS, STAGED_PROBE_TTL_NS, basename_from_url, peek_stream_header,
};

struct PreparedManualProbe {
    staged_id: DownloadId,
    initial_origin: OriginKey,
    probe_url: String,
    effective_referrer: Option<String>,
    canonical_transformed: bool,
    provider_hint: Option<String>,
    creds: Option<OriginPinnedCredentials>,
    info: Box<ResourceInfo>,
    header_bytes: Vec<u8>,
}

struct ManualPreviewMeta {
    display_url: String,
    suggested_file_name: String,
    category_id: CategoryId,
    save_dir: PathBuf,
    free_disk_bytes: Option<u64>,
    security: ContentSecurityAssessment,
    duplicate: Option<DuplicateMatchDto>,
    filename_guard: FilenameReservationGuard,
    space_guard: Option<SpaceReservationGuard>,
}

impl ApplicationService {
    /// Executes `probe_and_stream` immediately when opening the Add-Download dialog (`0ms` start),
    /// losslessly peeking `512` bytes (`P1.5-T02`), pinning credentials strictly to the initial
    /// pre-canonicalizer/pre-redirect origin (`C1-079`), and reserving filename + disk space (`C1-081`).
    ///
    /// # Errors
    /// Returns [`VortexError`] on URL policy failure, probe/stream error, or insufficient disk space.
    pub async fn prepare_add_download(
        &self,
        input: PrepareAddInput,
        trace_id: TraceId,
    ) -> AppResult<AddDownloadPreviewDto> {
        let _ = FilenameSanitizer::validate_download_url(&input.url)?;
        let initial_canonical = CanonicalUrl::parse_download(&input.url, true)?;
        let _ = self.evict_expired_staged_probes().await;

        let (prepared, stream) = self
            .probe_manual_candidate(&input, initial_canonical, trace_id)
            .await?;
        let meta = self.assess_manual_preview(&prepared, trace_id).await?;
        self.insert_manual_staged_entry(prepared, stream, meta, input.user_agent, trace_id)
            .await
    }

    async fn probe_manual_candidate(
        &self,
        input: &PrepareAddInput,
        initial_canonical: CanonicalUrl,
        trace_id: TraceId,
    ) -> AppResult<(PreparedManualProbe, Box<dyn ByteStream>)> {
        let initial_origin = initial_canonical.origin_key().clone();
        let canonical = UrlCanonicalizer::canonicalize_url(&initial_canonical);
        let probe_url = canonical.resolved_url.clone();
        let probe_canonical = CanonicalUrl::parse_download(&probe_url, true)?;
        let effective_referrer = input.referrer.clone().or_else(|| {
            canonical
                .transformed
                .then(|| canonical.original_url.clone())
        });

        let staged_id = DownloadId::from_clock(self.clock.as_ref());
        let mut req = ResourceRequest::new(staged_id, probe_url.clone(), trace_id);
        req.referrer.clone_from(&effective_referrer);
        req.user_agent.clone_from(&input.user_agent);
        // C1-079: Never forward Origin A credentials to a cross-origin canonicalized host.
        if probe_canonical.origin_key() == &initial_origin {
            req.cookies.clone_from(&input.cookies);
            req.authorization.clone_from(&input.authorization);
        }

        let (info, raw_stream) = match self.byte_source.probe_and_stream(&req).await? {
            ProbeOutcome::Transferable {
                info,
                initial_stream,
            } => (info, initial_stream),
            ProbeOutcome::FallbackToBrowser { detail, .. } => {
                return Err(VortexError::coded(
                    ErrorCode::ResLinkExpired,
                    trace_id,
                    detail,
                ));
            }
        };
        let (header_bytes, stream) =
            peek_stream_header(raw_stream, MAGIC_PEEK_BYTES, MAGIC_PEEK_TIMEOUT).await?;
        let creds = OriginPinnedCredentials::with_verified_origin(
            initial_origin.clone(),
            input.cookies.clone(),
            input.authorization.clone(),
        );

        Ok((
            PreparedManualProbe {
                staged_id,
                initial_origin,
                probe_url,
                effective_referrer,
                canonical_transformed: canonical.transformed,
                provider_hint: canonical.provider_hint.map(str::to_owned),
                creds,
                info,
                header_bytes,
            },
            stream,
        ))
    }

    async fn assess_manual_preview(
        &self,
        p: &PreparedManualProbe,
        trace_id: TraceId,
    ) -> AppResult<ManualPreviewMeta> {
        let raw_untrusted = p
            .info
            .raw_suggested_filename
            .clone()
            .or_else(|| p.info.suggested_filename.clone())
            .or_else(|| basename_from_url(&p.info.final_url))
            .unwrap_or_else(|| DEFAULT_FALLBACK_FILENAME.to_owned());
        let base_sanitized = FilenameSanitizer::sanitize_untrusted(&raw_untrusted);
        let category_id =
            CategorizationPolicy::classify(&base_sanitized, p.info.mime_type.as_deref()).id;
        let save_dir = self.resolve_category_dir(&category_id, trace_id).await;
        let free_disk_bytes = self.free_disk_bytes_for_dir(&save_dir, trace_id).await;

        let (suggested_file_name, filename_guard) = self
            .filename_registry
            .reserve_unique(save_dir.clone(), base_sanitized, false, trace_id)
            .await?;
        let min_reserve = self.config_port.current().min_free_disk_bytes.get();
        let space_guard = reserve_staged_space(
            self.sink_factory.clone(),
            save_dir.clone(),
            p.info.total_size,
            min_reserve,
            trace_id,
        )
        .await?;
        let duplicate = self
            .check_duplicate_with_fallback(
                &p.info.final_url,
                &p.probe_url,
                Some(&suggested_file_name),
                trace_id,
            )
            .await?;
        let security = ContentSecurityInspector::inspect_with_raw_name(
            &raw_untrusted,
            &suggested_file_name,
            p.info.mime_type.as_deref(),
            &p.info.final_url,
            p.effective_referrer.as_deref(),
            &p.header_bytes,
        );

        Ok(ManualPreviewMeta {
            display_url: RedactedUrl::parse(&p.info.final_url).to_string(),
            suggested_file_name,
            category_id,
            save_dir,
            free_disk_bytes,
            security,
            duplicate,
            filename_guard,
            space_guard,
        })
    }

    async fn insert_manual_staged_entry(
        &self,
        p: PreparedManualProbe,
        stream: Box<dyn ByteStream>,
        m: ManualPreviewMeta,
        user_agent: Option<String>,
        trace_id: TraceId,
    ) -> AppResult<AddDownloadPreviewDto> {
        let dto = AddDownloadPreviewDto {
            staged_id: p.staged_id.to_string(),
            display_url: m.display_url.clone(),
            suggested_file_name: m.suggested_file_name.clone(),
            category_id: m.category_id.clone(),
            suggested_save_dir: m.save_dir.display().to_string(),
            total_size: p.info.total_size.map(SafeJsUint::saturating_new),
            supports_range: p.info.supports_range,
            free_disk_bytes: m.free_disk_bytes.map(SafeJsUint::saturating_new),
            security: m.security.clone(),
            duplicate: m.duplicate.clone(),
            canonical_url_transformed: p.canonical_transformed,
            url_provider_hint: p.provider_hint,
            server_checksum: p.info.server_checksum.clone(),
        };

        let now_ms = self.clock.now_unix_ms();
        let now_mono = self.clock.monotonic_ns();
        let mut guard = self.staged_probes.lock().await;
        if guard.len() >= MAX_STAGED_PROBES {
            if let Some(oldest_id) = guard
                .iter()
                .filter(|(_, e)| !e.is_browser_capture())
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| *k)
            {
                let _ = guard.remove(&oldest_id);
            } else {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "Maximum staged preview capacity reached; discard pending browser captures first",
                ));
            }
        }
        guard.insert(
            p.staged_id,
            StagedProbeEntry {
                seq: self.staged_seq.fetch_add(1, Ordering::Relaxed),
                created_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(STAGED_PROBE_TTL_MS),
                expires_mono_ns: now_mono.saturating_add(STAGED_PROBE_TTL_NS),
                initial_origin: p.initial_origin,
                url: p.probe_url,
                display_url: m.display_url,
                suggested_file_name: m.suggested_file_name,
                category_id: m.category_id,
                suggested_save_dir: m.save_dir,
                free_disk_bytes: m.free_disk_bytes,
                security: m.security,
                duplicate: m.duplicate,
                source: MANUAL_PREVIEW_SOURCE.to_owned(),
                burst_quarantined: false,
                referrer: p.effective_referrer,
                top_level_site: None,
                user_agent,
                headers: BTreeMap::new(),
                creds: p.creds,
                info: p.info,
                stream,
                filename_guard: Some(m.filename_guard),
                space_guard: m.space_guard,
            },
        );
        Ok(dto)
    }
}

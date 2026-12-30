//! Initial concurrency planning and `SmartHostProfileCache` Half-Open probe clamping
//! (`C2-024` / `C2-027` / `W2-R3-10`).

use vortex_application::AppConfig;
use vortex_domain::{Download, OriginKey, extract_url_host};

use super::EngineContext;

/// Initial concurrency target & cached host-profile state computed before launching workers.
pub(super) struct ConcurrencyPlan {
    pub(super) origin_host: String,
    pub(super) origin_scheme: String,
    pub(super) max_by_size: u16,
    pub(super) user_max_connections: u16,
    pub(super) auto_scale_ceiling: u16,
    pub(super) hard_cap_active: Option<u16>,
    pub(super) has_proven_workers: bool,
    pub(super) effective_max_workers: u16,
}

struct InitialCapInputs<'a> {
    supports_range: bool,
    origin_host: &'a str,
    max_by_size: u16,
    user_max_connections: u16,
    user_initial_workers: u16,
    auto_scale_ceiling: u16,
    hard_cap_active: Option<u16>,
    proven_workers: Option<u16>,
}

/// Computes initial target concurrency, hard ceiling (`<= 32`), canonical `(scheme, host, port)`
/// origin key, and `SmartHostProfileCache` Half-Open probe state bounded strictly by
/// `cfg.max_connections_per_download` (`C2-024` / `W2-R3-10`).
pub(super) fn compute_initial_concurrency(
    download: &Download,
    cfg: &AppConfig,
    ctx: &EngineContext,
) -> ConcurrencyPlan {
    let effective_url = download.resource().effective_url();
    let origin_scheme = extract_url_scheme(effective_url);
    let origin_host = OriginKey::from_url(effective_url)
        .map(String::from)
        .or_else(|| extract_url_host(effective_url))
        .unwrap_or_default();

    let max_by_size: u16 = match (download.supports_range(), download.total_size()) {
        (_, Some(0)) => 0,
        (true, Some(sz)) if sz > 0 => u16::try_from((sz / (1024 * 1024)).clamp(1, 32)).unwrap_or(1),
        _ => 1,
    };
    let user_max_connections = u16::from(cfg.max_connections_per_download).clamp(1, 32);
    let user_initial_workers = user_max_connections.min(max_by_size);
    let auto_scale_ceiling: u16 = if cfg.auto_scale_connections && download.supports_range() {
        max_by_size.min(32)
    } else {
        user_initial_workers
    };

    let hard_cap_active: Option<u16> = if origin_host.is_empty() || max_by_size <= 1 {
        None
    } else {
        ctx.host_capabilities.hard_cap(&origin_host)
    };
    let proven_workers: Option<u16> = if origin_host.is_empty() || !download.supports_range() {
        None
    } else {
        ctx.host_capabilities.proven_concurrency(&origin_host)
    };

    let (effective_max_workers, auto_scale_ceiling, hard_cap_active) = resolve_initial_worker_cap(
        InitialCapInputs {
            supports_range: download.supports_range(),
            origin_host: &origin_host,
            max_by_size,
            user_max_connections,
            user_initial_workers,
            auto_scale_ceiling,
            hard_cap_active,
            proven_workers,
        },
        ctx,
    );

    ConcurrencyPlan {
        origin_host,
        origin_scheme,
        max_by_size,
        user_max_connections,
        auto_scale_ceiling,
        hard_cap_active,
        has_proven_workers: proven_workers.is_some(),
        effective_max_workers,
    }
}

fn resolve_initial_worker_cap(
    mut inp: InitialCapInputs<'_>,
    ctx: &EngineContext,
) -> (u16, u16, Option<u16>) {
    let effective = if inp.max_by_size == 0 {
        0
    } else if !inp.supports_range || inp.max_by_size == 1 {
        1
    } else if let Some(cap) = inp.hard_cap_active {
        if let Some(probe_cap) = ctx
            .host_capabilities
            .try_claim_half_open_probe(inp.origin_host)
        {
            // C2-024 (`W2-R3-10`): Half-Open probe MUST NEVER exceed `max_connections_per_download`!
            let bounded_probe = probe_cap
                .min(inp.user_max_connections)
                .min(inp.max_by_size)
                .max(1);
            inp.auto_scale_ceiling = inp.auto_scale_ceiling.min(bounded_probe);
            inp.hard_cap_active = None;
            bounded_probe
        } else {
            inp.user_initial_workers.min(cap).max(1)
        }
    } else if let Some(proven) = inp.proven_workers {
        proven
            .max(inp.user_initial_workers)
            .min(inp.auto_scale_ceiling)
            .max(1)
    } else {
        inp.user_initial_workers.max(1)
    };
    (effective, inp.auto_scale_ceiling, inp.hard_cap_active)
}

fn extract_url_scheme(url: &str) -> String {
    url.split_once("://")
        .map_or_else(|| "https".to_owned(), |(s, _)| s.to_ascii_lowercase())
}

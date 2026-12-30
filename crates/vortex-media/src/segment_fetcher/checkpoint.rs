//! Crash-safe `.ckpt` bitset segment checkpoint persistence using `ring::digest::SHA256`
//! (`C3-031`, `C3-044` / `W3-R3-18`, honoring `TH-29` handle guards & `ADR-008` Flush-Before-Commit).

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{
    create_verified_new_file, open_verified_regular_file_if_exists, read_bounded_from_file,
    validate_lexical_path,
};
use crate::media_paths::append_path_suffix;
use crate::stream_catalog::{SegmentEncryption, TrackSegmentPlan};

const SEGMENT_CKPT_VERSION: u32 = 1;
const MAX_SEGMENT_CKPT_BYTES: usize = 64 * 1024;

/// Persisted `.ckpt` bitset state recording durably flushed prefix segments for a track (`C3-044`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SegmentCheckpoint {
    pub(crate) version: u32,
    pub(crate) total_segments: usize,
    pub(crate) next_write_index: usize,
    pub(crate) write_offset: u64,
    pub(crate) plan_fingerprint: String,
    pub(crate) completed_bitset_hex: String,
}

impl SegmentCheckpoint {
    pub(crate) fn new_empty(total_segments: usize, plan_fingerprint: String) -> Self {
        let byte_len = total_segments.div_ceil(8);
        Self {
            version: SEGMENT_CKPT_VERSION,
            total_segments,
            next_write_index: 0,
            write_offset: 0,
            plan_fingerprint,
            completed_bitset_hex: hex::encode(vec![0_u8; byte_len]),
        }
    }

    pub(crate) fn mark_prefix_completed(&mut self, next_write_index: usize, write_offset: u64) {
        let byte_len = self.total_segments.div_ceil(8);
        let mut bits = vec![0_u8; byte_len];
        let limit = next_write_index.min(self.total_segments);
        for idx in 0..limit {
            if let Some(slot) = bits.get_mut(idx / 8) {
                *slot |= 1_u8 << (idx % 8);
            }
        }
        self.next_write_index = limit;
        self.write_offset = write_offset;
        self.completed_bitset_hex = hex::encode(bits);
    }

    fn verify_prefix_bits(&self) -> bool {
        let Ok(bits) = hex::decode(&self.completed_bitset_hex) else {
            return false;
        };
        if bits.len() != self.total_segments.div_ceil(8)
            || self.next_write_index > self.total_segments
        {
            return false;
        }
        for idx in 0..self.next_write_index {
            let bit_set = bits
                .get(idx / 8)
                .is_some_and(|b| (*b & (1_u8 << (idx % 8))) != 0);
            if !bit_set {
                return false;
            }
        }
        true
    }
}

/// Returns the `.ckpt` sidecar path associated with a staging `dest_path`.
#[must_use]
pub(crate) fn ckpt_path_for(dest_path: &Path) -> PathBuf {
    append_path_suffix(dest_path, ".ckpt")
}

/// Computes a deterministic `ring::digest::SHA256` fingerprint of `plan` (`O(1)` for lazy DASH).
pub(crate) fn compute_plan_fingerprint(
    plan: &TrackSegmentPlan,
    trace_id: TraceId,
) -> AppResult<String> {
    let mut hasher = Context::new(&SHA256);
    hasher.update(
        &u64::try_from(plan.total_item_count())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(plan.ext.as_bytes());
    hasher.update(&[0_u8]);
    for spec in &plan.items {
        hasher.update(spec.url.as_bytes());
        hasher.update(&[0_u8]);
        if let Some(br) = spec.byte_range {
            hasher.update(&br.offset.to_le_bytes());
            hasher.update(&br.length.to_le_bytes());
        }
        if let SegmentEncryption::Aes128Cbc { key_uri, iv } = &spec.encryption {
            hasher.update(key_uri.as_bytes());
            hasher.update(iv);
        }
    }
    if let Some(cursor) = &plan.lazy_dash {
        let count = cursor.len();
        hasher.update(&u64::try_from(count).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(cursor.escaped_rep_id().as_bytes());
        hasher.update(&cursor.presentation_time_offset().to_le_bytes());
        if count > 0 {
            let first = cursor.segment_at(0, trace_id)?;
            hasher.update(first.url.as_bytes());
            if count > 1 {
                let last = cursor.segment_at(count - 1, trace_id)?;
                hasher.update(last.url.as_bytes());
            }
        }
    }
    Ok(hex::encode(hasher.finish().as_ref()))
}

/// Loads and validates an existing `.ckpt` bitset checkpoint on `spawn_blocking` (`TH-29` guarded).
pub(crate) async fn load_verified_checkpoint(
    dest_path: &Path,
    vortex_path: &Path,
    total_segments: usize,
    expected_fingerprint: &str,
    trace_id: TraceId,
) -> AppResult<Option<SegmentCheckpoint>> {
    let ckpt_path = ckpt_path_for(dest_path);
    let vortex = vortex_path.to_path_buf();
    let expected_fp = expected_fingerprint.to_owned();
    tokio::task::spawn_blocking(move || -> AppResult<Option<SegmentCheckpoint>> {
        validate_lexical_path(&ckpt_path, trace_id)?;
        let Some(anchor) = ckpt_path.parent() else {
            return Ok(None);
        };
        let Some(mut file) =
            open_verified_regular_file_if_exists(anchor, &ckpt_path, None, trace_id)?
        else {
            return Ok(None);
        };
        let raw = read_bounded_from_file(&mut file, MAX_SEGMENT_CKPT_BYTES, &ckpt_path, trace_id)?;
        let Ok(ckpt) = serde_json::from_slice::<SegmentCheckpoint>(&raw) else {
            return Ok(None);
        };
        if ckpt.version != SEGMENT_CKPT_VERSION
            || ckpt.total_segments != total_segments
            || ckpt.plan_fingerprint != expected_fp
            || !ckpt.verify_prefix_bits()
        {
            return Ok(None);
        }
        let Ok(vortex_meta) = fs::symlink_metadata(&vortex) else {
            return Ok(None);
        };
        if !vortex_meta.is_file() || vortex_meta.len() < ckpt.write_offset {
            return Ok(None);
        }
        Ok(Some(ckpt))
    })
    .await
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "Segment checkpoint load task failed to join",
        )
    })?
}

/// Atomically writes `ckpt` to `<dest_path>.ckpt` (`temp -> sync_all -> rename`) on `spawn_blocking`.
pub(crate) async fn save_checkpoint_atomic(
    dest_path: &Path,
    ckpt: SegmentCheckpoint,
    trace_id: TraceId,
) -> AppResult<()> {
    let ckpt_path = ckpt_path_for(dest_path);
    tokio::task::spawn_blocking(move || -> AppResult<()> {
        validate_lexical_path(&ckpt_path, trace_id)?;
        let anchor = ckpt_path.parent().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Segment checkpoint path lacks parent directory",
            )
        })?;
        let mut tmp_os = ckpt_path.as_os_str().to_os_string();
        tmp_os.push(format!(".{trace_id}.tmp"));
        let tmp_path = PathBuf::from(tmp_os);
        let encoded = serde_json::to_vec(&ckpt).map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Failed serializing segment checkpoint: {err}"),
            )
        })?;
        let mut file = create_verified_new_file(anchor, &tmp_path, 0o600, false, None, trace_id)?;
        if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(VortexError::coded(
                ErrorCode::DiskFileLocked,
                trace_id,
                format!("Failed writing segment checkpoint: {err}"),
            ));
        }
        drop(file);
        if let Err(err) = fs::rename(&tmp_path, &ckpt_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(VortexError::coded(
                ErrorCode::DiskFileLocked,
                trace_id,
                format!("Failed committing segment checkpoint rename: {err}"),
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "Segment checkpoint save task failed to join",
        )
    })?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn segment_checkpoint_bitset_roundtrips_and_validates_prefix() {
        let mut ckpt = SegmentCheckpoint::new_empty(10, "abc".to_owned());
        assert!(ckpt.verify_prefix_bits());
        ckpt.mark_prefix_completed(7, 4096);
        assert!(ckpt.verify_prefix_bits());
        ckpt.completed_bitset_hex = "0000".to_owned();
        assert!(!ckpt.verify_prefix_bits());
    }
}

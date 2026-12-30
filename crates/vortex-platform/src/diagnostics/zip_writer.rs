//! Pure safe-Rust (`0` `unsafe`) checked `PKZIP` DEFLATE serializer and IEEE CRC-32 (`C3-076`, `C3-080`).
//!
//! Uses `flate2::Crc` (`crc32fast`) instead of a hand-rolled bit-by-bit loop and enforces strict
//! entry-count, total uncompressed byte-budget, and checked `u16`/`u32` PKZIP header bounds.

use std::io::Write;

use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Hard maximum entries allowed in a diagnostic `.zip` bundle (`TH-27` / `C3-076`).
pub(crate) const MAX_DIAGNOSTIC_ARCHIVE_ENTRIES: usize = 64;

/// Hard maximum total uncompressed payload bytes across all diagnostic entries (`16 MiB` — `TH-27`).
pub(crate) const MAX_DIAGNOSTIC_ARCHIVE_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Sanitized in-memory archive entry ready for PKZIP serialization.
pub(crate) struct PreparedArchiveEntry {
    pub(crate) name: String,
    pub(crate) uncompressed: Vec<u8>,
    pub(crate) preview_excerpt: String,
}

struct CentralRecord {
    name_bytes: Vec<u8>,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    local_header_offset: u32,
}

/// Computes IEEE 802.3 CRC-32 used by standard `PKZIP` archives via `flate2::Crc` (`crc32fast`).
#[must_use]
pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

fn checked_u16(val: usize, label: &str, trace_id: TraceId) -> AppResult<u16> {
    u16::try_from(val).map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("PKZIP field `{label}` exceeded u16::MAX ({val})"),
        )
    })
}

fn checked_u32(val: usize, label: &str, trace_id: TraceId) -> AppResult<u32> {
    u32::try_from(val).map_err(|_| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("PKZIP field `{label}` exceeded u32::MAX ({val})"),
        )
    })
}

fn write_local_entry(
    out: &mut Vec<u8>,
    entry: &PreparedArchiveEntry,
    trace_id: TraceId,
) -> AppResult<CentralRecord> {
    let local_offset = checked_u32(out.len(), "local_header_offset", trace_id)?;
    let crc = crc32_ieee(&entry.uncompressed);
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&entry.uncompressed).map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("DEFLATE failed: {e}"),
        )
    })?;
    let compressed = encoder.finish().map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("DEFLATE finish failed: {e}"),
        )
    })?;

    let name_bytes = entry.name.as_bytes().to_vec();
    let name_len = checked_u16(name_bytes.len(), "local_name_len", trace_id)?;
    let comp_size = checked_u32(compressed.len(), "compressed_size", trace_id)?;
    let uncomp_size = checked_u32(entry.uncompressed.len(), "uncompressed_size", trace_id)?;

    out.extend_from_slice(&0x0403_4B50_u32.to_le_bytes());
    out.extend_from_slice(&20_u16.to_le_bytes());
    out.extend_from_slice(&0x0800_u16.to_le_bytes());
    out.extend_from_slice(&8_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0x5821_u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&comp_size.to_le_bytes());
    out.extend_from_slice(&uncomp_size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&name_bytes);
    out.extend_from_slice(&compressed);

    Ok(CentralRecord {
        name_bytes,
        crc32: crc,
        comp_size,
        uncomp_size,
        local_header_offset: local_offset,
    })
}

fn write_central_directory(
    out: &mut Vec<u8>,
    central: &[CentralRecord],
    trace_id: TraceId,
) -> AppResult<()> {
    let central_start = checked_u32(out.len(), "central_dir_offset", trace_id)?;
    for rec in central {
        let name_len = checked_u16(rec.name_bytes.len(), "central_name_len", trace_id)?;
        out.extend_from_slice(&0x0201_4B50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0x0800_u16.to_le_bytes());
        out.extend_from_slice(&8_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0x5821_u16.to_le_bytes());
        out.extend_from_slice(&rec.crc32.to_le_bytes());
        out.extend_from_slice(&rec.comp_size.to_le_bytes());
        out.extend_from_slice(&rec.uncomp_size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&rec.local_header_offset.to_le_bytes());
        out.extend_from_slice(&rec.name_bytes);
    }

    let central_end = checked_u32(out.len(), "central_dir_end", trace_id)?;
    let central_size = central_end.checked_sub(central_start).ok_or_else(|| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "PKZIP central directory size underflow",
        )
    })?;
    let entry_count = checked_u16(central.len(), "entry_count", trace_id)?;

    out.extend_from_slice(&0x0605_4B50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_start.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    Ok(())
}

/// Encodes bounded `entries` into a verified standard `PKZIP` DEFLATE `.zip` archive (`C3-076`).
///
/// # Errors
/// Returns `VTX-SEC-001` if entry count or total uncompressed bytes exceed security ceilings, or
/// `VTX-BUG-001` on PKZIP integer bound or DEFLATE failure.
pub(crate) fn build_pkzip_archive(
    entries: &[PreparedArchiveEntry],
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    if entries.len() > MAX_DIAGNOSTIC_ARCHIVE_ENTRIES {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Diagnostic archive entry count {} exceeds cap {MAX_DIAGNOSTIC_ARCHIVE_ENTRIES}",
                entries.len()
            ),
        ));
    }
    let total_uncompressed = entries.iter().try_fold(0_usize, |acc, e| {
        acc.checked_add(e.uncompressed.len())
            .filter(|&sum| sum <= MAX_DIAGNOSTIC_ARCHIVE_UNCOMPRESSED_BYTES)
    });
    if total_uncompressed.is_none() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Diagnostic archive uncompressed payload exceeds {MAX_DIAGNOSTIC_ARCHIVE_UNCOMPRESSED_BYTES} bytes"
            ),
        ));
    }

    let mut out = Vec::with_capacity(16_384);
    let mut central = Vec::with_capacity(entries.len());
    for entry in entries {
        central.push(write_local_entry(&mut out, entry, trace_id)?);
    }
    write_central_directory(&mut out, &central, trace_id)?;
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn crc32_ieee_matches_standard_check_value() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn pkzip_enforces_entry_cap_and_writes_valid_signatures() {
        let tid = TraceId::new();
        let entry = PreparedArchiveEntry {
            name: "hello.txt".to_owned(),
            uncompressed: b"hello vortex".to_vec(),
            preview_excerpt: "hello vortex".to_owned(),
        };
        let zip = build_pkzip_archive(&[entry], tid).unwrap();
        assert!(zip.starts_with(&0x0403_4B50_u32.to_le_bytes()));
        assert!(zip.windows(4).any(|w| w == 0x0605_4B50_u32.to_le_bytes()));

        let too_many: Vec<PreparedArchiveEntry> = (0..=MAX_DIAGNOSTIC_ARCHIVE_ENTRIES)
            .map(|i| PreparedArchiveEntry {
                name: format!("f{i}.txt"),
                uncompressed: vec![b'x'],
                preview_excerpt: "x".to_owned(),
            })
            .collect();
        assert_eq!(
            build_pkzip_archive(&too_many, tid).unwrap_err().code(),
            ErrorCode::SecPolicyViolation
        );
    }
}

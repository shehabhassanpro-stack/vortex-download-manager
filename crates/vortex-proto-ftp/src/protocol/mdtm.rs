//! Pure-Rust RFC 3659 `SIZE` and fractional `MDTM` parsers (`C3-021`, `C3-023`, `C3-027`).
//!
//! Uses dependency-free proleptic Gregorian calendar validation and Howard Hinnant's civil-days
//! algorithm so `vortex-proto-ftp` carries zero `time` crate dependency.

use std::time::{SystemTime, UNIX_EPOCH};

use vortex_domain::{EtagValidator, LastModifiedValidator};

use super::FtpReply;

const MDTM_ETAG_PREFIX: &str = "\"mdtm:";

/// Parsed RFC 3659 `MDTM` timestamp preserving fractional sub-second precision (`C3-023`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MdtmTimestamp {
    /// Canonical normalized timestamp token (`YYYYMMDDHHMMSS` or `YYYYMMDDHHMMSS.fff...`).
    pub canonical_raw: String,
    /// Unix epoch timestamp in milliseconds.
    #[cfg(test)]
    pub epoch_ms: i64,
    /// RFC 9110 `LastModifiedValidator` carrying a strict 29-byte IMF-fixdate string.
    pub validator: LastModifiedValidator,
}

impl MdtmTimestamp {
    /// Encodes this exact `MDTM` timestamp (including fractional digits) as a valid RFC 9110
    /// strong [`EtagValidator`] so sub-second mutations fail closed on resume (`C3-023`).
    #[must_use]
    pub(crate) fn strong_etag(&self) -> EtagValidator {
        EtagValidator::Strong(format!("{MDTM_ETAG_PREFIX}{}\"", self.canonical_raw))
    }
}

/// Parses an RFC 3659 §2.3 `MDTM` reply (`YYYYMMDDHHMMSS[.fff...]`), preserving fractional digits
/// in [`MdtmTimestamp::canonical_raw`] and [`MdtmTimestamp::epoch_ms`] (`C3-023`).
#[must_use]
pub(crate) fn parse_mdtm_response(mdtm_message: &str) -> Option<MdtmTimestamp> {
    let token = mdtm_message.split_whitespace().next()?.trim();
    let (base, frac_opt) = match token.split_once('.') {
        Some((b, f)) => {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            (b, Some(f))
        }
        None => (token, None),
    };
    if base.len() != 14 || !base.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let year = base.get(0..4)?.parse::<i32>().ok()?;
    let month = base.get(4..6)?.parse::<u8>().ok()?;
    let day = base.get(6..8)?.parse::<u8>().ok()?;
    let hour = base.get(8..10)?.parse::<u8>().ok()?;
    let minute = base.get(10..12)?.parse::<u8>().ok()?;
    let raw_second = base.get(12..14)?.parse::<u8>().ok()?;

    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || raw_second > 60
    {
        return None;
    }
    let second = raw_second.min(59);

    let days = days_from_civil(year, month, day);
    let epoch_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    #[cfg(test)]
    let epoch_ms = {
        let frac_ms = parse_fraction_ms(frac_opt.unwrap_or(""));
        epoch_secs
            .checked_mul(1_000)?
            .checked_add(i64::from(frac_ms))?
    };

    let raw_http_date = format_imf_fixdate(days, day, month, year, hour, minute, second);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    let canonical_raw = match frac_opt {
        Some(f) => format!("{base}.{f}"),
        None => base.to_owned(),
    };

    Some(MdtmTimestamp {
        canonical_raw,
        #[cfg(test)]
        epoch_ms,
        validator: LastModifiedValidator {
            raw_http_date,
            last_modified_epoch_secs: Some(epoch_secs),
            response_date_epoch_secs: now_secs,
        },
    })
}

/// Parses an RFC 3659 `MDTM` reply message (`YYYYMMDDHHMMSS[.fff]`) into a canonical
/// [`LastModifiedValidator`] for `ResumeValidators`.
#[cfg(test)]
#[must_use]
pub(crate) fn parse_mdtm_validator(mdtm_message: &str) -> Option<LastModifiedValidator> {
    parse_mdtm_response(mdtm_message).map(|ts| ts.validator)
}

/// Parses an RFC 3659 `SIZE` `213` reply message into a byte length.
#[must_use]
pub(crate) fn parse_size_reply(size_message: &str) -> Option<u64> {
    size_message
        .split_whitespace()
        .next()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Parses a `SIZE` `213` reply across single-line or multiline `213-` payloads (`C3-021`).
#[must_use]
pub(crate) fn parse_size_from_reply(reply: &FtpReply) -> Option<u64> {
    reply.payload_lines().into_iter().find_map(parse_size_reply)
}

/// Parses an `MDTM` `213` reply across single-line or multiline `213-` payloads (`C3-021`, `C3-023`).
#[must_use]
pub(crate) fn parse_mdtm_from_reply(reply: &FtpReply) -> Option<MdtmTimestamp> {
    reply
        .payload_lines()
        .into_iter()
        .find_map(parse_mdtm_response)
}

/// Extracts the exact canonical `MDTM` string if stored inside a strong `ETag` (`C3-023`).
#[must_use]
pub(crate) fn extract_mdtm_etag_token(etag: &EtagValidator) -> Option<&str> {
    let EtagValidator::Strong(raw) = etag else {
        return None;
    };
    raw.strip_prefix(MDTM_ETAG_PREFIX)?.strip_suffix('"')
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days since `1970-01-01` (Howard Hinnant's proleptic Gregorian civil-to-days algorithm).
const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
fn parse_fraction_ms(frac: &str) -> u16 {
    let mut ms = 0_u16;
    let mut mult = 100_u16;
    for &b in frac.as_bytes().iter().take(3) {
        ms = ms.saturating_add(u16::from(b.saturating_sub(b'0')).saturating_mul(mult));
        mult /= 10;
    }
    ms
}

fn format_imf_fixdate(
    days_since_epoch: i64,
    day: u8,
    month: u8,
    year: i32,
    hour: u8,
    minute: u8,
    second: u8,
) -> String {
    // 1970-01-01 (day 0) was Thursday (index 4 when Sunday = 0).
    let w = match (days_since_epoch + 4).rem_euclid(7) {
        0 => "Sun",
        1 => "Mon",
        2 => "Tue",
        3 => "Wed",
        4 => "Thu",
        5 => "Fri",
        _ => "Sat",
    };
    let m = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    };
    format!("{w}, {day:02} {m} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pure_gregorian_mdtm_validates_leap_years_epochs_and_invalid_dates() {
        let epoch = parse_mdtm_response("19700101000000").unwrap();
        assert_eq!(epoch.epoch_ms, 0);
        assert_eq!(
            epoch.validator.raw_http_date,
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );

        let leap_2000 = parse_mdtm_response("20000229235959").unwrap();
        assert_eq!(
            leap_2000.validator.raw_http_date,
            "Tue, 29 Feb 2000 23:59:59 GMT"
        );
        let leap_2024 = parse_mdtm_response("20240229123456.5").unwrap();
        assert_eq!(
            leap_2024.validator.raw_http_date,
            "Thu, 29 Feb 2024 12:34:56 GMT"
        );
        assert_eq!(leap_2024.epoch_ms % 1_000, 500);

        // Leap second `60` clamps safely to `59`
        let leap_sec = parse_mdtm_response("20161231235960").unwrap();
        assert_eq!(
            leap_sec.validator.raw_http_date,
            "Sat, 31 Dec 2016 23:59:59 GMT"
        );

        // Invalid Gregorian calendar dates & bounds fail closed
        for bad in [
            "19000229000000",            // century non-leap
            "20250229000000",            // non-leap
            "20260431000000",            // April 31
            "20261301000000",            // month 13
            "20260001000000",            // month 0
            "20260100000000",            // day 0
            "20260101240000",            // hour 24
            "20260101006000",            // minute 60
            "20260101000061",            // second 61
            "00000101000000",            // year 0
            "20260101000000.",           // empty fraction
            "20260101000000.1234567890", // >9 fraction digits
        ] {
            assert!(
                parse_mdtm_response(bad).is_none(),
                "expected invalid MDTM `{bad}` to return None"
            );
        }
    }
}

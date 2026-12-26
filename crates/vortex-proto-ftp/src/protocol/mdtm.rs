//! RFC 3659 `SIZE` and fractional `MDTM` parsers (`C3-021`, `C3-023`).

use std::time::{SystemTime, UNIX_EPOCH};

use time::{Date, Month, PrimitiveDateTime, Time, Weekday};
use vortex_domain::{EtagValidator, LastModifiedValidator};

use super::FtpReply;

const MDTM_ETAG_PREFIX: &str = "\"mdtm:";

/// Parsed RFC 3659 `MDTM` timestamp preserving fractional sub-second precision (`C3-023`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdtmTimestamp {
    /// Canonical normalized timestamp token (`YYYYMMDDHHMMSS` or `YYYYMMDDHHMMSS.fff...`).
    pub canonical_raw: String,
    /// Unix epoch timestamp in milliseconds.
    pub epoch_ms: i64,
    /// RFC 9110 `LastModifiedValidator` carrying a strict 29-byte IMF-fixdate string.
    pub validator: LastModifiedValidator,
}

impl MdtmTimestamp {
    /// Encodes this exact `MDTM` timestamp (including fractional digits) as a valid RFC 9110
    /// strong [`EtagValidator`] so sub-second mutations fail closed on resume (`C3-023`).
    #[must_use]
    pub fn strong_etag(&self) -> EtagValidator {
        EtagValidator::Strong(format!("{MDTM_ETAG_PREFIX}{}\"", self.canonical_raw))
    }
}

/// Parses an RFC 3659 §2.3 `MDTM` reply (`YYYYMMDDHHMMSS[.fff...]`), preserving fractional digits
/// in [`MdtmTimestamp::canonical_raw`] and [`MdtmTimestamp::epoch_ms`] (`C3-023`).
#[must_use]
pub fn parse_mdtm_response(mdtm_message: &str) -> Option<MdtmTimestamp> {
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
    let month_num = base.get(4..6)?.parse::<u8>().ok()?;
    let day = base.get(6..8)?.parse::<u8>().ok()?;
    let hour = base.get(8..10)?.parse::<u8>().ok()?;
    let minute = base.get(10..12)?.parse::<u8>().ok()?;
    let second = base.get(12..14)?.parse::<u8>().ok()?.min(59);

    let month = Month::try_from(month_num).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms(hour, minute, second).ok()?;
    let dt = PrimitiveDateTime::new(date, time).assume_utc();
    let epoch_secs = dt.unix_timestamp();
    let frac_ms = parse_fraction_ms(frac_opt.unwrap_or(""));
    let epoch_ms = epoch_secs
        .checked_mul(1_000)?
        .checked_add(i64::from(frac_ms))?;

    let raw_http_date = format_imf_fixdate(dt.weekday(), day, month, year, hour, minute, second);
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
#[must_use]
pub fn parse_mdtm_validator(mdtm_message: &str) -> Option<LastModifiedValidator> {
    parse_mdtm_response(mdtm_message).map(|ts| ts.validator)
}

/// Parses an RFC 3659 `SIZE` `213` reply message into a byte length.
#[must_use]
pub fn parse_size_reply(size_message: &str) -> Option<u64> {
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
    weekday: Weekday,
    day: u8,
    month: Month,
    year: i32,
    hour: u8,
    minute: u8,
    second: u8,
) -> String {
    let w = match weekday {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    };
    let m = match month {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    };
    format!("{w}, {day:02} {m} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

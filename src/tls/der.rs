//! The few DER/PEM operations the certificate layer needs, without a general X.509 stack.
//!
//! Caller-provided certificates pass through here too, but only after `webpki` has parsed them,
//! and every read is bounds-checked. X.509 is always definite-length DER, so only short- and
//! long-form lengths are handled.

use std::num::Wrapping;
use std::time::{Duration, SystemTime};

/// Reads one DER TLV starting at `pos`, returning `(tag, content, end)` where
/// `end` is the offset in `buf` just past the whole TLV (header + content).
pub(super) fn read_tlv(buf: &[u8], pos: usize) -> Result<(u8, &[u8], usize), &'static str> {
    let tag = *buf.get(pos).ok_or("truncated DER: missing tag")?;
    let pos_plus_1 = pos.checked_add(1).ok_or("DER offset overflow")?;
    let len_byte = *buf.get(pos_plus_1).ok_or("truncated DER: missing length")?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        // Long form: the low 7 bits count the length bytes that follow. Capped at 4 as a
        // sanity bound; real certificates need at most 2.
        let n = usize::from(len_byte & 0x7f);
        if n == 0 || n > 4 {
            return Err("unsupported DER length encoding");
        }
        let start = pos.checked_add(2).ok_or("DER offset overflow")?;
        let end = start.checked_add(n).ok_or("DER offset overflow")?;
        let bytes = buf
            .get(start..end)
            .ok_or("truncated DER: missing length bytes")?;
        // `checked_mul`, not `checked_shl`: a shift only reports shifting by more bits
        // than the type has, not shifting significant bits off the top — so on 32-bit a
        // 4-byte length would wrap to something plausible.
        let mut len = 0usize;
        for &b in bytes {
            len = len
                .checked_mul(256)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or("DER length overflow")?;
        }
        (len, 2usize.checked_add(n).ok_or("DER offset overflow")?)
    };
    let content_start = pos.checked_add(header_len).ok_or("DER offset overflow")?;
    let content_end = content_start
        .checked_add(len)
        .ok_or("DER length overflow")?;
    let content = buf
        .get(content_start..content_end)
        .ok_or("truncated DER: content shorter than declared length")?;
    Ok((tag, content, content_end))
}

const TAG_SEQUENCE: u8 = 0x30;
const TAG_INTEGER: u8 = 0x02;
const TAG_CONTEXT_0: u8 = 0xA0;
#[cfg(feature = "acme")]
const TAG_CONTEXT_3: u8 = 0xA3;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;

/// The `TBSCertificate` fields this crate reads.
struct Tbs<'a> {
    #[cfg(feature = "acme")]
    serial: &'a [u8],
    validity: &'a [u8],
    #[cfg(feature = "acme")]
    extensions: Option<&'a [u8]>,
}

/// The content of the TLV at `pos`, which must be tagged `tag`, and the offset past it.
fn expect<'a>(
    buf: &'a [u8],
    pos: usize,
    tag: u8,
    what: &'static str,
) -> Result<(&'a [u8], usize), &'static str> {
    let (found, content, end) = read_tlv(buf, pos)?;
    if found == tag {
        Ok((content, end))
    } else {
        Err(what)
    }
}

/// Walks `Certificate.tbsCertificate` (RFC 5280 §4.1) of a DER certificate.
fn tbs(cert_der: &[u8]) -> Result<Tbs<'_>, &'static str> {
    let (cert, _) = expect(cert_der, 0, TAG_SEQUENCE, "not a DER Certificate")?;
    let (tbs, _) = expect(cert, 0, TAG_SEQUENCE, "not a DER TBSCertificate")?;
    // `[0] EXPLICIT Version`: present on v3 certificates, absent on v1.
    let (tag, _, next) = read_tlv(tbs, 0)?;
    let pos = if tag == TAG_CONTEXT_0 { next } else { 0 };
    let (serial, pos) = expect(tbs, pos, TAG_INTEGER, "expected serialNumber")?;
    let (_, pos) = expect(tbs, pos, TAG_SEQUENCE, "expected signature algorithm")?;
    let (_, pos) = expect(tbs, pos, TAG_SEQUENCE, "expected issuer")?;
    let (validity, after_validity) = expect(tbs, pos, TAG_SEQUENCE, "expected validity")?;
    #[cfg(not(feature = "acme"))]
    let _ = (serial, after_validity);
    #[cfg(feature = "acme")]
    let extensions = {
        let (_, pos) = expect(tbs, after_validity, TAG_SEQUENCE, "expected subject")?;
        let (_, mut pos) = expect(tbs, pos, TAG_SEQUENCE, "expected subjectPublicKeyInfo")?;
        // Then the optional `[1]`/`[2]` unique IDs and `[3] EXPLICIT Extensions`.
        let mut extensions = None;
        while pos < tbs.len() {
            let (tag, content, end) = read_tlv(tbs, pos)?;
            if tag == TAG_CONTEXT_3 {
                extensions = Some(expect(content, 0, TAG_SEQUENCE, "expected extensions")?.0);
            }
            pos = end;
        }
        extensions
    };
    Ok(Tbs {
        #[cfg(feature = "acme")]
        serial,
        validity,
        #[cfg(feature = "acme")]
        extensions,
    })
}

/// `TBSCertificate.validity` of a DER certificate: `(notBefore, notAfter)`.
pub(crate) fn parse_validity(cert_der: &[u8]) -> Result<(SystemTime, SystemTime), &'static str> {
    let validity = tbs(cert_der)?.validity;
    let time = |pos| {
        let (tag, time, end) = read_tlv(validity, pos)?;
        let parsed = match tag {
            TAG_UTC_TIME => parse_utc_time(time),
            TAG_GENERALIZED_TIME => parse_generalized_time(time),
            _ => Err("validity time is neither UTCTime nor GeneralizedTime"),
        };
        Ok::<_, &'static str>((parsed?, end))
    };
    let (not_before, pos) = time(0)?;
    let (not_after, _) = time(pos)?;
    Ok((not_before, not_after))
}

/// RFC 9773 §4.1: the ARI identifier of a DER certificate,
/// `base64url(AKI keyIdentifier) "." base64url(serialNumber content octets)`.
#[cfg(feature = "acme")]
pub(crate) fn ari_cert_id(cert_der: &[u8]) -> Result<String, &'static str> {
    /// 2.5.29.35
    const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
    const TAG_OID: u8 = 0x06;
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_KEY_IDENTIFIER: u8 = 0x80;

    let tbs = tbs(cert_der)?;
    let extensions = tbs.extensions.ok_or("certificate has no extensions")?;
    let mut pos = 0;
    while pos < extensions.len() {
        let (extension, end) = expect(extensions, pos, TAG_SEQUENCE, "malformed extension")?;
        pos = end;
        let (oid, next) = expect(extension, 0, TAG_OID, "malformed extension")?;
        if oid != OID_AUTHORITY_KEY_ID {
            continue;
        }
        // Skip the optional `critical BOOLEAN`.
        let (tag, _, after) = read_tlv(extension, next)?;
        let next = if tag == 0x01 { after } else { next };
        let (value, _) = expect(extension, next, TAG_OCTET_STRING, "malformed extension")?;
        let (aki, _) = expect(value, 0, TAG_SEQUENCE, "malformed authorityKeyIdentifier")?;
        let (key_id, _) = expect(aki, 0, TAG_KEY_IDENTIFIER, "AKI has no keyIdentifier")?;
        return Ok(format!("{}.{}", base64url(key_id), base64url(tbs.serial)));
    }
    Err("certificate has no authorityKeyIdentifier")
}

/// An RFC 3339 UTC timestamp, `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, truncated to the second:
/// how ACME CAs write them. Numeric offsets are refused rather than misread.
#[cfg(feature = "acme")]
pub(crate) fn parse_rfc3339(text: &str) -> Result<SystemTime, &'static str> {
    const MALFORMED: &str = "malformed RFC 3339 UTC timestamp";
    let b = text.as_bytes();
    let (fixed, rest) = (b.get(..19).ok_or(MALFORMED)?, b.get(19..).ok_or(MALFORMED)?);
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    let utc = match rest {
        [b'Z' | b'z'] => true,
        [b'.', fraction @ .., b'Z' | b'z'] => {
            !fraction.is_empty() && fraction.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    };
    if !utc
        || separators
            .iter()
            .any(|&(i, c)| !fixed.get(i).is_some_and(|f| f.eq_ignore_ascii_case(&c)))
    {
        return Err(MALFORMED);
    }
    let digits = |range: std::ops::Range<usize>| two_digits(fixed.get(range).ok_or(MALFORMED)?);
    let year = (Wrapping(digits(0..2)?) * Wrapping(100) + Wrapping(digits(2..4)?)).0;
    ymdhms_to_system_time(
        i64::from(year),
        digits(5..7)?,
        digits(8..10)?,
        digits(11..13)?,
        digits(14..16)?,
        digits(17..19)?,
    )
}

/// An HTTP-date in its IMF-fixdate form (RFC 9110 §5.6.7), `Sun, 06 Nov 1994 08:49:37 GMT`:
/// the one form senders must generate.
#[cfg(feature = "acme")]
pub(crate) fn parse_http_date(text: &str) -> Result<SystemTime, &'static str> {
    const MALFORMED: &str = "malformed IMF-fixdate";
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let b = text.as_bytes();
    let separators = [
        (3, b','),
        (4, b' '),
        (7, b' '),
        (11, b' '),
        (16, b' '),
        (19, b':'),
        (22, b':'),
    ];
    if b.len() != 29
        || b.get(25..) != Some(b" GMT")
        || separators.iter().any(|&(i, c)| b.get(i) != Some(&c))
    {
        return Err(MALFORMED);
    }
    let digits = |range: std::ops::Range<usize>| two_digits(b.get(range).ok_or(MALFORMED)?);
    let month = MONTHS
        .iter()
        .position(|&name| b.get(8..11) == Some(name))
        .and_then(|index| u32::try_from(index).ok())
        .ok_or(MALFORMED)?;
    let year = (Wrapping(digits(12..14)?) * Wrapping(100) + Wrapping(digits(14..16)?)).0;
    ymdhms_to_system_time(
        i64::from(year),
        (Wrapping(month) + Wrapping(1)).0,
        digits(5..7)?,
        digits(17..19)?,
        digits(20..22)?,
        digits(23..25)?,
    )
}

/// `time` as an IMF-fixdate (RFC 9110 §5.6.7), truncated to the second. A time before the
/// epoch reads as the epoch.
#[cfg(feature = "http3")]
pub(crate) fn format_http_date(time: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (days, of_day) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days);
    let weekday = usize::try_from(days % 7).ok().and_then(|i| DAYS.get(i));
    let month = usize::try_from(month)
        .ok()
        .and_then(|m| MONTHS.get((Wrapping(m) - Wrapping(1)).0));
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        weekday.unwrap_or(&"Thu"),
        month.unwrap_or(&"Jan"),
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60,
    )
}

/// `(year, month, day)` of the proleptic-Gregorian date `days` after 1970-01-01: the inverse
/// of [`days_from_civil`] (Howard Hinnant's `civil_from_days`), for dates from the epoch on.
#[cfg(feature = "http3")]
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = Wrapping(days) + Wrapping(719_468);
    let era = Wrapping(z.0 / 146_097);
    let doe = z - era * Wrapping(146_097); // [0, 146096]
    let yoe = Wrapping(
        (doe - Wrapping(doe.0 / 1460) + Wrapping(doe.0 / 36_524) - Wrapping(doe.0 / 146_096)).0
            / 365,
    ); // [0, 399]
    let doy = doe - (yoe * Wrapping(365) + Wrapping(yoe.0 / 4) - Wrapping(yoe.0 / 100)); // [0, 365]
    let mp = Wrapping((Wrapping(5) * doy + Wrapping(2)).0 / 153); // [0, 11], Mar=0 .. Feb=11
    let day = doy - Wrapping((Wrapping(153) * mp + Wrapping(2)).0 / 5) + Wrapping(1);
    let month = if mp.0 < 10 {
        mp + Wrapping(3)
    } else {
        mp - Wrapping(9)
    };
    let year = yoe + era * Wrapping(400) + Wrapping(u64::from(month.0 <= 2));
    (year.0, month.0, day.0)
}

fn parse_utc_time(b: &[u8]) -> Result<SystemTime, &'static str> {
    // UTCTime, RFC 5280 profile: `YYMMDDHHMMSSZ` — always UTC, always seconds, always `Z`.
    if b.len() != 13 || b.get(12) != Some(&b'Z') {
        return Err("malformed UTCTime");
    }
    // RFC 5280's Y2K pivot rule: YY >= 50 means 19YY, otherwise 20YY.
    let yy = two_digits(b.get(0..2).ok_or("malformed UTCTime")?)?;
    let year = i64::from(if yy >= 50 {
        (Wrapping(1900u32) + Wrapping(yy)).0
    } else {
        (Wrapping(2000u32) + Wrapping(yy)).0
    });
    ymdhms_to_system_time(
        year,
        two_digits(b.get(2..4).ok_or("malformed UTCTime")?)?,
        two_digits(b.get(4..6).ok_or("malformed UTCTime")?)?,
        two_digits(b.get(6..8).ok_or("malformed UTCTime")?)?,
        two_digits(b.get(8..10).ok_or("malformed UTCTime")?)?,
        two_digits(b.get(10..12).ok_or("malformed UTCTime")?)?,
    )
}

fn parse_generalized_time(b: &[u8]) -> Result<SystemTime, &'static str> {
    // GeneralizedTime, RFC 5280 profile: `YYYYMMDDHHMMSSZ` — no fractional seconds.
    if b.len() != 15 || b.get(14) != Some(&b'Z') {
        return Err("malformed GeneralizedTime");
    }
    let century = two_digits(b.get(0..2).ok_or("malformed GeneralizedTime")?)?;
    let year_in_century = two_digits(b.get(2..4).ok_or("malformed GeneralizedTime")?)?;
    // Bounded, range-checked two-digit groups — see the `Wrapping` note on `two_digits`.
    let year = i64::from((Wrapping(century) * Wrapping(100) + Wrapping(year_in_century)).0);
    ymdhms_to_system_time(
        year,
        two_digits(b.get(4..6).ok_or("malformed GeneralizedTime")?)?,
        two_digits(b.get(6..8).ok_or("malformed GeneralizedTime")?)?,
        two_digits(b.get(8..10).ok_or("malformed GeneralizedTime")?)?,
        two_digits(b.get(10..12).ok_or("malformed GeneralizedTime")?)?,
        two_digits(b.get(12..14).ok_or("malformed GeneralizedTime")?)?,
    )
}

fn two_digits(b: &[u8]) -> Result<u32, &'static str> {
    let [hi, lo] = *b else {
        return Err("expected two ASCII digits");
    };
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return Err("expected two ASCII digits");
    }
    // Range-checked above, so this never wraps; `Wrapping` tells
    // `clippy::arithmetic_side_effects` the arithmetic is deliberate.
    let hi = Wrapping(u32::from(hi)) - Wrapping(u32::from(b'0'));
    let lo = Wrapping(u32::from(lo)) - Wrapping(u32::from(b'0'));
    Ok((hi * Wrapping(10) + lo).0)
}

/// Converts a validated UTC calendar date/time into a `SystemTime`.
fn ymdhms_to_system_time(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<SystemTime, &'static str> {
    let leap_year =
        year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => return Err("month/day out of range"),
    };
    if day == 0 || day > days_in_month {
        return Err("month/day out of range");
    }
    if hour > 23 || minute > 59 || second > 60 {
        return Err("time-of-day out of range");
    }
    let days = days_from_civil(year, i64::from(month), i64::from(day));
    // Bounded by the `hour`/`minute`/`second` checks above — see `two_digits` for why
    // `Wrapping` rather than raw arithmetic.
    let secs_of_day = (Wrapping(i64::from(hour)) * Wrapping(3600)
        + Wrapping(i64::from(minute)) * Wrapping(60)
        + Wrapping(i64::from(second)))
    .0;
    let total_secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(secs_of_day))
        .ok_or("date arithmetic overflow")?;
    // Certificates with a notAfter before 1970 aren't something we can (or need
    // to) support: we only ever compare this against `SystemTime::now()`.
    let total_secs = u64::try_from(total_secs).map_err(|_| "date before the Unix epoch")?;
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(total_secs))
        .ok_or("date arithmetic overflow")
}

/// Days since 1970-01-01 for a proleptic-Gregorian date (Howard Hinnant's `days_from_civil`).
///
/// `Wrapping` for the reason given on `two_digits`: inputs are range-checked by the caller and
/// four-digit years cannot overflow `i64`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let (y, m, d) = (Wrapping(y), Wrapping(m), Wrapping(d));
    let y = if m.0 <= 2 { y - Wrapping(1) } else { y };
    let era = Wrapping(if y.0 >= 0 { y.0 } else { (y - Wrapping(399)).0 } / 400);
    let yoe = y - era * Wrapping(400); // [0, 399]
    let mp = Wrapping((m + Wrapping(9)).0 % 12); // [0, 11], Mar=0 .. Feb=11
    let doy = Wrapping((mp * Wrapping(153) + Wrapping(2)).0 / 5) + d - Wrapping(1); // [0, 365]
    let doe = yoe * Wrapping(365) + Wrapping(yoe.0 / 4) - Wrapping(yoe.0 / 100) + doy; // [0, 146096]
    (era * Wrapping(146_097) + doe - Wrapping(719_468)).0
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
#[cfg(feature = "acme")]
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 base64 over `alphabet`, padded with `=` when `pad`.
fn base64(data: &[u8], alphabet: &[u8; 64], pad: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    for chunk in data.chunks(3) {
        let byte = |i| chunk.get(i).copied().unwrap_or(0);
        let group = u32::from_be_bytes([0, byte(0), byte(1), byte(2)]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            let sextet = usize::try_from((group >> shift) & 0x3f).unwrap_or(0);
            if i <= chunk.len() {
                out.push(alphabet.get(sextet).copied().unwrap_or(b'='));
            } else if pad {
                out.push(b'=');
            }
        }
    }
    out
}

/// Unpadded base64url (RFC 4648 §5), as JOSE (RFC 7515 §2) writes it.
#[cfg(feature = "acme")]
pub(crate) fn base64url(data: &[u8]) -> String {
    String::from_utf8(base64(data, BASE64URL, false)).unwrap_or_default()
}

/// Decodes unpadded base64url, rejecting padding, foreign characters and non-zero trailing bits.
#[cfg(feature = "acme")]
pub(crate) fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(3) / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let sextet = BASE64URL.iter().position(|&a| a == c)?;
        acc = ((acc << 6) | u32::try_from(sextet).ok()?) & 0xfff;
        bits = bits.checked_add(6)?;
        if bits >= 8 {
            bits = bits.checked_sub(8)?;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    (bits < 6 && acc.trailing_zeros() >= bits).then_some(out)
}

/// Encodes DER as one PEM block (RFC 7468 §2: 64-column base64 lines).
///
/// Built in one exactly-sized buffer, and the intermediate base64 is wiped, so a private key
/// leaves no copy behind once the caller wipes the result.
pub(crate) fn pem_encode(label: &str, der: &[u8]) -> String {
    let base64 = zeroize::Zeroizing::new(base64(der, BASE64, true));
    // "-----BEGIN " "-----\n" "-----END " "-----\n" around the label twice, and a newline per line.
    let size = label
        .len()
        .saturating_mul(2)
        .saturating_add(32)
        .saturating_add(base64.len())
        .saturating_add(base64.len().div_ceil(64));
    let mut pem = String::with_capacity(size);
    for part in ["-----BEGIN ", label, "-----\n"] {
        pem.push_str(part);
    }
    for line in base64.chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    for part in ["-----END ", label, "-----\n"] {
        pem.push_str(part);
    }
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_day_zero() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
    }

    /// RFC 9110 §5.6.7's own example, then a random instant up to year 9999 back through the
    /// parser.
    #[cfg(feature = "http3")]
    #[test]
    fn http_dates_format_as_imf_fixdate() {
        let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        assert_eq!(
            format_http_date(at(784_111_777)),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(format_http_date(at(0)), "Thu, 01 Jan 1970 00:00:00 GMT");

        #[cfg(feature = "acme")]
        {
            let random = at(rand::random_range(0..253_402_300_800));
            assert_eq!(parse_http_date(&format_http_date(random)), Ok(random));
        }
    }

    #[test]
    fn known_dates() {
        // 2024-01-01 is 19723 days after the epoch.
        assert_eq!(days_from_civil(2024, 1, 1), 19723);
        // Leap-day handling: 2024 is a leap year, so 2024-02-29 exists.
        assert_eq!(
            days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 29),
            1
        );
    }

    #[test]
    fn utc_time_roundtrip() {
        let t = parse_utc_time(b"991231235959Z").unwrap();
        let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        // 1999-12-31 23:59:59 UTC
        assert_eq!(secs, 946_684_799);
    }

    #[test]
    fn utc_time_y2k_pivot() {
        // "49" -> 2049 (post-epoch, decodable); "50" -> 1950 (pre-epoch, rejected
        // by design — see `ymdhms_to_system_time`).
        assert!(parse_utc_time(b"490101000000Z").is_ok());
        assert!(parse_utc_time(b"500101000000Z").is_err());
    }

    #[test]
    fn generalized_time_roundtrip() {
        let t = parse_generalized_time(b"20991231235959Z").unwrap();
        let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(secs, 4_102_444_799);
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(parse_utc_time(b"not-a-time!!!").is_err());
        assert!(parse_utc_time(b"230229000000Z").is_err());
        assert!(parse_utc_time(b"240230000000Z").is_err());
        assert!(parse_generalized_time(b"short").is_err());
        assert!(parse_generalized_time(b"21000229000000Z").is_err());
        assert!(parse_validity(b"").is_err());
        assert!(parse_validity(&[0x30, 0x00]).is_err());
    }

    /// End-to-end: the full DER walk (`SEQUENCE` -> `TBSCertificate` -> ... -> `Validity`)
    /// over a real `rcgen` certificate lands on a sane result.
    #[test]
    fn parses_notafter_from_a_real_certificate() {
        use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();

        // rcgen's default `not_after` is far in the future (year 4096) — check
        // we land somewhere plausible rather than pinning the exact instant, so
        // this test isn't fragile to rcgen ever changing its default.
        let (not_before, parsed) = parse_validity(cert.der().as_ref()).unwrap();
        assert!(not_before < SystemTime::now());
        let year_2170 = SystemTime::UNIX_EPOCH + Duration::from_hours(24 * 365 * 200);
        assert!(
            parsed > year_2170,
            "expected a far-future notAfter, got {parsed:?}"
        );
    }

    /// Both padding cases, plus random real certificates checked against rcgen's own PEM.
    #[test]
    fn pem_encoding_matches_rcgen() {
        for _ in 0..3 {
            let name = format!("{}.example", rand::random::<u32>());
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let cert = rcgen::CertificateParams::new(vec![name])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            assert_eq!(
                pem_encode("CERTIFICATE", cert.der()).replace('\n', ""),
                cert.pem().replace(['\r', '\n'], "")
            );
        }
        assert_eq!(
            pem_encode("X", b"ab"),
            "-----BEGIN X-----\nYWI=\n-----END X-----\n"
        );
        assert_eq!(
            pem_encode("X", b"a"),
            "-----BEGIN X-----\nYQ==\n-----END X-----\n"
        );
    }

    /// RFC 9773 §4.1's own example, in a certificate built by an independent implementation:
    /// the serial keeps the leading zero byte that makes it positive.
    #[cfg(feature = "acme")]
    #[test]
    fn ari_cert_id_matches_rfc_9773() {
        use rcgen::{CertificateParams, IsCa, KeyIdMethod, KeyPair, PKCS_ECDSA_P384_SHA384};

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_identifier_method = KeyIdMethod::PreSpecified(vec![
            0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0,
            0xae, 0x2c, 0xde, 0x01, 0xc8, 0xd4,
        ]);
        let issuer = rcgen::Issuer::new(ca, ca_key);

        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut leaf =
            CertificateParams::new(vec![format!("{}.example", rand::random::<u32>())]).unwrap();
        leaf.serial_number = Some(vec![0x00, 0x87, 0x65, 0x43, 0x21].into());
        leaf.use_authority_key_identifier_extension = true;
        let cert = leaf.signed_by(&key, &issuer).unwrap();

        assert_eq!(
            ari_cert_id(cert.der()).unwrap(),
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
        );
        let self_signed = CertificateParams::new(vec!["x.example".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(ari_cert_id(self_signed.der()).is_err());
    }

    #[cfg(feature = "acme")]
    #[test]
    fn rfc3339_utc_timestamps_parse_to_the_second() {
        let secs = |text| {
            parse_rfc3339(text)
                .unwrap()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        assert_eq!(secs("2099-12-31T23:59:59Z"), 4_102_444_799);
        assert_eq!(secs("2099-12-31t23:59:59.987654321z"), 4_102_444_799);
        for bad in [
            "2099-12-31T23:59:59",
            "2099-12-31T23:59:59+01:00",
            "2099-12-31 23:59:59Z",
            "2099-12-31T23:59:59.Z",
            "2099-02-30T00:00:00Z",
            "",
        ] {
            assert!(parse_rfc3339(bad).is_err(), "{bad}");
        }

        // RFC 9110 §5.6.7's example; the obsolete forms are refused.
        let http = parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        assert_eq!(
            http.duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            784_111_777
        );
        for bad in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 UTC",
        ] {
            assert!(parse_http_date(bad).is_err(), "{bad}");
        }
    }

    /// RFC 4648 §10's vectors, unpadded, plus random round trips and the inputs a decoder must
    /// refuse.
    #[cfg(feature = "acme")]
    #[test]
    fn base64url_round_trips_and_is_strict() {
        for (plain, encoded) in [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v")] {
            assert_eq!(base64url(plain.as_bytes()), encoded);
            assert_eq!(base64url_decode(encoded).unwrap(), plain.as_bytes());
        }
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|_| rand::random()).collect();
            assert_eq!(base64url_decode(&base64url(&data)).unwrap(), data);
        }
        for bad in ["Zg==", "Z", "Zh", "Zm9v+", "Zm 9v"] {
            assert!(base64url_decode(bad).is_none(), "{bad}");
        }
    }
}

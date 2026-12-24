//! WebTransport's wire format: draft-ietf-webtrans-http3, over the integers of RFC 9000 §16.

use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use quinn::VarInt;

use super::SessionClose;

/// draft-ietf-webtrans-http3 §4.2: what a session's bidirectional streams open with.
pub(in crate::server::h3) const BIDI_STREAM: u64 = 0x41;
/// draft-ietf-webtrans-http3 §4.1: the type of a session's unidirectional streams.
pub(in crate::server::h3) const UNI_STREAM: u64 = 0x54;
/// draft-ietf-webtrans-http3 §8.5: `WT_BUFFERED_STREAM_REJECTED`.
pub(super) const BUFFERED_STREAM_REJECTED: VarInt = VarInt::from_u32(0x3994_bd84);
/// draft-ietf-webtrans-http3 §8.5: `WT_SESSION_GONE`.
pub(super) const SESSION_GONE: VarInt = VarInt::from_u32(0x170d_7b68);
/// draft-ietf-webtrans-http3 §6: `WT_CLOSE_SESSION`, and the most its reason may take.
const CLOSE_SESSION: u64 = 0x2843;
pub(super) const MAX_REASON: usize = 1024;
/// The HTTP/3 error code of an application's `code` (draft-ietf-webtrans-http3 §4.3), which skips
/// the code points HTTP/3 reserves.
pub(super) fn http3_code(code: u32) -> VarInt {
    let code = u64::from(code);
    let mapped = 0x52e4_a40f_a8db_u64
        .saturating_add(code)
        .saturating_add(code / 0x1e);
    VarInt::from_u64(mapped).unwrap_or(VarInt::MAX)
}

/// RFC 9000 §16: a variable-length integer and the bytes it took, or `None` if `data` ends early.
pub(super) fn read_varint(mut data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1_usize << (first >> 6);
    if data.len() < len {
        return None;
    }
    let value = data.get_uint(len);
    let bits = u32::try_from(len).ok()?.checked_mul(8)?.checked_sub(2)?;
    Some((value & 1_u64.checked_shl(bits)?.checked_sub(1)?, len))
}

pub(super) fn put_varint(out: &mut BytesMut, value: u64) {
    match value {
        0..0x40 => out.put_uint(value, 1),
        0x40..0x4000 => out.put_uint(value | 0x4000, 2),
        0x4000..0x4000_0000 => out.put_uint(value | 0x8000_0000, 4),
        _ => out.put_u64(value | 0xc000_0000_0000_0000),
    }
}

/// What the first bytes of a stream say about it.
pub(in crate::server::h3) enum Header {
    /// Too few to tell.
    Partial,
    /// A stream of session `id`, whose data starts after `len` bytes.
    Session { id: u64, len: usize },
    /// Not WebTransport's.
    Other,
}

pub(in crate::server::h3) fn stream_header(data: &[u8], kind: u64) -> Header {
    let Some((found, kind_len)) = read_varint(data) else {
        return Header::Partial;
    };
    if found != kind {
        return Header::Other;
    }
    let session = data.get(kind_len..).and_then(read_varint);
    session.map_or(Header::Partial, |(id, id_len)| Header::Session {
        id,
        len: kind_len.saturating_add(id_len),
    })
}

pub(super) struct Malformed;

/// Finds `WT_CLOSE_SESSION`, the only capsule that matters here, and skips every other.
#[derive(Default)]
pub(super) struct Capsules {
    unread: BytesMut,
    skip: u64,
}

impl Capsules {
    pub(super) fn feed(&mut self, data: &[u8]) -> Result<Option<SessionClose>, Malformed> {
        self.unread.extend_from_slice(data);
        loop {
            let skipped = usize::try_from(self.skip)
                .unwrap_or(usize::MAX)
                .min(self.unread.len());
            self.unread.advance(skipped);
            self.skip = self
                .skip
                .saturating_sub(u64::try_from(skipped).unwrap_or(u64::MAX));
            if self.skip > 0 {
                return Ok(None);
            }

            let Some((kind, kind_len)) = read_varint(&self.unread) else {
                return Ok(None);
            };
            let len = self.unread.get(kind_len..).and_then(read_varint);
            let Some((len, len_len)) = len else {
                return Ok(None);
            };
            let header = kind_len.saturating_add(len_len);
            if kind != CLOSE_SESSION {
                self.unread.advance(header);
                self.skip = len;
                continue;
            }
            let len = usize::try_from(len).map_err(|_| Malformed)?;
            if len.checked_sub(4).is_none_or(|reason| reason > MAX_REASON) {
                return Err(Malformed);
            }
            let Some(mut value) = self.unread.get(header..).and_then(|value| value.get(..len))
            else {
                return Ok(None);
            };
            let code = value.get_u32();
            let reason = str::from_utf8(value).map_err(|_| Malformed)?.to_string();
            return Ok(Some(SessionClose { code, reason }));
        }
    }
}

impl SessionClose {
    pub(super) fn to_capsule(&self) -> Bytes {
        let mut capsule = BytesMut::new();
        let len = self.reason.len().saturating_add(4);
        put_varint(&mut capsule, CLOSE_SESSION);
        put_varint(&mut capsule, u64::try_from(len).unwrap_or_default());
        capsule.put_u32(self.code);
        capsule.put_slice(self.reason.as_bytes());
        capsule.freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip_at_every_length() {
        for (bits, len) in [(6, 1), (14, 2), (30, 4), (62, 8)] {
            let max = (1_u64 << bits) - 1;
            for value in [max, rand::random_range((max >> 8) + 1..max)] {
                let mut out = BytesMut::new();
                put_varint(&mut out, value);
                assert!(out.len() <= len);
                assert_eq!(read_varint(&out), Some((value, out.len())));
                let _ = out.split_off(out.len() - 1);
                assert_eq!(read_varint(&out), None);
            }
        }
    }

    /// The draft's own bounds: application codes map onto this range, reserved points left out.
    #[test]
    fn application_codes_map_to_http3_ones() {
        assert_eq!(http3_code(0).into_inner(), 0x52e4_a40f_a8db);
        assert_eq!(http3_code(u32::MAX).into_inner(), 0x52e5_ac98_3162);
    }

    #[test]
    fn malformed_closes_are_refused() {
        let too_long = MAX_REASON + 5;
        for len in [0, 3, too_long] {
            let mut capsule = BytesMut::new();
            put_varint(&mut capsule, CLOSE_SESSION);
            put_varint(&mut capsule, u64::try_from(len).unwrap());
            assert!(Capsules::default().feed(&capsule).is_err(), "{len}");
        }
        let not_utf8 = [0x68, 0x43, 5, 0, 0, 0, 0, 0xff];
        assert!(Capsules::default().feed(&not_utf8).is_err());
    }
}

//! Self-signed certificates (RFC 5280) and certificate requests (RFC 2986), signed through a
//! rustls [`SigningKey`] so every provider writes them alike.
//!
//! Only the fixed shapes this crate needs: a `CN=self-signed` name, the names as a
//! `subjectAltName`, and a validity that does not expire — generated keys persist and are
//! pinned, so a date would only break the pin.

use rustls::sign::SigningKey;
use std::net::IpAddr;

use super::KeyAlgorithm;
use super::backend::lib::rand::{SecureRandom as _, SystemRandom};
use crate::Error;

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
#[cfg(feature = "acme")]
const BOOLEAN: u8 = 0x01;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_3: u8 = 0xa3;
const DNS_NAME: u8 = 0x82;
const IP_ADDRESS: u8 = 0x87;

/// 2.5.4.3
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// 2.5.29.17
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// 1.3.6.1.5.5.7.1.31, `id-pe-acmeIdentifier` (RFC 8737 §6.1)
#[cfg(feature = "acme")]
const OID_ACME_IDENTIFIER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
/// 1.2.840.113549.1.9.14
#[cfg(feature = "acme")]
const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];

const VERSION_3: &[u8] = &[CONTEXT_0, 0x03, INTEGER, 0x01, 0x02];
const NOT_BEFORE: &[u8] = b"700101000000Z";
/// RFC 5280 §4.1.2.5: "no well-defined expiration date".
const NOT_AFTER: &[u8] = b"99991231235959Z";

/// A self-signed end-entity certificate for `names`, as DER.
pub(crate) fn self_signed(
    names: &[String],
    key: &dyn SigningKey,
    alg: KeyAlgorithm,
) -> Result<Vec<u8>, Error> {
    self_signed_with(names, &[], key, alg)
}

/// A TLS-ALPN-01 challenge certificate (RFC 8737 §3) for `identifier`, as DER: its only SAN,
/// and the critical `acmeIdentifier` extension holding the SHA-256 of the key authorization.
#[cfg(feature = "acme")]
pub(crate) fn tls_alpn01(
    identifier: &str,
    key_authorization_sha256: &[u8; 32],
    key: &dyn SigningKey,
    alg: KeyAlgorithm,
) -> Result<Vec<u8>, Error> {
    let acme_identifier = tlv(
        SEQUENCE,
        &[
            &tlv(OID, &[OID_ACME_IDENTIFIER]),
            &[BOOLEAN, 0x01, 0xff],
            &tlv(
                OCTET_STRING,
                &[&tlv(OCTET_STRING, &[key_authorization_sha256])],
            ),
        ],
    );
    self_signed_with(&[identifier.to_owned()], &[&acme_identifier], key, alg)
}

fn self_signed_with(
    names: &[String],
    extra_extensions: &[&[u8]],
    key: &dyn SigningKey,
    alg: KeyAlgorithm,
) -> Result<Vec<u8>, Error> {
    let spki = key
        .public_key()
        .ok_or_else(|| Error::certificate(format!("{alg:?} key has no public key")))?;
    let mut serial = [0; 16];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| Error::certificate("no randomness for a serial number"))?;
    // Positive, and minimally encoded: no leading zero byte.
    if let Some(first) = serial.first_mut() {
        *first = (*first & 0x7f) | 0x40;
    }
    let name = tlv(
        SEQUENCE,
        &[&tlv(
            SET,
            &[&tlv(
                SEQUENCE,
                &[
                    &tlv(OID, &[OID_COMMON_NAME]),
                    &tlv(UTF8_STRING, &[b"self-signed"]),
                ],
            )],
        )],
    );
    let validity = tlv(
        SEQUENCE,
        &[
            &tlv(UTC_TIME, &[NOT_BEFORE]),
            &tlv(GENERALIZED_TIME, &[NOT_AFTER]),
        ],
    );
    let subject_alt_name = subject_alt_name(names)?;
    let mut extensions = vec![subject_alt_name.as_slice()];
    extensions.extend_from_slice(extra_extensions);
    let extensions = tlv(CONTEXT_3, &[&tlv(SEQUENCE, &extensions)]);
    let tbs = tlv(
        SEQUENCE,
        &[
            VERSION_3,
            &tlv(INTEGER, &[&serial]),
            algorithm_identifier(alg),
            &name,
            &validity,
            &name,
            spki.as_ref(),
            &extensions,
        ],
    );
    signed(&tbs, key, alg)
}

/// A PKCS#10 request for `names`, as DER. The subject is empty: CAs issue from the SANs.
#[cfg(feature = "acme")]
pub(crate) fn certificate_request(
    names: &[String],
    key: &dyn SigningKey,
    alg: KeyAlgorithm,
) -> Result<Vec<u8>, Error> {
    let spki = key
        .public_key()
        .ok_or_else(|| Error::certificate(format!("{alg:?} key has no public key")))?;
    let extension_request = tlv(
        SEQUENCE,
        &[
            &tlv(OID, &[OID_EXTENSION_REQUEST]),
            &tlv(SET, &[&tlv(SEQUENCE, &[&subject_alt_name(names)?])]),
        ],
    );
    let info = tlv(
        SEQUENCE,
        &[
            &[INTEGER, 0x01, 0x00],
            &tlv(SEQUENCE, &[]),
            spki.as_ref(),
            &tlv(CONTEXT_0, &[&extension_request]),
        ],
    );
    signed(&info, key, alg)
}

/// `body`, its signature algorithm and its signature: the outer shape both formats share.
fn signed(body: &[u8], key: &dyn SigningKey, alg: KeyAlgorithm) -> Result<Vec<u8>, Error> {
    let signature = key
        .choose_scheme(&[alg.scheme()])
        .ok_or_else(|| Error::certificate(format!("key cannot sign as {alg:?}")))?
        .sign(body)
        .map_err(|e| Error::certificate(format!("signing failed: {e}")))?;
    Ok(tlv(
        SEQUENCE,
        &[
            body,
            algorithm_identifier(alg),
            &tlv(BIT_STRING, &[&[0], &signature]),
        ],
    ))
}

fn subject_alt_name(names: &[String]) -> Result<Vec<u8>, Error> {
    if names.is_empty() {
        return Err(Error::certificate("a certificate needs at least one name"));
    }
    let general_names = names
        .iter()
        .map(|name| match name.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Ok(tlv(IP_ADDRESS, &[&ip.octets()])),
            Ok(IpAddr::V6(ip)) => Ok(tlv(IP_ADDRESS, &[&ip.octets()])),
            Err(_) if name.is_ascii() => Ok(tlv(DNS_NAME, &[name.as_bytes()])),
            Err(_) => Err(Error::certificate(format!("{name:?} is not an ASCII name"))),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let general_names: Vec<&[u8]> = general_names.iter().map(Vec::as_slice).collect();
    Ok(tlv(
        SEQUENCE,
        &[
            &tlv(OID, &[OID_SUBJECT_ALT_NAME]),
            &tlv(OCTET_STRING, &[&tlv(SEQUENCE, &general_names)]),
        ],
    ))
}

/// The DER `AlgorithmIdentifier` of `alg`'s signatures: RFC 5758 §3.2 for ECDSA, RFC 9881 for
/// ML-DSA. Neither has parameters.
const fn algorithm_identifier(alg: KeyAlgorithm) -> &'static [u8] {
    match alg {
        KeyAlgorithm::EcdsaP256 => &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ],
        KeyAlgorithm::EcdsaP384 => &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
        ],
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::EcdsaP521 => &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04,
        ],
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::MlDsa44 => &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ],
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::MlDsa65 => &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::MlDsa87 => &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        ],
    }
}

/// One DER TLV: `tag`, the definite length of `parts` together, then `parts`.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(len.saturating_add(10));
    out.push(tag);
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let bytes = len.to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap_or(0);
            let long = bytes.get(first..).unwrap_or_default();
            out.push(0x80 | u8::try_from(long.len()).unwrap_or(0));
            out.extend_from_slice(long);
        }
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::tlv;

    #[test]
    fn lengths_use_the_shortest_form() {
        for len in [
            0,
            0x7f,
            0x80,
            0xff,
            0x100,
            rand::random_range(0x101..0x10000),
        ] {
            let encoded = tlv(0x04, &[&vec![0; len]]);
            let first_length_byte = match len {
                ..0x80 => u8::try_from(len).unwrap(),
                0x80..0x100 => 0x81,
                _ => 0x82,
            };
            assert_eq!(encoded.get(1), Some(&first_length_byte), "length {len}");
            let (_, content, end) = super::super::der::read_tlv(&encoded, 0).expect("parses");
            assert_eq!((content.len(), end), (len, encoded.len()));
        }
    }
}

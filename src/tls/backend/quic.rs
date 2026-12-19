//! quinn's crypto, on the build's library alone.
//!
//! quinn's own rustls glue hard-codes AWS-LC or *ring*, so the server side is implemented here
//! instead: TLS through rustls's QUIC API on the build's provider, and everything else (Retry
//! integrity tag, stateless-reset key, address-validation token key) through `lib`.

mod session;

use std::sync::Arc;

use super::lib::rand::{SecureRandom as _, SystemRandom};
use super::lib::{aead, hkdf, hmac};
use super::provider;
use quinn::ConnectionId;
use quinn::crypto::{self, AeadKey, CryptoError, HandshakeTokenKey, HmacKey, Keys};
use quinn_proto::transport_parameters::TransportParameters;
use rustls::quic::{Suite, Version};

/// QUIC v1 (RFC 9000), the only version served: the drafts quinn also enables are obsolete.
pub(crate) const VERSION_1: u32 = 1;

/// RFC 9001 §5.8: the published key and nonce of QUIC v1's Retry integrity tag.
const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE: [u8; aead::NONCE_LEN] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// RFC 9001 §5.2: Initial packets are AES-128-GCM whatever the policy negotiates later.
pub(crate) fn initial_suite() -> Option<Suite> {
    provider::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()?
        .quic_suite()
}

/// The JA4 fingerprint of `conn`'s `ClientHello`.
#[cfg(feature = "ja4")]
pub(crate) fn ja4(conn: &quinn::Connection) -> Option<crate::tls::Ja4> {
    conn.handshake_data()?
        .downcast::<session::HandshakeData>()
        .ok()?
        .ja4
}

/// The server half of QUIC's handshake, for `quinn::ServerConfig::new`.
pub(crate) struct ServerCrypto {
    tls: Arc<rustls::ServerConfig>,
    initial: Suite,
    retry: RetryIntegrity,
    aes_128_allowed: bool,
}

impl ServerCrypto {
    pub(crate) fn new(
        tls: Arc<rustls::ServerConfig>,
        aes_128_allowed: bool,
    ) -> Result<Self, crate::Error> {
        let initial = initial_suite()
            .ok_or_else(|| crate::Error::config("the provider has no QUIC Initial suite"))?;
        // Every reason rustls refuses a QUIC session is in the config: refuse it here, once,
        // so `start_session` cannot fail.
        rustls::quic::ServerConnection::new(Arc::clone(&tls), Version::V1, Vec::new())
            .map_err(|e| crate::Error::config(format!("TLS config unfit for QUIC: {e}")))?;
        Ok(Self {
            tls,
            initial,
            retry: RetryIntegrity::new()?,
            aes_128_allowed,
        })
    }
}

/// RFC 9001 §5.8: the Retry integrity tag, AES-128-GCM under a published key.
struct RetryIntegrity(aead::LessSafeKey);

impl RetryIntegrity {
    fn new() -> Result<Self, crate::Error> {
        aead::UnboundKey::new(&aead::AES_128_GCM, &RETRY_KEY)
            .map(|key| Self(aead::LessSafeKey::new(key)))
            .map_err(|_| crate::Error::config("no AES-128-GCM for QUIC Retry"))
    }

    /// A tag of zeros, which no client accepts, should sealing ever fail.
    fn tag(&self, orig_dst_cid: &[u8], packet: &[u8]) -> [u8; 16] {
        let mut tag = [0; 16];
        let Ok(cid_len) = u8::try_from(orig_dst_cid.len()) else {
            return tag;
        };
        let pseudo_packet = [&[cid_len], orig_dst_cid, packet].concat();
        let nonce = aead::Nonce::assume_unique_for_key(RETRY_NONCE);
        if let Ok(sealed) =
            self.0
                .seal_in_place_separate_tag(nonce, aead::Aad::from(pseudo_packet), &mut [])
        {
            for (out, byte) in tag.iter_mut().zip(sealed.as_ref()) {
                *out = *byte;
            }
        }
        tag
    }
}

impl crypto::ServerConfig for ServerCrypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, crypto::UnsupportedVersion> {
        if version != VERSION_1 {
            return Err(crypto::UnsupportedVersion);
        }
        Ok(session::initial_keys(
            &self.initial,
            dst_cid,
            rustls::Side::Server,
        ))
    }

    fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.retry.tag(orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        Box::new(session::Session::new(
            Arc::clone(&self.tls),
            self.initial,
            self.aes_128_allowed,
            params,
        ))
    }
}

/// QUIC's stateless-reset key (RFC 9000 §10.3), built as quinn builds its default.
pub(crate) struct ResetKey(hmac::Key);

impl ResetKey {
    pub(crate) fn generate() -> Result<Self, crate::Error> {
        hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map(Self)
            .map_err(|_| crate::Error::config("no randomness for a QUIC reset key"))
    }
}

impl HmacKey for ResetKey {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        for (out, byte) in out.iter_mut().zip(hmac::sign(&self.0, data).as_ref()) {
            *out = *byte;
        }
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        hmac::verify(&self.0, data, signature).map_err(|_| CryptoError)
    }
}

/// QUIC's address-validation token key (RFC 9000 §8.1), built as quinn builds its default.
pub(crate) struct TokenKey(hkdf::Prk);

impl TokenKey {
    pub(crate) fn generate() -> Result<Self, crate::Error> {
        let mut master = [0; 64];
        SystemRandom::new()
            .fill(&mut master)
            .map_err(|_| crate::Error::config("no randomness for a QUIC token key"))?;
        Ok(Self(
            hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&master),
        ))
    }
}

impl HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        let mut key = [0; 32];
        let key = self
            .0
            .expand(&[random_bytes], hkdf::HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut key))
            .and_then(|()| aead::UnboundKey::new(&aead::AES_256_GCM, &key))
            .map(aead::LessSafeKey::new)
            .ok();
        Box::new(TokenAead(key))
    }
}

/// `None` when derivation failed: then every token fails to seal and to open.
struct TokenAead(Option<aead::LessSafeKey>);

impl TokenAead {
    /// Each key seals one token, being derived from that token's own random bytes, so a
    /// fixed nonce never repeats under a key.
    fn nonce() -> aead::Nonce {
        aead::Nonce::assume_unique_for_key([0; aead::NONCE_LEN])
    }
}

impl AeadKey for TokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        self.0
            .as_ref()
            .ok_or(CryptoError)?
            .seal_in_place_append_tag(Self::nonce(), aead::Aad::from(additional_data), data)
            .map_err(|_| CryptoError)
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        self.0
            .as_ref()
            .ok_or(CryptoError)?
            .open_in_place(Self::nonce(), aead::Aad::from(additional_data), data)
            .map_err(|_| CryptoError)
    }
}

#[cfg(test)]
mod tests {
    use super::RetryIntegrity;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// RFC 9001 Appendix A.4: the tag must interoperate bit for bit with every QUIC client.
    #[test]
    fn retry_tag_matches_rfc_9001_vector() {
        let odcid = hex("8394c8f03e515708");
        let packet = hex("ff000000010008f067a5502a4262b5746f6b656e");
        let tag = RetryIntegrity::new().unwrap().tag(&odcid, &packet);
        assert_eq!(tag.to_vec(), hex("04a265ba2eff4d829058fb3f0f2496ba"));
    }
}

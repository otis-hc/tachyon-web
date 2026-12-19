//! One QUIC connection's TLS session (RFC 9001), and the rustls keys it hands quinn.

use std::any::Any;
use std::sync::Arc;

use bytes::BytesMut;
use quinn::crypto::{self, CryptoError, ExportKeyingMaterialError, KeyPair, Keys};
use quinn::{ConnectionId, Side, TransportErrorCode};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;
use rustls::quic::{
    Connection, DirectionalKeys, KeyChange, Secrets, ServerConnection, Space, Suite, Version,
};

pub(super) struct Session {
    /// `None` only if rustls refused the config, which `ServerCrypto::new` already ruled out;
    /// the handshake then fails on the first flight instead of panicking.
    tls: Option<Connection>,
    initial: Suite,
    aes_128_allowed: bool,
    next_secrets: Option<Secrets>,
    /// Handshake keys are installed: quinn then reads CRYPTO data from the Handshake space only.
    handshake_keys: bool,
    got_handshake_data: bool,
    #[cfg(feature = "ja4")]
    hello: crate::tls::ja4::Capture,
}

/// What `quinn::Connection::handshake_data` holds once the `ClientHello` is read.
pub(super) struct HandshakeData {
    #[cfg(feature = "ja4")]
    pub(super) ja4: Option<crate::tls::Ja4>,
}

impl Session {
    pub(super) fn new(
        config: Arc<rustls::ServerConfig>,
        initial: Suite,
        aes_128_allowed: bool,
        params: &TransportParameters,
    ) -> Self {
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        Self {
            tls: ServerConnection::new(config, Version::V1, encoded)
                .ok()
                .map(Connection::Server),
            initial,
            aes_128_allowed,
            next_secrets: None,
            handshake_keys: false,
            got_handshake_data: false,
            #[cfg(feature = "ja4")]
            hello: crate::tls::ja4::Capture::new(crate::tls::ja4::Transport::Quic),
        }
    }
}

pub(super) fn initial_keys(suite: &Suite, dst_cid: &ConnectionId, side: rustls::Side) -> Keys {
    let keys = suite.keys(dst_cid, side, Version::V1);
    keys_of(keys.local, keys.remote)
}

fn keys_of(local: DirectionalKeys, remote: DirectionalKeys) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(HeaderProtection(local.header)),
            remote: Box::new(HeaderProtection(remote.header)),
        },
        packet: KeyPair {
            local: Box::new(PacketProtection(local.packet)),
            remote: Box::new(PacketProtection(remote.packet)),
        },
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let side = match side {
            Side::Client => rustls::Side::Client,
            Side::Server => rustls::Side::Server,
        };
        initial_keys(&self.initial, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(HandshakeData {
            #[cfg(feature = "ja4")]
            ja4: self.hello.ja4(),
        }))
    }

    /// No client certificates are requested.
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        let keys = self.tls.as_ref()?.zero_rtt_keys()?;
        Some((
            Box::new(HeaderProtection(keys.header)),
            Box::new(PacketProtection(keys.packet)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.tls.as_ref().is_none_or(|tls| tls.is_handshaking())
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        #[cfg(feature = "ja4")]
        self.hello.feed(buf);
        let tls = self
            .tls
            .as_mut()
            .ok_or_else(|| TransportError::from(TransportErrorCode::INTERNAL_ERROR))?;
        // The space quinn-proto's `read_crypto` admits data from, so rustls can refuse a
        // handshake message split across two of them.
        let space = if !tls.is_handshaking() {
            Space::ApplicationData
        } else if self.handshake_keys {
            Space::Handshake
        } else {
            Space::Initial
        };
        tls.read_hs_in_space(buf, space)
            .map_err(|e| TransportError {
                code: tls
                    .alert()
                    .map_or(TransportErrorCode::PROTOCOL_VIOLATION, |alert| {
                        TransportErrorCode::crypto(alert.into())
                    }),
                frame: None,
                reason: format!("TLS error: {e}"),
            })?;
        // Listed for Initial packets because rustls requires it; negotiated only if the policy
        // names it.
        if !self.aes_128_allowed
            && tls
                .negotiated_cipher_suite()
                .is_some_and(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
        {
            return Err(TransportError {
                code: TransportErrorCode::crypto(rustls::AlertDescription::HandshakeFailure.into()),
                frame: None,
                reason: "TLS error: AES-128-GCM is below the cipher floor".into(),
            });
        }
        // rustls has no "ClientHello read" signal: SNI, ALPN or completion stand in for it.
        if !self.got_handshake_data
            && (matches!(tls, Connection::Server(server) if server.server_name().is_some())
                || tls.alpn_protocol().is_some()
                || !tls.is_handshaking())
        {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(mut encoded) = self
            .tls
            .as_ref()
            .and_then(|tls| tls.quic_transport_parameters())
        else {
            return Ok(None);
        };
        TransportParameters::read(Side::Server, &mut encoded)
            .map(Some)
            .map_err(TransportError::from)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = match self.tls.as_mut()?.write_hs(buf)? {
            KeyChange::Handshake { keys } => {
                self.handshake_keys = true;
                keys
            }
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(keys_of(keys.local, keys.remote))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let keys = self.next_secrets.as_mut()?.next_packet_keys();
        Some(KeyPair {
            local: Box::new(PacketProtection(keys.local)),
            remote: Box::new(PacketProtection(keys.remote)),
        })
    }

    /// Only clients validate a Retry.
    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.tls
            .as_ref()
            .ok_or(ExportKeyingMaterialError)?
            .export_keying_material(output, label, Some(context))
            .map(drop)
            .map_err(|_| ExportKeyingMaterialError)
    }
}

struct HeaderProtection(Box<dyn rustls::quic::HeaderProtectionKey>);

impl HeaderProtection {
    /// RFC 9001 §5.4.2: the sample starts 4 bytes past the packet number's offset, whatever the
    /// number's length. A malformed packet is left as is, and fails packet decryption.
    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypt: bool) {
        let Some((header, rest)) = pn_offset
            .checked_add(4)
            .and_then(|sample_offset| packet.split_at_mut_checked(sample_offset))
        else {
            return;
        };
        let Some(sample) = rest.get(..self.0.sample_len()) else {
            return;
        };
        let Some((first, after_first)) = header.split_first_mut() else {
            return;
        };
        let Some(pn) = pn_offset
            .checked_sub(1)
            .and_then(|pn_start| after_first.get_mut(pn_start..))
        else {
            return;
        };
        let _ = if encrypt {
            self.0.encrypt_in_place(sample, first, pn)
        } else {
            self.0.decrypt_in_place(sample, first, pn)
        };
    }
}

impl crypto::HeaderKey for HeaderProtection {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true);
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct PacketProtection(Box<dyn rustls::quic::PacketKey>);

impl PacketProtection {
    fn seal(&self, packet: u64, buf: &mut [u8], header_len: usize) -> Option<()> {
        let (header, rest) = buf.split_at_mut_checked(header_len)?;
        let payload_len = rest.len().checked_sub(self.0.tag_len())?;
        let (payload, tag_out) = rest.split_at_mut_checked(payload_len)?;
        let tag = self.0.encrypt_in_place(packet, header, payload).ok()?;
        for (out, byte) in tag_out.iter_mut().zip(tag.as_ref()) {
            *out = *byte;
        }
        Some(())
    }
}

impl crypto::PacketKey for PacketProtection {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        // quinn sends whatever is in `buf`: never let a failed seal put plaintext on the wire.
        if self.seal(packet, buf, header_len).is_none() {
            buf.fill(0);
        }
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

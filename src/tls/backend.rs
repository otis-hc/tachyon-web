//! The one crypto library a build links, picked by its provider feature.
//!
//! AWS-LC, *ring* and glomar share one API, and so do their rustls providers, so everything
//! else is written once against `lib` and `provider`. What a provider lacks is `cfg`'d out at
//! the variant that names it ([`KeyAlgorithm`], [`KeyExchange`](super::KeyExchange),
//! [`Cipher`](super::Cipher)), never at runtime.

// Ordered, so a build enabling two reports only the `compile_error!` in `lib.rs`.
#[cfg(feature = "aws-lc-rs")]
pub(crate) use {aws_lc_rs as lib, rustls::crypto::aws_lc_rs as provider};
#[cfg(all(feature = "glomar", not(feature = "aws-lc-rs")))]
pub(crate) use {glomar as lib, glomar_rustls as provider};
#[cfg(all(feature = "ring", not(any(feature = "aws-lc-rs", feature = "glomar"))))]
pub(crate) use {ring as lib, rustls::crypto::ring as provider};

use super::KeyAlgorithm;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivatePkcs8KeyDer;

/// The provider's defaults, which `TlsPolicy` narrows.
#[cfg_attr(
    all(feature = "ring", not(any(feature = "aws-lc-rs", feature = "glomar"))),
    expect(
        deprecated,
        reason = "rustls deprecates *ring* for lacking post-quantum key exchange, which the \
                  `ring` feature documents as its profile"
    )
)]
pub(crate) fn default_provider() -> CryptoProvider {
    provider::default_provider()
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = lib::digest::digest(&lib::digest::SHA256, data);
    digest.as_ref().try_into().unwrap_or([0; 32])
}

/// A fresh private key for `alg`, as PKCS#8.
pub(crate) fn generate_key(alg: KeyAlgorithm) -> Result<PrivatePkcs8KeyDer<'static>, crate::Error> {
    use lib::signature::{self as sig, EcdsaKeyPair};

    let rng = lib::rand::SystemRandom::new();
    let pkcs8 = match alg {
        KeyAlgorithm::EcdsaP256 => {
            EcdsaKeyPair::generate_pkcs8(&sig::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        }
        KeyAlgorithm::EcdsaP384 => {
            EcdsaKeyPair::generate_pkcs8(&sig::ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
        }
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::EcdsaP521 => {
            EcdsaKeyPair::generate_pkcs8(&sig::ECDSA_P521_SHA512_ASN1_SIGNING, &rng)
        }
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::MlDsa44 => mldsa(&sig::ML_DSA_44_SIGNING),
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::MlDsa65 => mldsa(&sig::ML_DSA_65_SIGNING),
        #[cfg(not(feature = "ring"))]
        KeyAlgorithm::MlDsa87 => mldsa(&sig::ML_DSA_87_SIGNING),
    };
    pkcs8
        .map(|doc| PrivatePkcs8KeyDer::from(doc.as_ref().to_vec()))
        .map_err(|_| crate::Error::certificate(format!("{alg:?} key generation failed")))
}

#[cfg(not(feature = "ring"))]
fn mldsa(
    alg: &'static lib::signature::PqdsaSigningAlgorithm,
) -> Result<lib::pkcs8::Document, lib::error::Unspecified> {
    lib::signature::PqdsaKeyPair::generate(alg)?.to_pkcs8v1()
}

#[cfg(feature = "http3")]
pub(crate) mod quic;

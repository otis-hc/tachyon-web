//! The ACME account key: ES256 JWS signing (RFC 7515, as RFC 8555 §6.2 profiles it) and its
//! JWK thumbprint (RFC 7638), on the build's crypto library.

use serde_json::{Value, json};

use super::{Failure, acme_error};
use crate::tls::backend::lib::rand::SystemRandom;
use crate::tls::backend::lib::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use crate::tls::der::base64url;

/// A P-256 account key.
pub(super) struct AccountKey {
    pair: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
}

impl AccountKey {
    /// A fresh key and its PKCS#8 encoding, for the account cache.
    pub(super) fn generate() -> Result<(Self, zeroize::Zeroizing<Vec<u8>>), Failure> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| acme_error("account key generation failed"))?;
        let pkcs8 = zeroize::Zeroizing::new(pkcs8.as_ref().to_vec());
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    pub(super) fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, Failure> {
        #[cfg(feature = "aws-lc-rs")]
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8);
        #[cfg(not(feature = "aws-lc-rs"))]
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            &SystemRandom::new(),
        );
        let pair = pair.map_err(|_| acme_error("the account key is not a P-256 PKCS#8 key"))?;

        // SEC 1 uncompressed point: 0x04 ‖ x ‖ y.
        let point = pair.public_key().as_ref();
        let (x, y) = point
            .get(1..)
            .filter(|xy| point.first() == Some(&0x04) && xy.len() == 64)
            .map(|xy| xy.split_at(32))
            .ok_or_else(|| acme_error("unexpected P-256 public key encoding"))?;
        let (x, y) = (base64url(x), base64url(y));
        // RFC 7638 §3.2: the required members, lexicographic, no whitespace.
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let thumbprint = base64url(&crate::tls::backend::sha256(canonical.as_bytes()));
        Ok(Self {
            pair,
            jwk: json!({"crv": "P-256", "kty": "EC", "x": x, "y": y}),
            thumbprint,
        })
    }

    /// RFC 8555 §8.1: `token || '.' || base64url(JWK_Thumbprint(accountKey))`.
    pub(super) fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint)
    }

    /// A flattened JWS (RFC 7515 §7.2.2) of `payload` for `url`, identifying the account by
    /// `kid` or, before it has one, by its public key. No payload is a POST-as-GET (§6.3).
    pub(super) fn sign(
        &self,
        kid: Option<&str>,
        nonce: &str,
        url: &str,
        payload: Option<&Value>,
    ) -> Result<Vec<u8>, Failure> {
        let protected = kid.map_or_else(
            || json!({"alg": "ES256", "nonce": nonce, "url": url, "jwk": self.jwk}),
            |kid| json!({"alg": "ES256", "nonce": nonce, "url": url, "kid": kid}),
        );
        let protected = base64url(protected.to_string().as_bytes());
        let payload = payload.map_or_else(String::new, |p| base64url(p.to_string().as_bytes()));
        let signature = self
            .pair
            .sign(
                &SystemRandom::new(),
                format!("{protected}.{payload}").as_bytes(),
            )
            .map_err(|_| acme_error("signing failed"))?;
        let jws = json!({
            "protected": protected,
            "payload": payload,
            "signature": base64url(signature.as_ref()),
        });
        Ok(jws.to_string().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::backend::lib::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use crate::tls::der::base64url_decode;

    fn field(jws: &Value, name: &str) -> Vec<u8> {
        base64url_decode(jws.get(name).and_then(Value::as_str).unwrap()).unwrap()
    }

    /// A JWS verifies under the account's public key and carries `kid` xor `jwk`, and the key
    /// survives its PKCS#8 round trip with the same thumbprint.
    #[test]
    fn signs_verifiable_flattened_jws() {
        let (key, pkcs8) = AccountKey::generate().unwrap();
        let restored = AccountKey::from_pkcs8(&pkcs8).unwrap();
        assert_eq!(restored.thumbprint, key.thumbprint);

        let nonce = format!("{:x}", rand::random::<u128>());
        let payload = json!({"value": format!("{:x}", rand::random::<u64>())});
        for kid in [None, Some("https://ca.example/acct/1")] {
            let jws: Value = serde_json::from_slice(
                &key.sign(kid, &nonce, "https://ca.example/x", Some(&payload))
                    .unwrap(),
            )
            .unwrap();
            let text = |name| jws.get(name).and_then(Value::as_str).unwrap();
            let signed = format!("{}.{}", text("protected"), text("payload"));
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.pair.public_key().as_ref())
                .verify(signed.as_bytes(), &field(&jws, "signature"))
                .unwrap();

            let header: Value = serde_json::from_slice(&field(&jws, "protected")).unwrap();
            assert_eq!(header.get("nonce"), Some(&json!(nonce)));
            assert_eq!(header.get("kid").and_then(Value::as_str), kid);
            assert_eq!(header.get("jwk").is_some(), kid.is_none());
            assert_eq!(
                serde_json::from_slice::<Value>(&field(&jws, "payload")).unwrap(),
                payload
            );
        }
    }
}

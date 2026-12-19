//! The crypto policy every TLS endpoint of a [`Server`](crate::Server) shares.

use rustls::SupportedProtocolVersion;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use std::sync::Arc;
#[cfg(feature = "glomar")]
use std::time::Duration;

use super::backend::{self, provider};

/// A TLS key-exchange group.
///
/// The variants a build has *are* its compliance profile: naming a group the build's provider
/// lacks, or that `fips` does not approve, is a compile error. Classical ECDHE starts at P-384 by
/// default; the 128-bit-security curves X25519 and P-256 stand alone only when a policy names
/// them. `fips` drops standalone ML-KEM and X25519; it keeps the hybrids, each approved by the
/// half whose secret comes first (SP 800-56C rev2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum KeyExchange {
    /// X25519 + ML-KEM-768 hybrid: what browsers offer for post-quantum key exchange.
    X25519MlKem768,
    /// NIST P-256 + ML-KEM-768 hybrid.
    Secp256r1MlKem768,
    /// NIST P-384 + ML-KEM-1024 hybrid: NIST security category 5 on the ML-KEM half.
    Secp384r1MlKem1024,
    /// ML-KEM-768 alone (FIPS 203).
    #[cfg(not(feature = "fips"))]
    MlKem768,
    /// ML-KEM-1024 alone (FIPS 203).
    #[cfg(not(feature = "fips"))]
    MlKem1024,
    /// ECDHE over NIST P-384.
    Secp384r1,
    /// ECDHE over NIST P-521.
    #[cfg(feature = "glomar")]
    Secp521r1,
    /// ECDHE over X25519 (RFC 7748). 128-bit security, never in the default policy; not
    /// FIPS-approved.
    #[cfg(not(feature = "fips"))]
    X25519,
    /// ECDHE over NIST P-256. 128-bit security, never in the default policy.
    Secp256r1,
}

impl KeyExchange {
    /// Every group this build permits.
    #[cfg(test)]
    const ALL: &[Self] = &[
        Self::X25519MlKem768,
        Self::Secp256r1MlKem768,
        Self::Secp384r1MlKem1024,
        #[cfg(not(feature = "fips"))]
        Self::MlKem1024,
        #[cfg(not(feature = "fips"))]
        Self::MlKem768,
        Self::Secp384r1,
        #[cfg(feature = "glomar")]
        Self::Secp521r1,
        #[cfg(not(feature = "fips"))]
        Self::X25519,
        Self::Secp256r1,
    ];

    /// This build's default, most preferred first: every group but the 128-bit classical ones.
    const DEFAULT: &[Self] = &[
        Self::X25519MlKem768,
        Self::Secp256r1MlKem768,
        Self::Secp384r1MlKem1024,
        #[cfg(not(feature = "fips"))]
        Self::MlKem1024,
        #[cfg(not(feature = "fips"))]
        Self::MlKem768,
        Self::Secp384r1,
        #[cfg(feature = "glomar")]
        Self::Secp521r1,
    ];

    fn group(self) -> &'static dyn SupportedKxGroup {
        use provider::kx_group as kx;
        match self {
            Self::X25519MlKem768 => kx::X25519MLKEM768,
            Self::Secp256r1MlKem768 => kx::SECP256R1MLKEM768,
            Self::Secp384r1MlKem1024 => kx::SECP384R1MLKEM1024,
            #[cfg(not(feature = "fips"))]
            Self::MlKem768 => kx::MLKEM768,
            #[cfg(not(feature = "fips"))]
            Self::MlKem1024 => kx::MLKEM1024,
            Self::Secp384r1 => kx::SECP384R1,
            #[cfg(feature = "glomar")]
            Self::Secp521r1 => kx::SECP521R1,
            #[cfg(not(feature = "fips"))]
            Self::X25519 => kx::X25519,
            Self::Secp256r1 => kx::SECP256R1,
        }
    }
}

/// A TLS AEAD cipher.
///
/// As with [`KeyExchange`], only the ciphers the build's profile permits exist: `fips` drops
/// ChaCha20-Poly1305, which is not FIPS-approved. The default offers 256-bit keys only.
/// AES-128-GCM must be named to be offered.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum Cipher {
    /// AES-256-GCM: `TLS_AES_256_GCM_SHA384`.
    Aes256Gcm,
    /// ChaCha20-Poly1305: `TLS_CHACHA20_POLY1305_SHA256`.
    #[cfg(not(feature = "fips"))]
    ChaCha20Poly1305,
    /// AES-128-GCM: `TLS_AES_128_GCM_SHA256`. 128-bit key, never in the default policy.
    Aes128Gcm,
}

impl Cipher {
    /// Every cipher this build permits.
    #[cfg(test)]
    pub(crate) const ALL: &[Self] = &[
        Self::Aes256Gcm,
        #[cfg(not(feature = "fips"))]
        Self::ChaCha20Poly1305,
        Self::Aes128Gcm,
    ];

    /// This build's default, most preferred first.
    const DEFAULT: &[Self] = &[
        Self::Aes256Gcm,
        #[cfg(not(feature = "fips"))]
        Self::ChaCha20Poly1305,
    ];

    const fn tls13(self) -> rustls::SupportedCipherSuite {
        use provider::cipher_suite as cs;
        match self {
            Self::Aes256Gcm => cs::TLS13_AES_256_GCM_SHA384,
            #[cfg(not(feature = "fips"))]
            Self::ChaCha20Poly1305 => cs::TLS13_CHACHA20_POLY1305_SHA256,
            Self::Aes128Gcm => cs::TLS13_AES_128_GCM_SHA256,
        }
    }

    #[cfg(feature = "tls12-legacy")]
    const fn tls12(self) -> [rustls::SupportedCipherSuite; 2] {
        use provider::cipher_suite as cs;
        match self {
            Self::Aes256Gcm => [
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ],
            #[cfg(not(feature = "fips"))]
            Self::ChaCha20Poly1305 => [
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
            Self::Aes128Gcm => [
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ],
        }
    }
}

/// The crypto policy every TLS endpoint of a [`Server`](crate::Server) shares — clearnet HTTPS
/// and HTTP/3, `.onion` and `.b32.i2p` — set with
/// [`Server::tls_policy`](crate::Server::tls_policy).
///
/// ```rust
/// use tachyon_web::tls::{Cipher, KeyExchange, TlsPolicy};
///
/// # #[cfg(not(feature = "fips"))]
/// let policy = TlsPolicy::new()
///     .key_exchange([KeyExchange::X25519MlKem768, KeyExchange::Secp384r1])
///     .ciphers([Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305]);
/// ```
///
/// # Compliance is a property of the build
///
/// Only what the build's provider has, and its profile permits, can be named: see
/// [`KeyExchange`] and [`Cipher`]. So a `fips` server cannot be configured out of compliance,
/// and there is no way to hand it a raw `rustls` config or provider.
///
/// # Preference order
///
/// Ciphers are chosen in **this server's** order, the first one the client also offers.
/// Key-exchange groups are a set: rustls's server picks the first group, in the *client's*
/// order, that is in it. To prefer post-quantum, leave the classical groups out rather than
/// listing them last.
///
/// # TLS 1.2
///
/// TLS 1.3 only, unless the `tls12-legacy` feature is enabled. That holds even when another
/// dependency enables `rustls/tls12` (`tor` does): the version exists in the binary but is
/// never offered here.
///
/// # Session resumption
///
/// Every endpoint — each listener, onion service and eepsite — resumes sessions with state of
/// its own, so a session from one network never resumes on, and links, another. Under
/// `glomar`, sessions resume from stateless tickets sealed by glomar-rustls's ticketer: a key
/// seals for one `ticket_rotation` period, opens for two, and is then erased (RFC 9325 §3.4).
/// The other providers keep rustls's in-memory session cache.
#[derive(Clone, Debug)]
pub struct TlsPolicy {
    key_exchange: Vec<KeyExchange>,
    ciphers: Vec<Cipher>,
    versions: Vec<&'static SupportedProtocolVersion>,
    disable_resumption: bool,
    #[cfg(feature = "glomar")]
    tickets: glomar_rustls::TicketerBuilder,
}

impl TlsPolicy {
    /// This build's default policy.
    ///
    /// Every group the build permits but standalone X25519 and P-256: post-quantum hybrids
    /// first (`X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`), then ML-KEM alone
    /// and classical P-384 (and P-521 under `glomar`) for interoperability; AES-256-GCM, then
    /// ChaCha20-Poly1305. `fips` narrows that to the hybrids, P-384 and AES-256-GCM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            key_exchange: KeyExchange::DEFAULT.to_vec(),
            ciphers: Cipher::DEFAULT.to_vec(),
            versions: vec![
                &rustls::version::TLS13,
                #[cfg(feature = "tls12-legacy")]
                &rustls::version::TLS12,
            ],
            disable_resumption: false,
            #[cfg(feature = "glomar")]
            tickets: glomar_rustls::Ticketer::builder(),
        }
    }

    /// The key-exchange groups to accept. An empty list does not compile; a repeated group
    /// counts once.
    #[must_use]
    pub fn key_exchange<const N: usize>(mut self, groups: [KeyExchange; N]) -> Self {
        const { assert!(N > 0, "TlsPolicy::key_exchange needs at least one group") };
        self.key_exchange = unique(&groups);
        self
    }

    /// The ciphers to offer, most preferred first. An empty list does not compile; a repeated
    /// cipher counts once.
    ///
    /// ```rust,compile_fail
    /// let policy = tachyon_web::tls::TlsPolicy::new().ciphers([]);
    /// ```
    #[must_use]
    pub fn ciphers<const N: usize>(mut self, ciphers: [Cipher; N]) -> Self {
        const { assert!(N > 0, "TlsPolicy::ciphers needs at least one cipher") };
        self.ciphers = unique(&ciphers);
        self
    }

    /// Disables every session-resumption path: 0-RTT data, the stateful session cache, and
    /// TLS 1.3 session tickets. Every reconnect pays a full handshake, but there is no replay
    /// surface and no cross-connection linkability signal — worth it for anonymity endpoints.
    /// Default `false`.
    #[must_use]
    pub const fn disable_resumption(mut self, disable: bool) -> Self {
        self.disable_resumption = disable;
        self
    }

    /// How long a session-ticket key seals new tickets; it opens them for twice as long, then
    /// is erased. Whole seconds, from 1 second to 3.5 days; default 6 hours. Shorter periods
    /// limit what a leaked key exposes, at the cost of more full handshakes. Out of range,
    /// the server fails to start.
    #[cfg(feature = "glomar")]
    #[must_use]
    pub const fn ticket_rotation(mut self, rotation: Duration) -> Self {
        self.tickets = self.tickets.rotation(rotation);
        self
    }

    /// The AEAD that seals session tickets: any [`aead`](super::aead) algorithm with a 16-byte
    /// tag that takes associated data, else the server fails to start. Default:
    /// AES-256-GCM-SIV where AES-GCM runs on dedicated instructions, else XChaCha20-Poly1305.
    ///
    /// ```rust
    /// use std::time::Duration;
    /// use tachyon_web::tls::{TlsPolicy, aead};
    ///
    /// let policy = TlsPolicy::new()
    ///     .ticket_rotation(Duration::from_secs(2 * 60 * 60))
    ///     .ticket_aead(&aead::XCHACHA20_POLY1305);
    /// ```
    #[cfg(feature = "glomar")]
    #[must_use]
    pub const fn ticket_aead(mut self, aead: &'static super::aead::Algorithm) -> Self {
        self.tickets = self.tickets.aead(aead);
        self
    }

    /// Stops offering TLS 1.2.
    #[cfg(feature = "tls12-legacy")]
    #[must_use]
    pub fn tls13_only(mut self) -> Self {
        self.versions = vec![&rustls::version::TLS13];
        self
    }

    /// Installs this policy's crypto provider as rustls's process-wide default, via
    /// [`CryptoProvider::install_default`].
    ///
    /// Only the first call in a process installs anything. Call it before building other
    /// rustls clients in the process, such as an HTTP client, so they use the build's
    /// validated module too.
    pub fn install_as_process_default(&self) {
        let _ = self.build_provider().install_default();
    }

    fn build_provider(&self) -> CryptoProvider {
        let tls13 = self.ciphers.iter().map(|cipher| cipher.tls13());
        #[cfg(feature = "tls12-legacy")]
        let tls13 = tls13.chain(
            self.ciphers
                .iter()
                .filter(|_| self.versions.contains(&&rustls::version::TLS12))
                .flat_map(|cipher| cipher.tls12()),
        );
        CryptoProvider {
            cipher_suites: tls13.collect(),
            kx_groups: self.key_exchange.iter().map(|kx| kx.group()).collect(),
            ..backend::default_provider()
        }
    }

    /// The provider certificates' keys load through — under `fips` the validated module.
    pub(crate) fn provider(&self) -> Arc<CryptoProvider> {
        Arc::new(self.build_provider())
    }

    /// A `rustls::ServerConfig` serving `certs` over `alpn`. Every config any listener serves
    /// is built here, so each gets ticket keys of its own.
    pub(crate) fn server_config(
        &self,
        certs: Arc<dyn rustls::server::ResolvesServerCert>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Arc<rustls::ServerConfig>, crate::Error> {
        let config = self.config(self.provider(), certs, alpn)?;
        #[cfg(feature = "glomar")]
        let config = {
            let mut config = config;
            if !self.disable_resumption {
                let ticketer = self.tickets.build().map_err(|e| {
                    crate::Error::config(format!("TLS session tickets failed: {e}"))
                })?;
                config.ticketer = Arc::new(ticketer);
            }
            config
        };
        Ok(Arc::new(config))
    }

    /// `tcp`'s HTTP/3 counterpart, sharing its certificates and session state, over `h3` alone
    /// (RFC 9001 §8.1). rustls refuses QUIC without `TLS13_AES_128_GCM_SHA256`, which RFC 9001
    /// §5.2 fixes for Initial packets: unless the policy names it, it is listed last, and a
    /// handshake that negotiates it is refused by the QUIC session.
    #[cfg(feature = "http3")]
    pub(crate) fn quic_server_config(
        &self,
        tcp: &rustls::ServerConfig,
    ) -> Result<Arc<rustls::ServerConfig>, crate::Error> {
        let mut provider = self.build_provider();
        if !self.offers_aes_128() {
            provider
                .cipher_suites
                .push(provider::cipher_suite::TLS13_AES_128_GCM_SHA256);
        }
        let mut config = self.config(
            Arc::new(provider),
            Arc::clone(&tcp.cert_resolver),
            vec![b"h3".to_vec()],
        )?;
        config.session_storage = Arc::clone(&tcp.session_storage);
        config.ticketer = Arc::clone(&tcp.ticketer);
        Ok(Arc::new(config))
    }

    #[cfg(feature = "http3")]
    pub(crate) fn offers_aes_128(&self) -> bool {
        self.ciphers.contains(&Cipher::Aes128Gcm)
    }

    fn config(
        &self,
        provider: Arc<CryptoProvider>,
        certs: Arc<dyn rustls::server::ResolvesServerCert>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<rustls::ServerConfig, crate::Error> {
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&self.versions)
            .map_err(|e| crate::Error::config(format!("TLS configuration failed: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(certs);
        config.alpn_protocols = alpn;
        config.ignore_client_order = true;
        if self.disable_resumption {
            config.max_early_data_size = 0;
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            config.max_tls13_tickets = 0;
        }
        Ok(config)
    }
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// `items` in order, each first occurrence only.
fn unique<T: Copy + PartialEq>(items: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(items.len());
    for &item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Cipher, KeyExchange, TlsPolicy};

    fn try_config(
        policy: &TlsPolicy,
    ) -> Result<std::sync::Arc<rustls::ServerConfig>, crate::Error> {
        let certs = std::sync::Arc::new(rustls::server::ResolvesServerCertUsingSni::new());
        policy.server_config(certs, Vec::new())
    }

    fn config(policy: &TlsPolicy) -> std::sync::Arc<rustls::ServerConfig> {
        try_config(policy).expect("every policy builds")
    }

    fn shuffled<T: Copy>(items: &[T]) -> Vec<T> {
        let mut items = items.to_vec();
        rand::seq::SliceRandom::shuffle(items.as_mut_slice(), &mut rand::rng());
        items
    }

    /// The config carries exactly the chosen groups and ciphers, in the chosen order, and
    /// ciphers are picked in the server's order.
    #[test]
    fn a_policy_keeps_its_order_and_drops_repeats() {
        let groups = shuffled(KeyExchange::ALL);
        let ciphers = shuffled(Cipher::ALL);
        let policy = TlsPolicy {
            key_exchange: super::unique(&[groups.as_slice(), &groups].concat()),
            ciphers: super::unique(&[ciphers.as_slice(), &ciphers].concat()),
            ..TlsPolicy::new()
        };

        let config = config(&policy);
        let provider = config.crypto_provider();
        let names: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        let expected: Vec<_> = groups.iter().map(|g| g.group().name()).collect();
        assert_eq!(names, expected);
        let suites: Vec<_> = provider
            .cipher_suites
            .iter()
            .filter(|s| s.version() == &rustls::version::TLS13)
            .map(rustls::SupportedCipherSuite::suite)
            .collect();
        let expected: Vec<_> = ciphers.iter().map(|c| c.tls13().suite()).collect();
        assert_eq!(suites, expected);
        assert!(config.ignore_client_order);
    }

    /// Without `tls12-legacy` no policy offers TLS 1.2 — not the version, and not a suite to
    /// downgrade onto. Asserted on values: `tor` enables `rustls/tls12` through Cargo feature
    /// unification, and this proves that doesn't leak into what listeners offer.
    #[cfg(not(feature = "tls12-legacy"))]
    #[test]
    fn no_policy_offers_tls12_without_the_tls12_legacy_feature() {
        let policy = TlsPolicy::new();
        assert_eq!(policy.versions, [&rustls::version::TLS13]);
        for suite in &policy.provider().cipher_suites {
            assert_eq!(suite.version().version, rustls::ProtocolVersion::TLSv1_3);
        }
    }

    #[cfg(feature = "tls12-legacy")]
    #[test]
    fn tls13_only_drops_the_tls12_version_and_suites() {
        assert_eq!(TlsPolicy::new().versions.len(), 2);
        let policy = TlsPolicy::new().tls13_only();
        assert_eq!(policy.versions, [&rustls::version::TLS13]);
        for suite in &policy.provider().cipher_suites {
            assert_eq!(suite.version().version, rustls::ProtocolVersion::TLSv1_3);
        }
    }

    /// Every policy a `fips` build can express is approved by rustls's own predicate — the
    /// check that used to run at start-up, now proven for the whole type.
    #[cfg(feature = "fips")]
    #[test]
    fn every_expressible_policy_is_fips_approved() {
        let mut policy = TlsPolicy::new();
        assert!(config(&policy).fips());
        policy.key_exchange = shuffled(KeyExchange::ALL);
        policy.ciphers = shuffled(Cipher::ALL);
        assert!(config(&policy).fips());
        for &group in KeyExchange::ALL {
            for &cipher in Cipher::ALL {
                assert!(config(&TlsPolicy::new().key_exchange([group]).ciphers([cipher])).fips());
            }
        }
    }

    #[test]
    fn resumption_lockdown_disables_every_resumption_path() {
        let config = config(&TlsPolicy::new().disable_resumption(true));
        assert_eq!(config.max_early_data_size, 0);
        assert_eq!(config.send_tls13_tickets, 0);
        assert_eq!(config.max_tls13_tickets, 0);
        assert!(!config.session_storage.can_cache());
        assert!(!config.ticketer.enabled());
    }

    #[cfg(feature = "glomar")]
    #[test]
    fn glomar_tickets_follow_the_policy_and_stay_with_their_endpoint() {
        use std::time::Duration;

        let secs = rand::random_range(1..=302_400);
        let policy = TlsPolicy::new()
            .ticket_rotation(Duration::from_secs(secs))
            .ticket_aead(&crate::tls::aead::XCHACHA20_POLY1305);
        let (endpoint, other) = (config(&policy), config(&policy));
        assert_eq!(u64::from(endpoint.ticketer.lifetime()), secs);

        let state: [u8; 48] = rand::random();
        let ticket = endpoint.ticketer.encrypt(&state).expect("sealed");
        assert_eq!(
            endpoint.ticketer.decrypt(&ticket).as_deref(),
            Some(&state[..])
        );
        assert_eq!(
            other.ticketer.decrypt(&ticket),
            None,
            "linkable across endpoints"
        );

        let too_long = TlsPolicy::new().ticket_rotation(Duration::from_secs(302_401));
        assert!(try_config(&too_long).is_err());
    }
}

//! In-process ACME (RFC 8555) issuance and renewal over HTTP-01 or TLS-ALPN-01 (RFC 8737), for
//! DNS names and IP addresses (RFC 8738).
//!
//! HTTP-01 is answered by the [`Server::redirect`](crate::Server::redirect) listener, TLS-ALPN-01
//! by the HTTPS listener itself; no external client is involved. Accounts and certificates are
//! cached in the endpoint's [`Tls::store`](super::Tls::store), so restarts reuse them; an account
//! the CA no longer knows is replaced. A background task renews when the CA's renewal
//! information (RFC 9773) says to, or two thirds through the lifetime without it, and swaps the
//! new certificate into the running listener, backing off exponentially on failure — and at
//! least as long as a rate-limited CA's `Retry-After` — to stay clear of CA rate limits.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

mod challenge;
mod client;
mod jws;
mod renewal;

pub(crate) use challenge::{ACME_TLS_ALPN, http01 as http01_challenge, tls_alpn01};
pub use renewal::RenewalStatus;

use challenge::{Claim, Served};
use client::{Account, Challenge, Client, Credentials, Order, ari_recheck};

use super::certs::{Built, Issuer, Slot, certify, generate, names_id};
use super::store::Store;
use super::{CertificateInfo, KeyAlgorithm, TlsPolicy, backend, der, pem, x509};
use crate::{Error, telemetry_error as error, telemetry_info as info, telemetry_warn as warn};

const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// The longest lifetime a Let's Encrypt certificate is renewed for: longer ones are renewed as
/// if they were this long, matching the CA/Browser Forum's coming 47-day cap.
const LETS_ENCRYPT_MAX_LIFETIME: Duration = Duration::from_hours(45 * 24);

/// Accounts registered but refused by their store, by the file they belong in, so the next
/// order reuses them rather than meeting the CA's new-account rate limit. Its lock also
/// serializes loading and registering, so endpoints starting together share one account.
static UNSAVED_ACCOUNTS: tokio::sync::Mutex<BTreeMap<PathBuf, Zeroizing<String>>> =
    tokio::sync::Mutex::const_new(BTreeMap::new());

/// A certificate issued and renewed by an ACME CA — Let's Encrypt by default. Added to an
/// endpoint with [`Tls::acme`](super::Tls::acme).
///
/// Let's Encrypt certificates default to 45 days ([`AcmeProfile::TlsServer`]), ahead of the
/// industry-wide 47-day cap; [`AcmeProfile::ShortLived`] gives 6-day ones, and is the profile
/// IP-address certificates need. 45 days is also the most a Let's Encrypt certificate is kept
/// for: one ordered under a longer profile is renewed as if it were 45 days long. Renewal
/// follows the CA's renewal information, so it needs no tuning for any lifetime.
///
/// The CA validates each name over HTTP-01 by default; [`AcmeChallenge::TlsAlpn01`] validates
/// on the HTTPS port instead, with no port-80 listener.
///
/// ```rust,no_run
/// use tachyon_web::tls::{Acme, AcmeChallenge, AcmeKey, AcmeProfile, Tls};
///
/// // Start on staging: its rate limits forgive a misconfiguration; production's lock you out
/// // for a week.
/// let acme = Acme::lets_encrypt_staging()
///     .contact("admin@example.com")
///     .key(AcmeKey::EcdsaP384);
///
/// // A 6-day certificate for a bare IP address, validated on port 443.
/// let ip = Tls::new()
///     .domains(["203.0.113.7"])
///     .store("/var/lib/tachyon/tls")
///     .acme(
///         Acme::lets_encrypt()
///             .profile(AcmeProfile::ShortLived)
///             .challenge(AcmeChallenge::TlsAlpn01),
///     );
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Acme {
    directory: String,
    domains: Vec<String>,
    contact: Option<String>,
    key: AcmeKey,
    profile: AcmeProfile,
    challenge: AcmeChallenge,
    max_lifetime: Option<Duration>,
}

/// How the CA validates control of each name (RFC 8555 §8). Neither can prove a wildcard.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum AcmeChallenge {
    /// HTTP-01 (RFC 8555 §8.3): the CA fetches a token over plain HTTP on port 80, answered by
    /// the [`Server::redirect`](crate::Server::redirect) listener, which this requires. The
    /// default.
    #[default]
    Http01,
    /// TLS-ALPN-01 (RFC 8737): the CA connects to port 443 offering only the `acme-tls/1`
    /// protocol, and the HTTPS listener answers with a one-off challenge certificate. Needs no
    /// port-80 listener, but the CA only ever connects to port 443, so the HTTPS endpoint must
    /// be reachable there.
    TlsAlpn01,
}

impl AcmeChallenge {
    const fn name(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::TlsAlpn01 => "tls-alpn-01",
        }
    }
}

/// A certificate profile (`draft-ietf-acme-profiles`): which of the CA's issuance policies to
/// order under — chiefly, the certificate's lifetime.
///
/// Ordering a profile the CA's directory does not list fails, so a typo cannot silently fall
/// back to a longer lifetime. Changing the profile orders a new certificate on the next start.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum AcmeProfile {
    /// The CA's default: no profile is requested. The default for [`Acme::directory`]. Let's
    /// Encrypt's is `classic`: 90 days, then 64 from 2027-02-10, for DNS names only.
    #[default]
    CaDefault,
    /// Let's Encrypt's `tlsserver`: 45 days, for DNS names only. The default for
    /// [`Acme::lets_encrypt`] and [`Acme::lets_encrypt_staging`].
    TlsServer,
    /// Let's Encrypt's `shortlived`: 160 hours (6⅔ days), for DNS names and IP addresses —
    /// its only profile for IP addresses.
    ShortLived,
    /// Any other profile the CA's directory lists, by name.
    Named(String),
}

impl AcmeProfile {
    fn name(&self) -> Option<&str> {
        match self {
            Self::CaDefault => None,
            Self::TlsServer => Some("tlsserver"),
            Self::ShortLived => Some("shortlived"),
            Self::Named(name) => Some(name),
        }
    }
}

/// The key algorithm of an ACME certificate: the ones public ACME CAs, Let's Encrypt among
/// them, issue.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum AcmeKey {
    /// ECDSA over NIST P-256: what every browser verifies. The default.
    #[default]
    EcdsaP256,
    /// ECDSA over NIST P-384.
    EcdsaP384,
}

impl AcmeKey {
    const fn algorithm(self) -> KeyAlgorithm {
        match self {
            Self::EcdsaP256 => KeyAlgorithm::EcdsaP256,
            Self::EcdsaP384 => KeyAlgorithm::EcdsaP384,
        }
    }
}

impl Acme {
    /// Let's Encrypt production: browser-trusted, strict rate limits, 45-day certificates.
    #[must_use]
    pub fn lets_encrypt() -> Self {
        Self::directory(LETS_ENCRYPT).lets_encrypt_defaults()
    }

    /// Let's Encrypt staging: untrusted certificates, generous rate limits, 45-day
    /// certificates. Use it until an issuance succeeds.
    #[must_use]
    pub fn lets_encrypt_staging() -> Self {
        Self::directory(LETS_ENCRYPT_STAGING).lets_encrypt_defaults()
    }

    fn lets_encrypt_defaults(mut self) -> Self {
        self.max_lifetime = Some(LETS_ENCRYPT_MAX_LIFETIME);
        self.profile(AcmeProfile::TlsServer)
    }

    /// Any RFC 8555 CA, by its directory URL, under its default profile.
    #[must_use]
    pub fn directory(url: impl Into<String>) -> Self {
        Self {
            directory: url.into(),
            domains: Vec::new(),
            contact: None,
            key: AcmeKey::EcdsaP256,
            profile: AcmeProfile::CaDefault,
            challenge: AcmeChallenge::Http01,
            max_lifetime: None,
        }
    }

    /// The names this certificate covers, in place of the endpoint's
    /// [`Tls::domains`](super::Tls::domains), so one endpoint can serve CA certificates for
    /// different names — a 45-day one for the domain beside a 6-day one for the IP address:
    ///
    /// ```rust,no_run
    /// use tachyon_web::tls::{Acme, AcmeProfile, Tls};
    ///
    /// let tls = Tls::new()
    ///     .store("/var/lib/tachyon/tls")
    ///     .acme(Acme::lets_encrypt().domains(["example.com", "www.example.com"]))
    ///     .acme(
    ///         Acme::lets_encrypt()
    ///             .profile(AcmeProfile::ShortLived)
    ///             .domains(["203.0.113.7"]),
    ///     );
    /// ```
    #[must_use]
    pub fn domains(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.domains = names.into_iter().map(Into::into).collect();
        self
    }

    /// The names to order: this certificate's own, or else `endpoint`'s.
    pub(crate) fn names<'a>(&'a self, endpoint: &'a [String]) -> &'a [String] {
        if self.domains.is_empty() {
            endpoint
        } else {
            &self.domains
        }
    }

    /// How the CA validates the names. Default [`AcmeChallenge::Http01`].
    #[must_use]
    pub const fn challenge(mut self, challenge: AcmeChallenge) -> Self {
        self.challenge = challenge;
        self
    }

    pub(crate) fn uses(&self, challenge: AcmeChallenge) -> bool {
        self.challenge == challenge
    }

    /// The certificate profile to order under.
    #[must_use]
    pub fn profile(mut self, profile: AcmeProfile) -> Self {
        self.profile = profile;
        self
    }

    /// An email address the CA may contact about this account.
    #[must_use]
    pub fn contact(mut self, email: impl Into<String>) -> Self {
        self.contact = Some(email.into());
        self
    }

    /// The certificate key's algorithm. Default [`AcmeKey::EcdsaP256`].
    #[must_use]
    pub const fn key(mut self, key: AcmeKey) -> Self {
        self.key = key;
        self
    }

    /// Rejects names this configuration cannot order, before anything is bound.
    pub(crate) fn validate(&self, names: &[String]) -> Result<(), Error> {
        for name in names {
            if name.starts_with("*.") {
                return Err(Error::config(format!(
                    "ACME validates over {}, which cannot prove the wildcard {name:?}",
                    self.challenge.name()
                )));
            }
            if name.parse::<IpAddr>().is_ok() && self.profile == AcmeProfile::TlsServer {
                return Err(Error::config(format!(
                    "{name:?}: Let's Encrypt issues IP-address certificates only under \
                     AcmeProfile::ShortLived"
                )));
            }
        }
        Ok(())
    }
}

/// A failed ACME step, with what the CA's problem document (RFC 8555 §6.7) asks of the client.
#[derive(Debug)]
pub(super) struct Failure {
    message: String,
    /// The problem type URN.
    problem: Option<String>,
    /// How long the CA asks to be left alone (§6.6).
    retry_after: Option<Duration>,
}

impl Failure {
    /// Whether the CA refused the account itself (§6.7, §7.3.6): unknown, or no longer valid.
    fn blames_account(&self) -> bool {
        matches!(
            self.problem.as_deref(),
            Some(
                "urn:ietf:params:acme:error:accountDoesNotExist"
                    | "urn:ietf:params:acme:error:unauthorized"
            )
        )
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        acme_error(e)
    }
}

fn acme_error(e: impl std::fmt::Display) -> Failure {
    Failure {
        message: e.to_string(),
        problem: None,
        retry_after: None,
    }
}

/// One server's ACME managers, one per certificate. Endpoints ordering the same certificate —
/// the same store, CA, key, profile and names, as an IPv4 and an IPv6 listener do — share its
/// manager, so it is ordered, cached and renewed once and swapped into all of them.
#[derive(Default)]
pub(crate) struct Managers(Vec<Manager>);

impl Managers {
    /// Takes on the managers of `built`, an endpoint's TLS, merging each into the one already
    /// keeping its certificate. Different settings for one certificate would race over its
    /// cache, so they are refused.
    pub(crate) fn adopt(&mut self, mut built: Built) -> Result<Built, Error> {
        for manager in std::mem::take(&mut built.acme) {
            self.add(manager)?;
        }
        Ok(built)
    }

    fn add(&mut self, manager: Manager) -> Result<(), Error> {
        let stem = manager.cert_stem();
        let existing = self
            .0
            .iter_mut()
            .find(|known| known.store == manager.store && known.cert_stem() == stem);
        let Some(existing) = existing else {
            self.0.push(manager);
            return Ok(());
        };
        if existing.acme != manager.acme {
            return Err(Error::config(format!(
                "two endpoints order the ACME certificate for {:?} into one store with \
                 different Acme settings: give them the same Acme",
                existing.domains
            )));
        }
        existing.absorb(manager);
        Ok(())
    }

    pub(crate) fn into_inner(self) -> Vec<Manager> {
        self.0
    }
}

/// Keeps one ACME certificate issued, cached, renewed, and loaded into the [`Slot`] of every
/// endpoint serving it.
pub(crate) struct Manager {
    acme: Acme,
    domains: Vec<String>,
    store: Store,
    policy: TlsPolicy,
    slots: Vec<Arc<Slot>>,
    endpoints: Vec<String>,
    roots: Arc<rustls::RootCertStore>,
    status: Arc<RwLock<RenewalStatus>>,
}

impl Manager {
    pub(crate) fn new(
        acme: &Acme,
        store: Store,
        domains: Vec<String>,
        policy: &TlsPolicy,
        slot: Arc<Slot>,
        endpoints: Vec<String>,
    ) -> Self {
        // RFC 8738 §3 and RFC 5952: IP identifiers in canonical text form.
        let domains: Vec<String> = domains
            .into_iter()
            .map(|name| name.parse::<IpAddr>().map_or(name, |ip| ip.to_string()))
            .collect();
        let status = RenewalStatus::new(acme.directory.clone(), domains.clone());
        Self {
            acme: acme.clone(),
            domains,
            store,
            policy: policy.clone(),
            slots: vec![slot],
            endpoints,
            roots: Arc::new(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            }),
            status: Arc::new(RwLock::new(status)),
        }
    }

    /// Takes over `other`'s endpoints and slots, and serves them this certificate.
    fn absorb(&mut self, other: Self) {
        for endpoint in other.endpoints {
            if !self.endpoints.contains(&endpoint) {
                self.endpoints.push(endpoint);
            }
        }
        self.slots.extend(other.slots);
        if let Some((key, info)) = self.slots.first().and_then(|slot| slot.loaded()) {
            let mut info = CertificateInfo::clone(&info);
            info.endpoints.clone_from(&self.endpoints);
            self.activate(&key, &Arc::new(info));
        }
    }

    /// Serves `key` at every endpoint, one shared certificate rather than a copy each.
    fn activate(&self, key: &Arc<CertifiedKey>, info: &Arc<CertificateInfo>) {
        for slot in &self.slots {
            slot.set_shared(key.clone(), info.clone());
        }
        self.report(|status| status.not_after = Some(info.not_after));
    }

    /// The certificate being served, or `None` before one is loaded.
    fn served(&self) -> Option<Arc<CertificateInfo>> {
        self.slots.first()?.info()
    }

    /// This certificate's renewal state, kept current for [`ServerInfo`](crate::ServerInfo).
    pub(crate) fn status(&self) -> Arc<RwLock<RenewalStatus>> {
        self.status.clone()
    }

    fn report(&self, update: impl FnOnce(&mut RenewalStatus)) {
        if let Ok(mut status) = self.status.write() {
            update(&mut status);
        }
    }

    /// `acme-<CA>-<alg>[-<profile>]-<domains>`: one cache entry per CA, algorithm, profile and
    /// domain set, so no two configurations can ever read each other's certificate.
    fn cert_stem(&self) -> String {
        let profile = self
            .acme
            .profile
            .name()
            .map(|name| format!("-{}", names_id(&[name.to_owned()])))
            .unwrap_or_default();
        format!(
            "acme-{}-{}{profile}-{}",
            names_id(std::slice::from_ref(&self.acme.directory)),
            self.acme.key.algorithm().tag(),
            names_id(&self.domains)
        )
    }

    /// Activates the cached certificate if it is still valid. A certificate inside the renewal
    /// window is still activated, so a failing renewal doesn't take the listener down with it.
    pub(crate) fn load_cached(&self) {
        let stem = self.cert_stem();
        let loaded = self
            .store
            .read_certified(&stem)
            .map_err(Error::from)
            .and_then(|pem| pem.map(|pem| self.certify(&pem, &pem)).transpose());
        match loaded {
            Ok(Some((key, info))) if info.not_after > SystemTime::now() => {
                if same_names(&info.names, &self.domains) {
                    self.activate(&Arc::new(key), &Arc::new(info));
                    info!("[acme] loaded cached certificate {stem}");
                } else {
                    warn!("[acme] cached {stem} does not cover {:?}", self.domains);
                }
            }
            Ok(Some(_)) => warn!("[acme] cached {stem} has expired"),
            Ok(None) => {}
            Err(e) => warn!("[acme] cached {stem} is unusable: {e}"),
        }
    }

    fn certify(
        &self,
        cert: &[u8],
        key: &[u8],
    ) -> Result<(rustls::sign::CertifiedKey, CertificateInfo), Error> {
        let (key, mut info) = certify(
            pem::certs(cert)?,
            pem::private_key(key)?,
            Issuer::Acme {
                directory: self.acme.directory.clone(),
            },
            None,
            &self.policy,
            &self.endpoints,
        )?;
        // webpki lists only DNS SANs; IP SANs are confirmed one by one.
        let leaf = info
            .chain
            .first()
            .map(webpki::EndEntityCert::try_from)
            .transpose()
            .map_err(|e| Error::certificate(format!("unparsable certificate: {e}")))?;
        let ips = self.domains.iter().filter(|name| {
            name.parse::<IpAddr>().is_ok_and(|ip| {
                leaf.as_ref()
                    .is_some_and(|leaf| leaf.verify_is_valid_for_subject_name(&ip.into()).is_ok())
            })
        });
        info.names.extend(ips.cloned());
        Ok((key, info))
    }

    /// The renewal loop; runs until the server stops. Renewal is judged by the certificate
    /// actually being served, so a cache write that failed neither triggers a re-order nor
    /// lets an older cached certificate replace it.
    pub(crate) async fn run(self) {
        let mut pacing = renewal::Pacing::new();
        let mut chosen = None;
        loop {
            let served = self.served();
            if let Some(served) = &served {
                let (due, recheck) = self.schedule(served, &mut chosen).await;
                let wait = due.duration_since(SystemTime::now()).unwrap_or_default();
                if !wait.is_zero() {
                    pacing.settled();
                    self.report(|status| status.next_attempt = Some(due));
                    sleep_wall(wait.min(recheck)).await;
                    continue;
                }
            }
            self.report(|status| status.next_attempt = None);
            let result = if pacing.may_order() {
                // RFC 9773 §5: naming the predecessor exempts a renewal from rate limits.
                let replaces = served
                    .as_ref()
                    .and_then(|served| der::ari_cert_id(served.chain.first()?).ok());
                self.provision(replaces.as_deref()).await
            } else {
                Err(acme_error(
                    "the certificate just issued is already due for renewal; \
                     check the system clock",
                ))
            };
            match result {
                Ok(()) => {
                    pacing.issued();
                    chosen = None;
                    self.report(|status| status.last_error = None);
                }
                Err(e) => {
                    let remaining = served
                        .and_then(|served| served.not_after.duration_since(SystemTime::now()).ok());
                    let wait = pacing.failed(e.retry_after, remaining);
                    error!("[acme] provisioning failed: {e}. Retrying in {wait:?}");
                    self.report(|status| {
                        status.last_error = Some(e.to_string());
                        status.next_attempt = SystemTime::now().checked_add(wait);
                    });
                    sleep_wall(wait).await;
                }
            }
        }
    }

    /// When to renew `served`, and how long until that should be asked again. `chosen` keeps
    /// the instant picked in the CA's window across polls.
    async fn schedule(
        &self,
        served: &CertificateInfo,
        chosen: &mut Option<SystemTime>,
    ) -> (SystemTime, Duration) {
        let max_lifetime = self.acme.max_lifetime;
        let deadline = renewal::deadline(served, max_lifetime);
        match self.renewal_info(served).await {
            Ok(Some(window)) => {
                if let Some(url) = &window.explanation {
                    // CA-supplied text: `Debug` escapes it for the log.
                    warn!("[acme] the CA explains its renewal window at {url:?}");
                }
                let due = renewal::pick(&window, *chosen);
                *chosen = Some(due);
                (due.min(deadline), window.recheck)
            }
            Ok(None) => (renewal::fallback(served, max_lifetime), ari_recheck(None)),
            Err(e) => {
                warn!("[acme] renewal information unavailable: {e}");
                let due = chosen.unwrap_or_else(|| renewal::fallback(served, max_lifetime));
                (due.min(deadline), ari_recheck(e.retry_after))
            }
        }
    }

    /// The CA's renewal window for `served`, or `None` if the CA or the certificate has no
    /// renewal information.
    async fn renewal_info(
        &self,
        served: &CertificateInfo,
    ) -> Result<Option<client::RenewalInfo>, Failure> {
        let Some(cert_id) = served
            .chain
            .first()
            .and_then(|leaf| der::ari_cert_id(leaf).ok())
        else {
            return Ok(None);
        };
        Client::connect(&self.acme.directory, self.client_tls()?)
            .await?
            .renewal_info(&cert_id)
            .await
    }

    /// Orders, validates and downloads a certificate, caches it, and activates it.
    async fn provision(&self, replaces: Option<&str>) -> Result<(), Failure> {
        let _claim = Claim::acquire(&self.domains).await;
        info!("[acme] ordering a certificate for {:?}", self.domains);
        let mut account = self.account(None).await?;
        let profile = self.acme.profile.name();
        let order = match account.new_order(&self.domains, profile, replaces).await {
            Ok(order) => order,
            Err(e) if e.blames_account() && !account.is_valid().await? => {
                warn!(
                    "[acme] account {:?} is unknown to the CA or no longer valid ({e}); \
                     registering a new one",
                    account.url()
                );
                let dead = account.url().to_owned();
                account = self.account(Some(&dead)).await?;
                // A predecessor issued to the dead account is not this account's to replace.
                account.new_order(&self.domains, profile, None).await?
            }
            Err(e) => return Err(e),
        };

        self.validate(&mut account, &order).await?;

        let alg = self.acme.key.algorithm();
        let (key_pem, signer) = generate(alg, &self.policy)?;
        let csr = x509::certificate_request(&self.domains, &*signer, alg)?;
        let chain_pem = account.certificate(&order, &csr).await?;
        let (key, info) = self.certify(chain_pem.as_bytes(), key_pem.as_bytes())?;
        // `load_cached` would refuse it on the next start; refuse it before serving it.
        if !same_names(&info.names, &self.domains) {
            return Err(acme_error(format!(
                "the CA issued a certificate for {:?}, not {:?}",
                info.names, self.domains
            )));
        }
        let stem = self.cert_stem();
        if let Err(e) = self.store.write_certified(&stem, &chain_pem, &key_pem) {
            error!("[acme] failed to cache {stem}: {e}");
        }
        self.activate(&Arc::new(key), &Arc::new(info));
        info!("[acme] issued and activated {stem}");
        Ok(())
    }

    /// TLS to the CA: the build's default policy — the validated module under `fips`, and never
    /// a server policy narrowed past what the CA speaks — over the pinned `webpki-roots` set.
    fn client_tls(&self) -> Result<rustls::ClientConfig, Failure> {
        Ok(
            rustls::ClientConfig::builder_with_provider(TlsPolicy::new().provider())
                .with_safe_default_protocol_versions()
                .map_err(acme_error)?
                .with_root_certificates(Arc::clone(&self.roots))
                .with_no_client_auth(),
        )
    }

    /// Serves a response to each pending authorization's challenge, asks the CA to check it,
    /// then waits for the order to become ready. Every response is withdrawn on return.
    async fn validate(&self, account: &mut Account, order: &Order) -> Result<(), Failure> {
        let mut served = Vec::new();
        for authorization in &order.authorizations {
            let Some(challenge) = account
                .challenge(authorization, self.acme.challenge)
                .await?
            else {
                continue;
            };
            served.push(self.serve(&challenge)?);
            account.respond(&challenge).await?;
        }
        let ready = account.await_ready(order).await;
        drop(served);
        ready
    }

    fn serve(&self, challenge: &Challenge) -> Result<Served, Failure> {
        match self.acme.challenge {
            AcmeChallenge::Http01 => Ok(Served::http01(
                challenge.token.clone(),
                challenge.key_authorization.clone(),
            )),
            AcmeChallenge::TlsAlpn01 => {
                let alg = KeyAlgorithm::EcdsaP256;
                let (_, signer) = generate(alg, &self.policy)?;
                let digest = backend::sha256(challenge.key_authorization.as_bytes());
                let cert = x509::tls_alpn01(&challenge.identifier, &digest, &*signer, alg)?;
                Ok(Served::tls_alpn01(
                    &challenge.identifier,
                    CertifiedKey::new(vec![cert.into()], signer),
                ))
            }
        }
    }

    fn account_file(&self) -> String {
        format!(
            "acme-account-{}.json",
            names_id(std::slice::from_ref(&self.acme.directory))
        )
    }

    /// Loads the cached account for this CA, or registers and caches a new one if there is
    /// none or the cached one is `dead`.
    async fn account(&self, dead: Option<&str>) -> Result<Account, Failure> {
        let file = self.account_file();
        let path = self.store.path(&file);
        // Connecting only fetches the CA directory, so a failure here is the network, not the
        // account: registering anew would overwrite good credentials and burn the CA's
        // new-account rate limit on every outage.
        let client = Client::connect(&self.acme.directory, self.client_tls()?).await?;
        let mut unsaved = UNSAVED_ACCOUNTS.lock().await;
        let cached = unsaved.get(&path).map_or_else(
            || self.store.read(&file),
            |json| Ok(Some(Zeroizing::new(json.as_bytes().to_vec()))),
        );
        match cached {
            Ok(Some(json)) => match Credentials::parse(&json) {
                Ok(credentials) if Some(credentials.url()) != dead => {
                    if unsaved.contains_key(&path) && self.store.write(&file, &json).is_ok() {
                        drop(unsaved.remove(&path));
                    }
                    drop(unsaved);
                    let account = Account::restore(client, credentials);
                    self.announce(&account);
                    return Ok(account);
                }
                Ok(_) => {}
                Err(e) => warn!("[acme] cached account unparsable, registering anew: {e}"),
            },
            Ok(None) => {}
            Err(e) => warn!("[acme] cached account unreadable, registering anew: {e}"),
        }

        info!("[acme] registering a new account");
        let contact: Vec<String> = self
            .acme
            .contact
            .iter()
            .map(|email| format!("mailto:{email}"))
            .collect();
        let (account, credentials) = Account::register(client, &contact).await?;
        match self.store.write(&file, credentials.as_bytes()) {
            Ok(()) => drop(unsaved.remove(&path)),
            Err(e) => {
                warn!("[acme] failed to cache account, keeping it in memory: {e}");
                drop(unsaved.insert(path, credentials));
            }
        }
        drop(unsaved);
        self.announce(&account);
        Ok(account)
    }

    /// Publishes the account URL, and logs it once per account as the CAA record that pins
    /// issuance for these names to it (RFC 8657).
    fn announce(&self, account: &Account) {
        let url = account.url();
        let mut changed = false;
        self.report(|status| {
            changed = status.account.as_deref() != Some(url);
            status.account = Some(url.to_owned());
        });
        if changed {
            let ca = account.caa_identity().unwrap_or("<CA domain>");
            info!(
                "[acme] account {url:?}; to let only it issue for {:?}, publish CAA: \
                 0 issue \"{ca}; accounturi={url}\"",
                self.domains
            );
        }
    }
}

/// Sleeps `wait` by the wall clock, which certificates expire by: a monotonic sleep stalls
/// while the host is suspended and misses clock corrections.
async fn sleep_wall(wait: Duration) {
    const STEP: Duration = Duration::from_hours(1);
    let Some(until) = SystemTime::now().checked_add(wait) else {
        return tokio::time::sleep(wait).await;
    };
    while let Some(left) = until
        .duration_since(SystemTime::now())
        .ok()
        .filter(|left| !left.is_zero())
    {
        tokio::time::sleep(left.min(STEP)).await;
    }
}

/// Whether a certificate's SANs are exactly `domains`. Expiry alone isn't enough: a
/// still-valid certificate for a different domain set must not be activated.
fn same_names(names: &[String], domains: &[String]) -> bool {
    let normalize = |list: &[String]| {
        let mut list: Vec<String> = list.iter().map(|n| n.to_ascii_lowercase()).collect();
        list.sort_unstable();
        list.dedup();
        list
    };
    !names.is_empty() && normalize(names) == normalize(domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(dir: &std::path::Path, domains: Vec<String>) -> Manager {
        Manager::new(
            &Acme::lets_encrypt_staging(),
            Store::open(&dir.join("tls")).expect("store"),
            domains,
            &TlsPolicy::new(),
            Arc::new(Slot::default()),
            Vec::new(),
        )
    }

    fn write_cached(manager: &Manager, cert: &str, key: &str) {
        manager
            .store
            .write_certified(&manager.cert_stem(), cert, key)
            .expect("write cache entry");
    }

    fn cert_for(domains: &[String], valid_for: Duration) -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params = rcgen::CertificateParams::new(domains.to_vec()).expect("params");
        params.not_after = SystemTime::now()
            .checked_add(valid_for)
            .expect("expiry fits")
            .into();
        let cert = params.self_signed(&key).expect("self-sign");
        (cert.pem(), key.serialize_pem())
    }

    fn random_domains() -> Vec<String> {
        vec![format!("{:x}.example", rand::random::<u64>())]
    }

    /// A cert inside the renewal window is still valid, so it must keep serving while renewal
    /// runs — otherwise a restart during a CA outage leaves every handshake failing for days.
    #[test]
    fn a_cert_due_for_renewal_is_served_until_replaced() {
        let dir = tempfile::tempdir().expect("temp dir");
        let domains = random_domains();
        let manager = manager(dir.path(), domains.clone());
        let (cert, key) = cert_for(&domains, Duration::from_hours(10 * 24));
        write_cached(&manager, &cert, &key);

        manager.load_cached();
        let served = manager.served().expect("a still-valid cert is activated");
        assert!(renewal::deadline(&served, None) < SystemTime::now());
    }

    /// Endpoints ordering the same certificate — an IPv4 and an IPv6 listener — share one
    /// manager: one order and one renewal, swapped into both. Different settings for it would
    /// race over its cache, so they are refused.
    #[test]
    fn endpoints_ordering_one_certificate_share_its_manager() {
        let dir = tempfile::tempdir().expect("temp dir");
        let domains = random_domains();
        let (cert, key) = cert_for(&domains, Duration::from_hours(30 * 24));
        write_cached(&manager(dir.path(), domains.clone()), &cert, &key);

        let mut managers = Managers::default();
        let mut endpoint = |acme, url: &str| {
            let tls = crate::tls::Tls::new()
                .domains(domains.clone())
                .store(dir.path().join("tls"))
                .acme(acme);
            let built =
                crate::tls::certs::build(&tls, &TlsPolicy::new(), &domains, url, Vec::new());
            managers.adopt(built.expect("build"))
        };
        let host = domains.first().expect("a domain");
        let port = rand::random_range(1024..u16::MAX);
        let urls = [format!("https://{host}"), format!("https://{host}:{port}")];
        let first = endpoint(Acme::lets_encrypt_staging(), &urls[0]).expect("first endpoint");
        let second = endpoint(Acme::lets_encrypt_staging(), &urls[1]).expect("second endpoint");
        let contact = Acme::lets_encrypt_staging().contact("admin@example.com");
        assert!(matches!(endpoint(contact, &urls[1]), Err(Error::Config(_))));
        assert_eq!(managers.0.len(), 1);

        let served = |built: &crate::tls::certs::Built| {
            built
                .store
                .infos()
                .first()
                .cloned()
                .expect("cached certificate")
        };
        assert!(Arc::ptr_eq(&served(&first), &served(&second)));
        assert_eq!(served(&first).endpoints, urls);
    }

    /// A failed write can strand a cert beside a stale key, or leave a cert for other names;
    /// neither may be served.
    #[test]
    fn a_cached_cert_needs_its_own_key_and_exact_domains() {
        let dir = tempfile::tempdir().expect("temp dir");
        let domains = random_domains();
        let manager = manager(dir.path(), domains.clone());
        let (cert, _) = cert_for(&domains, Duration::from_hours(90 * 24));
        let (_, stale_key) = cert_for(&domains, Duration::from_hours(90 * 24));
        write_cached(&manager, &cert, &stale_key);
        manager.load_cached();
        assert!(manager.served().is_none());

        let mut wider = domains;
        wider.extend(random_domains());
        let (cert, key) = cert_for(&wider, Duration::from_hours(90 * 24));
        write_cached(&manager, &cert, &key);
        manager.load_cached();
        assert!(manager.served().is_none());
    }

    /// HTTP-01 cannot prove a wildcard, and Let's Encrypt issues for IP addresses only under
    /// `shortlived`. Nor can ACME issue without names, its own or the endpoint's, without a
    /// store to keep the account in, or for an address only an anonymity network can reach.
    #[test]
    fn acme_refuses_configurations_it_cannot_order() {
        let tls = |name: String, profile| {
            crate::tls::Tls::new()
                .domains([name])
                .store("unused")
                .acme(Acme::lets_encrypt().profile(profile))
        };
        let validate =
            |name, profile| crate::tls::certs::validate(&tls(name, profile), false).is_ok();
        let domain = random_domains().remove(0);
        assert!(validate(domain.clone(), AcmeProfile::TlsServer));
        assert!(!validate(format!("*.{domain}"), AcmeProfile::ShortLived));
        let ip = std::net::Ipv6Addr::from(rand::random::<u128>()).to_string();
        assert!(!validate(ip.clone(), AcmeProfile::TlsServer));
        assert!(validate(ip.clone(), AcmeProfile::ShortLived));
        let beside_domain = |acme: Acme| {
            let tls = crate::tls::Tls::new()
                .store("unused")
                .acme(Acme::lets_encrypt().domains([domain.clone()]))
                .acme(acme);
            crate::tls::certs::validate(&tls, false).is_ok()
        };
        let shortlived = Acme::lets_encrypt().profile(AcmeProfile::ShortLived);
        assert!(beside_domain(shortlived.clone().domains([ip.clone()])));
        assert!(!beside_domain(shortlived));
        assert!(!beside_domain(Acme::lets_encrypt().domains([ip])));

        let storeless = crate::tls::Tls::new()
            .domains(random_domains())
            .acme(Acme::lets_encrypt());
        assert!(crate::tls::certs::validate(&storeless, false).is_err());
        let onion = tls(domain, AcmeProfile::TlsServer);
        assert!(crate::tls::certs::validate(&onion, true).is_err());
    }

    /// Each ACME certificate on an endpoint orders its own names. A client naming the domain
    /// gets the domain's certificate; one dialing the address sends no SNI, and gets the
    /// address's, though the domain's comes first.
    #[tokio::test]
    async fn a_client_dialing_an_address_gets_its_certificate() {
        let dir = tempfile::tempdir().expect("temp dir");
        let domain = random_domains();
        let ip = vec![std::net::Ipv4Addr::from(rand::random::<u32>()).to_string()];
        let tls = crate::tls::Tls::new()
            .store(dir.path().join("tls"))
            .acme(Acme::lets_encrypt().domains(domain.clone()))
            .acme(
                Acme::lets_encrypt()
                    .profile(AcmeProfile::ShortLived)
                    .domains(ip.clone()),
            );
        crate::tls::certs::validate(&tls, false).expect("valid");
        let built =
            crate::tls::certs::build(&tls, &TlsPolicy::new(), &[], "", Vec::new()).expect("build");
        let mut leaves = Vec::new();
        for (manager, names) in built.acme.iter().zip([&domain, &ip]) {
            assert_eq!(&manager.domains, names);
            let (cert, key) = cert_for(names, Duration::from_hours(6 * 24));
            write_cached(manager, &cert, &key);
            manager.load_cached();
            leaves.push(manager.served().expect("loaded").chain.first().cloned());
        }

        let served_to = |name: rustls::pki_types::ServerName<'static>| {
            let config = built.config.clone();
            async move {
                let (client_io, server_io) = tokio::io::duplex(1 << 16);
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                let server = tokio::spawn(async move { acceptor.accept(server_io).await.is_ok() });
                let client = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Validator))
                .with_no_client_auth();
                let client = tokio_rustls::TlsConnector::from(Arc::new(client))
                    .connect(name, client_io)
                    .await
                    .expect("handshake");
                let _ = server.await;
                client.get_ref().1.peer_certificates()?.first().cloned()
            }
        };
        let by_name = rustls::pki_types::ServerName::try_from(domain.concat()).expect("name");
        let by_address = rustls::pki_types::ServerName::try_from(ip.concat()).expect("address");
        assert_eq!(
            leaves,
            vec![served_to(by_name).await, served_to(by_address).await]
        );
    }

    /// Accepts any certificate: a TLS-ALPN-01 validator checks the challenge certificate's
    /// contents, not a chain. Nor can it verify the signature through webpki, which refuses the
    /// critical `acmeIdentifier` it does not know.
    #[derive(Debug)]
    struct Validator;

    impl rustls::client::danger::ServerCertVerifier for Validator {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.3 only".into()))
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    /// A validator offering only `acme-tls/1` gets the challenge certificate (RFC 8737 §3):
    /// the name as its only SAN and the critical `acmeIdentifier` holding the key
    /// authorization's SHA-256. Once the challenge is withdrawn, the handshake fails.
    #[tokio::test]
    async fn tls_alpn01_serves_the_challenge_certificate_while_pending() {
        let dir = tempfile::tempdir().expect("temp dir");
        let domain = random_domains().remove(0);
        let tls = crate::tls::Tls::new()
            .domains([domain.clone()])
            .store(dir.path().join("tls"))
            .acme(Acme::lets_encrypt_staging().challenge(AcmeChallenge::TlsAlpn01));
        let alpn = crate::server::alpn();
        let built = crate::tls::certs::build(
            &tls,
            &TlsPolicy::new(),
            std::slice::from_ref(&domain),
            "",
            alpn,
        )
        .expect("build");
        assert_eq!(
            built.config.alpn_protocols.last().map(Vec::as_slice),
            Some(ACME_TLS_ALPN)
        );

        let handshake = || async {
            let (client_io, server_io) = tokio::io::duplex(1 << 16);
            let acceptor = tokio_rustls::TlsAcceptor::from(built.config.clone());
            let server = tokio::spawn(async move { acceptor.accept(server_io).await.is_ok() });
            let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Validator))
            .with_no_client_auth();
            config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
            let name = rustls::pki_types::ServerName::try_from(domain.clone()).expect("name");
            let client = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, client_io)
                .await;
            let _ = server.await;
            let client = client.ok()?;
            let (_, session) = client.get_ref();
            assert_eq!(session.alpn_protocol(), Some(ACME_TLS_ALPN));
            Some(session.peer_certificates()?.first()?.to_vec())
        };

        let key_authorization =
            format!("{:x}.{:x}", rand::random::<u128>(), rand::random::<u128>());
        let challenge = Challenge {
            url: String::new(),
            identifier: domain.clone(),
            token: String::new(),
            key_authorization: key_authorization.clone(),
        };
        let manager = built.acme.first().expect("manager");
        let served = manager.serve(&challenge).expect("challenge certificate");
        let leaf = handshake()
            .await
            .expect("the validator's handshake succeeds");

        let len = |extra: usize| u8::try_from(domain.len() + extra).expect("short name");
        let only_san = [
            &[
                0x06,
                0x03,
                0x55,
                0x1d,
                0x11,
                0x04,
                len(4),
                0x30,
                len(2),
                0x82,
                len(0),
            ][..],
            domain.as_bytes(),
        ]
        .concat();
        let acme_identifier = [
            &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f][..],
            &[0x01, 0x01, 0xff, 0x04, 0x22, 0x04, 0x20],
            &backend::sha256(key_authorization.as_bytes()),
        ]
        .concat();
        for extension in [only_san, acme_identifier] {
            assert!(leaf.windows(extension.len()).any(|w| w == extension));
        }

        drop(served);
        assert!(handshake().await.is_none());
    }

    /// Answers Pebble's validations: HTTP-01 on 5002 as the redirect listener does, TLS-ALPN-01
    /// on 5001 as an ACME endpoint does, both from the process-wide challenge registry.
    async fn serve_pebble_validators() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:5002")
            .await
            .expect("Pebble's HTTP-01 port");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let service = hyper::service::service_fn(|req| async move {
                    let response = crate::server::redirect::redirect_or_challenge(&req, &[], "");
                    Ok::<_, std::convert::Infallible>(response)
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service),
                );
            }
        });
        let validator_dir = tempfile::tempdir().expect("temp dir");
        let tls = crate::tls::Tls::new()
            .domains(random_domains())
            .store(validator_dir.path().join("tls"))
            .acme(Acme::directory("").challenge(AcmeChallenge::TlsAlpn01));
        let acceptor = tokio_rustls::TlsAcceptor::from(
            crate::tls::certs::build(&tls, &TlsPolicy::new(), &[], "", Vec::new())
                .expect("build")
                .config,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:5001")
            .await
            .expect("Pebble's TLS-ALPN-01 port");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move { acceptor.accept(stream).await });
            }
        });
    }

    /// A manager ordering `domains` from Pebble into `dir`, under its 6-day profile.
    fn pebble(
        dir: &std::path::Path,
        domains: Vec<String>,
        challenge: AcmeChallenge,
        key: AcmeKey,
    ) -> Manager {
        let root = std::fs::read(std::env::var("PEBBLE_ROOT").expect("PEBBLE_ROOT")).expect("root");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(pem::certs(&root).expect("PEM").remove(0))
            .expect("root");
        let mut manager = manager(dir, domains);
        manager.acme = Acme::directory("https://localhost:14000/dir")
            .profile(AcmeProfile::ShortLived)
            .challenge(challenge)
            .key(key);
        manager.roots = Arc::new(roots);
        manager
    }

    fn account_file(dir: &std::path::Path) -> std::path::PathBuf {
        std::fs::read_dir(dir.join("tls"))
            .expect("store")
            .filter_map(Result::ok)
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("acme-account-")
            })
            .expect("account cached")
            .path()
    }

    /// The whole flow against a local Pebble, which really validates each challenge and rejects
    /// 5% of nonces: a 6-day certificate for a DNS name and an IP address over HTTP-01, its
    /// renewal window, a renewal that replaces it on the cached account, a renewal over
    /// TLS-ALPN-01 after the account was deactivated, and a restart that reloads it. From
    /// Pebble's tree, one test at a time as they share Pebble's validation ports:
    ///
    /// ```text
    /// pebble-challtestsrv -defaultIPv6 "" -defaultIPv4 127.0.0.1 \
    ///     -http01 "" -https01 "" -tlsalpn01 "" -doh "" &   # these tests answer 5001 and 5002
    /// pebble -config test/config/pebble-config.json -dnsserver 127.0.0.1:8053 &
    /// PEBBLE_ROOT=$PWD/test/certs/pebble.minica.pem \
    ///     cargo test -F acme,<provider> -- --ignored --test-threads=1 pebble
    /// ```
    #[tokio::test]
    #[ignore = "needs a local Pebble"]
    async fn issues_against_pebble() {
        serve_pebble_validators().await;
        let dir = tempfile::tempdir().expect("temp dir");
        let mut domains = random_domains();
        domains.push("127.0.0.1".to_owned());
        let pebble = |challenge| pebble(dir.path(), domains.clone(), challenge, AcmeKey::EcdsaP256);
        let manager = pebble(AcmeChallenge::Http01);

        manager.provision(None).await.expect("first issuance");
        let account = account_file(dir.path());
        let credentials = std::fs::read(&account).expect("credentials");
        let first = manager.served().expect("activated");
        let lifetime = first.not_after.duration_since(first.not_before).unwrap();
        assert!(lifetime <= Duration::from_hours(7 * 24), "{lifetime:?}");
        assert!(same_names(&first.names, &domains), "{:?}", first.names);
        assert_eq!(
            manager.status().read().unwrap().not_after,
            Some(first.not_after)
        );

        let window = manager
            .renewal_info(&first)
            .await
            .expect("renewal information")
            .expect("Pebble serves ARI");
        assert!(window.start < first.not_after);

        let replaces = der::ari_cert_id(first.chain.first().unwrap()).unwrap();
        manager.provision(Some(&replaces)).await.expect("renewal");
        assert_eq!(std::fs::read(&account).expect("credentials"), credentials);
        let renewed = manager.served().expect("activated");
        assert_ne!(renewed.sha256, first.sha256);
        let old_account = manager.status().read().unwrap().account.clone();

        let manager = pebble(AcmeChallenge::TlsAlpn01);
        manager
            .account(None)
            .await
            .unwrap()
            .deactivate()
            .await
            .unwrap();
        let replaces = der::ari_cert_id(renewed.chain.first().unwrap()).unwrap();
        manager
            .provision(Some(&replaces))
            .await
            .expect("renewal on a new account");
        assert_ne!(std::fs::read(&account).expect("credentials"), credentials);
        assert_ne!(manager.status().read().unwrap().account, old_account);
        let renewed = manager.served().expect("activated");

        let restarted = pebble(AcmeChallenge::Http01);
        restarted.load_cached();
        assert_eq!(restarted.served().expect("reloaded").sha256, renewed.sha256);
    }

    /// A first start ordering many certificates into one store at once, then renewing them all
    /// at once: names shared in a cycle, over TLS-ALPN-01 (one challenge certificate per name
    /// at a time) and HTTP-01, two certificates for the very same names under different keys,
    /// and an IP address in two of them. Each must issue, all on one account, renew, and reload.
    #[tokio::test]
    #[ignore = "needs a local Pebble"]
    async fn issues_many_overlapping_certificates_at_once_against_pebble() {
        use AcmeChallenge::{Http01, TlsAlpn01};
        use AcmeKey::{EcdsaP256, EcdsaP384};

        serve_pebble_validators().await;
        let dir = tempfile::tempdir().expect("temp dir");
        let names: Vec<String> = (0..4).map(|_| random_domains().remove(0)).collect();
        let ip = "127.0.0.1".to_owned();
        let pair = |a: &String, b: &String| vec![a.clone(), b.clone()];
        let mut orders: Vec<_> = names
            .iter()
            .zip(names.iter().cycle().skip(1))
            .map(|(a, b)| (pair(a, b), TlsAlpn01, EcdsaP256))
            .collect();
        let (first, third) = (names.first().unwrap(), names.get(2).unwrap());
        orders.extend([
            (orders.first().unwrap().0.clone(), TlsAlpn01, EcdsaP384),
            (pair(first, &ip), Http01, EcdsaP256),
            (pair(&ip, third), TlsAlpn01, EcdsaP384),
        ]);
        let managers: Vec<Manager> = orders
            .into_iter()
            .map(|(domains, challenge, key)| pebble(dir.path(), domains, challenge, key))
            .collect();

        let all = |replace: bool| {
            futures::future::join_all(managers.iter().map(move |manager| async move {
                let replaces = manager
                    .served()
                    .filter(|_| replace)
                    .and_then(|served| der::ari_cert_id(served.chain.first()?).ok());
                let result = manager.provision(replaces.as_deref()).await;
                result.map_err(|e| format!("{:?}: {e}", manager.domains))
            }))
        };
        let deadline = Duration::from_mins(10);
        let issued = tokio::time::timeout(deadline, all(false))
            .await
            .expect("no deadlock");
        let failed: Vec<String> = issued.into_iter().filter_map(Result::err).collect();
        assert!(failed.is_empty(), "{failed:#?}");
        let accounts: std::collections::HashSet<_> = managers
            .iter()
            .map(|manager| manager.status().read().unwrap().account.clone())
            .collect();
        assert_eq!(
            accounts.len(),
            1,
            "one CA and store, one account: {accounts:?}"
        );

        let before: Vec<_> = managers
            .iter()
            .map(|m| m.served().unwrap().sha256)
            .collect();
        let renewed = tokio::time::timeout(deadline, all(true))
            .await
            .expect("no deadlock");
        let failed: Vec<String> = renewed.into_iter().filter_map(Result::err).collect();
        assert!(failed.is_empty(), "{failed:#?}");
        for (manager, before) in managers.iter().zip(before) {
            let served = manager.served().unwrap();
            assert_ne!(served.sha256, before);
            assert!(
                same_names(&served.names, &manager.domains),
                "{:?}",
                served.names
            );

            let restarted = pebble(
                dir.path(),
                manager.domains.clone(),
                Http01,
                manager.acme.key,
            );
            restarted.load_cached();
            assert_eq!(restarted.served().expect("reloaded").sha256, served.sha256);
        }
    }
}

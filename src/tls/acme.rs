//! ACME (Automatic Certificate Management Environment) native manager for Let's Encrypt.
//! Handles account registration, domain order, HTTP-01 challenge response, certificate finalization,
//! dynamic reloading via `rustls::server::ResolvesServerCert`, and file caching.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use instant_acme::{Account, AccountCredentials, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tracing::{error, info, warn};
use x509_parser::prelude::parse_x509_certificate;

// Global map of active HTTP-01 challenges (token -> key_authorization)
static ACTIVE_CHALLENGES: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Registers a temporary ACME HTTP-01 challenge response.
pub fn register_challenge(token: String, key_authorization: String) {
    if let Ok(mut map) = ACTIVE_CHALLENGES.lock() {
        let _ = map.insert(token, key_authorization);
    }
}

/// Unregisters a challenge token.
pub fn unregister_challenge(token: &str) {
    if let Ok(mut map) = ACTIVE_CHALLENGES.lock() {
        let _ = map.remove(token);
    }
}

/// Retrieves a challenge response.
pub fn get_challenge(token: &str) -> Option<String> {
    ACTIVE_CHALLENGES.lock().ok().and_then(|map| map.get(token).cloned())
}

/// Dynamic rustls resolver that retrieves the current loaded certificate during the TLS handshake.
#[derive(Debug)]
pub struct AcmeResolver {
    current_key: RwLock<Option<Arc<CertifiedKey>>>,
}

impl AcmeResolver {
    /// Create a new resolver with no initial certificate.
    pub fn new() -> Self {
        Self {
            current_key: RwLock::new(None),
        }
    }

    /// Update the certificate key returned by the resolver.
    pub fn update_cert(&self, certified_key: CertifiedKey) {
        if let Ok(mut lock) = self.current_key.write() {
            *lock = Some(Arc::new(certified_key));
        }
    }
}

impl Default for AcmeResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ResolvesServerCert for AcmeResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current_key.read().ok()?.clone()
    }
}

/// Main orchestration manager for native Let's Encrypt integration.
#[derive(Debug)]
pub struct AcmeManager {
    domains: Vec<String>,
    email: String,
    cache_dir: PathBuf,
    is_staging: bool,
    resolver: Arc<AcmeResolver>,
}

impl AcmeManager {
    /// Create a new `AcmeManager`.
    pub fn new(
        cache_dir: impl Into<PathBuf>,
        domains: Vec<String>,
        email: String,
        is_staging: bool,
    ) -> Arc<Self> {
        let cache_dir = cache_dir.into();
        let _ = fs::create_dir_all(&cache_dir);
        Arc::new(Self {
            domains,
            email,
            cache_dir,
            is_staging,
            resolver: Arc::new(AcmeResolver::new()),
        })
    }

    /// Retrieve the dynamic certificate resolver for configuring the server TLS stack.
    pub fn resolver(&self) -> Arc<AcmeResolver> {
        self.resolver.clone()
    }

    /// Starts the background loop that initializes, verifies, and auto-renews the certificates.
    pub fn start(self: Arc<Self>) {
        let _ = tokio::spawn(async move {
            self.run_loop().await;
        });
    }

    async fn run_loop(&self) {
        loop {
            let mut validity_ok = false;
            // 1. Try loading cached cert and key
            if let Ok((certs, key)) = self.load_cached_certs_and_key() {
                if let Some(expiry) = self.check_cert_expiry(&certs) {
                    let now = SystemTime::now();
                    // Renew if certificate expires in less than 30 days
                    let thirty_days = Duration::from_secs(30 * 24 * 3600);
                    if expiry > now && expiry.duration_since(now).unwrap_or(Duration::ZERO) > thirty_days {
                        info!("Cached certificate is valid. Expiry: {:?}", expiry);
                        if let Ok(certified_key) = self.build_certified_key(certs, key) {
                            self.resolver.update_cert(certified_key);
                            validity_ok = true;
                        }
                    } else {
                        warn!("Cached certificate is expiring soon or already expired. Initiating renewal.");
                    }
                }
            }

            if !validity_ok {
                info!("Acquiring new certificate from Let's Encrypt...");
                match self.provision_cert().await {
                    Ok((certs, key)) => {
                        info!("Successfully provisioned new certificate.");
                        if let Ok(certified_key) = self.build_certified_key(certs, key) {
                            self.resolver.update_cert(certified_key);
                        }
                    }
                    Err(e) => {
                        error!("Failed to provision certificate: {:?}", e);
                    }
                }
            }

            // Check validity once every 24 hours
            tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        }
    }

    fn check_cert_expiry(&self, certs: &[CertificateDer<'static>]) -> Option<SystemTime> {
        if certs.is_empty() {
            return None;
        }
        let (_, cert) = parse_x509_certificate(certs[0].as_ref()).ok()?;
        let not_after = cert.validity().not_after;
        Some(not_after.to_datetime().into())
    }

    fn load_cached_certs_and_key(&self) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Box<dyn std::error::Error + Send + Sync>> {
        let cert_path = self.cache_dir.join("domain.crt");
        let key_path = self.cache_dir.join("domain.key");

        let cert_pem = fs::read_to_string(cert_path)?;
        let key_pem = fs::read_to_string(key_path)?;

        let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .filter_map(|r| r.ok())
            .collect();

        let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_reader)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "No private key found"))?;

        Ok((certs, key))
    }

    fn save_certs_and_key(&self, cert_pem: &str, key_pem: &str) -> Result<(), std::io::Error> {
        let cert_path = self.cache_dir.join("domain.crt");
        let key_path = self.cache_dir.join("domain.key");
        fs::write(cert_path, cert_pem)?;
        fs::write(key_path, key_pem)?;
        Ok(())
    }

    fn build_certified_key(
        &self,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<CertifiedKey, Box<dyn std::error::Error + Send + Sync>> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let signing_key = provider.key_provider.load_private_key(key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(CertifiedKey::new(certs, signing_key))
    }

    async fn provision_cert(&self) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Box<dyn std::error::Error + Send + Sync>> {
        let directory_url = if self.is_staging {
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        } else {
            "https://acme-v02.api.letsencrypt.org/directory"
        };

        // 1. Get or create ACME account
        let account = self.get_or_create_account(directory_url).await?;

        // 2. Create a new order for the domains
        let identifiers: Vec<Identifier> = self.domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
        let new_order = NewOrder::new(&identifiers);
        let mut order = account.new_order(&new_order).await?;

        // 3. Process authorizations (challenges)
        let mut tokens_to_unregister = Vec::new();
        {
            let mut auths = order.authorizations();
            while let Some(auth_res) = auths.next().await {
                let mut auth = auth_res?;
                let mut challenge = auth.challenge(ChallengeType::Http01)
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "No HTTP-01 challenge found"))?;

                let key_auth = challenge.key_authorization().as_str().to_string();
                let token = challenge.token.clone();

                // Register challenge in the global map so our router/redirect server can serve it
                register_challenge(token.clone(), key_auth);
                tokens_to_unregister.push(token);

                // Notify ACME server that we are ready
                challenge.set_ready().await?;
            }
        }

        // Poll challenge status until validated
        let status = order.poll_ready(&instant_acme::RetryPolicy::default()).await?;
        for token in &tokens_to_unregister {
            unregister_challenge(token);
        }

        if status == OrderStatus::Invalid {
            return Err(Box::new(std::io::Error::new(std::io::ErrorKind::Other, "ACME order invalid")));
        }

        // 4. Generate local key pair for the domains and the CSR (Certificate Signing Request)
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let cert_params = CertificateParams::new(self.domains.clone())?;
        let csr = cert_params.serialize_request(&key_pair)?;

        // 5. Finalize the order with the CSR
        order.finalize_csr(csr.der().as_ref()).await?;

        // 6. Download the certificate chain
        let cert_chain_pem = order.poll_certificate(&instant_acme::RetryPolicy::default()).await?;
        let private_key_pem = key_pair.serialize_pem();

        // 7. Save to cache
        self.save_certs_and_key(&cert_chain_pem, &private_key_pem)?;

        // 8. Parse into DER format and return
        let mut cert_reader = std::io::BufReader::new(cert_chain_pem.as_bytes());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .filter_map(|r| r.ok())
            .collect();

        let mut key_reader = std::io::BufReader::new(private_key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_reader)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "Failed to parse generated private key"))?;

        Ok((certs, key))
    }

    async fn get_or_create_account(&self, directory_url: &str) -> Result<Account, Box<dyn std::error::Error + Send + Sync>> {
        let account_path = self.cache_dir.join("account.json");
        if account_path.exists() {
            let creds_json = fs::read_to_string(&account_path)?;
            let creds: AccountCredentials = serde_json::from_str(&creds_json)?;
            let builder = Account::builder()?;
            return Ok(builder.from_credentials(creds).await?);
        }

        // Create new account
        let contact = vec![format!("mailto:{}", self.email)];
        let contact_refs: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();
        let builder = Account::builder()?;
        let (account, creds) = builder.create(
            &NewAccount {
                contact: &contact_refs,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url.to_string(),
            None,
        ).await?;

        let creds_json = serde_json::to_string_pretty(&creds)?;
        fs::write(account_path, creds_json)?;
        Ok(account)
    }
}

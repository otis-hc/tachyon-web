//! [`OnionConfig`]: how [`Server::onion`](crate::Server::onion) publishes the app.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tachyon_tor::{ServiceConfig, ServiceKey};

use super::{Tor, TorConfig};
use crate::Error;

const DEFAULT_DATA_DIR: &str = ".tachyon-tor";

type Tune = Box<dyn FnOnce(ServiceConfig) -> ServiceConfig + Send + Sync>;

/// A Tor v3 onion service publishing the app, added with
/// [`Server::onion`](crate::Server::onion).
///
/// Serves plaintext HTTP on virtual port 80 by default — Tor already encrypts and
/// authenticates the connection to the `.onion` address. With [`tls`](Self::tls), HTTPS is
/// also served on virtual port 443; with [`tls_only`](Self::tls_only), port 80 redirects there.
///
/// The same `nickname` and data directory keep the same `.onion` address across restarts.
pub struct OnionConfig {
    nickname: String,
    data_dir: PathBuf,
    key: Option<Box<ServiceKey>>,
    pub(super) tor: Option<Arc<Tor>>,
    tune: Option<Tune>,
    #[cfg(feature = "tls")]
    pub(super) tls: Option<crate::tls::Tls>,
    #[cfg(feature = "tls")]
    pub(super) redirect_http: bool,
}

impl std::fmt::Debug for OnionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionConfig")
            .field("nickname", &self.nickname)
            .field("data_dir", &self.data_dir)
            .field("key", &self.key)
            .field("shared_tor", &self.tor.is_some())
            .field("tuned", &self.tune.is_some())
            .finish_non_exhaustive()
    }
}

impl OnionConfig {
    /// Creates a configuration for a service whose key is `<data_dir>/<nickname>.key`.
    ///
    /// Defaults: plaintext, and a Tor client of its own with [`TorConfig`]'s defaults, both in
    /// `./.tachyon-tor`.
    #[must_use]
    pub fn new(nickname: impl Into<String>) -> Self {
        Self {
            nickname: nickname.into(),
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            key: None,
            tor: None,
            tune: None,
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            redirect_http: false,
        }
    }

    /// Keeps the service's key in `dir`, and runs its own Tor client there: the directory
    /// cache and the guards.
    #[must_use]
    pub fn data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = dir.into();
        self
    }

    /// Publishes through an already-started Tor client instead of starting one — also the way
    /// to tune it, such as its queue memory. A server with more than one onion service must
    /// give each of them the same client. The key stays in [`data_dir`](Self::data_dir).
    #[must_use]
    pub fn tor(mut self, tor: Arc<Tor>) -> Self {
        self.tor = Some(tor);
        self
    }

    /// Publishes as `key` instead of the key file, for an application that keeps the onion
    /// identity with its other secrets.
    #[must_use]
    pub fn key(mut self, key: ServiceKey) -> Self {
        self.key = Some(Box::new(key));
        self
    }

    /// Tunes the service: introduction points, the proof-of-work defense, introduction rate
    /// limits and stream limits. `tune` receives the service's
    /// [`ServiceConfig`] with its virtual ports set.
    ///
    /// ```rust
    /// use tachyon_web::tor::OnionConfig;
    ///
    /// let onion = OnionConfig::new("site")
    ///     .service(|service| service.with_intro_points(5).with_intro_rate_limit(25, 200));
    /// ```
    #[must_use]
    pub fn service(
        mut self,
        tune: impl FnOnce(ServiceConfig) -> ServiceConfig + Send + Sync + 'static,
    ) -> Self {
        self.tune = Some(Box::new(tune));
        self
    }

    /// Also serves HTTPS on virtual port 443 with these certificates. Their names always
    /// include the `.onion` address.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(mut self, tls: crate::tls::Tls) -> Self {
        self.tls = Some(tls);
        self.redirect_http = false;
        self
    }

    /// As [`tls`](Self::tls), but virtual port 80 `308`-redirects to HTTPS instead of serving
    /// the app.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls_only(mut self, tls: crate::tls::Tls) -> Self {
        self.tls = Some(tls);
        self.redirect_http = true;
        self
    }

    /// Whether virtual port 80 redirects to HTTPS instead of serving the app.
    #[cfg(not(feature = "http1"))]
    pub(crate) const fn redirects_http(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.redirect_http;
        #[cfg(not(feature = "tls"))]
        false
    }

    /// Whether serving this service starts a Tor client of its own.
    pub(crate) const fn starts_tor(&self) -> bool {
        self.tor.is_none()
    }

    /// Refuses a service `others` already publish: the same key file, or the same key.
    pub(crate) fn validate_beside<'a>(
        &self,
        others: impl IntoIterator<Item = &'a Self>,
    ) -> Result<(), Error> {
        let same = |other: &Self| match (&self.key, &other.key) {
            (None, None) => self.keys_file() == other.keys_file(),
            (Some(a), Some(b)) => a.address() == b.address(),
            _ => false,
        };
        if others.into_iter().any(same) {
            return Err(Error::config(format!(
                "two onion services publish the key of {:?}",
                self.nickname
            )));
        }
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        crate::server::anonymous::validate_nickname("onion service", &self.nickname)?;
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            crate::tls::certs::validate(tls, true)?;
        }
        Ok(())
    }

    fn keys_file(&self) -> PathBuf {
        self.data_dir.join(format!("{}.key", self.nickname))
    }

    /// The parts serving needs: its own client's config unless it shares one, the key, and
    /// the service on `ports`.
    pub(super) fn into_parts(self, ports: &[u16]) -> Parts {
        let service = ServiceConfig::new(ports.iter().copied());
        let key = match self.key {
            Some(key) => KeySource::Key(key),
            None => KeySource::File(self.keys_file()),
        };
        Parts {
            tor: self.tor.ok_or_else(|| TorConfig::new(self.data_dir)),
            key,
            service: match self.tune {
                Some(tune) => tune(service),
                None => service,
            },
        }
    }
}

pub(super) struct Parts {
    /// A shared client, or the config to start one.
    pub(super) tor: Result<Arc<Tor>, TorConfig>,
    pub(super) key: KeySource,
    pub(super) service: ServiceConfig,
}

pub(super) enum KeySource {
    File(PathBuf),
    Key(Box<ServiceKey>),
}

impl KeySource {
    /// The key, afresh for each attempt to publish: `Tor::publish` consumes it.
    pub(super) fn load(&self) -> Result<ServiceKey, Error> {
        match self {
            Self::File(path) => {
                if let Some(dir) = path.parent() {
                    create_private_dir(dir)?;
                }
                ServiceKey::load_or_create(path)
                    .map_err(|e| Error::transport(format!("onion key {}: {e}", path.display())))
            }
            Self::Key(key) => key
                .to_bytes()
                .and_then(|secret| ServiceKey::from_bytes(&secret))
                .map_err(Error::transport),
        }
    }
}

/// Creates `dir` owner-only (`0700` on Unix) if missing; an existing one is left as it is.
fn create_private_dir(dir: &Path) -> Result<(), Error> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    use super::OnionConfig;

    #[test]
    fn invalid_or_contradictory_configs_are_refused() {
        let nickname = format!("site-{:x}", rand::random::<u64>());
        assert!(OnionConfig::new(nickname.clone()).validate().is_ok());
        let dir = std::env::temp_dir();
        let a = OnionConfig::new(nickname.clone()).data_dir(&dir);
        assert!(
            a.validate_beside([&OnionConfig::new(nickname.clone()).data_dir(&dir)])
                .is_err(),
            "two services on one key file"
        );
        assert!(
            a.validate_beside([&OnionConfig::new(nickname.clone())])
                .is_ok()
        );
        #[cfg(feature = "tls")]
        assert!(
            OnionConfig::new(nickname)
                .tls(crate::tls::Tls::new())
                .validate()
                .is_err(),
            "a TLS set without certificates"
        );
    }
}

//! [`OnionConfig`]: how [`Server::onion`](crate::Server::onion) publishes the app.

use std::path::PathBuf;
use std::sync::Arc;

use super::{Tor, TorConfig};
use crate::Error;

const DEFAULT_DATA_DIR: &str = ".tachyon-tor";

/// A Tor v3 onion service publishing the app, added with
/// [`Server::onion`](crate::Server::onion).
///
/// Serves plaintext HTTP on virtual port 80 by default — Tor already encrypts and
/// authenticates the connection to the `.onion` address. With [`tls`](Self::tls), HTTPS is
/// also served on virtual port 443; with [`tls_only`](Self::tls_only), port 80 redirects there.
///
/// The same `nickname` and data directory keep the same `.onion` address across restarts.
#[derive(Debug)]
pub struct OnionConfig {
    pub(super) nickname: String,
    pub(super) tor: TorSource,
    #[cfg(feature = "tls")]
    pub(super) tls: Option<crate::tls::Tls>,
    #[cfg(feature = "tls")]
    pub(super) redirect_http: bool,
}

#[derive(Debug)]
pub(super) enum TorSource {
    Own(TorConfig),
    Shared(Arc<Tor>),
}

impl OnionConfig {
    /// Creates a configuration for a service whose keys are `<data_dir>/<nickname>.key`.
    ///
    /// Defaults: plaintext, and a Tor client of its own with [`TorConfig`]'s defaults in
    /// `./.tachyon-tor`.
    #[must_use]
    pub fn new(nickname: impl Into<String>) -> Self {
        Self {
            nickname: nickname.into(),
            tor: TorSource::Own(TorConfig::new(DEFAULT_DATA_DIR)),
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            redirect_http: false,
        }
    }

    /// Starts Tor in `dir`, with [`TorConfig`]'s defaults. The directory holds the service's
    /// keys, the directory cache and the guards.
    ///
    /// Shorthand for `.tor_config(TorConfig::new(dir))`; replaces any earlier
    /// [`tor_config`](Self::tor_config) or [`tor`](Self::tor).
    #[must_use]
    pub fn data_dir(self, dir: impl Into<PathBuf>) -> Self {
        self.tor_config(TorConfig::new(dir))
    }

    /// Starts Tor with `config`: its data directory, introduction points, proof-of-work defense
    /// and stream limits. Replaces any earlier [`data_dir`](Self::data_dir) or
    /// [`tor`](Self::tor).
    #[must_use]
    pub fn tor_config(mut self, config: TorConfig) -> Self {
        self.tor = TorSource::Own(config);
        self
    }

    /// Publishes through an already-started Tor client instead of starting one. A server with
    /// more than one onion service must give each of them the same client. The keys file is
    /// resolved in that client's data directory.
    #[must_use]
    pub fn tor(mut self, tor: Arc<Tor>) -> Self {
        self.tor = TorSource::Shared(tor);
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

    /// Whether serving this service starts a Tor client of its own.
    pub(crate) const fn starts_tor(&self) -> bool {
        matches!(self.tor, TorSource::Own(_))
    }

    /// Refuses a service `others` already publish: the same keys on the same Tor client.
    pub(crate) fn validate_beside<'a>(
        &self,
        others: impl IntoIterator<Item = &'a Self>,
    ) -> Result<(), Error> {
        let same = |other: &Self| {
            self.nickname == other.nickname
                && matches!((&self.tor, &other.tor),
                    (TorSource::Shared(a), TorSource::Shared(b)) if Arc::ptr_eq(a, b))
        };
        if others.into_iter().any(same) {
            return Err(Error::config(format!(
                "two onion services are named {:?} on the same Tor client",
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

    /// The keys file, relative to the Tor client's data directory.
    pub(super) fn keys_file(&self) -> PathBuf {
        PathBuf::from(format!("{}.key", self.nickname))
    }
}

#[cfg(test)]
mod tests {
    use super::OnionConfig;

    #[test]
    fn invalid_or_contradictory_configs_are_refused() {
        let nickname = format!("site-{:x}", rand::random::<u64>());
        assert!(OnionConfig::new(nickname.clone()).validate().is_ok());
        assert_eq!(
            OnionConfig::new(nickname.clone()).keys_file(),
            std::path::Path::new(&format!("{nickname}.key"))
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

//! [`I2pConfig`]: how [`Server::i2p`](crate::Server::i2p) publishes the app.

use std::path::PathBuf;
use std::sync::Arc;

use super::{I2pRouter, RouterConfig};
use crate::Error;

const DEFAULT_DATA_DIR: &str = ".tachyon-i2p";

/// An I2P eepsite publishing the app, added with [`Server::i2p`](crate::Server::i2p).
///
/// Plaintext by default — I2P already encrypts and authenticates the connection to the
/// `.b32.i2p` address. I2P streaming has no ports, so a destination serves one mode: with
/// [`tls`](Self::tls) it serves HTTPS only. The same `nickname` and router data directory keep
/// the same address across restarts.
#[derive(Debug)]
pub struct I2pConfig {
    pub(super) nickname: String,
    pub(super) router: RouterSource,
    #[cfg(feature = "tls")]
    pub(super) tls: Option<crate::tls::Tls>,
}

#[derive(Debug)]
pub(super) enum RouterSource {
    Own(RouterConfig),
    Shared(Arc<I2pRouter>),
}

impl I2pConfig {
    /// Creates a configuration for a service whose keys are `<data_dir>/<nickname>.keys`.
    ///
    /// Defaults: plaintext, and a router of its own with [`RouterConfig`]'s defaults in
    /// `./.tachyon-i2p`.
    #[must_use]
    pub fn new(nickname: impl Into<String>) -> Self {
        Self {
            nickname: nickname.into(),
            router: RouterSource::Own(RouterConfig::new(DEFAULT_DATA_DIR)),
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// Starts the router in `dir`, with [`RouterConfig`]'s defaults. The directory holds the
    /// service's keys, the peer cache and the router's guards.
    ///
    /// Shorthand for `.router_config(RouterConfig::new(dir))`; replaces any earlier
    /// [`router_config`](Self::router_config) or [`router`](Self::router).
    #[must_use]
    pub fn data_dir(self, dir: impl Into<PathBuf>) -> Self {
        self.router_config(RouterConfig::new(dir))
    }

    /// Starts the router with `config`: its data directory, tunnels, encryption types, lease
    /// set type and reseed sources. Replaces any earlier [`data_dir`](Self::data_dir) or
    /// [`router`](Self::router).
    #[must_use]
    pub fn router_config(mut self, config: RouterConfig) -> Self {
        self.router = RouterSource::Own(config);
        self
    }

    /// Publishes through an already-started router instead of starting one. A server with more
    /// than one eepsite must give each of them the same router. The keys file is resolved in
    /// that router's data directory.
    #[must_use]
    pub fn router(mut self, router: Arc<I2pRouter>) -> Self {
        self.router = RouterSource::Shared(router);
        self
    }

    /// Serves HTTPS instead of plaintext, with these certificates. Their names always include
    /// the `.b32.i2p` address.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(mut self, tls: crate::tls::Tls) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Whether serving this eepsite starts a router of its own.
    pub(crate) const fn starts_router(&self) -> bool {
        matches!(self.router, RouterSource::Own(_))
    }

    /// Refuses an eepsite `others` already publish: the same keys on the same router.
    pub(crate) fn validate_beside<'a>(
        &self,
        others: impl IntoIterator<Item = &'a Self>,
    ) -> Result<(), Error> {
        let same = |other: &Self| {
            self.nickname == other.nickname
                && matches!((&self.router, &other.router),
                    (RouterSource::Shared(a), RouterSource::Shared(b)) if Arc::ptr_eq(a, b))
        };
        if others.into_iter().any(same) {
            return Err(Error::config(format!(
                "two eepsites are named {:?} on the same I2P router",
                self.nickname
            )));
        }
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        validate_nickname(&self.nickname)?;
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            crate::tls::certs::validate(tls, true)?;
        }
        Ok(())
    }

    /// The keys file, relative to the router's data directory.
    pub(super) fn keys_file(&self) -> PathBuf {
        PathBuf::from(format!("{}.keys", self.nickname))
    }
}

/// Rejects nicknames that could escape the data directory in `<data_dir>/<nickname>.keys`.
fn validate_nickname(nickname: &str) -> Result<(), Error> {
    // Both separators by hand on every platform; `components()` covers empty, `.`, `..`, and
    // Windows drive prefixes like `C:`, which `Path::join` treats as absolute.
    let mut components = std::path::Path::new(nickname).components();
    let is_plain_name = !nickname.contains(['/', '\\'])
        && matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none();
    if !is_plain_name {
        return Err(Error::config(format!(
            "invalid I2P eepsite nickname {nickname:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{I2pConfig, validate_nickname};

    #[test]
    fn nicknames_cannot_escape_the_data_dir() {
        assert!(validate_nickname("my-eepsite").is_ok());
        for bad in [
            "..",
            ".",
            "",
            "../../etc/passwd",
            "/etc/passwd",
            "a/b",
            "a\\b",
        ] {
            assert!(validate_nickname(bad).is_err(), "{bad:?} accepted");
        }
        // Drive-relative on Windows, where `Path::join` would drop `data_dir` entirely.
        #[cfg(windows)]
        assert!(validate_nickname("C:keys").is_err());

        let nickname = format!("site-{:x}", rand::random::<u64>());
        assert_eq!(
            I2pConfig::new(nickname.clone()).keys_file(),
            std::path::Path::new(&format!("{nickname}.keys"))
        );
    }
}

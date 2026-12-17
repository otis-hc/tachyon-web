//! Starting, running and gracefully stopping a [`Server`].

use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(any(feature = "tor", feature = "i2p"))]
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::net::TcpListener;
use tokio::task::JoinSet;

use super::conn::{Either, Shutdown, race};
use super::security::{HostRule, valid_host_entry};
use super::shared::Shared;
use super::{Server, Transport};
use crate::{Endpoint, Error, Network, Reachability};

type Signal = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A [`Server`] ready to run: await it, optionally after
/// [`with_graceful_shutdown`](Self::with_graceful_shutdown).
#[must_use = "a server does nothing until awaited"]
pub struct Serve {
    server: Server,
    signal: Option<Signal>,
}

impl std::fmt::Debug for Serve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Serve")
            .field("server", &self.server)
            .field("graceful_shutdown", &self.signal.is_some())
            .finish()
    }
}

impl Serve {
    pub(super) fn new(server: Server) -> Self {
        Self {
            server,
            signal: None,
        }
    }

    /// Stops gracefully once `signal` completes: every transport stops accepting, each
    /// connection finishes its in-flight requests (HTTP/1.1 closes after the current response,
    /// HTTP/2 and HTTP/3 send `GOAWAY`), and the server future resolves `Ok` once all have
    /// closed.
    ///
    /// A handler that never finishes — an endless stream — holds that wait open; bound it with
    /// your own timeout. An upgraded connection (an HTTP/1.1 WebSocket) belongs to the app once
    /// upgraded, and is not waited for. Dropping the server future instead stops accepting
    /// immediately: TCP
    /// connections still finish their requests in the background, while HTTP/3, onion and I2P
    /// connections close with the endpoint they run on.
    pub fn with_graceful_shutdown(
        mut self,
        signal: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        self.signal = Some(Box::pin(signal));
        self
    }
}

impl IntoFuture for Serve {
    type Output = Result<(), Error>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.server.run(self.signal))
    }
}

/// A clearnet listener, bound and ready but not yet serving.
enum Bound {
    Http(TcpListener),
    #[cfg(feature = "tls")]
    Https(Box<Https>),
}

#[cfg(feature = "tls")]
struct Https {
    listener: TcpListener,
    built: crate::tls::certs::Built,
    endpoint: Endpoint,
    /// HTTP/3 on the same port, over UDP.
    #[cfg(feature = "http3")]
    quic: quinn::Endpoint,
}

impl Server {
    fn validate(&self) -> Result<(), Error> {
        if self.transports.is_empty() {
            return Err(Error::config(
                "no transports: add at least one with .http/.https/.onion/.i2p",
            ));
        }
        if let HostRule::Only(hosts) = self.security.host_rule() {
            if hosts.is_empty() {
                return Err(Error::config(
                    "SecurityPolicy::allowed_hosts is empty, which would refuse every request",
                ));
            }
            if let Some(host) = hosts.iter().find(|host| !valid_host_entry(host)) {
                return Err(Error::config(format!(
                    "SecurityPolicy::allowed_hosts: {host:?} is not a DNS name, `*.` wildcard or \
                     IP literal, so it would match nothing"
                )));
            }
        }
        #[cfg(not(feature = "http1"))]
        for transport in &self.transports {
            transport.validate_without_http1(self.security.allows_h2c())?;
        }
        #[cfg(feature = "tls")]
        self.validate_tls()?;
        #[cfg(any(feature = "tor", feature = "i2p"))]
        self.validate_anonymous()?;
        Ok(())
    }

    #[cfg(feature = "tls")]
    fn validate_tls(&self) -> Result<(), Error> {
        let https = self
            .transports
            .iter()
            .filter_map(|t| match t {
                Transport::Https(_, tls) => Some(tls),
                _ => None,
            })
            .collect::<Vec<_>>();
        let redirects = self
            .transports
            .iter()
            .filter(|t| matches!(t, Transport::Redirect(_)))
            .count();
        if redirects > 1 {
            return Err(Error::config("at most one redirect listener"));
        }
        if redirects == 1 && https.is_empty() {
            return Err(Error::config("a redirect listener needs an HTTPS endpoint"));
        }
        for tls in &https {
            crate::tls::certs::validate(tls, false)?;
        }
        #[cfg(feature = "acme")]
        if redirects == 0
            && https.iter().any(|tls| {
                tls.sources.iter().any(|s| {
                    matches!(s, crate::tls::Source::Acme(acme)
                        if acme.uses(crate::tls::AcmeChallenge::Http01))
                })
            })
        {
            return Err(Error::config(
                "ACME answers HTTP-01 on the redirect listener: add .redirect(\"0.0.0.0:80\"), \
                 or validate on port 443 with AcmeChallenge::TlsAlpn01",
            ));
        }
        Ok(())
    }

    #[cfg(any(feature = "tor", feature = "i2p"))]
    fn validate_anonymous(&self) -> Result<(), Error> {
        #[cfg(feature = "tor")]
        {
            let onions = self
                .transports
                .iter()
                .filter_map(|t| {
                    if let Transport::Onion(c) = t {
                        Some(c)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            if onions.len() > 1 && onions.iter().any(|config| config.starts_tor()) {
                return Err(Error::config(
                    "each onion service would start its own Tor client: give every onion \
                     service the same OnionConfig::tor",
                ));
            }
            let mut rest = onions.as_slice();
            while let Some((config, later)) = rest.split_first() {
                config.validate()?;
                config.validate_beside(later.iter().copied())?;
                rest = later;
            }
        }
        #[cfg(feature = "i2p")]
        {
            let eepsites = self
                .transports
                .iter()
                .filter_map(|t| {
                    if let Transport::I2p(c) = t {
                        Some(c)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            if eepsites.len() > 1 && eepsites.iter().any(|config| config.starts_router()) {
                return Err(Error::config(
                    "each eepsite would start its own I2P router: give every eepsite the \
                     same I2pConfig::router",
                ));
            }
            let mut rest = eepsites.as_slice();
            while let Some((config, later)) = rest.split_first() {
                config.validate()?;
                config.validate_beside(later.iter().copied())?;
                rest = later;
            }
        }
        Ok(())
    }

    async fn run(self, signal: Option<Signal>) -> Result<(), Error> {
        self.validate()?;
        super::enforce_fips_compliance()?;
        let (trigger, shutdown) = Shutdown::new();
        let shared = Shared::new(
            self.router,
            self.limits,
            self.security,
            self.info,
            shutdown,
            #[cfg(feature = "tls")]
            self.tls_policy,
        );
        #[cfg(any(feature = "tor", feature = "i2p"))]
        let shared = if self.transports.iter().any(Transport::serves_clearnet) {
            shared.share_requests_with_anonymous()
        } else {
            shared
        };
        let shared = Arc::new(shared);

        let startup = Startup::bind(self.transports, &shared).await?;
        shared.set_hosts(startup.allowed_hosts(&shared.security));
        let mut tasks = JoinSet::new();
        startup.spawn(&shared, &mut tasks)?;

        let signal = signal.unwrap_or_else(|| Box::pin(std::future::pending()));
        let stopped = async {
            match tasks.join_next().await {
                Some(stopped) => stopped,
                None => std::future::pending().await,
            }
        };
        let outcome = match race(signal, stopped).await {
            Either::Left(()) => Ok(()),
            Either::Right(Ok(Ok(()))) => {
                Err(Error::Io(std::io::Error::other("a transport stopped")))
            }
            Either::Right(Ok(Err(e))) => Err(e),
            Either::Right(Err(e)) => Err(Error::Io(std::io::Error::other(e))),
        };
        let _ = trigger.send(true);
        // Drain before aborting: the QUIC endpoint, onion service and I2P destination live in
        // these tasks, and dropping them cuts the connections still finishing.
        shared.connections.drain().await;
        tasks.shutdown().await;
        outcome
    }
}

/// Every transport, with clearnet listeners bound and their certificates loaded, but nothing
/// served yet — so a bad address or key fails the start rather than a later request.
struct Startup {
    bound: Vec<Bound>,
    #[cfg(feature = "tls")]
    redirect: Option<TcpListener>,
    /// One per certificate, however many HTTPS endpoints serve it.
    #[cfg(feature = "acme")]
    managers: crate::tls::acme::Managers,
    #[cfg(any(feature = "tor", feature = "i2p"))]
    anonymous: Vec<Transport>,
    /// Every clearnet name the server is configured with: TLS domains, then certificate names,
    /// then specifically bound IPs.
    names: Vec<String>,
}

impl Startup {
    async fn bind(transports: Vec<Transport>, shared: &Shared) -> Result<Self, Error> {
        let mut startup = Self {
            bound: Vec::new(),
            #[cfg(feature = "tls")]
            redirect: None,
            #[cfg(feature = "acme")]
            managers: crate::tls::acme::Managers::default(),
            #[cfg(any(feature = "tor", feature = "i2p"))]
            anonymous: Vec::new(),
            names: Vec::new(),
        };
        #[cfg(not(feature = "tls"))]
        let _ = shared;
        let mut addresses = Vec::new();
        for transport in transports {
            match transport {
                Transport::Http(bind) => {
                    let listener = bind.listen().await?;
                    addresses.push(listener.local_addr()?);
                    startup.bound.push(Bound::Http(listener));
                }
                #[cfg(feature = "tls")]
                Transport::Https(bind, tls) => {
                    let listener = bind.listen().await?;
                    let addr = listener.local_addr()?;
                    addresses.push(addr);
                    let endpoint = Endpoint {
                        network: Network::Clearnet,
                        host: tls
                            .names()
                            .find(|name| !name.starts_with("*."))
                            .cloned()
                            .unwrap_or_else(|| addr.ip().to_string()),
                        port: addr.port(),
                        tls: true,
                        http3: cfg!(feature = "http3"),
                        reachability: Reachability::Reachable,
                    };
                    let built = crate::tls::certs::build(
                        &tls,
                        &shared.tls_policy,
                        &tls.domains,
                        &endpoint.url(),
                        super::alpn(),
                    )?;
                    #[cfg(feature = "acme")]
                    let built = startup.managers.adopt(built)?;
                    startup.names.extend(tls.names().cloned());
                    for info in built.store.infos() {
                        startup.names.extend(info.names.iter().cloned());
                    }
                    #[cfg(feature = "http3")]
                    let quic = super::h3::build_quic_server(
                        &built.config,
                        &shared.tls_policy,
                        addr,
                        &shared.limits,
                    )
                    .map_err(|e| Error::Io(std::io::Error::other(e)))?;
                    startup.bound.push(Bound::Https(Box::new(Https {
                        listener,
                        built,
                        endpoint,
                        #[cfg(feature = "http3")]
                        quic,
                    })));
                }
                #[cfg(feature = "tls")]
                Transport::Redirect(bind) => startup.redirect = Some(bind.listen().await?),
                #[cfg(any(feature = "tor", feature = "i2p"))]
                other => startup.anonymous.push(other),
            }
        }
        // Bound IPs only join names that already exist: on their own they'd make a plain
        // `127.0.0.1` dev server refuse `localhost`.
        if !startup.names.is_empty() {
            startup.names.extend(
                addresses
                    .iter()
                    .filter(|addr| !addr.ip().is_unspecified())
                    .map(|addr| addr.ip().to_string()),
            );
        }
        let mut seen = std::collections::HashSet::new();
        startup
            .names
            .retain(|name| seen.insert(name.to_ascii_lowercase()));
        Ok(startup)
    }

    /// The host allow-list the policy resolves to; `None` answers any host.
    fn allowed_hosts(&self, security: &super::SecurityPolicy) -> Option<Vec<String>> {
        match security.host_rule() {
            HostRule::Auto if self.names.is_empty() => {
                crate::telemetry_warn!(
                    "[server] no names to allow-list: any Host header is answered"
                );
                None
            }
            HostRule::Auto => Some(self.names.clone()),
            HostRule::Any => None,
            HostRule::Only(hosts) => Some(hosts.to_vec()),
        }
    }

    fn spawn(
        self,
        shared: &Arc<Shared>,
        tasks: &mut JoinSet<Result<(), Error>>,
    ) -> Result<(), Error> {
        #[cfg(feature = "tls")]
        let mut https_port = None;
        #[cfg(any(feature = "tor", feature = "i2p"))]
        let clearnet = !self.bound.is_empty();
        for listener in self.bound {
            match listener {
                Bound::Http(listener) => {
                    shared.info.publish(plain_endpoint(listener.local_addr()?));
                    tasks.spawn(forever(super::http::serve_plain(shared.clone(), listener)));
                }
                #[cfg(feature = "tls")]
                Bound::Https(https) => {
                    https_port.get_or_insert(https.endpoint.port);
                    spawn_https(shared, tasks, *https);
                }
            }
        }
        #[cfg(feature = "acme")]
        for manager in self.managers.into_inner() {
            shared.info.add_renewal(manager.status());
            tasks.spawn(forever(manager.run()));
        }
        #[cfg(feature = "tls")]
        if let (Some(listener), Some(port)) = (self.redirect, https_port) {
            let hosts: Arc<[String]> = match shared.security.host_rule() {
                HostRule::Only(hosts) => hosts.clone(),
                _ => self.names.into(),
            };
            let limit = shared
                .connections
                .with_share(shared.limits.redirect_connections());
            tasks.spawn(forever(super::redirect::serve_redirect(
                shared.clone(),
                listener,
                port,
                hosts,
                limit,
            )));
        }
        #[cfg(any(feature = "tor", feature = "i2p"))]
        let budget = super::anonymous::Budget::new(shared, clearnet);
        // Clearnet counts as one that never stops: its listeners end only with the server.
        #[cfg(any(feature = "tor", feature = "i2p"))]
        let serving = Arc::new(AtomicUsize::new(
            self.anonymous.len().saturating_add(usize::from(clearnet)),
        ));
        #[cfg(any(feature = "tor", feature = "i2p"))]
        for transport in self.anonymous {
            match transport {
                #[cfg(feature = "tor")]
                Transport::Onion(config) => {
                    let serve = super::tor::serve::serve(shared.clone(), config, budget.clone());
                    tasks.spawn(anonymous("tor", serve, serving.clone()));
                }
                #[cfg(feature = "i2p")]
                Transport::I2p(config) => {
                    let serve = super::i2p::serve::serve(shared.clone(), config, budget.clone());
                    tasks.spawn(anonymous("i2p", serve, serving.clone()));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Starts one HTTPS endpoint: HTTP/3 beside it, ACME renewal, and the TLS accept loop.
#[cfg(feature = "tls")]
fn spawn_https(shared: &Arc<Shared>, tasks: &mut JoinSet<Result<(), Error>>, https: Https) {
    #[cfg(feature = "http3")]
    let h3_port = {
        let tls = https.built.config.clone();
        tasks.spawn(forever(super::h3::serve_h3(
            shared.clone(),
            https.quic,
            tls,
        )));
        Some(https.endpoint.port)
    };
    #[cfg(not(feature = "http3"))]
    let h3_port = None;
    shared.info.add_certificates(https.built.store);
    shared.info.publish(https.endpoint);
    tasks.spawn(forever(super::http::serve_tls(
        shared.clone(),
        https.listener,
        https.built.config,
        h3_port,
    )));
}

fn plain_endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        network: Network::Clearnet,
        host: addr.ip().to_string(),
        port: addr.port(),
        tls: false,
        http3: false,
        reachability: Reachability::Reachable,
    }
}

/// A Tor or I2P transport. Losing one is logged while another of `serving` remains; losing the
/// last ends the server with its error, rather than leave a process that serves nothing.
#[cfg(any(feature = "tor", feature = "i2p"))]
async fn anonymous(
    name: &'static str,
    transport: impl Future<Output = Result<(), Error>>,
    serving: Arc<AtomicUsize>,
) -> Result<(), Error> {
    let stopped = transport.await;
    if serving.fetch_sub(1, Ordering::AcqRel) == 1 {
        return stopped;
    }
    if let Err(e) = stopped {
        crate::telemetry_error!("[{name}] stopped: {e}");
    }
    std::future::pending().await
}

/// An accept loop, which only ends when aborted, as a task result.
async fn forever(accept_loop: impl Future<Output = ()>) -> Result<(), Error> {
    accept_loop.await;
    Ok(())
}

#[cfg(all(test, any(feature = "tor", feature = "i2p")))]
mod tests {
    use super::anonymous;
    use crate::Error;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    /// Losing a transport while another serves is survived; losing the last ends the server
    /// with its error, rather than leave it running with nothing to serve.
    #[tokio::test(start_paused = true)]
    async fn only_the_last_transport_to_stop_ends_the_server() {
        let others = rand::random_range(1..4);
        let serving = Arc::new(AtomicUsize::new(others + 1));
        let reason = format!("{:x}", rand::random::<u64>());
        let failed = || async { Err(Error::config(reason.clone())) };

        for _ in 0..others {
            let survived = anonymous("tor", failed(), serving.clone());
            assert!(
                tokio::time::timeout(std::time::Duration::from_secs(1), survived)
                    .await
                    .is_err(),
                "a transport stopped the server while another still served"
            );
        }
        let ended = anonymous("i2p", failed(), serving).await;
        assert!(matches!(ended, Err(e) if e.to_string().contains(&reason)));
    }
}

#[cfg(all(test, not(feature = "http1"), feature = "tor", feature = "i2p"))]
mod plaintext_tests {
    use crate::i2p::I2pConfig;
    use crate::tls::{KeyAlgorithm, Tls};
    use crate::tor::OnionConfig;
    use crate::{SecurityPolicy, Server};
    use axum::Router;

    /// Without `http1`, every transport serving plaintext needs h2c, and none can redirect.
    #[test]
    fn plaintext_without_http1_needs_h2c() {
        let server =
            |h2c| Server::new(Router::new()).security(SecurityPolicy::new().allow_h2c(h2c));
        let nickname = format!("site-{:x}", rand::random::<u64>());
        let plaintext: [&dyn Fn(Server) -> Server; 3] = [
            &|s| s.http("127.0.0.1:0"),
            &|s| s.onion(OnionConfig::new(&nickname)),
            &|s| s.i2p(I2pConfig::new(&nickname)),
        ];
        for add in plaintext {
            assert!(add(server(false)).validate().is_err());
            assert!(add(server(true)).validate().is_ok());
        }

        let tls = Tls::new().self_signed(KeyAlgorithm::EcdsaP384);
        let onion = OnionConfig::new(&nickname).tls_only(tls);
        assert!(server(true).onion(onion).validate().is_err());
    }
}

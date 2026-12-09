//! The state one running server shares across every transport and connection.

use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock};

use axum::Router;
use axum::body::Body;
use hyper::{Request, Response};
use tokio::sync::Semaphore;
use tower::ServiceExt as _;

use super::accept::{ConnectionLimit, PeerLimit};
use super::coalesce::Coalesced;
use super::conn::Shutdown;
use super::security::{self, SecurityPolicy};
use super::{Limits, NO_PEER_ADDR};
use crate::ServerInfo;

/// Where a request arrived from, as far as policy and response headers care.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Origin {
    /// `None` on an anonymity transport — see [`NO_PEER_ADDR`].
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) secure: bool,
    /// The UDP port HTTP/3 is served on beside this TLS listener, advertised via `Alt-Svc`.
    pub(crate) h3_port: Option<u16>,
    #[cfg(feature = "ja4")]
    pub(crate) ja4: Option<crate::tls::Ja4>,
}

impl Origin {
    pub(crate) const fn plain(peer: Option<SocketAddr>) -> Self {
        Self {
            peer,
            secure: false,
            h3_port: None,
            #[cfg(feature = "ja4")]
            ja4: None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Shared {
    router: Router,
    pub(crate) limits: Limits,
    pub(crate) connections: ConnectionLimit,
    requests: Semaphore,
    peer_requests: Arc<PeerLimit>,
    /// Tor and I2P requests together, when the server also serves clearnet.
    #[cfg(any(feature = "tor", feature = "i2p"))]
    anonymous_requests: Option<Semaphore>,
    #[cfg(feature = "tls")]
    pub(crate) tls_handshakes: Arc<Semaphore>,
    /// TLS-over-TCP handshakes in flight per client address: a sixteenth of
    /// `max_tls_handshakes`, at least 8, so one host stalling handshakes cannot take them all.
    #[cfg(feature = "tls")]
    pub(crate) peer_handshakes: Arc<PeerLimit>,
    pub(crate) security: SecurityPolicy,
    /// The resolved host allow-list; `None` answers any host.
    hosts: RwLock<Option<Arc<[String]>>>,
    pub(crate) info: ServerInfo,
    pub(crate) shutdown: Shutdown,
    #[cfg(feature = "tls")]
    pub(crate) tls_policy: crate::tls::TlsPolicy,
}

impl Shared {
    pub(crate) fn new(
        router: Router,
        limits: Limits,
        security: SecurityPolicy,
        info: ServerInfo,
        shutdown: Shutdown,
        #[cfg(feature = "tls")] tls_policy: crate::tls::TlsPolicy,
    ) -> Self {
        let limits = limits.sanitized();
        Self {
            // The wire limit and the extractors' limit are one setting.
            router: router.layer(axum::extract::DefaultBodyLimit::max(limits.max_body_size)),
            connections: ConnectionLimit::new(
                limits.max_connections,
                limits.max_connections_per_ip,
                security.proxies(),
            ),
            requests: Semaphore::new(limits.max_active_requests),
            peer_requests: PeerLimit::new(limits.max_active_requests_per_ip, security.proxies()),
            #[cfg(any(feature = "tor", feature = "i2p"))]
            anonymous_requests: None,
            #[cfg(feature = "tls")]
            tls_handshakes: Arc::new(Semaphore::new(limits.max_tls_handshakes)),
            #[cfg(feature = "tls")]
            peer_handshakes: PeerLimit::new(
                (limits.max_tls_handshakes / 16).max(8),
                security.proxies(),
            ),
            limits,
            security,
            hosts: RwLock::new(None),
            info,
            shutdown,
            #[cfg(feature = "tls")]
            tls_policy,
        }
    }

    /// Caps Tor and I2P requests at their [`Limits::anonymous_share`], for a server that also
    /// serves clearnet: those peers can be neither told apart nor blocked.
    #[cfg(any(feature = "tor", feature = "i2p"))]
    pub(crate) fn share_requests_with_anonymous(mut self) -> Self {
        self.anonymous_requests = Some(Semaphore::new(self.limits.anonymous_requests()));
        self
    }

    pub(crate) fn set_hosts(&self, hosts: Option<Vec<String>>) {
        *self.hosts.write().unwrap_or_else(PoisonError::into_inner) = hosts.map(Arc::from);
    }

    #[cfg(all(test, feature = "tls", any(feature = "tor", feature = "i2p")))]
    pub(crate) fn hosts(&self) -> Option<Arc<[String]>> {
        self.hosts.read().ok().and_then(|hosts| hosts.clone())
    }

    /// Adds names an anonymity transport learned once running — its published address, and
    /// its certificates' names — to an enforced allow-list.
    #[cfg(any(feature = "tor", feature = "i2p"))]
    pub(crate) fn allow_hosts(&self, names: impl IntoIterator<Item = String>) {
        let mut slot = self.hosts.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(hosts) = slot.as_ref() {
            let mut hosts = hosts.to_vec();
            for name in names {
                if !hosts.iter().any(|host| host.eq_ignore_ascii_case(&name)) {
                    hosts.push(name);
                }
            }
            *slot = Some(hosts.into());
        }
    }

    /// Routes a request through policy and the app. Every transport funnels through here so
    /// they can't disagree about which checks run or which extensions a handler sees.
    pub(crate) async fn dispatch(&self, mut req: Request<Body>, origin: Origin) -> Response<Body> {
        if let Some(response) = self.reject(&mut req, origin) {
            return response;
        }
        self.route(req, origin).await
    }

    /// The security policy's verdict on a request's head, finalized and ready to send.
    fn reject(&self, req: &mut Request<Body>, origin: Origin) -> Option<Response<Body>> {
        let hosts = self.hosts.read().unwrap_or_else(PoisonError::into_inner);
        let verdict = self
            .security
            .inspect(req, origin.peer, origin.secure, hosts.as_deref());
        drop(hosts);
        let mut response = verdict?;
        self.finalize(&mut response, origin);
        Some(response)
    }

    /// Routes a request that [`reject`](Self::reject) already let through.
    async fn route(&self, mut req: Request<Body>, origin: Origin) -> Response<Body> {
        let Some(_admitted) = self.admit(origin.peer) else {
            let mut response = security::empty_response(hyper::StatusCode::SERVICE_UNAVAILABLE);
            self.finalize(&mut response, origin);
            return response;
        };
        let extensions = req.extensions_mut();
        let _ = extensions.insert(axum::extract::ConnectInfo(
            origin.peer.unwrap_or(NO_PEER_ADDR),
        ));
        let _ = extensions.insert(self.info.clone());
        #[cfg(feature = "ja4")]
        if let Some(ja4) = origin.ja4 {
            let _ = extensions.insert(ja4);
        }
        match self.router.clone().oneshot(req).await {
            Ok(response) => {
                let mut response = response.map(Coalesced::wrap);
                self.finalize(&mut response, origin);
                response
            }
            Err(never) => match never {},
        }
    }

    /// The slots one request holds while its handler runs, or `None` when the server, the
    /// client's address or the anonymous transports have none left.
    fn admit(&self, peer: Option<SocketAddr>) -> Option<impl Sized + '_> {
        let client = match peer {
            Some(peer) => Some(self.peer_requests.admit(peer.ip())?),
            None => None,
        };
        #[cfg(any(feature = "tor", feature = "i2p"))]
        let anonymous = match (&self.anonymous_requests, peer) {
            (Some(share), None) => Some(share.try_acquire().ok()?),
            _ => None,
        };
        #[cfg(not(any(feature = "tor", feature = "i2p")))]
        let anonymous = ();
        Some((client, anonymous, self.requests.try_acquire().ok()?))
    }

    /// The last touch on every response: hardened headers, and `Alt-Svc` where HTTP/3 is
    /// served beside the listener — without it no browser ever tries HTTP/3.
    pub(crate) fn finalize<B>(&self, response: &mut Response<B>, origin: Origin) {
        self.security.finalize_response(response, origin.secure);
        if let Some(port) = origin.h3_port
            && let Ok(value) = format!("h3=\":{port}\"; ma=86400").parse()
        {
            response
                .headers_mut()
                .entry(hyper::header::ALT_SVC)
                .or_insert(value);
        }
    }
}

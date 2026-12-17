//! Publishing an onion service and dispatching its streams.

use std::sync::Arc;

use super::config::Parts;
use super::{OnionConfig, Tor};
use crate::server::accept::ConnectionPermit;
use crate::server::anonymous::{Acceptor, Budget, retrying, serve_stream};
use crate::server::conn::{Either, race};
use crate::server::shared::Shared;
use crate::{Endpoint, Error, Network, Reachability};

/// The virtual port plaintext HTTP clients connect to, as a browser assumes for `http://`.
const ONION_HTTP_PORT: u16 = 80;
/// The virtual port HTTPS clients connect to.
#[cfg(feature = "tls")]
const ONION_HTTPS_PORT: u16 = 443;

/// Publishes `config`'s onion service and serves it, drawing on `budget`, until Tor shuts down
/// or the future is dropped.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    mut config: OnionConfig,
    budget: Budget,
) -> Result<(), Error> {
    #[cfg(feature = "tls")]
    let (tls, redirect) = (config.tls.take(), config.redirect_http);
    #[cfg(not(feature = "tls"))]
    let redirect = false;
    let ports: Vec<u16> = [
        Some(ONION_HTTP_PORT),
        #[cfg(feature = "tls")]
        tls.is_some().then_some(ONION_HTTPS_PORT),
    ]
    .into_iter()
    .flatten()
    .collect();

    let onion = config.into_parts(&ports);
    let started = retrying(&shared, "tor", || publish(&onion)).await;
    let Some((tor, mut service)) = started else {
        return Ok(());
    };
    let host: Arc<str> = service.address().into();
    shared.allow_hosts([host.to_string()]);

    #[cfg(feature = "tls")]
    let acceptor = crate::server::anonymous::acceptor(&shared, tls.as_ref(), &host)?;
    #[cfg(not(feature = "tls"))]
    let acceptor: Option<Acceptor> = None;

    if !redirect {
        shared.info.publish(endpoint(&host, ONION_HTTP_PORT, false));
    }
    #[cfg(feature = "tls")]
    if acceptor.is_some() {
        shared.info.publish(endpoint(&host, ONION_HTTPS_PORT, true));
    }

    loop {
        let accepted = match race(shared.shutdown.requested(), service.accept()).await {
            Either::Left(()) => break,
            Either::Right(accepted) => accepted,
        };
        // `accept` only fails once Tor has shut down, for good.
        let stream = accepted.map_err(Error::transport)?;
        let permit = budget.connections.acquire().await;
        let shared = shared.clone();
        let acceptor = acceptor.clone();
        let host = host.clone();
        let stream_budget = budget.clone();
        budget.connections.spawn(async move {
            let served = handle_stream(
                shared,
                stream,
                permit,
                acceptor,
                redirect,
                host,
                &stream_budget,
            );
            if let Err(e) = served.await {
                crate::telemetry_debug!("[tor] connection error: {e}");
            }
        });
    }
    // Keep the service and Tor alive while connections drain; the task is aborted after.
    std::future::pending::<()>().await;
    drop((service, tor));
    Ok(())
}

/// Starts Tor unless it is shared, then publishes the service. Returns once an `HSDir` holds
/// the descriptor, so the service is reachable from then on.
async fn publish(parts: &Parts) -> Result<(Arc<Tor>, tachyon_tor::Service), Error> {
    let tor = match &parts.tor {
        Ok(tor) => tor.clone(),
        Err(config) => Arc::new(Tor::start(config.clone()).await.map_err(Error::transport)?),
    };
    // After the start, which creates the data directory the key file is in.
    let key = parts.key.load()?;
    let service = tor
        .publish(key, parts.service.clone())
        .await
        .map_err(Error::transport)?;
    Ok((tor, service))
}

fn endpoint(host: &str, port: u16, tls: bool) -> Endpoint {
    Endpoint {
        network: Network::Tor,
        host: host.to_string(),
        port,
        tls,
        http3: false,
        reachability: Reachability::Reachable,
    }
}

/// What to do with a stream, by the virtual port it targets. A pure function so the dispatch
/// rules are testable without a live Tor connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnionAction {
    Reject,
    ServePlaintext,
    #[cfg(feature = "tls")]
    Redirect,
    #[cfg(feature = "tls")]
    ServeTls,
}

#[cfg_attr(not(feature = "tls"), allow(unused_variables))]
const fn route_onion_request(port: u16, tls: bool, redirect_http: bool) -> OnionAction {
    match port {
        #[cfg(feature = "tls")]
        ONION_HTTP_PORT if tls && redirect_http => OnionAction::Redirect,
        ONION_HTTP_PORT => OnionAction::ServePlaintext,
        #[cfg(feature = "tls")]
        ONION_HTTPS_PORT if tls => OnionAction::ServeTls,
        _ => OnionAction::Reject,
    }
}

async fn handle_stream(
    shared: Arc<Shared>,
    stream: tachyon_tor::Stream,
    permit: ConnectionPermit,
    acceptor: Option<Acceptor>,
    redirect_http: bool,
    host: Arc<str>,
    budget: &Budget,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(not(feature = "tls"))]
    let _ = host;
    match route_onion_request(stream.port(), acceptor.is_some(), redirect_http) {
        OnionAction::Reject => Ok(()),
        OnionAction::ServePlaintext => serve_stream(shared, stream, permit, None, budget).await,
        #[cfg(feature = "tls")]
        OnionAction::ServeTls => serve_stream(shared, stream, permit, acceptor, budget).await,
        #[cfg(feature = "tls")]
        OnionAction::Redirect => {
            use crate::server::shared::Origin;
            let stream = crate::server::stall::WriteDeadline::new(stream, permit);
            let handler = shared.clone();
            let svc = hyper::service::service_fn(move |req: hyper::Request<_>| {
                let mut response = crate::server::redirect::https_redirect(&req, &host, "");
                handler.finalize(&mut response, Origin::plain(None));
                async move { Ok::<_, std::io::Error>(response) }
            });
            let protocol = crate::server::conn::Protocol::plain(false);
            crate::server::conn::serve_connection(stream, svc, protocol, &shared.shutdown).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{OnionAction, route_onion_request};

    #[test]
    fn only_the_configured_virtual_ports_are_served() {
        assert_eq!(
            route_onion_request(80, false, false),
            OnionAction::ServePlaintext
        );
        assert_eq!(route_onion_request(443, false, false), OnionAction::Reject);
        let port = rand::random_range(444..=u16::MAX);
        assert_eq!(route_onion_request(port, true, true), OnionAction::Reject);

        #[cfg(feature = "tls")]
        {
            assert_eq!(
                route_onion_request(80, true, false),
                OnionAction::ServePlaintext
            );
            assert_eq!(route_onion_request(80, true, true), OnionAction::Redirect);
            assert_eq!(route_onion_request(443, true, true), OnionAction::ServeTls);
        }
    }
}

//! Publishing an eepsite and dispatching its streams.

use std::path::Path;
use std::sync::Arc;

use super::I2pConfig;
use super::I2pRouter;
use super::config::RouterSource;
use crate::server::anonymous::{Budget, retrying, serve_stream};
use crate::server::conn::{Either, race};
use crate::server::shared::Shared;
use crate::{Endpoint, Error, Network, Reachability};

/// Publishes `config`'s eepsite and serves it, drawing on `budget`, until the router shuts down
/// or the future is dropped.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    config: I2pConfig,
    budget: Budget,
) -> Result<(), Error> {
    let keys_file = config.keys_file();
    let started = retrying(&shared, "i2p", || publish(&config.router, &keys_file)).await;
    let Some((_router, mut service)) = started else {
        return Ok(());
    };
    let host = service.address().to_owned();
    shared.allow_hosts([host.clone()]);

    #[cfg(feature = "tls")]
    let acceptor = crate::server::anonymous::acceptor(&shared, config.tls.as_ref(), &host)?;
    #[cfg(not(feature = "tls"))]
    let acceptor: Option<crate::server::anonymous::Acceptor> = None;

    let tls = acceptor.is_some();
    shared.info.publish(Endpoint {
        network: Network::I2p,
        host,
        port: if tls { 443 } else { 80 },
        tls,
        http3: false,
        reachability: Reachability::Unconfirmed,
    });

    loop {
        let accepted = match race(shared.shutdown.requested(), service.accept()).await {
            Either::Left(()) => break,
            Either::Right(accepted) => accepted,
        };
        // `accept` only fails once the router has shut down, for good.
        let stream = accepted.map_err(Error::transport)?;
        let permit = budget.connections.acquire().await;
        let shared = shared.clone();
        let acceptor = acceptor.clone();
        let stream_budget = budget.clone();
        budget.connections.spawn(async move {
            let served = serve_stream(shared, stream, permit, acceptor, &stream_budget);
            if let Err(e) = served.await {
                crate::telemetry_debug!("[i2p] connection error: {e}");
            }
        });
    }
    // Keep the service and router alive while connections drain; the task is aborted after.
    std::future::pending().await
}

/// Starts the router unless it is shared, then publishes the eepsite on it.
async fn publish(
    source: &RouterSource,
    keys_file: &Path,
) -> Result<(Arc<I2pRouter>, tachyon_i2p::Service), Error> {
    let router = match source {
        RouterSource::Shared(router) => router.clone(),
        RouterSource::Own(config) => Arc::new(
            I2pRouter::start(config.clone())
                .await
                .map_err(Error::transport)?,
        ),
    };
    let service = router.publish(keys_file).await.map_err(Error::transport)?;
    Ok((router, service))
}

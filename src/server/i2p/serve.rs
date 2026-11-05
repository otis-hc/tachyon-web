//! Publishing an eepsite and dispatching its streams.

use std::sync::Arc;

use super::I2pConfig;
use super::I2pRouter;
use super::config::RouterSource;
use crate::server::accept::ConnectionLimit;
use crate::server::anonymous::serve_stream;
use crate::server::conn::{Either, race};
use crate::server::shared::Shared;
use crate::{Endpoint, Error, Network, Reachability};

/// Publishes `config`'s eepsite and serves it until the router shuts down or the future is
/// dropped.
pub(crate) async fn serve(shared: Arc<Shared>, config: I2pConfig) -> Result<(), Error> {
    let keys_file = config.keys_file();
    let router = match config.router {
        RouterSource::Shared(router) => router,
        RouterSource::Own(router_config) => Arc::new(
            I2pRouter::start(router_config)
                .await
                .map_err(Error::transport)?,
        ),
    };
    let mut service = router.publish(keys_file).await.map_err(Error::transport)?;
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
        let permit = shared.connections.acquire().await;
        let shared = shared.clone();
        let acceptor = acceptor.clone();
        ConnectionLimit::serve(permit, async move {
            if let Err(e) = serve_stream(shared, stream, acceptor).await {
                crate::telemetry_debug!("[i2p] connection error: {e}");
            }
        });
    }
    // Keep the service and router alive while connections drain; the task is aborted after.
    std::future::pending().await
}

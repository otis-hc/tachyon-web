//! Tor onion services (the `tor` feature), against the live network. Config validation and
//! request routing are unit tested in `src/server/tor`.
//!
//! `tachyon-tor` serves only, so this checks publishing, not a round trip. Ignored by default:
//! it needs network egress, and the first bootstrap and publication take minutes. Run with:
//!
//! ```sh
//! cargo test --features tor,aws-lc-rs --test it -- --ignored tor
//! ```

use std::time::Duration;

use axum::Router;
use tachyon_web::tor::{OnionConfig, ServiceKey};
use tachyon_web::{Network, Reachability, Server};

#[tokio::test]
#[ignore = "needs live Tor network egress; run explicitly with `-- --ignored`"]
async fn onion_service_publishes_a_v3_address() {
    let data_dir = tempfile::tempdir().expect("create temp dir");
    let nickname = format!("site-{:x}", rand::random::<u64>());
    let server = Server::new(Router::new())
        .onion(OnionConfig::new(nickname.clone()).data_dir(data_dir.path()));
    let info = server.info();
    let server_task = tokio::spawn(server.serve().into_future());

    let endpoint =
        crate::common::endpoint_where(&info, Duration::from_mins(8), |e| e.network == Network::Tor)
            .await;
    let label = endpoint.host.strip_suffix(".onion").expect("onion address");
    assert_eq!(label.len(), 56, "{}", endpoint.host);
    assert_eq!((endpoint.port, endpoint.tls), (80, false));
    assert_eq!(endpoint.reachability, Reachability::Reachable);
    let key = ServiceKey::load_or_create(data_dir.path().join(format!("{nickname}.key")))
        .expect("the key file the service published from");
    assert_eq!(
        endpoint.host,
        key.address(),
        "the address persists in the key file"
    );

    server_task.abort();
}

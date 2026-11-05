//! I2P eepsites (the `i2p` feature), against the live network.
//!
//! `tachyon-i2p` serves only, so this checks publishing, not a round trip. Ignored by default:
//! it needs network egress, and the first reseed and tunnel builds take minutes. Run with:
//!
//! ```sh
//! cargo test --features i2p,aws-lc-rs --test it -- --ignored i2p
//! ```

use std::time::Duration;

use axum::Router;
use tachyon_web::i2p::I2pConfig;
use tachyon_web::{Network, Reachability, Server};

#[tokio::test]
#[ignore = "needs live I2P network egress; run explicitly with `-- --ignored`"]
async fn eepsite_publishes_an_encrypted_lease_set_address() {
    let data_dir = tempfile::tempdir().expect("create temp dir");
    let nickname = format!("site-{:x}", rand::random::<u64>());
    let server = Server::new(Router::new()).i2p(I2pConfig::new(nickname).data_dir(data_dir.path()));
    let info = server.info();
    let server_task = tokio::spawn(server.serve().into_future());

    let endpoint =
        crate::common::endpoint_where(&info, Duration::from_mins(8), |e| e.network == Network::I2p)
            .await;
    let label = endpoint.host.strip_suffix(".b32.i2p").expect("b32 address");
    assert_eq!(label.len(), 56, "{}", endpoint.host);
    assert_eq!((endpoint.port, endpoint.tls), (80, false));
    assert_eq!(endpoint.reachability, Reachability::Unconfirmed);

    server_task.abort();
}

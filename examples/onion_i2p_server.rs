//! Serves the same app as a Tor v3 onion service AND an I2P eepsite, simultaneously —
//! no external `tor` or `i2pd` process, no reverse proxy, no SAM/BOB bridge.
//!
//! Run with:
//!
//! ```sh
//! cargo run --example onion_i2p_server --features tor,i2p
//! ```
//!
//! Both services publish over the anonymity network they belong to, which takes real
//! time — expect anywhere from several seconds to a couple of minutes before either
//! address becomes reachable. Watch the logs (`RUST_LOG=info cargo run ...`) or the
//! `on_ready` callbacks below for the moment each address is live.
//!
//! Keys/state persist across restarts as long as you reuse the same nickname and
//! directories: the onion service keeps its `.onion` address, and the eepsite keeps its
//! `.b32.i2p` address.
//!
//! Note on trust model: `tor` is pure Rust (`arti-client`/`tor-hsservice`), same
//! `#![forbid(unsafe_code)]` guarantee as the rest of Tachyon-Web. `i2p` links the vendored
//! `libi2pd` C++ router through an FFI shim (`tachyon-i2p`/`i2pd-sys`) — see
//! `tachyon_web::server::i2p` module docs for the full disclosure before using it for anything
//! security-sensitive.

use tachyon_web::server::i2p::I2pConfig;
use tachyon_web::server::tor::OnionConfig;
use tachyon_web::{Router, Server, get};

async fn hello() -> &'static str {
    "Hello from Tachyon-Web, reachable over Tor and I2P!"
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = Router::new().route("/", get(hello));

    // Each `serve_*` call consumes its `Server` and blocks for the service's lifetime, so
    // build one `Server` per transport (from a cheaply-cloned `Router`) and drive them
    // concurrently on their own tasks.
    let onion_server = Server::new(app.clone());
    let i2p_server = Server::new(app);

    let onion_config = OnionConfig::new("tachyon-example")
        // Persist keys/state next to the example instead of Arti's default OS state dir,
        // so re-running this example keeps the same .onion address.
        .state_dir("./.tachyon-tor/state")
        .cache_dir("./.tachyon-tor/cache")
        .on_ready(|addr| println!("[tor]  reachable at https://{addr}"));

    let i2p_config = I2pConfig::new("tachyon-example")
        .data_dir("./.tachyon-i2p")
        .on_ready(|addr| println!("[i2p]  reachable at http://{addr}"));

    let onion_task = tokio::spawn(onion_server.serve_onion(onion_config));
    let i2p_task = tokio::spawn(i2p_server.serve_i2p_config(i2p_config));

    let (onion_result, i2p_result) = tokio::join!(onion_task, i2p_task);
    onion_result??;
    i2p_result??;

    Ok(())
}

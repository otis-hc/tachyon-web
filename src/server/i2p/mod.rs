//! Native I2P `.b32.i2p` eepsite support (see the `i2p` feature).
//!
//! Runs an embedded [`tachyon_i2p`] router in-process, so a [`Server`](crate::Server) is
//! published directly as an eepsite — no external `i2pd`/Java-I2P process, no SAM/BOB bridge.
//! `tachyon-i2p` is pure Rust under `#![forbid(unsafe_code)]`, like this crate.
//!
//! The router runs in hidden mode: it only dials out over NTCP2, never publishes its
//! `RouterInfo` and relays nothing for others. Its hop next to us is always one of a few
//! long-lived guards, kept in the data directory. Read `tachyon-i2p`'s
//! [threat model](tachyon_i2p#threat-model) before relying on it: neither it nor glomar has had
//! an independent audit.
//!
//! Add one with [`Server::i2p`](crate::Server::i2p). On first start the router reseeds its
//! peer list over HTTPS, then builds the service's tunnels; that can take a few minutes. The
//! address appears in [`ServerInfo`](crate::ServerInfo) once the first tunnels are up and the
//! lease set is being published, as [`Reachability::Unconfirmed`](crate::Reachability::Unconfirmed):
//! I2P gives no signal when peers can reach it.
//!
//! # Addresses
//!
//! By default the service publishes an encrypted `LeaseSet2` under a 56-character `.b32.i2p`
//! address: floodfills see only a key blinded per UTC day.
//! [`RouterConfig::with_encrypted_lease_set(false)`](RouterConfig::with_encrypted_lease_set)
//! switches to the usual 52-character address. The same `nickname` and data directory keep the
//! same address across restarts: the keys file `<data_dir>/<nickname>.keys` is created on first
//! run and reused. It uses i2pd's private-keys format; only Ed25519 destinations are supported.
//!
//! # Crypto
//!
//! I2P runs on AWS-LC under `aws-lc-rs` and `fips`, and on glomar under `glomar` and `ring`
//! (*ring* lacks what I2P needs). glomar is linked in every `i2p` build for what AWS-LC lacks:
//! Elligator2, `SipHash`, raw `ChaCha20`, Red25519 key blinding and reseed RSA verification.
//! Under `fips` that covers TLS on the eepsite, **not** the I2P transport.
//!
//! Services prefer ML-KEM-768 + X25519 and accept plain X25519; [`RouterConfig::with_encryption`]
//! narrows that. Tunnel build records stay X25519-only, as I2P has no post-quantum variant yet.
//!
//! # Example
//!
//! ```rust,no_run
//! use axum::{Router, routing::get};
//! use tachyon_web::{Network, Server, ServerInfo};
//! use tachyon_web::i2p::I2pConfig;
//!
//! async fn address(info: ServerInfo) -> String {
//!     info.endpoints()
//!         .into_iter()
//!         .find(|e| e.network == Network::I2p)
//!         .map(|e| e.url())
//!         .unwrap_or_default()
//! }
//!
//! # async fn run() -> Result<(), tachyon_web::Error> {
//! let app = Router::new().route("/", get(address));
//! Server::new(app)
//!     .i2p(I2pConfig::new("my-eepsite").data_dir("/var/lib/tachyon/i2p"))
//!     .serve()
//!     .await
//! # }
//! ```
//!
//! # Tuning the router, or sharing one
//!
//! [`I2pConfig::router_config`] sets tunnels, encryption types, the lease set type and reseed
//! sources. Several eepsites share one router through [`I2pConfig::router`], so they share its
//! guards and peer cache:
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use axum::Router;
//! use tachyon_web::Server;
//! use tachyon_web::i2p::{Encryption, I2pConfig, I2pRouter, RouterConfig};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let config = RouterConfig::new("/var/lib/tachyon/i2p")
//!     .with_tunnels(3, 3..=8)
//!     .with_encryption([Encryption::MlKem768X25519]); // post-quantum clients only
//! let router = Arc::new(I2pRouter::start(config).await?);
//! Server::new(Router::new())
//!     .i2p(I2pConfig::new("site-a").router(router.clone()))
//!     .i2p(I2pConfig::new("site-b").router(router))
//!     .serve()
//!     .await?;
//! # Ok(())
//! # }
//! ```

mod config;
pub(crate) mod serve;

pub use config::I2pConfig;
pub use tachyon_i2p::{Config as RouterConfig, Encryption, Reseed, Router as I2pRouter};

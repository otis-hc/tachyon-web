//! Native Tor `.onion` services (the `tor` feature).
//!
//! Runs an embedded [`tachyon_tor`] client in-process, so a [`Server`](crate::Server) is
//! published directly as a v3 onion service — no external `tor` daemon, no control port, no
//! reverse proxy. `tachyon-tor` is pure Rust under `#![forbid(unsafe_code)]`, like this crate.
//! It builds circuits for its own services only: no SOCKS port, no exits, no relaying. Every
//! service circuit runs through a guard and a vanguards-lite second hop, and an Equi-X
//! proof-of-work defense is on by default. Read its [threat model](tachyon_tor#threat-model)
//! before relying on it: it has not had an independent audit.
//!
//! Add one with [`Server::onion`](crate::Server::onion). On first start the client fetches the
//! consensus, then builds introduction points and publishes the descriptor; that can take a few
//! minutes. The address appears in [`ServerInfo`](crate::ServerInfo) once an `HSDir` holds the
//! descriptor, as [`Reachability::Reachable`](crate::Reachability::Reachable).
//!
//! # Addresses
//!
//! The same `nickname` and data directory keep the same address across restarts: the keys file
//! `<data_dir>/<nickname>.key` is created on first run and reused. It uses C tor's
//! `hs_ed25519_secret_key` format, so a C tor service's key file can be copied in as is.
//!
//! # Crypto
//!
//! Tor runs on AWS-LC under `aws-lc-rs` and `fips`, and on glomar under `glomar` and `ring`
//! (*ring* lacks what Tor needs). Under AWS-LC, pure-Rust crates cover what it lacks: SHAKE-256,
//! Tor's Ed25519 key blinding and raw-digest RSA. Under `fips` that covers TLS on the onion
//! service, **not** the Tor transport.
//!
//! # Example
//!
//! ```rust,no_run
//! use axum::{Router, routing::get};
//! use tachyon_web::{Network, Server, ServerInfo};
//! use tachyon_web::tor::OnionConfig;
//!
//! async fn address(info: ServerInfo) -> String {
//!     info.endpoints()
//!         .into_iter()
//!         .find(|e| e.network == Network::Tor)
//!         .map(|e| e.url())
//!         .unwrap_or_default()
//! }
//!
//! # async fn run() -> Result<(), tachyon_web::Error> {
//! let app = Router::new().route("/", get(address));
//! Server::new(app)
//!     .onion(OnionConfig::new("my-service").data_dir("/var/lib/tachyon/tor"))
//!     .serve()
//!     .await
//! # }
//! ```
//!
//! # Tuning the client, or sharing one
//!
//! [`OnionConfig::tor_config`] sets introduction points, the proof-of-work defense, stream
//! limits and queue memory. Several onion services share one client through
//! [`OnionConfig::tor`], so they share its guards and directory:
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use axum::Router;
//! use tachyon_web::Server;
//! use tachyon_web::tor::{OnionConfig, Tor, TorConfig};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let config = TorConfig::new("/var/lib/tachyon/tor").with_intro_points(5);
//! let tor = Arc::new(Tor::start(config).await?);
//! Server::new(Router::new())
//!     .onion(OnionConfig::new("site-a").tor(tor.clone()))
//!     .onion(OnionConfig::new("site-b").tor(tor))
//!     .serve()
//!     .await?;
//! # Ok(())
//! # }
//! ```

mod config;
pub(crate) mod serve;

pub use config::OnionConfig;
pub use tachyon_tor::{Config as TorConfig, Tor};

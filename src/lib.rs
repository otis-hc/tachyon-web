//! A hardened server for [Axum](https://docs.rs/axum/0.8) apps: one app published over plain
//! HTTP, HTTPS, HTTP/3, a Tor `.onion` service and an I2P eepsite, under one set of
//! [`Limits`], one [`SecurityPolicy`] and one graceful shutdown.
//!
//! - The app stays Axum's: write it against your own `axum` 0.8 dependency (`Router`,
//!   extractors, middleware, Tower) and hand it to [`Server`] instead of `axum::serve`.
//! - Several certificates per endpoint, issued and renewed in-process.
//! - One crypto library per build, post-quantum key exchange in all of them.
//!
//! <div class="warning">
//!
//! `tachyon-tor` and `tachyon-i2p` have not been independently audited. Any 0.x minor release
//! may break the API.
//!
//! </div>
//!
//! # Quick start
//!
//! ```rust,no_run
//! use axum::{Router, routing::get};
//! use tachyon_web::Server;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), tachyon_web::Error> {
//!     let app = Router::new().route("/", get(|| async { "hello" }));
//!     Server::new(app).http("0.0.0.0:8080").serve().await
//! }
//! ```
//!
//! Every connection gets read, handshake and write-stall timeouts, body and concurrency
//! limits, Slowloris and HTTP/2 flow-control mitigations, host allow-listing and
//! forwarding-header hygiene, identically on every transport. [`Limits::max_body_size`] is
//! also the app's `DefaultBodyLimit`, so extractors and the wire agree on one number.
//!
//! # Transports
//!
//! Add transports to a [`Server`], then [`serve`](Server::serve) them:
//!
//! | Method | Serves | Feature |
//! |---|---|---|
//! | [`http(bind)`](Server::http) | HTTP/1.1, and h2c when [`SecurityPolicy::allow_h2c`] is set ¹ | — |
//! | `https(bind, tls)` | HTTP/1.1 and HTTP/2 over TLS; HTTP/3 on the same port with `http3` | `tls` |
//! | `redirect(bind)` | `308` to HTTPS, and ACME HTTP-01 answers ² | `tls` |
//! | `onion(config)` | a Tor v3 onion service ¹ | `tor` |
//! | `i2p(config)` | an I2P eepsite ¹ | `i2p` |
//!
//! ¹ Without `http1`, plaintext is h2c only: refused at start unless `allow_h2c` is set.\
//! ² Needs `http1`, as does `OnionConfig::tls_only`'s redirect.
//!
//! - `bind` is an address string, a `SocketAddr`, or a `TcpListener` you already bound.
//! - The whole configuration is checked, every clearnet listener bound and its certificates
//!   loaded before the first request. A mistake fails the start; there is no silent default.
//! - Onion and I2P certificates load once their address is published: it is one of their names.
//! - A TLS connection is served in the protocol ALPN negotiated (RFC 7301); without ALPN,
//!   HTTP/1.1.
//! - With the `webtransport` feature, every HTTP/3 endpoint also takes WebTransport sessions,
//!   routed like any request: see [`webtransport`].
//!
//! # Certificates
//!
//! A [`tls`] set holds any mix of Let's Encrypt, self-signed and provided certificates. Each
//! handshake gets the first one, in the order added, that the client can verify. TLS lets a
//! client name the algorithms it verifies, not the trust anchor it wants:
//!
//! - Put the certificate browsers must see first.
//! - Chrome does not verify P-521. No browser verifies ML-DSA yet. Those are for clients you
//!   control.
//!
//! The [`tls`] module covers selection, certificates for IP addresses, and `TlsPolicy`.
//!
//! ```rust,no_run
//! # #[cfg(feature = "acme")] {
//! use axum::{Router, routing::get};
//! use tachyon_web::tls::{Acme, KeyAlgorithm, Tls};
//! use tachyon_web::{Server, ServerInfo};
//!
//! async fn pins(info: ServerInfo) -> String {
//!     info.certificates()
//!         .iter()
//!         .map(|cert| format!("{:?} {}\n", cert.algorithm, cert.sha256_hex()))
//!         .collect()
//! }
//!
//! # async fn run() -> Result<(), tachyon_web::Error> {
//! let tls = Tls::new()
//!     .domains(["example.com"])
//!     .store("/var/lib/tachyon/tls")
//!     .acme(Acme::lets_encrypt().contact("admin@example.com"))
//!     .self_signed(KeyAlgorithm::MlDsa87);
//!
//! Server::new(Router::new().route("/.well-known/pins", get(pins)))
//!     .https("0.0.0.0:443", tls)
//!     .redirect("0.0.0.0:80")
//!     .serve()
//!     .await
//! # }
//! # }
//! ```
//!
//! # ACME
//!
//! With the `acme` feature, `Tls::acme` issues and renews certificates in-process (RFC 8555),
//! for DNS names and IP addresses (RFC 8738).
//!
//! - **Renewal:** when the CA's renewal information says to (RFC 9773), else two thirds through
//!   the lifetime. The new certificate is swapped into the running listener.
//! - **Rate limits:** a renewal names the certificate it replaces, which exempts it from Let's
//!   Encrypt's limits. A rate-limited order waits out the CA's `Retry-After`.
//! - **Cap:** a Let's Encrypt certificate is never kept past 45 days, whatever its profile.
//! - **Challenges:** HTTP-01 on the `redirect` listener by default.
//!   `Acme::challenge(AcmeChallenge::TlsAlpn01)` validates on port 443 instead (RFC 8737).
//! - **Account:** one the CA no longer knows, or has deactivated, is replaced. Its URL is
//!   logged as the CAA `accounturi` that lets only it issue for your names (RFC 8657).
//! - **Several per endpoint:** `Acme::domains` gives one certificate its own names, key and
//!   profile. A certificate two endpoints order is ordered and renewed once.
//! - **Status:** `ServerInfo::renewals` reports each certificate's expiry, next renewal and
//!   last error.
//! - **DNS:** the CA's name is looked up through the system resolver, or with the `dnscrypt`
//!   feature over `DNSCrypt` v2, so no plaintext DNS leaves the host. TLS already
//!   authenticates the CA, so this guards against a broken or tampered local resolver; it hides
//!   nothing the TLS handshake does not already name.
//!
//! | `AcmeProfile` | Let's Encrypt profile | Lifetime | Names |
//! |---|---|---|---|
//! | `TlsServer` (default) | `tlsserver` | 45 days | DNS |
//! | `ShortLived` | `shortlived` | 160 hours | DNS and IP addresses |
//! | `CaDefault` | `classic` | 90 days; 64 from 2027-02-10 | DNS |
//!
//! ## ACME in production
//!
//! Renewal retries on its own, never waiting past half of what is left of the certificate
//! being served. What it cannot fix is the deployment:
//!
//! - **Get one issuance through `Acme::lets_encrypt_staging()` first.** Production's rate
//!   limits can lock a misconfigured server out for a week.
//! - **Every A and AAAA record must reach this server.** Let's Encrypt validates over IPv6
//!   whenever a name has an AAAA record. Bind `[::]` (on Linux this also accepts IPv4 unless
//!   `net.ipv6.bindv6only=1`), or remove the AAAA record.
//! - **Don't filter the validation port by source IP.** Validation comes from several
//!   unpublished vantage points.
//! - **Keep `Tls::store` on persistent, backed-up storage.** It holds the account and the
//!   certificates. Losing it means re-registering and re-issuing, outside the renewal
//!   exemption from rate limits.
//! - **Give each process its own `Tls::store`.** Orders and registration are coordinated
//!   within a process, not across processes sharing a directory.
//! - **Monitor `ServerInfo::renewals`.** Alert when an entry has a `last_error` and its
//!   `not_after` is near; `RenewalStatus` shows a health check. Without `tracing` and a
//!   subscriber, ACME logs nothing.
//!
//! # What handlers see
//!
//! A [`ServerInfo`] extractor, or [`Server::info`] outside a handler, lists:
//!
//! - every [`Endpoint`] published, `.onion` and `.b32.i2p` addresses included as soon as each
//!   is known, with a [`Reachability`];
//! - every certificate served: chain, PEM, SHA-256 of the certificate and of its public key,
//!   algorithm, issuer, names, expiry, and the endpoints using it.
//!
//! Use it to render mirror links, publish pins, or bind fingerprints into an attestation
//! report.
//!
//! # Tor and I2P
//!
//! The [`tor`] feature runs an embedded `tachyon-tor` client; the [`i2p`] feature an embedded
//! `tachyon-i2p` router. Both are pure Rust under `#![forbid(unsafe_code)]`, need no external
//! daemon, and sit beside clearnet listeners, each with its own optional TLS set. The first
//! start takes a few minutes before the address appears. Their module docs cover addresses,
//! key files, crypto, and the threat models to read before relying on them.
//!
//! # Feature flags
//!
//! | Flag | Default | Enables |
//! |---|---|---|
//! | `http1` | on | HTTP/1.1 |
//! | `http2` | on | HTTP/2 over TLS, and h2c when [`SecurityPolicy::allow_h2c`] is set |
//! | `tracing` | | transport-layer `tracing` events; nothing is emitted without a subscriber |
//! | `tls` | | TLS 1.3 via `rustls`, and self-signed certificates. Needs a provider |
//! | `aws-lc-rs` | | provider: AWS-LC |
//! | `fips` | | provider: AWS-LC's FIPS 140-3 Level 1 module in approved mode, and the restricted TLS policy |
//! | `glomar` | | provider: [glomar](https://docs.rs/glomar), pure-Rust and constant-time |
//! | `tls12-legacy` | | TLS 1.2 as well, for clients without 1.3 |
//! | `http3` | | HTTP/3 over QUIC beside every HTTPS endpoint, via `quinn` and `h3` |
//! | `webtransport` | | `http3`, and WebTransport sessions over it (see [`webtransport`]) |
//! | `acme` | | in-process ACME issuance and renewal (see [ACME](#acme)) |
//! | `dnscrypt` | | `acme`, resolving the CA over `DNSCrypt` v2 via public resolvers. Its crypto is glomar's, outside any `fips` boundary |
//! | `tor` | | Tor v3 onion services. Needs a provider |
//! | `i2p` | | I2P eepsites. Needs a provider |
//! | `ja4` | | the JA4 fingerprint of each TLS connection's `ClientHello`, on each of its requests |
//!
//! - At least one of `http1` and `http2` must stay enabled; disabling both is a `compile_error!`.
//! - Axum's own features (`json`, `ws`, `macros`, …) go on your `axum` dependency.
//!
//! ## Crypto providers
//!
//! `tls` (and everything that implies it), `tor` and `i2p` need exactly one provider; none, or
//! two, is a `compile_error!`. Each provider enables `tls`, so `features = ["glomar", "http3"]`
//! is a complete HTTPS and HTTP/3 build. `fips` is `aws-lc-rs` in FIPS mode and may be combined
//! with it.
//!
//! One library does all of a build's crypto: TLS, QUIC packet protection, QUIC reset and token
//! keys, certificate and CSR keys and signatures, and fingerprints. What it cannot do is not
//! nameable (a `fips` build has no `KeyExchange::MlKem768`), so the provider is the build's
//! compliance profile.
//!
//! | | `aws-lc-rs` | `fips` | `glomar` |
//! |---|:---:|:---:|:---:|
//! | ML-KEM hybrids, ECDHE P-384 | ✓ | ✓ | ✓ |
//! | ECDHE P-521 | | | ✓ |
//! | ML-KEM alone | ✓ | | ✓ |
//! | ChaCha20-Poly1305 | ✓ | | ✓ |
//! | Stateless session tickets, keys erased on schedule | | | ✓ |
//!
//! Every build has the same default floor; a policy may name groups and ciphers below it:
//!
//! - **Key exchange:** P-384 (and P-521 under `glomar`), or a post-quantum hybrid. X25519 and
//!   P-256 appear only inside the ML-KEM-768 hybrids, unless a policy opts into them alone.
//! - **Certificates:** ECDSA P-384/P-521 or ML-DSA. A provided P-256 or Ed25519 certificate is
//!   refused; RSA is accepted. ACME accounts sign with ES384.
//! - **Ciphers:** 256-bit keys, unless a policy opts into AES-128-GCM. QUIC Initial and
//!   Retry packets stay AES-128-GCM under published keys, as RFC 9001 requires.
//! - **Key material** this crate copies is wiped on drop by the provider's own zeroizer:
//!   glomar's under `glomar`, the `zeroize` crate under AWS-LC.
//!
//! A build links only its provider's library; `quinn` runs on it too, QUIC Retry's integrity
//! tag included. The exceptions are `tor` and `i2p`: under AWS-LC, pure-Rust crates cover what
//! it lacks (see their Crypto sections). Under `fips`, neither the Tor nor the I2P transport is
//! therefore FIPS-approved; TLS on the onion service and eepsite is.
//!
#![cfg_attr(feature = "tls", doc = "[`tls`]: crate::tls")]
#![cfg_attr(
    not(feature = "tls"),
    doc = "[`tls`]: https://docs.rs/tachyon-web/latest/tachyon_web/tls/"
)]
#![cfg_attr(feature = "tor", doc = "[`tor`]: crate::tor")]
#![cfg_attr(
    not(feature = "tor"),
    doc = "[`tor`]: https://docs.rs/tachyon-web/latest/tachyon_web/tor/"
)]
#![cfg_attr(feature = "i2p", doc = "[`i2p`]: crate::i2p")]
#![cfg_attr(
    not(feature = "i2p"),
    doc = "[`i2p`]: https://docs.rs/tachyon-web/latest/tachyon_web/i2p/"
)]
#![cfg_attr(
    feature = "webtransport",
    doc = "[`webtransport`]: crate::webtransport"
)]
#![cfg_attr(
    not(feature = "webtransport"),
    doc = "[`webtransport`]: https://docs.rs/tachyon-web/latest/tachyon_web/webtransport/"
)]
#![forbid(unsafe_code, elided_lifetimes_in_paths)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(clippy::multiple_crate_versions)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

macro_rules! telemetry_debug {
    ($($arg:tt)*) => {{
        #[cfg(feature = "tracing")]
        tracing::debug!($($arg)*);
        #[cfg(not(feature = "tracing"))]
        let _ = format_args!($($arg)*);
    }};
}
macro_rules! telemetry_info {
    ($($arg:tt)*) => {{
        #[cfg(feature = "tracing")]
        tracing::info!($($arg)*);
        #[cfg(not(feature = "tracing"))]
        let _ = format_args!($($arg)*);
    }};
}
macro_rules! telemetry_warn {
    ($($arg:tt)*) => {{
        #[cfg(feature = "tracing")]
        tracing::warn!($($arg)*);
        #[cfg(not(feature = "tracing"))]
        let _ = format_args!($($arg)*);
    }};
}
macro_rules! telemetry_error {
    ($($arg:tt)*) => {{
        #[cfg(feature = "tracing")]
        tracing::error!($($arg)*);
        #[cfg(not(feature = "tracing"))]
        let _ = format_args!($($arg)*);
    }};
}
pub(crate) use {telemetry_debug, telemetry_error, telemetry_info, telemetry_warn};

#[cfg(all(
    any(feature = "tls", feature = "tor", feature = "i2p"),
    not(any(feature = "aws-lc-rs", feature = "glomar"))
))]
compile_error!(
    "`tls`, `tor` and `i2p` need a crypto provider: enable one of the `aws-lc-rs`, `fips` or `glomar` features"
);

#[cfg(all(feature = "aws-lc-rs", feature = "glomar"))]
compile_error!("the crypto providers `aws-lc-rs` (or `fips`) and `glomar` are mutually exclusive");

#[cfg(not(any(feature = "http1", feature = "http2")))]
compile_error!(
    "tachyon-web requires at least one of the \"http1\" or \"http2\" features to serve anything"
);

#[cfg(all(
    doctest,
    feature = "http1",
    feature = "http2",
    feature = "acme",
    feature = "tor",
    feature = "i2p",
))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

mod error;
mod info;
mod server;
#[cfg(feature = "tls")]
pub mod tls;

pub use error::Error;
pub use info::{Endpoint, Network, Reachability, ServerInfo};
#[cfg(feature = "webtransport")]
pub use server::h3::webtransport;
#[cfg(feature = "i2p")]
pub use server::i2p;
#[cfg(feature = "tor")]
pub use server::tor;
pub use server::{Bind, IpNetwork, Limits, SecurityPolicy, Serve, Server};

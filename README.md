# Tachyon-Web

[![Crates.io](https://img.shields.io/crates/v/tachyon-web.svg)](https://crates.io/crates/tachyon-web)
[![Docs.rs](https://img.shields.io/docsrs/tachyon-web)](https://docs.rs/tachyon-web)
[![License](https://img.shields.io/badge/license-0BSD%20OR%20Apache--2.0-8da0cb.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](#minimum-supported-rust-version)

A hardened server for [Axum](https://github.com/tokio-rs/axum) apps. Write the app against
your own `axum` 0.8 dependency, then hand it to `tachyon_web::Server` instead of
`axum::serve`: it publishes over HTTP, HTTPS, HTTP/3, Tor and I2P under one set of limits,
one security policy and one graceful shutdown.

> [!CAUTION]
> `tachyon-tor` and `tachyon-i2p` have not been independently audited. Any 0.x minor
> release may break the API.

## Features

- **One app, every transport:** plain HTTP, HTTPS, HTTP/3, a Tor v3 `.onion` service and an
  I2P eepsite, from one `Server`.
- **WebTransport:** streams and datagrams to browsers over HTTP/3, accepted in an ordinary
  Axum handler.
- **Hardening on by default:** read, handshake and write-stall timeouts, body and
  concurrency limits, Slowloris and HTTP/2 flow-control mitigations, host allow-listing,
  forwarding-header hygiene. The same on every transport.
- **Several certificates per endpoint:** Let's Encrypt, self-signed ECDSA and ML-DSA, or
  your own. Each handshake gets the first one the client can verify.
- **In-process ACME:** issuance and renewal for DNS names and IP addresses, down to 6-day
  certificates. No certbot.
- **Embedded Tor and I2P:** pure-Rust client and router, no external daemon.
- **One crypto library per build:** AWS-LC, AWS-LC FIPS, or pure-Rust
  [glomar](https://crates.io/crates/glomar). Post-quantum key exchange in every build.
- **Server metadata for handlers:** published addresses and certificate fingerprints, as a
  `ServerInfo` extractor.

## Install

```toml
[dependencies]
axum = "0.8"
tokio = { version = "1", features = ["full"] }

[dependencies.tachyon-web]
version = "0.6"
features = ["glomar", "http3", "acme"]
```

## Quick start

```rust,no_run
use axum::{Router, response::Html, routing::get};
use tachyon_web::Server;

async fn hello() -> Html<&'static str> {
    Html("<h1>Hello from Axum!</h1>")
}

#[tokio::main]
async fn main() -> Result<(), tachyon_web::Error> {
    let app = Router::new().route("/", get(hello));

    Server::new(app)
        .http("0.0.0.0:8080")
        .serve()
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}
```

## HTTPS with several certificates

Browsers get the Let's Encrypt certificate. Clients that offer ML-DSA, or only P-521, get
the self-signed ones. `/.well-known/pins` lists every fingerprint.

```rust,no_run
use axum::{Router, routing::get};
use tachyon_web::tls::{Acme, KeyAlgorithm, Tls};
use tachyon_web::{Server, ServerInfo};

async fn pins(info: ServerInfo) -> String {
    info.certificates()
        .iter()
        .map(|c| format!("{:?} {}\n", c.algorithm, c.sha256_hex()))
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), tachyon_web::Error> {
    let acme = Acme::lets_encrypt().contact("admin@example.com");
    let tls = Tls::new()
        .domains(["example.com"])
        // Keys persist, so pins stay valid across restarts.
        .store("/var/lib/tachyon/tls")
        .acme(acme)
        .self_signed(KeyAlgorithm::MlDsa87)
        .self_signed(KeyAlgorithm::EcdsaP521);

    let app = Router::new().route("/.well-known/pins", get(pins));
    Server::new(app)
        .https("0.0.0.0:443", tls)
        .redirect("0.0.0.0:80")
        .serve()
        .await
}
```

Order matters: put the certificate browsers must see first. See
[Several certificates on one endpoint](https://docs.rs/tachyon-web/latest/tachyon_web/tls/#several-certificates-on-one-endpoint).

## Feature flags

| Flag | Default | Enables |
|---|---|---|
| `http1` | on | HTTP/1.1 |
| `http2` | on | HTTP/2; h2c when `allow_h2c` is set |
| `tracing` | | `tracing` events |
| `tls` | | TLS 1.3 via `rustls`; needs a provider |
| `aws-lc-rs` | | provider: AWS-LC |
| `fips` | | provider: AWS-LC FIPS 140-3 module |
| `glomar` | | provider: pure-Rust glomar |
| `tls12-legacy` | | TLS 1.2 as well |
| `http3` | | HTTP/3 beside every HTTPS endpoint |
| `webtransport` | | `http3`, and WebTransport sessions over it |
| `acme` | | in-process ACME issuance and renewal |
| `dnscrypt` | | `acme`, resolving the CA over DNSCrypt v2 |
| `tor` | | Tor v3 onion services; needs a provider |
| `i2p` | | I2P eepsites; needs a provider |
| `ja4` | | JA4 fingerprint of each TLS client |

Pick exactly one provider when using `tls`, `tor` or `i2p`. Each provider enables `tls`.
Axum's own features (`json`, `ws`, `macros`, …) go on your `axum` dependency.

## Docs

- [Transports](https://docs.rs/tachyon-web/latest/tachyon_web/#transports):
  `.http`, `.https`, `.redirect`, `.onion`, `.i2p`.
- [ACME](https://docs.rs/tachyon-web/latest/tachyon_web/#acme): profiles, challenges,
  running it in production.
- [Feature flags](https://docs.rs/tachyon-web/latest/tachyon_web/#feature-flags) and
  [crypto providers](https://docs.rs/tachyon-web/latest/tachyon_web/#crypto-providers).
- [`tls`](https://docs.rs/tachyon-web/latest/tachyon_web/tls/): certificate selection,
  certificates for IP addresses, `TlsPolicy`.
- [`webtransport`](https://docs.rs/tachyon-web/latest/tachyon_web/webtransport/):
  sessions, origins, browser support.
- [`tor`](https://docs.rs/tachyon-web/latest/tachyon_web/tor/) and
  [`i2p`](https://docs.rs/tachyon-web/latest/tachyon_web/i2p/): addresses, crypto, threat
  models.

## Examples

Run one with `cargo run --example <name>`. Each file's header lists the features it needs
and the commands to try it.

| Example | Shows |
|---|---|
| [`hello_world`](https://tee-git.com/hacer-bark/tachyon-web/blob/main/examples/hello_world.rs) | extractors, graceful shutdown |
| [`hardened_server`](https://tee-git.com/hacer-bark/tachyon-web/blob/main/examples/hardened_server.rs) | host allow-list, proxy trust, limits |
| [`self_signed_https`](https://tee-git.com/hacer-bark/tachyon-web/blob/main/examples/self_signed_https.rs) | HTTPS, HTTP/3 and a redirect |
| [`lets_encrypt`](https://tee-git.com/hacer-bark/tachyon-web/blob/main/examples/lets_encrypt.rs) | production certificates, renewed in-process |
| [`multi_cert`](https://tee-git.com/hacer-bark/tachyon-web/blob/main/examples/multi_cert.rs) | Let's Encrypt, ML-DSA and pinned P-521 |
| [`webtransport`](https://tee-git.com/hacer-bark/tachyon-web/blob/main/examples/webtransport.rs) | a stream and datagram echo, with its web page |
| [`onion_i2p_server`](https://tee-git.com/hacer-bark/tachyon-web/blob/main/examples/onion_i2p_server.rs) | clearnet, Tor and I2P with mirror links |

## Minimum supported Rust version

Rust 1.95. Raising it is not a breaking change, and is noted in the changelog.

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

---

The name: a tachyon is a hypothetical particle faster than anything that could catch it.

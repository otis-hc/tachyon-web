# Tachyon-Web

[![Crates.io](https://img.shields.io/crates/v/tachyon-web.svg)](https://crates.io/crates/tachyon-web)
[![Docs.rs](https://img.shields.io/docsrs/tachyon-web)](https://docs.rs/tachyon-web)
[![License](https://img.shields.io/badge/license-0BSD%20OR%20Apache--2.0-8da0cb.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](#minimum-supported-rust-version)

Tachyon-Web serves an [Axum](https://github.com/tokio-rs/axum) app. Write the app against your
own `axum` 0.8 dependency exactly as you already would — `Router`, extractors, middleware and Tower
all stay Axum's — and hand it to `tachyon_web::Server` instead of `axum::serve`.

What Tachyon adds is everything *around* the app: the transport layer. TLS 1.3 with several
certificates per endpoint (Let's Encrypt, self-signed ECDSA and ML-DSA, or your own), HTTP/3,
in-process ACME, and first-class Tor `.onion` and I2P `.i2p` publishing — all under one set of
limits, one security policy and one graceful shutdown. One crate instead of an Axum app plus a
reverse proxy plus a certbot cron job plus a separate onion-service setup.

## Why "Tachyon"

Not speed — a tachyon is a hypothetical particle that has never been observed, by design faster
than the fastest thing that could ever catch it. That's the property being named here: traffic
this crate serves over Tor or I2P is architecturally hard to pin to a physical origin. Nothing
in this project claims to outrun anyone; it claims to be difficult to catch.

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

Every connection gets read, handshake and write-stall timeouts, body and concurrency limits,
Slowloris and HTTP/2 flow-control mitigations, host allow-listing and forwarding-header hygiene —
identically on every transport. `Limits::max_body_size` is also applied as the app's
`DefaultBodyLimit`, so extractors and the wire agree on one number.

## One rule for every transport

Add transports, then `serve()`:

| Method | Serves | Feature |
|---|---|---|
| `.http(bind)` | HTTP/1.1 (+ h2c when allowed) | *(always)* |
| `.https(bind, tls)` | HTTP/1.1 + HTTP/2 over TLS, + HTTP/3 on the same port with `http3` | `tls` |
| `.redirect(bind)` | `308` to HTTPS, and ACME HTTP-01 answers | `tls` |
| `.onion(config)` | a Tor v3 onion service | `tor` |
| `.i2p(config)` | an I2P eepsite | `i2p` |

`bind` is an address string, a `SocketAddr`, or a `TcpListener` you already bound. The whole
configuration is checked, every clearnet listener bound and its certificates loaded before the
first request is served; a mistake fails the start, never a silent default. Onion and I2P
certificates load once their address is published, since it is one of their names.

## HTTPS with several certificates

A `Tls` set holds any mix of Let's Encrypt, self-signed and provided certificates. Each handshake
gets the first one, in the order added, that the client can verify:

```rust,no_run
use axum::{Router, routing::get};
use tachyon_web::tls::{Acme, KeyAlgorithm, Tls};
use tachyon_web::{Server, ServerInfo};

async fn pins(info: ServerInfo) -> String {
    info.certificates()
        .iter()
        .map(|cert| format!("{:?} {}\n", cert.algorithm, cert.sha256_hex()))
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), tachyon_web::Error> {
    let tls = Tls::new()
        .domains(["example.com"])
        .store("/var/lib/tachyon/tls") // keys persist, so pins stay valid
        .acme(Acme::lets_encrypt().contact("admin@example.com")) // browsers: CA-trusted P-384
        .self_signed(KeyAlgorithm::MlDsa87) // clients that offer ML-DSA
        .self_signed(KeyAlgorithm::EcdsaP521); // pinning clients that offer only P-521

    Server::new(Router::new().route("/.well-known/pins", get(pins)))
        .https("0.0.0.0:443", tls)
        .redirect("0.0.0.0:80")
        .serve()
        .await
}
```

## Short-lived certificates

ACME certificates renew in-process when the CA's renewal information
([RFC 9773](https://www.rfc-editor.org/rfc/rfc9773)) says to, or two thirds through their
lifetime when it has none. Renewals name the certificate they replace, which exempts them from
Let's Encrypt's rate limits; a rate-limited order waits out the CA's `Retry-After`. A Let's
Encrypt certificate is never kept past 45 days: one ordered under a longer profile is renewed as
if it were 45 days long. Any lifetime works with no tuning:

| `AcmeProfile` | Let's Encrypt profile | Lifetime | Names |
|---|---|---|---|
| `TlsServer` (default for `Acme::lets_encrypt`) | `tlsserver` | 45 days | DNS |
| `ShortLived` | `shortlived` | 160 hours | DNS and IP addresses |
| `CaDefault` | `classic` | 90 days, 64 from 2027-02-10 | DNS |

```rust,no_run
use tachyon_web::tls::{Acme, AcmeProfile, Tls};

// A browser-trusted certificate for a bare IP address, renewed every few days.
let tls = Tls::new()
    .domains(["203.0.113.7"])
    .store("/var/lib/tachyon/tls")
    .acme(Acme::lets_encrypt().profile(AcmeProfile::ShortLived));
```

`Acme::domains` gives one certificate its own names, so an endpoint can carry several, each with
its own key and profile. A client dialing an IP address sends no SNI and gets the certificate
for an address; the handshake doesn't say which one, so an IPv4 and an IPv6 certificate go on
separate endpoints, each bound to its address. A certificate both endpoints order is ordered
and renewed once.

```rust,no_run
use tachyon_web::Server;
use tachyon_web::tls::{Acme, AcmeProfile, Tls};

let tls = |ip: &str| {
    Tls::new()
        .store("/var/lib/tachyon/tls")
        .acme(Acme::lets_encrypt().domains(["example.com"])) // 45 days, P-384
        .acme(Acme::lets_encrypt().profile(AcmeProfile::ShortLived).domains([ip])) // 6 days
};
let server = Server::new(axum::Router::new())
    // Behind a cloud's 1:1 NAT, bind the private address instead; the certificate still
    // names the public one.
    .https("203.0.113.7:443", tls("203.0.113.7"))
    .https("[2001:db8::7]:443", tls("2001:db8::7"))
    .redirect("[::]:80");
```

Names are validated over HTTP-01 on the `.redirect` listener by default.
`Acme::challenge(AcmeChallenge::TlsAlpn01)` validates on port 443 instead
([RFC 8737](https://www.rfc-editor.org/rfc/rfc8737)), with no port-80 listener. An account the CA
no longer knows, or has deactivated, is replaced by a new one. The account URL is logged as the
CAA record that lets only it issue for your names ([RFC 8657](https://www.rfc-editor.org/rfc/rfc8657)),
and `ServerInfo::renewals` reports it with each certificate's expiry, next renewal and last error.

### ACME in production

Renewal retries on its own, never waiting past half of what is left of the certificate being
served. What it cannot fix is the deployment:

- **Get one issuance through `Acme::lets_encrypt_staging()` first.** Production's rate limits
  can lock a misconfigured server out for a week.
- **Every A *and* AAAA record must reach this server.** Let's Encrypt validates over IPv6
  whenever a name has an AAAA record. Bind `[::]` (on Linux this also accepts IPv4 unless
  `net.ipv6.bindv6only=1`), or remove the AAAA record.
- **Don't filter the validation port by source IP.** Validation comes from several unpublished
  vantage points.
- **Keep `Tls::store` on persistent, backed-up storage.** It holds the account and the
  certificates. Losing it means re-registering and re-issuing, outside the renewal exemption
  from rate limits. Give each running process its own: orders and account registration are
  coordinated within a process, not across processes sharing a directory.
- **Monitor `ServerInfo::renewals`.** Alert when an entry has a `last_error` and its `not_after`
  is near; the `RenewalStatus` docs show a health check. Without the `tracing` feature and a
  subscriber, ACME logs nothing.

TLS lets a client say which *algorithms* it verifies, not which *trust anchor* it wants — so a
browser that verifies P-521 would get a pinned P-521 certificate placed before the CA-issued one,
and reject it. Put what browsers must see first. Chrome does not verify P-521 at all, and no
browser verifies ML-DSA yet; those are for clients you control. See
[`examples/multi_cert.rs`](examples/multi_cert.rs).

## What the app can see

Handlers take a `ServerInfo` argument: every endpoint the server has published — including
`.onion` and `.b32.i2p` addresses, as soon as each network publishes them — and every certificate
it serves, with its chain, PEM, SHA-256 of the certificate and of its public key, algorithm,
issuer, names, expiry and the endpoints using it. Render mirror links, publish pins, or bind the
fingerprints into an attestation report. A `.onion` or `.b32.i2p` address is listed as soon as
it is known, with a `Reachability` saying whether its network confirms it reachable yet;
`Server::info()` returns the same handle for code outside a handler.

## Tor and I2P

The same app publishes as a Tor v3 onion service (on the embedded
[`tachyon-tor`](https://crates.io/crates/tachyon-tor) client) or an I2P eepsite (on the embedded
[`tachyon-i2p`](https://crates.io/crates/tachyon-i2p) router) with no external daemon, control
port or SAM/BOB bridge — alongside clearnet listeners, and each with its own optional `Tls` set.
See [`examples/onion_i2p_server.rs`](examples/onion_i2p_server.rs).

Both stacks are pure Rust under `#![forbid(unsafe_code)]`. The Tor client builds circuits for
its own services only — no SOCKS port, no exits, no relaying — through a guard and a
vanguards-lite second hop, with an Equi-X proof-of-work defense on by default. Its key file
uses C tor's `hs_ed25519_secret_key` format, so an existing C tor service keeps its address.
The address appears once an `HSDir` holds the descriptor, which can take a few minutes on a
first start. The I2P router runs hidden: it only dials out, relays nothing, and reaches the
network through a few long-lived guards. Eepsites publish an encrypted `LeaseSet2` under a
56-character `.b32.i2p` address by default, and prefer ML-KEM-768 + X25519. The first start
reseeds over HTTPS and builds tunnels, so the address appears after a few minutes. Neither
`tachyon-tor` nor `tachyon-i2p` has been audited: read their threat models, linked from the
`tachyon_web::tor` and `tachyon_web::i2p` module docs, before using them for anything
security-sensitive.

## Examples

Run any example with `cargo run --example <name>`; each file's header lists the features it needs
and the commands to exercise it.

| Example | Shows |
|---|---|
| [`hello_world.rs`](examples/hello_world.rs) | path/query/JSON extraction, graceful shutdown |
| [`hardened_server.rs`](examples/hardened_server.rs) | host allow-listing, reverse-proxy trust, response hardening, limits — with `curl` commands for each rejection |
| [`self_signed_https.rs`](examples/self_signed_https.rs) | HTTPS + HTTP/3 + redirect with two self-signed algorithms |
| [`lets_encrypt.rs`](examples/lets_encrypt.rs) | production certificates issued and renewed in-process |
| [`multi_cert.rs`](examples/multi_cert.rs) | Let's Encrypt + ML-DSA + pinned P-521 on one endpoint, fingerprints published |
| [`onion_i2p_server.rs`](examples/onion_i2p_server.rs) | clearnet, Tor and I2P at once, with mirror links rendered from `ServerInfo` |

## Feature flags

Axum's own features (`json`, `ws`, `macros`, …) belong on your `axum` dependency. Tachyon's:

| Flag | Default | Enables |
|---|---|---|
| `http1` | on | HTTP/1.1 |
| `http2` | on | HTTP/2 over TLS, and h2c when `SecurityPolicy::allow_h2c` is set |
| `tracing` | | transport-layer `tracing` events; nothing is emitted without a subscriber |
| `tls` | | TLS 1.3 via `rustls`, and self-signed certificates. Needs one crypto provider, below |
| `aws-lc-rs` | | provider: AWS-LC — post-quantum key exchange, ECDSA and ML-DSA certificates |
| `fips` | | provider: AWS-LC's FIPS 140-3 Level 1 module in approved mode, and the restricted TLS policy |
| `glomar` | | provider: [glomar](https://crates.io/crates/glomar) — pure-Rust, constant-time, post-quantum included |
| `tls12-legacy` | | additionally offer TLS 1.2, for clients without 1.3 |
| `http3` | | HTTP/3 over QUIC beside every HTTPS endpoint, via [`quinn`](https://crates.io/crates/quinn) and [`h3`](https://crates.io/crates/h3) |
| `acme` | | in-process ACME (Let's Encrypt, or any RFC 8555 CA) issuance and ARI-driven renewal, for DNS names and IP addresses |
| `tor` | | Tor v3 onion services via the embedded pure-Rust [`tachyon-tor`](https://crates.io/crates/tachyon-tor) client. Needs a provider — see [Tor and I2P](#tor-and-i2p) |
| `i2p` | | I2P eepsites via the embedded pure-Rust `tachyon-i2p` router. Needs a provider — see [Tor and I2P](#tor-and-i2p) |
| `ja4` | | the JA4 fingerprint of every TLS connection's `ClientHello`, on each of its requests (`tls::Ja4`) |

At least one of `http1`/`http2` must stay enabled; disabling both is a `compile_error!`.

### Crypto providers

`tls` (and everything that implies it), `tor` and `i2p` need exactly one provider; none, or two, is a
`compile_error!`. Each provider enables `tls` itself, so `features = ["glomar", "http3"]` is a
complete HTTPS + HTTP/3 build. `fips` is `aws-lc-rs` in FIPS mode and may be combined with it.

One library does all of a build's crypto: TLS, QUIC packet protection, QUIC reset and token
keys, certificate and CSR keys and signatures, and fingerprints. What it cannot do is not
nameable — a `fips` build has no `KeyExchange::MlKem768` — so the provider is the build's
compliance profile.

Every build has the same floor: classical crypto at the P-384 level, or a post-quantum hybrid.
Classical key exchange is P-384 (and P-521 under `glomar`); X25519 and P-256 appear only inside
the ML-KEM-768 hybrids. Certificates are ECDSA P-384/P-521 or ML-DSA, ACME accounts sign with
ES384, and ciphers have 256-bit keys. A provided certificate with a P-256 or Ed25519 key is
refused; RSA is accepted. QUIC Initial and Retry packets stay AES-128-GCM under published keys,
as RFC 9001 requires.

| | `aws-lc-rs` | `fips` | `glomar` |
|---|:---:|:---:|:---:|
| ML-KEM-768 hybrids, ECDHE P-384 | ✓ | ✓ | ✓ |
| `SECP384R1MLKEM1024`, ECDHE P-521 | | | ✓ |
| ML-KEM alone | ✓ | | ✓ |
| ChaCha20-Poly1305 | ✓ | | ✓ |
| Stateless session tickets, keys erased on schedule | | | ✓ |

A build links only its provider's library: `quinn` runs on the provider too, QUIC Retry's
integrity tag included. The exceptions are `tor` and `i2p`, which run on AWS-LC under
`aws-lc-rs` and `fips`, and on glomar under `glomar`.
Under AWS-LC, pure-Rust crates cover what it lacks: `sha3`, `curve25519-dalek` and `rsa` for
Tor (SHAKE-256, Ed25519 key blinding, raw-digest RSA), and `curve25519-dalek`, `crypto-bigint`,
`chacha20`, `rsa` and `siphasher` for I2P (Elligator2, Red25519 blinding, raw ChaCha20, reseed
RSA, SipHash). Under `fips`, neither the Tor nor the I2P transport is therefore FIPS-approved;
TLS on the onion service and eepsite is.

## Minimum supported Rust version

Rust 1.95. Raising it is not a breaking change, and is noted in the changelog.

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [0.1.0] - 2026-11-09

### Added

- `ja4` feature: the JA4 TLS client fingerprint of every connection, as `tls::Ja4`, in each
  request's extensions and as an extractor (`Ja4`, or `Option<Ja4>`). Taken from the
  `ClientHello` on HTTPS, HTTP/3 (`q` prefix) and TLS over Tor and I2P, and computed by the
  [`ja4`](https://crates.io/crates/ja4) crate on the build's crypto provider; plaintext
  connections have none.
- ACME renewal information (ARI, RFC 9773): renewal happens at a random instant in the CA's
  suggested window, re-polled as its `Retry-After` asks, and renewal orders name the certificate
  they replace, which exempts them from Let's Encrypt's rate limits. Without ARI, renewal falls
  two thirds through the lifetime; either way, never later than five sixths.
- ACME certificate profiles (`draft-ietf-acme-profiles`): `Acme::profile` and `AcmeProfile`
  (`TlsServer`, `ShortLived`, `CaDefault`, `Named`). A profile the CA's directory does not list
  fails the order instead of falling back to another lifetime.
- ACME certificates for IP addresses (RFC 8738), under `AcmeProfile::ShortLived` (Let's
  Encrypt's 160-hour `shortlived` profile). IPv6 identifiers are ordered in RFC 5952 form.
- `CertificateInfo::not_before`.
- ACME TLS-ALPN-01 (RFC 8737, and RFC 8738 §6 for IP addresses):
  `Acme::challenge(AcmeChallenge::TlsAlpn01)` validates on the HTTPS listener itself, so ACME no
  longer needs a `.redirect` listener on port 80. A client offering only `acme-tls/1` is served
  the pending challenge certificate or fails the handshake; the connection closes once the
  handshake is done.
- `ServerInfo::renewals` and `RenewalStatus`: each ACME certificate's account URL, next order
  time and last error. The account URL is also logged as a ready-made CAA record
  (`0 issue "<CA>; accounturi=<URL>"`, RFC 8657), the CA's name taken from its directory.
- An ACME account the CA reports unknown or no longer valid (`accountDoesNotExist`, or
  `unauthorized` confirmed by fetching the account) is replaced: a new account is registered
  and cached, and the order retried once without `replaces`.
- Re-export `I2pRouter`, `RouterConfig`, `Encryption` and `Reseed` from `tachyon_web::i2p`, so
  configuring an eepsite needs no direct `tachyon-i2p` dependency.
- `I2pConfig::router_config`, for the router's tunnels, encryption types, lease set type and
  reseed sources.
- Crypto provider features `aws-lc-rs`, `ring` and `glomar` (via `glomar-rustls`), beside
  `fips`. `tls` needs exactly one; none or two is a `compile_error!`. Each enables `tls`.
- `KeyExchange::Secp384r1MlKem1024` (`SECP384R1MLKEM1024`), under `glomar`.
- `Limits::anonymous_share`: the percentage of `max_connections` and `max_tls_handshakes` the Tor
  and I2P transports may hold together beside a clearnet transport. Default: 50.

### Changed

- **Breaking:** `i2p` runs on `tachyon-i2p` 0.1, a pure-Rust I2P router under
  `#![forbid(unsafe_code)]`, replacing the `libi2pd` C++ router behind `i2pd-sys`. No C, C++ or
  Boost is linked any more, and `i2p` no longer sits outside the crate's `forbid(unsafe_code)`
  guarantee. The router runs hidden: it only dials out over NTCP2, relays nothing, and keeps
  long-lived guards in its data directory.
  - Eepsites publish an encrypted `LeaseSet2` by default, under a 56-character `.b32.i2p`
    address, so an existing eepsite's address changes.
    `RouterConfig::with_encrypted_lease_set(false)` keeps the 52-character one. Keys files stay
    at `<data_dir>/<nickname>.keys` and are reused; only Ed25519 keys (the old default) load.
  - The address is published once the first tunnels are up, not when the destination is
    created; the first start reseeds and can take a few minutes.
  - `i2p` needs a crypto provider feature; without one, `tachyon-i2p` fails to build. I2P runs on
    AWS-LC under `aws-lc-rs`/`fips` and on glomar under `ring`/`glomar`; glomar is always
    linked for what AWS-LC lacks. `tracing` also enables `tachyon-i2p`'s logs.
  - `I2pConfig::router` takes an `Arc<I2pRouter>`; `data_dir` now sets the router's data
    directory, which also holds its peer cache. `I2pRouter::start` takes a `RouterConfig`.
  - Removed `I2pConfig::signature_type` and `I2pConfig::encryption_types`, and the
    `CryptoType`/`SigType` re-exports: destinations are Ed25519 only, and encryption types are
    set per router with `RouterConfig::with_encryption`.
- **Breaking:** `Acme::lets_encrypt` and `Acme::lets_encrypt_staging` order 45-day `tlsserver`
  certificates instead of the 90-day default. The profile is part of the certificate cache key,
  so the first start after upgrading orders one new certificate. `AcmeProfile::CaDefault` keeps
  the old cache and lifetime (64 days from 2027-02-10).
- Let's Encrypt certificates (`Acme::lets_encrypt`, `Acme::lets_encrypt_staging`) are renewed
  as if they lived at most 45 days, whatever the profile: a 90-day `classic` certificate is
  replaced by day 37½ at the latest, ahead of the CA/Browser Forum's falling lifetime caps.
- A failed ACME order waits at least the CA's `Retry-After` (delay-seconds or IMF-fixdate, held
  to at most 7 days) before the next attempt, instead of only the exponential backoff; a
  rate-limited renewal-information poll waits it out too.
- ACME no longer renews at a fixed 30 days before expiry with a daily check: the renewal loop
  sleeps until the scheduled renewal or the next renewal-information poll, so 6-day
  certificates renew on time. A certificate that is due as soon as it is issued (a clock
  running ahead) is logged and retried with the failure backoff, not re-ordered back to back.
- `fips` builds can negotiate `X25519MLKEM768`, and now prefer it: the hybrid browsers offer
  for post-quantum key exchange. Its ML-KEM-768 secret comes first, so under SP 800-56C rev2
  it is FIPS-approved, as rustls counts it. Before, a `fips` server fell back to classical P-384
  with every browser.
- **Breaking:** `tls` no longer selects AWS-LC: add `aws-lc-rs` (the previous behaviour),
  `fips`, `ring` or `glomar`. `fips` now implies `aws-lc-rs`.
- **Breaking:** HTTP/3 runs on `quinn` and `h3` instead of `tachyon-quic`/`s2n-quic`. All of
  QUIC's crypto (TLS session, packet and header protection, Retry integrity tag,
  stateless-reset and token keys) runs on the build's provider through in-crate glue, so
  `glomar` + `http3` no longer links AWS-LC, and no provider links another's library.
- HTTP/3 serves QUIC v1 only; the obsolete drafts 29–34 now get Version Negotiation.
- **Breaking:** under `ring`, `KeyAlgorithm` has only `EcdsaP256`/`EcdsaP384` and `KeyExchange`
  only the classical groups.
- The ACME client is in-crate (RFC 8555), replacing `instant-acme`: the account
  key signs on the build's provider, so `glomar` + `acme` no longer links AWS-LC, and `rcgen`,
  `time` and `serde_derive` leave the dependency tree. Every CA request now has a 30 s timeout
  and a 1 MiB response cap. Accounts cached by earlier versions keep working.
- Self-signed certificates and ACME CSRs are written in-crate and signed through the provider's
  rustls key, replacing `rcgen`. Self-signed certificates are now `CN=self-signed` and valid
  until `99991231235959Z` (RFC 5280's "no expiration date").
- Dependencies updated to their latest releases, among them `aws-lc-rs` 1.19, `rustls` 0.23.46
  and `arti-client` 0.48.
- The ACME client speaks HTTP/1.1 over one `tokio-rustls` connection per request, replacing
  `hyper-rustls` and `hyper-util`'s pooled client; a timed-out request now also closes its
  connection. A failed validation is reported with the CA's reason for each identifier.
- `tokio`'s `macros` feature is no longer enabled, so the default build compiles no
  `syn`/`tokio-macros`.
- **Breaking:** `tracing` is no longer a default feature, for the same reason; enable it to
  keep the transport layer's events.
- The minimum supported Rust version is 1.94, up from 1.92.
- Licensed under `0BSD OR Apache-2.0`, instead of `0BSD` alone.
- The published crate includes the examples and this changelog.
- HTTP/3 request errors are answered as on HTTP/1.1 and HTTP/2, now that bodies stream: a
  body read too slowly, or one disagreeing with its `Content-Length`, fails the handler's body
  extractor (`400`), instead of `408`/`400` before the handler ran. A body the handler leaves
  unread is stopped with `H3_NO_ERROR` (RFC 9114 §4.1), not quinn's code 0.
- Untrusted forwarding headers are stripped in one pass over the request's own headers instead
  of 26 map lookups, cutting the security policy's per-request cost from ~1.1 µs to ~0.27 µs.

### Removed

- **Breaking:** the `cnsa` feature. Nearest equivalent: `glomar` with a `TlsPolicy` of
  `KeyExchange::Secp384r1MlKem1024`, `Cipher::Aes256Gcm` and `KeyAlgorithm::MlDsa87` certificates.

### Fixed

- Graceful shutdown no longer waits on idle HTTP/3 clients. After `GOAWAY`, `h3` only ends a
  connection once the client closes it too, so one idle client held `serve()` open until QUIC's
  idle timeout, or for good if it kept sending PINGs. A draining connection now closes with
  `H3_NO_ERROR` once its requests are done, after a few round trips for the last response to be
  acknowledged.
- HTTP/3 `GOAWAY` named the last accepted request as the first unprocessed one (RFC 9114 §5.2),
  so browsers abandoned or retried that request: a graceful shutdown aborted whatever was in
  flight in Firefox. It now names the next stream, and a stream at that ID is no longer served.
- An HTTP/3 connection is idle only with no request in flight. A download or event stream
  outliving the one-minute idle timeout with nothing beside it drew a `GOAWAY`, which Firefox answered by
  aborting it and stalling its next page load until the stream would have ended.
- An HTTP/1.1 request without `Host` is answered `400`, as RFC 9112 §3.2 requires; it reached
  the app whenever no host allow-list was in force.
- Two onion services with the same nickname on the same Tor state, or two eepsites with the
  same nickname on the same router, are a configuration error. Arti refused the second only
  after bootstrapping, which stopped the whole server.
- Two onion services bootstrapping their own Tor client on the same `state_dir` (or both on
  Arti's default) are a configuration error. The second client could not take the state lock
  and ran read-only, so its guards were never persisted and were re-picked on every restart.
  Share one client with `OnionConfig::client`, or give each service its own `state_dir`.
- HTTP/3 responses carry a `Date` header (RFC 9110 §6.6.1), as HTTP/1.1 and HTTP/2 ones
  already did; `h3` adds none. One the app sets is kept.
- HTTPS endpoints ordering the same ACME certificate (same store, CA, key, profile and names,
  as an IPv4 and an IPv6 listener do) share one manager: it is ordered and renewed once and
  swapped into all of them. Each endpoint ran its own, so every order and renewal happened
  twice, against the CA's rate limits, with both racing over one cache file and withdrawing
  each other's TLS-ALPN-01 challenge. Two such endpoints with different `Acme` settings are a
  configuration error. `ServerInfo::certificates` lists a shared certificate once, naming
  every endpoint serving it.
- An HTTP/1.1 or HTTP/2 connection is idle only with no request in flight, as an HTTP/3 one
  already was. A download or event stream outliving the one-minute idle timeout drew a `GOAWAY`
  (or a close after the response), costing the client a new connection for its next request.

### Security

- WebSockets count against `Limits::max_connections`. hyper ends an HTTP/1.1 connection once it
  upgrades, and its permit went with it, so upgraded connections were unlimited. The permit now
  lives in the stream until the app drops it; the shutdown drain still does not wait for them.
- Idle connections are closed after a minute without a request. HTTP/2 and HTTP/3 had no idle
  bound: a peer answering keep-alive PINGs held its permit forever. Nor had the protocol sniff
  before the first request, so a client that finished the TLS handshake and then sent nothing
  held one too, on HTTPS, h2c, `.onion` and `.b32.i2p`.
- HTTP/3 request headers are capped at 16 KiB, as HTTP/2's are, and answered `431` past that;
  `h3`'s default was no limit.
- Each transport negotiates only the protocols it carries: TLS over TCP no longer offers `h3`,
  and HTTP/3's QUIC endpoint offers `h3` alone instead of also `h2`, `http/1.1` and, with
  TLS-ALPN-01, `acme-tls/1` (RFC 9001 §8.1).
- An HTTP/3 handshake from an address not yet validated no longer holds a connection permit
  unconditionally. A spoofed-source UDP flood of ~1 MB/s pinned every permit, starving TCP, Tor
  and I2P too. Past `Limits::max_tls_handshakes` such handshakes in flight, new clients are sent
  a stateless Retry and must prove their address first (RFC 9000 §8.1).
- HTTP/3 no longer accepts QUIC DATAGRAM frames. quinn buffered ~1.25 MB of them per connection
  outside flow control, and nothing read them: ~5 GB a peer could pin at the default limits.
- An onion service's rendezvous circuit is torn down past 32 open streams; Arti's default of
  65,535 let one anonymous client take every connection permit.
- Beside a clearnet transport, Tor and I2P peers hold at most `Limits::anonymous_share` of the
  connections and TLS handshakes. They share the server's budgets and can be neither told apart
  nor blocked, so ~70 stalled onion TLS handshakes a second shed every clearnet HTTPS one.
- HTTP/3 request bodies stream to the handler, as on HTTP/1.1 and HTTP/2, instead of being
  buffered whole before routing. Any route, even one ignoring the body, let a peer make the
  server hold `max_h3_streams × max_body_size` per connection (64 MiB at the defaults) for as
  long as the body deadline allowed; QUIC flow control now bounds it to about 1 MiB.
- An HTTP/3 request is cancelled when its connection closes, as hyper cancels one on HTTP/1.1
  and HTTP/2. A handler still waiting, such as a long poll, held its connection permit (and the
  shutdown drain) after the client had gone, until it next produced something.

## [0.0.3] - 2026-09-28

A rewrite around real Axum: Tachyon is now the transport layer only, and the app is written
against your own `axum` 0.8 dependency.

### Changed

- **Breaking:** `Server::new` takes an `axum::Router`. The built-in routing, extractors and
  WebSocket layer are removed; use Axum's.
- **Breaking:** transports are added with `.http`, `.https`, `.redirect`, `.onion` and `.i2p`,
  then `serve()`, replacing `with_http`/`with_https`/`with_h3`/`with_onion`/`with_i2p` and
  `MultiServer`. The whole configuration is validated and bound before the first request.
- **Breaking:** HTTPS is configured with a `Tls` set holding any mix of ACME, self-signed and
  provided certificates, replacing `RustlsConfig` and raw `rustls::ServerConfig`.
- **Breaking:** HTTP/3 runs on `tachyon-quic` instead of `s2n-quic`/`h3`.
- **Breaking:** the `lets-encrypt` and `cert-gen` features are replaced by `acme` (any RFC 8555
  CA); self-signed certificate generation is part of `tls`.
- **Breaking:** the `json`, `form`, `query`, `cookies`, `sse`, `ws`, `matched-path`,
  `original-uri`, `tower` and `tower-log` features are removed; enable them on `axum`.
- `fips` now implies `tls`.
- License changed from `MIT OR Apache-2.0` to `0BSD`.

### Added

- `ServerInfo`: published endpoints (including `.onion` and `.b32.i2p` addresses with their
  `Reachability`) and served certificates with fingerprints, available to handlers and via
  `Server::info()`.
- Self-signed ML-DSA and ECDSA certificates via `KeyAlgorithm`, with persistent keys through
  `Tls::store`.
- `TlsPolicy` key-exchange and cipher selection (`KeyExchange`, `Cipher`), including ML-KEM
  hybrids.
- `SecurityPolicy`, including opt-in h2c via `allow_h2c`.
- `tracing` feature (default) for transport-layer events.
- `tls12-legacy` feature to additionally offer TLS 1.2.
- `cnsa` feature for the CNSA 2.0 profile; it excludes `acme`, `tls12-legacy`, `tor` and `i2p`.

[0.1.0]: https://crates.io/crates/tachyon-web/0.1.0
[0.0.3]: https://crates.io/crates/tachyon-web/0.0.3

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [Unreleased]

### Added

- `webtransport` feature (implies `http3`): WebTransport sessions on every HTTPS endpoint,
  accepted with the `webtransport::WebTransportUpgrade` extractor. A `Session` opens and
  accepts bidirectional and unidirectional streams (`AsyncRead` and `AsyncWrite`), sends and
  receives datagrams, and closes with a code and reason. Sessions from other origins are
  refused unless allowed. It speaks draft-ietf-webtrans-http3-02, as Chrome, Edge and Firefox
  do.
- `webtransport` example.

### Changed

- HTTP/3 drives `quinn` directly: `h3-quinn` is no longer a dependency. Small responses take
  about 8% less server CPU (Core i7-8750H).

### Fixed

- HTTP/3: a request the client cancels is dropped at once, as on HTTP/1.1 and HTTP/2. Its
  handler ran on and held one of the connection's `Limits::max_h3_streams`.
- HTTP/3: a response cut short by a panicking body is reset. It was finished, so the client
  took it for complete.
- HTTP/3: an empty `DATA` frame no longer ends the request body early (RFC 9114 §7.2.1).
- README links to repository files now work on crates.io.

### Security

- HTTP/3: at most 64 KiB of a request's header or trailer section is buffered while it
  arrives. Each stream could make the server hold 1 MiB, outside `Limits::max_body_size`.

## [0.6.2] - 2026-12-19

### Added

- `KeyExchange::X25519` (not under `fips`) and `KeyExchange::Secp256r1`: opt-in standalone
  128-bit-security ECDHE for clients that need it. Neither is in the default policy; name them
  in `TlsPolicy::key_exchange` to enable.
- `Cipher::Aes128Gcm`: opt-in `TLS_AES_128_GCM_SHA256` (and its ECDHE suites under
  `tls12-legacy`), never in the default policy. Named in `TlsPolicy::ciphers`, it is offered
  over HTTP/3 too.

### Fixed

- Large connection, request and handshake pools on 32-bit targets now give redirect
  and anonymous transports their full configured percentage.

## [0.6.1] - 2026-12-18

### Added

- `dnscrypt` feature (implies `acme`): the ACME client resolves the CA over DNSCrypt v2 via
  the `dnscrypt` crate's public resolvers instead of the system resolver. Its sessions and
  answer cache are kept for the life of the certificate's renewal loop.

## [0.6.0] - 2026-12-17

### Added

- `KeyExchange::Secp384r1MlKem1024` under `aws-lc-rs` and `fips`, not only `glomar`, and in
  every build's default policy.

### Changed

- **Breaking:** `glomar` 0.6 and `glomar-rustls` 0.6; `tachyon-tor` 0.3; `h3` 0.0.9 and
  `h3-quinn` 0.0.12; `aws-lc-rs` 1.20; `rustls` 0.23.49 at least.
- Under `glomar`, copied key material is wiped by glomar's own zeroizer; the `zeroize` crate is
  a dependency of `aws-lc-rs` builds only.
- HTTP/3 buffers no extension (WebTransport) streams; h3's default limit is unbounded.
- PEM and base64url (JOSE, ACME credentials) are encoded and decoded by `base64-turbo`, a new
  dependency of `tls`, in place of this crate's own codec. A PEM key is encoded straight into
  its final buffer, with no intermediate copy.
- docs.rs builds with `glomar`.
- The README is a short landing page; the reference (transports, ACME, feature flags, crypto
  providers) moved to the crate docs.
- A TLS connection is served in the protocol ALPN negotiated (RFC 7301 §3.2), not by sniffing
  its first bytes; without ALPN, HTTP/1.1 (RFC 9113 §3.3).
- Response body frames reach every transport at most 16 KiB each: larger ones are split,
  without copying, so the pieces keep the whole frame's allocation alive until the last is
  sent. Empty frames are dropped.
- When the last transport still serving is an onion service or eepsite and it stops, the server
  ends with its error instead of running on with nothing to serve.
- HTTP/3 connections send a keep-alive every 10 seconds, so a request waiting quietly on its
  handler no longer loses its connection to the QUIC idle timeout.
- **Breaking:** an `http2`-only build refuses a plaintext listener, onion service or
  plaintext eepsite unless `SecurityPolicy::allow_h2c` is set, and refuses a redirect listener
  or `OnionConfig::tls_only`.

### Fixed

- `cargo doc` failed without the `acme` feature on a broken link.
- A stored ACME account key that fails to decode is wiped rather than freed as is.
- A slow but steady download whose body yields a large frame mid-stream was cut off as stalled
  after 30 seconds.
- HTTP/2 kept a whole oversized body frame in its send buffer, past `max_send_buf_size`.
- An HTTP/3 connection could be held open forever by a peer that kept its control stream's
  flow-control window shut: the `GOAWAY` write, at shutdown or when idle, had no deadline.
- An HTTP/3 response abandoned partway (a stalled write, a failed body) is reset with
  `H3_REQUEST_CANCELLED` instead of finished, which let a client read it as complete.
- An `http2`-only build served h2c on plaintext listeners when `SecurityPolicy` refused it.
- A connection arriving just as another closed could be refused at the connection limit.
- A response body with endlessly many small or empty frames ready could hold an executor
  thread.
- Ready response frames merged into ones short of 16 KiB, counting the first frame twice.
- An `http2`-only build started onion services and eepsites that closed every plaintext
  connection, including the `tls_only` redirect, without serving it.

## [0.5.0] - 2026-12-09

### Added

- `KeyExchange::Secp521r1` under `glomar`.

### Changed

- **Breaking:** classical crypto starts at the P-384 level; X25519 and P-256 remain only inside
  the ML-KEM-768 hybrids.
- **Breaking:** ACME accounts sign with ES384. A cached P-256 account (ES256, as `instant-acme`
  wrote it) is refused, and a new account is registered in its place.
- **Breaking:** ACME certificates and TLS-ALPN-01 challenge certificates are ECDSA P-384.
- **Breaking:** a provided certificate with a P-256 or Ed25519 key is refused at startup.

### Removed

- **Breaking:** the `ring` crypto provider feature.
- **Breaking:** `KeyExchange::X25519` and `KeyExchange::Secp256r1`.
- **Breaking:** `KeyAlgorithm::EcdsaP256`.
- **Breaking:** `Cipher::Aes128Gcm`, with its TLS 1.2 suites.
- **Breaking:** `AcmeKey` and `Acme::key`.

## [0.4.0] - 2026-12-09 [YANKED]

### Added

- `OnionConfig::service` tunes an onion service through the re-exported `tor::ServiceConfig`:
  introduction points, the proof-of-work defense, introduction rate limits (C tor's
  `HiddenServiceEnableIntroDoSDefense`) and stream limits, now per service.
- `OnionConfig::key` publishes as a `tor::ServiceKey` the application keeps with its other
  secrets, instead of the key file.
- Under `glomar`, sessions resume from stateless tickets sealed by glomar-rustls's ticketer
  instead of rustls's 256-session in-memory cache: each endpoint has keys of its own, rotated
  every 6 hours and erased once their tickets expire (RFC 9325 §3.4).
  `TlsPolicy::ticket_rotation` and `TlsPolicy::ticket_aead` tune them; `tls::aead` re-exports
  glomar's AEADs to name one.

### Changed

- **Breaking:** onion services run on `tachyon-tor` 0.2 and eepsites on `tachyon-i2p` 0.3, so the
  re-exported `tor::{Tor, TorConfig}` and `i2p::{I2pRouter, RouterConfig, Encryption, Reseed}`
  are those versions' types.
- **Breaking:** the key file is always `<OnionConfig::data_dir>/<nickname>.key`, also beside a
  shared `Tor`, whose own data directory was used before. **A service on a shared client gets a
  new `.onion` address** unless its `data_dir` is set to that client's directory.
- Under `ring`, Tor and I2P run on AWS-LC, with pure-Rust crates for what it lacks, instead of
  glomar. Under `aws-lc-rs` and `fips`, I2P no longer links glomar.
- glomar and glomar-rustls 0.5 under `glomar`; rustls 0.23.48 at least.

### Removed

- **Breaking:** `OnionConfig::tor_config`. Per-service settings moved to `OnionConfig::service`;
  queue memory is set on a `Tor` started by hand and passed to `OnionConfig::tor`.

### Fixed

- The host allow-list, the certificates being served and pending ACME challenges kept their
  last value for good if a thread ever panicked while updating them; a `.onion` or `.b32.i2p`
  address published after that was answered `421`.

### Security

- HTTP/3 hands each TLS handshake message to rustls with its QUIC packet number space, so a
  message split across encryption levels is refused (RFC 9001 §4.1.3).
- `tachyon-tor` 0.2 and `tachyon-i2p` 0.3 bring their own security fixes: capped introduction
  circuit rates and bounded stream teardown on Tor, uniform Elligator2 keys on I2P. See their
  changelogs.

## [0.3.1] - 2026-12-01

### Added

- `Limits::max_active_requests_per_ip`: how many handlers one client address holds running at
  once (default 64), counted as `max_connections_per_ip` is, with trusted proxies exempt.

### Fixed

- One client could take every `max_active_requests` slot and get every other request answered
  `503`: a handful of HTTP/2 or HTTP/3 connections carry over a thousand requests, each holding
  its slot for the 30 seconds a body may take to start. A client address now holds at most
  `max_active_requests_per_ip` of them, and Tor and I2P peers together at most `anonymous_share`
  beside a clearnet transport, as they already were for connections.

- A Tor or I2P transport that fails no longer stops the server. A failed start — Tor finding no
  directory to bootstrap from, an I2P reseed returning nothing — is logged and retried, from 30
  seconds doubling up to 30 minutes; a transport that fails once serving is logged and stays
  down, while every other transport keeps serving.
- An HTTP/3 endpoint quinn gives up on — it does on any UDP receive error but `ECONNRESET` — no
  longer stops the server. A new endpoint is bound on the same address, retried every 5
  seconds, while HTTPS over TCP keeps serving.

## [0.3.0] - 2026-11-30

### Added

- `tor::TorConfig` and `tor::Tor`: tune the embedded Tor client (introduction points,
  proof-of-work, stream limits, queue memory) through `OnionConfig::tor_config`, or start one and
  share it between onion services through `OnionConfig::tor`.
- `Limits::max_connections_per_ip`: how many connections one client address holds at once
  (default 256), counted per IPv4 address or IPv6 `/64` on every TCP and QUIC listener, so one
  host cannot take the whole connection pool. Trusted proxies are exempt; Tor and I2P stay bounded
  by `anonymous_share`.

### Changed

- **Breaking:** onion services run on [`tachyon-tor`](https://crates.io/crates/tachyon-tor) in
  place of `arti-client`. The `tor` feature's tree shrinks from 413–417 crates to 64 (`glomar`)
  or 104 (`aws-lc-rs`). Every service circuit uses vanguards-lite, and the Equi-X proof-of-work
  defense is on by default.
- **Breaking:** the onion keys file is `<data_dir>/<nickname>.key` in C tor's
  `hs_ed25519_secret_key` format; the default data directory is `./.tachyon-tor`. Keys arti
  stored are not read, so **an existing service gets a new `.onion` address** unless its key is
  converted. A C tor service's key file can be copied in as is.
- **Breaking:** `OnionConfig::state_dir`, `cache_dir`, `vanguards` and `client` are replaced by
  `data_dir`, `tor_config` and `tor`.
- **Breaking:** the `tor` feature needs a crypto provider, like `tls` and `i2p`. Under `fips`,
  the Tor transport itself is not FIPS-approved; TLS on the onion service is.
- More than one onion service must share one `Tor` through `OnionConfig::tor`; a server that
  would start a Tor client per service is refused at startup.
- An onion address appears in `ServerInfo` only once an `HSDir` holds its descriptor, as
  `Reachable`.
- Onion and eepsite nicknames share one validator, refusing names that could leave the data
  directory.
- Response body chunks that are ready together go out as one frame of up to 16 KiB. A body
  streamed in 1 KiB chunks reached 4.5× the throughput on HTTP/2 over TLS, and 1.2–1.4× on
  HTTP/1; a stream that pauses, such as SSE, still sends each chunk at once.
- QUIC connection attempts are refused while the connection pool is full, rather than queued,
  and quinn's queue of unaccepted attempts is bounded in count and buffered bytes.

### Removed

- **Breaking:** `Reachability::Pending` and `ServerInfo::set_reachability`; nothing reports a
  pending endpoint any more.

### Fixed

- An HTTP/2 peer that stops reading — a zero flow-control window — loses its connection after
  30 seconds, as on HTTP/1. Before, hyper reserved window capacity without writing, so neither
  the write deadline nor the idle timeout fired, and the connection, its permit and the response
  body were held for good.
- A poisoned host allow-list lock no longer panics every later request; the list is read as
  it stood.
- One client address could hold every TLS handshake slot by opening connections and never
  sending a `ClientHello`, refusing all other clients' handshakes. Each address now holds at
  most a sixteenth of `Limits::max_tls_handshakes` (at least 8); trusted proxies are exempt.

## [0.2.0] - 2026-11-19

### Added

- `RenewalStatus::not_after`: when the ACME certificate being served expires, so one status
  answers whether a failing renewal is urgent. The `RenewalStatus` docs show a health check, and
  the README a production checklist for ACME.
- `Acme::domains`: the names one ACME certificate orders, in place of the endpoint's
  `Tls::domains`, so one endpoint can serve CA certificates for different names, each with its own
  key and profile — say, a 45-day P-256 certificate for the domain and a 6-day one for the IP
  address. Its names join the host allow-list.

### Changed

- More proxy headers are stripped from untrusted peers: `Forwarded-For`, `Front-End-Https`,
  `X-Forwarded`, `X-Forwarded-Scheme`, `X-Forwarded-Ssl`, `X-Forwarded-Uri`, `X-Original-Uri`
  and `X-Url-Scheme`, which common frameworks read to decide the client's scheme or path.
  Underscore spellings (`X_Forwarded_For`) are stripped too, as CGI-style backends read them
  as the hyphenated header.
- Private keys this crate copies — `Tls::pem` keys, key files read from the store, generated
  keys and ACME account credentials — are wiped from memory when dropped (`zeroize`).
- Smaller dependency tree: TLS builds no longer pull in `log` (tokio-rustls `logging` dropped),
  and the unused tokio `fs` and `io-util` features are no longer requested.
- The minimum supported Rust version is 1.95, up from 1.94.
- A handshake without SNI — a client dialing an IP address — gets a certificate issued or
  generated for an IP address before falling back to the first one it can verify, whatever order
  the certificates were added in.
- The `lets_encrypt` example binds `[::]` rather than `0.0.0.0`: Let's Encrypt validates over
  IPv6 whenever a name has an AAAA record.
- The store keeps each certificate and its key as one `{stem}.pem`, replaced by a single rename,
  for ACME and self-signed certificates alike. Before, a crash or full disk between the two
  writes left no usable pair, so the next start had to issue anew before serving HTTPS. The
  `.crt` and `.key` pair earlier versions wrote is still read, and removed once replaced; a
  downgrade does not read the `.pem` and issues a new certificate.

### Fixed

- An ACME renewal the CA refuses *as a renewal* is ordered afresh, without `replaces`. Before,
  only `alreadyReplaced` was retried: a predecessor ordered by an account since replaced, which
  Boulder refuses as `unauthorized`, failed every renewal until the certificate expired.
- A failed ACME order never waits more than half the served certificate's remaining life, even
  when the CA's `Retry-After` (honoured up to 7 days) asks for longer. Before, one long
  `Retry-After` near the renewal deadline could outlast a 6-day certificate.
- An ACME account the store cannot cache (a full or read-only disk) is kept in memory, and
  written once the store accepts it, rather than a new one registered on every retry until the
  CA's new-account rate limit blocks renewal.
- ACME endpoints starting together with an empty store share one account. Before, each
  registered its own, spending the CA's new-account rate limit (10 per IP per 3 hours at
  Let's Encrypt) and leaving all but one account uncached.
- ACME orders sharing a name take turns. Before, two certificates for the same name (say, one
  per key type) issuing at once could overwrite each other's TLS-ALPN-01 challenge, withdraw an
  HTTP-01 token from a validation the CA shares between them, or be handed one shared order.
- ACME renewal waits by the wall clock, checked hourly. A host suspended or paused mid-wait, or
  a clock corrected after boot, no longer delays a renewal by the time it lost.
- The ACME client races the CA's IPv6 and IPv4 addresses (RFC 8305) instead of trying them in
  turn, so a blackholed IPv6 route no longer runs every request into its 30-second timeout.
- An issued ACME certificate that does not cover exactly the ordered names is refused, rather
  than served until the next start refuses it from the cache.
- JA4 fingerprinting unwraps a fragmented `ClientHello` incrementally: a client sending it as
  many tiny TLS records no longer costs the server time quadratic in its size.
- The certificate store fsyncs its directory after replacing a file, so a crash cannot roll a
  freshly written key or certificate back to the old one.
- The certificate store reads through the file it checked: a name swapped for a link between
  the check and the read is refused, and the read itself stops at 1 MiB.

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

[0.6.2]: https://crates.io/crates/tachyon-web/0.6.2
[0.6.1]: https://crates.io/crates/tachyon-web/0.6.1
[0.6.0]: https://crates.io/crates/tachyon-web/0.6.0
[0.5.0]: https://crates.io/crates/tachyon-web/0.5.0
[0.4.0]: https://crates.io/crates/tachyon-web/0.4.0
[0.3.1]: https://crates.io/crates/tachyon-web/0.3.1
[0.3.0]: https://crates.io/crates/tachyon-web/0.3.0
[0.2.0]: https://crates.io/crates/tachyon-web/0.2.0
[0.1.0]: https://crates.io/crates/tachyon-web/0.1.0
[0.0.3]: https://crates.io/crates/tachyon-web/0.0.3

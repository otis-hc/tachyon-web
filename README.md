# Tachyon-Web

[![Crates.io](https://img.shields.io/crates/v/tachyon-web.svg)](https://crates.io/crates/tachyon-web)
[![Docs.rs](https://img.shields.io/docsrs/tachyon-web)](https://docs.rs/tachyon-web)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](#minimum-supported-rust-version)

A high-performance, multi-protocol web framework for Rust, built natively on
[`hyper`](https://docs.rs/hyper) and [`s2n-quic`](https://docs.rs/s2n-quic).

Tachyon-Web follows an **Axum-compatible API** — `Router`, `.route()`, and typed
extractors (`Path`, `Query`, `Json`, `State`) work the way you already expect —
while handling HTTP/1.1, HTTP/2, HTTP/3, and TLS (including fully automatic
Let's Encrypt certificate management) as first-class, built-in features instead
of separate crates you have to wire together yourself.

> **Status:** pre-1.0 (`0.0.x`). The API is functional and tested but may still
> change before a stable release.

## Why Tachyon-Web

- **Axum-like ergonomics.** Most Axum handlers compile against Tachyon-Web
  without modification. The main difference is middleware: Tachyon-Web uses its
  own native `.hoop()` middleware instead of `tower::Layer` by design, to avoid
  the overhead Tower's generic `Service` abstraction introduces on the hot path.
  Tower middleware/services remain available as an opt-in bridge (the `tower`
  feature) for cases where reusing an existing `tower-http` layer is worth more
  than the overhead.
- **Effortless TLS.** Starting an HTTPS server is one call. Automatic Let's
  Encrypt provisioning, renewal, and zero-downtime hot-swap are built in — no
  external CLI tools, shell scripts, or cron jobs.
- **One dependency, three protocols.** HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) are
  handled by the same `Router` and the same handlers; you choose which
  protocols to serve at the `Server` call site, not at the routing layer.
- **Performance-first internals.** Zero-copy static file serving with an
  in-memory cache, lock-free hot paths, per-core `SO_REUSEPORT` worker threads,
  and allocation-free routing for the common case (arity-0 handlers, no path
  params) are the default, not an opt-in mode.
- **Security features built in, not bolted on.** Automatic per-request CSP
  nonce injection or build-time CSP hashing for static assets, path-traversal
  and symlink-escape hardening in the static file server, and an opt-in
  cross-site WebSocket hijacking (CSWSH) guard you can enable once for the
  whole app.

## Quick start

```rust,no_run
use tachyon_web::{Router, Server, get};
use tachyon_web::http::response::Html;
use tokio::net::TcpListener;

async fn hello_world() -> Html<&'static str> {
    Html("<h1>Hello from Tachyon-Web!</h1>")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = Router::new()
        .route("/", get(hello_world));

    let listener = TcpListener::bind("0.0.0.0:8080").await?;
    Server::new(app).serve_http(listener).await?;
    Ok(())
}
```

More complete examples (path/query/JSON extraction, middleware, shared state,
static file serving, sync handlers) live in [`examples/`](examples/) and run
with `cargo run --example <name>`.

## HTTPS, in one call

For development, generate a throwaway self-signed certificate:

```rust,no_run
use tachyon_web::{Router, Server, get, tls};

async fn hello() -> &'static str { "secure hello" }

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = Router::new().route("/", get(hello));

    let cert = tls::generate_self_signed_cert(vec!["localhost".to_string()])?;

    Server::new(app)
        .start_all(
            "0.0.0.0:443",
            Some("0.0.0.0:80"),  // optional HTTP -> HTTPS redirect
            cert.cert_pem,
            cert.key_pem,
        )
        .await?;
    Ok(())
}
```

For production, `serve_all_acme` handles the entire Let's Encrypt lifecycle —
account registration, the HTTP-01 challenge flow, disk caching, and renewal
30 days before expiry — with no separate tooling:

```rust,no_run
use tachyon_web::{Router, Server, get};

async fn hello() -> &'static str { "Hello, secure world!" }

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(feature = "lets-encrypt")]
    {
        let app = Router::new().route("/", get(hello));

        Server::new(app)
            .serve_all_acme(
                "0.0.0.0:443",                          // HTTPS / HTTP/2 / HTTP/3
                "0.0.0.0:80",                           // HTTP redirect + ACME challenges
                vec!["example.com".to_string()],        // domains (must resolve to this server)
                "admin@example.com".to_string(),        // Let's Encrypt contact email
                "/var/cache/tachyon/certs",             // persistent cert cache (survives restarts)
                false,                                  // false = production LE, true = staging
            )
            .await?;
    }
    Ok(())
}
```

## WebSockets

```rust,no_run
use tachyon_web::ws::{WebSocket, WebSocketUpgrade};
use tachyon_web::http::Response;
use tachyon_web::http::response::Body;
use tachyon_web::{Router, get};

async fn handler(ws: WebSocketUpgrade) -> Response<Body> {
    ws.on_upgrade(handle_socket)
}

async fn handle_socket(mut socket: WebSocket) {
    while let Some(Ok(msg)) = socket.recv().await {
        if socket.send(msg).await.is_err() {
            break;
        }
    }
}

let _app: Router<()> = Router::new().route("/ws", get(handler));
```

Requires the `ws` feature. For endpoints authenticated via cookies/session
state, close cross-site WebSocket hijacking (CSWSH) with an `Origin`
allow-list — set once for every WebSocket route via
`Router::ws_allowed_origins(...)`, or per-route via
`WebSocketUpgrade::allowed_origins(...)`.

## Feature flags

This list is deliberately shaped like [Axum's own feature flags](https://docs.rs/axum/latest/axum/#feature-flags) —
same names, same defaults, for every capability Axum also has:

| Flag | Default | Enables |
|---|---|---|
| `http1` | ✅ | Enables hyper's `http1` support |
| `http2` | ✅ | Enables hyper's `http2` support. Over plain TCP this is cleartext HTTP/2 ("h2c" — `serve_http` detects the connection preface, no ALPN/TLS needed); over TLS it's negotiated via ALPN. **Note:** Axum ships `http2` off by default — Tachyon ships it on, since h2c-with-zero-config is a deliberate differentiator |
| `json` | ✅ | Enables the `Json` extractor/response type |
| `matched-path` | ✅ | Enables capturing of every request's router path and the `MatchedPath` extractor |
| `original-uri` | ✅ | Enables capturing of every request's original URI and the `OriginalUri` extractor |
| `tokio` | ✅ | Marker feature kept for naming parity with Axum's own `tokio` flag — Tachyon bundles its own `tokio`-based `Server` unconditionally, so there's nothing left to gate once this is off |
| `tower-log` | ✅ | Enables `tower`'s `log` feature (only relevant together with the `tower` feature below) |
| `tracing` | ✅ | Marker feature kept for naming parity — `hyper` itself depends on `tracing` unconditionally, so disabling this doesn't remove the dependency the way it does for Axum |
| `form` | ✅ | Enables the `Form` extractor |
| `query` | ✅ | Enables the `Query` extractor |
| `macros` |  | *(not yet implemented — no proc-macro equivalent to Axum's `#[debug_handler]` exists in Tachyon yet)* |
| `multipart` |  | *(not yet implemented — no `multipart/form-data` parser exists in Tachyon yet)* |
| `ws` |  | WebSocket support (RFC 6455) |

Tachyon's own additions, beyond anything Axum has — matching how Axum treats
its own extras like `ws`, these default off too:

| Flag | Default | Enables |
|---|---|---|
| `tls` |  | TLS via `rustls` + `aws-lc-rs` |
| `csp` |  | Automatic CSP nonce/hash generation |
| `cert-gen` |  | Self-signed certificate generation (`tls::generate_self_signed_cert`); requires `tls` |
| `http3` |  | HTTP/3 over QUIC via `s2n-quic`; requires `tls`. It's a large, young dependency (QUIC parses attacker-controlled UDP datagrams pre-authentication) that most deployments don't need; enable explicitly if you do |
| `lets-encrypt` |  | Fully automatic Let's Encrypt certificate management; requires `tls`, `cert-gen` |
| `sse` |  | Server-Sent Events (`response::sse::{Event, Sse, KeepAlive}`) |
| `tower` |  | Bridge `tower::Service`/`tower::Layer` (e.g. existing `tower-http` layers) into the router — also implements `tower::Service` for `CompiledRouter` so `app.oneshot(req)` works |
| `fips` |  | Enforce FIPS-mode cryptography at startup; refuses to start otherwise |

There used to be a `tls1.3-only` feature to pin TLS to 1.3-only at compile
time; it's gone — `Server::crypto_provider`/`start_https_with_config` already
give full control over protocol versions and cipher suites via a plain
`rustls::ServerConfig` you build yourself, which is a strictly more flexible
knob than a single Cargo feature.

At least one of `http1`/`http2` must stay enabled (there's a friendly
`compile_error!` if you disable both — a server with no protocol support isn't
meaningful). Enable only what you need, e.g. HTTP/1.1 + HTTP/2 + TLS with
everything else off:

```toml
tachyon-web = { version = "0.0.1", default-features = false, features = ["http1", "http2", "tls"] }
```

Or the smallest possible build — HTTP/1.1 cleartext only, no JSON/Form/Query/
MatchedPath/OriginalUri, no TLS, no crypto deps at all:

```toml
tachyon-web = { version = "0.0.1", default-features = false, features = ["http1"] }
```

### HTTP/2 over cleartext (h2c)

With the (default) `http2` feature, `Server::serve_http` transparently speaks
HTTP/2 over plain, unencrypted TCP — no TLS, no ALPN. This is "h2c" / "HTTP/2
with prior knowledge": the server peeks at each connection's first bytes and
switches to an HTTP/2 stack if it sees the HTTP/2 client preface, falling back
to HTTP/1.1 otherwise. Browsers don't support it (they only ever negotiate
HTTP/2 via TLS ALPN), but plenty of non-browser clients do — `curl
--http2-prior-knowledge`, gRPC clients, and internal service meshes where TLS
is terminated upstream (a load balancer, a sidecar) and re-encrypting hop-by-hop
would be redundant.

### Trailing-slash normalization

By default, routing is strict like Axum's: `/foo` and `/foo/` are distinct
routes, full stop. If you want the common convenience behavior — treating them
as the same route — without pulling in `tower`/`tower-http`'s
`NormalizePathLayer` just for that, opt in natively:

```rust,no_run
# use tachyon_web::{Router, get};
# async fn handler() -> &'static str { "ok" }
let _app: Router<()> = Router::new()
    .route("/about", get(handler))
    .normalize_trailing_slash();
```

This strips a single trailing `/` from the incoming request's path before
routing (mirroring `NormalizePathLayer`'s own behavior — an in-place
normalization, not a redirect), so `/about/` reaches the `/about` route too.

## Minimum supported Rust version

Rust **1.89**, edition 2024. Bumping the MSRV is not considered a breaking
change while the crate is pre-1.0.

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT license](LICENSE-MIT)

at your option.

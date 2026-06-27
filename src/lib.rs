//! # Tachyon-Web
//!
//! A clean, highly optimized, multi-protocol web server framework in Rust.
//!
//! `tachyon-web` follows the philosophy of an **Axum-like API**, but takes a simpler, more unified
//! approach to high-performance transport protocols. Where other frameworks require complex configurations
//! and separate crates to handle modern protocols, `tachyon-web` provides a seamless, unified experience
//! out-of-the box for **HTTP/1.1, HTTP/2, and HTTP/3**.
//!
//! ## Design Philosophy
//!
//! 1. **Axum-like Simplicity**: We use the same intuitive pattern of building a `Router`, chaining `.route()` calls,
//!    and utilizing type-safe extractors (`Path`, `Query`, `Json`, `State`) in handler functions.
//! 2. **Effortless TLS and HTTP/3**: Setting up TLS is far simpler than in Axum. With built-in, easy-to-use helpers
//!    (like `tls::generate_self_signed_cert`), you can spin up an encrypted server locally in seconds. HTTP/3 (QUIC)
//!    support is treated as a first-class citizen alongside standard TCP-based HTTP/1.1 and HTTP/2.
//! 3. **High Performance**: Built natively on `hyper` and `s2n-quic`, `tachyon-web` prioritizes minimal allocations
//!    and direct socket handling, making it an extremely fast choice for production workloads.
//!
//! ## Example Usage
//!
//! ```rust,no_run
//! use tachyon_web::{Router, Server, get};
//! use tachyon_web::http::response::Html;
//! use tokio::net::TcpListener;
//!
//! async fn hello_world() -> Html<&'static str> {
//!     Html("<h1>Hello World from Tachyon-Web!</h1>")
//! }
//!
//! #[tokio::main]
//! async fn main() {
//!     // 1. Build an optimized router with Axum-like syntax
//!     let app = Router::new()
//!         .route("/", get(hello_world))
//!         .with_state(()); // App state support
//!
//!     // 2. Compile into a zero-allocation routing tree
//!     let compiled = app.compile().unwrap();
//!
//!     // 3. Serve requests efficiently
//!     let server = Server::new(compiled);
//!     let listener = TcpListener::bind("0.0.0.0:8080").await.unwrap();
//!     server.serve_http(listener).await.unwrap();
//! }
//! ```
//!
//! With exactly the same `CompiledRouter`, you can also call `serve_https(listener, acceptor)`
//! or `serve_h3(quic_server)` to host HTTP/2 TLS and HTTP/3 QUIC services natively!

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations, missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod http;
pub mod routing;
/// Provides advanced, high-performance security primitives like auto-CSP generation.
#[cfg(feature = "csp")]
pub mod security;
pub mod server;
#[cfg(feature = "tls")]
pub mod tls;

// Public re-exports
pub use http::error::{Error, Result};
pub use http::response::{IntoResponse, Redirect};
pub use routing::extract::{
    ConnectInfo, Cookies, Extension, Form, FromRef, FromRequest, FromRequestParts, Host, Json,
    OriginalUri, Path, Query, State,
};
pub use routing::handler::{BoxedFuture, BoxedHandler, Handler};
pub use routing::static_dir::ServeDir;
pub use routing::{MethodRouter, Router, RouterError, delete, get, patch, post, put};
pub use server::Server;

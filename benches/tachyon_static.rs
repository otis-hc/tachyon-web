//! Tachyon-Web Static File Server Benchmark
//!
//! Standard out-of-the-box static file serving from disk using `serve_static`.
//! Matches the Axum ServeDir setup for a fair dynamic filesystem serving comparison.

#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use tachyon_web::{Router, Server};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    // Standard out-of-the-box static serving from disk (index.html by default).
    // No preloading, no custom HashMap logic — clean, simple, and realistic.
    let router = Router::<()>::new()
        .serve_static("benches/public")
        .compile()
        .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Tachyon static server on {addr}");
    Server::new(router).serve_http(listener).await.unwrap();
}

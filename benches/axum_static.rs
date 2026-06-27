//! Axum Static File Server Benchmark
//!
//! Standard out-of-the-box static file serving using `tower_http::services::ServeDir`.
//! This represents the standard, simplest way 99% of developers serve static files in Axum.

#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use axum::Router;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::services::ServeDir;

#[tokio::main]
async fn main() {
    // Standard out-of-the-box ServeDir serving the public folder.
    // In Axum, nesting at the root is not supported, so we use fallback_service instead.
    let app = Router::new()
        .fallback_service(ServeDir::new("benches/public"));

    let addr = SocketAddr::from(([127, 0, 0, 1], 8081));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Axum static server on {addr}");
    axum::serve(listener, app).await.unwrap();
}

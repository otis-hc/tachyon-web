#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use axum::http::{header, HeaderValue};
use axum::Router;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;

#[tokio::main]
async fn main() {
    // Equivalent Content-Security-Policy header
    let csp_value = HeaderValue::from_static(
        "default-src 'none'; script-src 'self' 'sha512-3X...'; style-src 'self' 'sha512-2Y...'; img-src 'self'; connect-src 'self'; base-uri 'none'; upgrade-insecure-requests;"
    );

    let serve_dir = ServeDir::new("benches/public");

    // Serve static files and apply CSP header
    let app = Router::new()
        .nest_service("/public", serve_dir)
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            csp_value,
        ));

    let addr = SocketAddr::from(([127, 0, 0, 1], 8081));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Axum static server listening on {}", addr);

    axum::serve(listener, app).await.unwrap();
}

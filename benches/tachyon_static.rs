#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use tokio::net::TcpListener;

use tachyon_web::routing::{Router, static_dir::ServeDir};
use tachyon_web::security::csp::CspManager;
use tachyon_web::server::Server;

#[tokio::main]
async fn main() {
    // Configure CSP
    let csp = CspManager::new()
        .with_extra_script_src("'self'")
        .with_extra_style_src("'self'")
        .with_img_src("'self'")
        .with_connect_src("'self'");

    // Set up ServeDir preloaded with CSP hashing active!
    let serve_dir = ServeDir::new("benches/public")
        .with_csp(csp)
        .preload()
        .await
        .unwrap();

    let router = Router::<()>::new()
        .serve_dir("/public", serve_dir)
        .compile()
        .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Tachyon static server listening on {}", addr);

    let server = Server::new(router);
    server.serve_http(listener).await.unwrap();
}

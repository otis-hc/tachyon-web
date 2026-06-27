#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use tachyon_web::{Router, Server};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let router = Router::<()>::new()
        .serve_static("benches/static/public")
        .compile()
        .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Tachyon static server on {addr}");
    Server::new(router).serve_http(listener).await.unwrap();
}

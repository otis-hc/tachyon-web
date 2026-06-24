#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use serde::Serialize;
use std::net::SocketAddr;
use tokio::net::TcpListener;

use tachyon_web::routing::{get, Router};
use tachyon_web::http::response::{IntoResponse, Json};
use tachyon_web::server::Server;

#[derive(Serialize)]
struct Message {
    message: &'static str,
}

async fn plaintext() -> &'static str {
    "Hello, World!"
}

async fn json() -> impl IntoResponse {
    Json(Message {
        message: "Hello, World!",
    })
}

#[tokio::main]
async fn main() {
    let router = Router::<()>::new()
        .route("/", get(plaintext))
        .route("/json", get(json))
        .compile()
        .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Tachyon server listening on {}", addr);

    let server = Server::new(router);
    server.serve_http(listener).await.unwrap();
}

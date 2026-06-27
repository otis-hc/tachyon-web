#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use serde::Serialize;
use tachyon_web::http::response::{IntoResponse, Json};
use tachyon_web::routing::{Router, get};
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

    println!("Tachyon server listening on 127.0.0.1:8080");

    let server = Server::new(router);
    server.start_http("127.0.0.1:8080").await.unwrap();
}

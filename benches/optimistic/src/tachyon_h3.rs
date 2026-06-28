#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use serde::Serialize;
use tachyon_web::http::response::{IntoResponse, Json};
use tachyon_web::routing::{Router, get};
use tachyon_web::server::Server;
use tachyon_web::tls::generate_self_signed_cert;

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

    let certs = generate_self_signed_cert(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    
    println!("Tachyon H3 server listening on 127.0.0.1:8080");

    let server = Server::new(router);
    // start_all serves both HTTPS (TCP) and HTTP/3 (UDP) on the same port
    server
        .start_all("127.0.0.1:8080", None, certs.cert_pem, certs.key_pem)
        .await
        .unwrap();
}

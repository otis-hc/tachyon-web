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
    
    println!("Tachyon TLS server listening on 127.0.0.1:8080");

    let server = Server::new(router);
    
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certs.cert_der], certs.key_der)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    server
        .start_https_with_config("127.0.0.1:8080", config)
        .await
        .unwrap();
}

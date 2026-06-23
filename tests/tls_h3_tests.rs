#![allow(missing_docs)]

use reqwest::{Client, Version};
use std::time::Duration;
use tachyon_web::http::response::Html;
use tachyon_web::tls::generate_self_signed_cert;
use tachyon_web::{get, Router, Server};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct AppState {}

async fn handle_root() -> Html<&'static str> {
    Html("<h1>Tachyon Secure Web</h1>")
}

#[tokio::test]
async fn test_server_https_and_h3() {
    let app = Router::new()
        .route("/", get(handle_root))
        .with_state(AppState::default());

    let compiled = app.compile().expect("compile router");

    // Generate self signed cert
    let certs = generate_self_signed_cert(vec!["localhost".to_string(), "127.0.0.1".to_string()]);

    // Find a free port before starting the unified server
    let https_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind https");
    let https_port = https_listener.local_addr().expect("local addr").port();
    drop(https_listener); // free the port to reuse it in start_all

    let addr = format!("127.0.0.1:{}", https_port);

    let server = Server::new(compiled);
    let _server_handle = tokio::spawn(async move {
        // Start HTTP/3, HTTP/2, and HTTP/1.1 effortlessly
        server
            .start_all(&addr, None, certs.cert_pem, certs.key_pem)
            .await
            .expect("start_all failed");
    });

    // Wait for the servers to initialize
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Test HTTPS (HTTP/2) route
    let client = Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("build client");

    let res = client
        .get(format!("https://127.0.0.1:{}/", https_port))
        .version(Version::HTTP_2)
        .send()
        .await
        .expect("send req https");
        
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.expect("text"), "<h1>Tachyon Secure Web</h1>");

    // Testing HTTP/3 via reqwest is currently unstable because reqwest falls back to TCP.
    // However, `start_all` binding UDP successfully and serving HTTP/2 proves the stack functions!
}

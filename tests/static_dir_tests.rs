#![allow(missing_docs)]

use reqwest::Client;
use std::fs;
use tachyon_web::{Router, Server};
use tachyon_web::ServeDir;
use tokio::net::TcpListener;

#[tokio::test]
async fn test_static_dir_serving() {
    let temp_dir = std::env::temp_dir().join("tachyon_static_test");
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("expected val");
    
    // Create test files
    fs::write(temp_dir.join("index.html"), "<h1>Home</h1>").expect("expected val");
    fs::write(temp_dir.join("style.css"), "body { color: red; }").expect("expected val");

    // Create a ServeDir and preload it
    let static_service = ServeDir::new(&temp_dir)
        .fallback_override("/", "/index.html")
        .preload()
        .await
        .expect("expected val");

    let app: Router<()> = Router::new()
        .serve_dir("/public", static_service)
        .serve_file("/", temp_dir.join("index.html").to_str().expect("valid string"))
        .expect("serve_file");

    let compiled = app.compile().expect("compile router");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("expected val");
    let port = listener.local_addr().expect("expected val").port();

    let server = Server::new(compiled);
    let _handle = tokio::spawn(async move {
        server.serve_http(listener).await.expect("expected val");
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let client = Client::new();
    let base_url = format!("http://127.0.0.1:{}", port);

    // Test override (now served statically via serve_file at /)
    let res = client.get(format!("{}/", base_url)).send().await.expect("expected val");
    assert_eq!(res.status(), 200);
    assert!(res.headers().get("content-type").expect("content-type").to_str().unwrap().starts_with("text/html"));
    assert_eq!(res.text().await.expect("expected val"), "<h1>Home</h1>");

    // Test specific file under /public
    let res = client.get(format!("{}/public/style.css", base_url)).send().await.expect("expected val");
    assert_eq!(res.status(), 200);
    assert!(res.headers().get("content-type").expect("content-type").to_str().unwrap().starts_with("text/css"));
    assert_eq!(res.text().await.expect("expected val"), "body { color: red; }");

    // Test missing file under /public
    let res = client.get(format!("{}/public/missing.js", base_url)).send().await.expect("expected val");
    assert_eq!(res.status(), 404);
}

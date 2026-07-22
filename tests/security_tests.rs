#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::uninlined_format_args,
    clippy::items_after_statements,
    clippy::use_self,
    clippy::semicolon_if_nothing_returned,
    clippy::similar_names
)]
#![cfg(feature = "csp")]

use hyper::Request;
use std::fs;
use tachyon_web::http::response::Body;
use tachyon_web::routing::Router;
use tachyon_web::routing::static_dir::ServeDir;
use tachyon_web::security::csp::CspManager;

#[tokio::test]
async fn test_csp_manager_builder() {
    let csp = CspManager::new()
        .with_extra_script_src("https://js.stripe.com")
        .with_extra_style_src("https://fonts.googleapis.com")
        .with_img_src("https://images.cdn.com")
        .with_connect_src("wss://api.myserver.com")
        .with_frame_ancestors("https://trusted.com")
        .with_report_uri("/csp-report")
        .with_sandbox("allow-scripts")
        .with_require_trusted_types_for("'script'");

    let html = b"<html><head><script>console.log('test');</script></head><body></body></html>";
    let header = csp.compute_static_csp_header(html);

    println!("HEADER 1: {}", header);

    assert!(header.contains("default-src 'none';"));
    assert!(header.contains("script-src https://js.stripe.com 'sha512-"));
    assert!(header.contains("style-src https://fonts.googleapis.com;"));
    assert!(header.contains("img-src 'self' https://images.cdn.com;"));
    assert!(header.contains("connect-src 'self' wss://api.myserver.com;"));
    assert!(header.contains("frame-ancestors 'none' https://trusted.com;"));
    assert!(header.contains("sandbox allow-scripts;"));
    assert!(header.contains("report-uri /csp-report;"));
    assert!(header.contains("require-trusted-types-for 'script';"));
}

#[tokio::test]
async fn test_csp_dynamic_injection() {
    let csp = CspManager::new().with_extra_script_src("https://trusted.com");

    let raw_html = b"<html><head><script>alert(1)</script><style>body { color: red; }</style></head><body></body></html>";
    let (mutated_bytes, header) = csp.inject_dynamic_nonce(raw_html);

    let mutated_html = String::from_utf8(mutated_bytes.to_vec()).unwrap();

    // Nonce should be injected
    assert!(mutated_html.contains("<script nonce=\""));
    assert!(mutated_html.contains("<style nonce=\""));

    // Extract nonce to verify header
    let script_nonce_idx = mutated_html.find("<script nonce=\"").unwrap() + 15;
    let end_quote = mutated_html[script_nonce_idx..].find('"').unwrap();
    let nonce = &mutated_html[script_nonce_idx..script_nonce_idx + end_quote];

    assert!(header.contains(&format!("'nonce-{}'", nonce)));
    assert!(header.contains("https://trusted.com"));
}

#[tokio::test]
async fn test_csp_static_dir_e2e() {
    // Set up a temporary directory with an HTML file
    let test_dir = tempfile::tempdir().unwrap();
    let index_path = test_dir.path().join("index.html");
    fs::write(
        &index_path,
        "<html><head><script>console.log('hi');</script></head><body></body></html>",
    )
    .unwrap();

    let css_path = test_dir.path().join("style.css");
    fs::write(&css_path, "body { color: blue; }").unwrap();

    let csp = CspManager::new().with_extra_style_src("https://fonts.com");

    let serve_dir = ServeDir::new(test_dir.path().to_str().unwrap())
        .with_csp(csp)
        .preload()
        .await
        .unwrap();

    let router = Router::new()
        .serve_dir("/public", serve_dir)
        .with_state::<()>(());

    // Test HTML file - should have CSP header
    let req = Request::builder()
        .uri("/public/index.html")
        .body(Body::empty())
        .unwrap();
    let resp = router.handle_request(req).await;

    assert_eq!(resp.status(), hyper::StatusCode::OK);

    let csp_header = resp.headers().get("Content-Security-Policy");
    assert!(csp_header.is_some());
    let csp_str = csp_header.unwrap().to_str().unwrap();
    println!("HEADER 2: {}", csp_str);

    assert!(csp_str.contains("script-src 'sha512-"));
    assert!(csp_str.contains("style-src https://fonts.com;"));
    assert!(csp_str.contains("default-src 'none';"));

    // Test CSS file - should NOT have CSP header
    let req_css = Request::builder()
        .uri("/public/style.css")
        .body(Body::empty())
        .unwrap();
    let resp_css = router.handle_request(req_css).await;

    assert_eq!(resp_css.status(), hyper::StatusCode::OK);
    assert!(resp_css.headers().get("Content-Security-Policy").is_none());
}

#[tokio::test]
async fn test_csp_does_not_match_custom_tags() {
    let csp = CspManager::new();
    let raw_html = b"<html><head><script-custom>alert(1)</script-custom><style-custom>body{}</style-custom></head><body></body></html>";
    let (mutated_bytes, _header) = csp.inject_dynamic_nonce(raw_html);
    let mutated_html = String::from_utf8(mutated_bytes.to_vec()).unwrap();

    // Custom tags should NOT have nonce injected
    assert!(!mutated_html.contains("nonce="));
}

#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use bytes::Bytes;
use hyper::{Request, StatusCode};
use tachyon_web::routing::Router;
use tachyon_web::tls::acme::{get_challenge, register_challenge, unregister_challenge};

#[tokio::test]
async fn test_acme_challenge_registration() {
    let token = "test-token-123".to_string();
    let auth = "auth-value-456".to_string();

    register_challenge(token.clone(), auth.clone());
    assert_eq!(get_challenge(&token), Some(auth.clone()));

    unregister_challenge(&token);
    assert_eq!(get_challenge(&token), None);
}

#[tokio::test]
async fn test_acme_routing_interception() {
    let token = "token-abc".to_string();
    let auth = "auth-xyz".to_string();
    register_challenge(token.clone(), auth.clone());

    // Build router
    let router = Router::new().with_state(()).compile().unwrap();

    // Send HTTP-01 challenge request
    let req = Request::builder()
        .uri(format!("http://localhost/.well-known/acme-challenge/{}", token))
        .body(Bytes::new())
        .unwrap();

    let resp = router.handle_request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let headers = resp.headers();
    assert_eq!(headers.get(hyper::header::CONTENT_TYPE).unwrap(), "text/plain");

    // Read body
    use http_body_util::BodyExt;
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body_bytes, Bytes::from(auth));

    unregister_challenge(&token);
}

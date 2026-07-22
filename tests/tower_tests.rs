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
#![cfg(feature = "tower")]

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, StatusCode};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tachyon_web::Router;
use tachyon_web::http::response::Body;
use tower::Service;

/// A tiny `tower::Service` that echoes back the URI it actually received
/// (path + query), so tests can assert on exactly what `nest_service`
/// forwarded downstream.
#[derive(Clone)]
struct EchoUriService {
    last_uri: Arc<Mutex<String>>,
}

impl Service<Request<Bytes>> for EchoUriService {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Bytes>) -> Self::Future {
        let uri = req.uri().to_string();
        self.last_uri.lock().unwrap().clone_from(&uri);
        Box::pin(async move { Ok(Response::new(Full::new(Bytes::from(uri)))) })
    }
}

async fn body_to_string(body: Body) -> String {
    use http_body_util::BodyExt;
    let bytes = body.collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn test_nest_service_preserves_query_string() {
    let last_uri = Arc::new(Mutex::new(String::new()));
    let svc = EchoUriService {
        last_uri: last_uri.clone(),
    };
    let router = Router::new()
        .nest_service("/api", svc)
        .with_state::<()>(())
        .compile()
        .expect("compile");

    let req = Request::builder()
        .method("GET")
        .uri("/api/users/42?page=2&sort=asc")
        .body(Body::empty())
        .unwrap();
    let resp = router.handle_request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let seen = last_uri.lock().unwrap().clone();
    assert_eq!(seen, "/users/42?page=2&sort=asc");
}

#[tokio::test]
async fn test_nest_service_no_query_string() {
    let last_uri = Arc::new(Mutex::new(String::new()));
    let svc = EchoUriService {
        last_uri: last_uri.clone(),
    };
    let router = Router::new()
        .nest_service("/api", svc)
        .with_state::<()>(())
        .compile()
        .expect("compile");

    let req = Request::builder()
        .method("GET")
        .uri("/api/users/42")
        .body(Body::empty())
        .unwrap();
    let resp = router.handle_request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let seen = last_uri.lock().unwrap().clone();
    assert_eq!(seen, "/users/42");
}

/// A percent-encoded `?` inside a path segment must stay part of the path
/// after prefix-stripping — it must never be reinterpreted as introducing a
/// query string the router never saw (the "confused deputy" case).
#[tokio::test]
async fn test_nest_service_does_not_synthesize_query_from_encoded_path() {
    let last_uri = Arc::new(Mutex::new(String::new()));
    let svc = EchoUriService {
        last_uri: last_uri.clone(),
    };
    let router = Router::new()
        .nest_service("/api", svc)
        .with_state::<()>(())
        .compile()
        .expect("compile");

    let req = Request::builder()
        .method("GET")
        .uri("/api/foo%3Fadmin=1")
        .body(Body::empty())
        .unwrap();
    let resp = router.handle_request(req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let seen = last_uri.lock().unwrap().clone();
    // The raw (still percent-encoded) path is stripped and forwarded as-is —
    // no new query component is synthesized from the encoded path bytes.
    assert_eq!(seen, "/foo%3Fadmin=1");

    let body = body_to_string(resp.into_body()).await;
    assert_eq!(body, "/foo%3Fadmin=1");
}

/// The idiomatic Axum testing pattern — `app.oneshot(request).await` via
/// `tower::ServiceExt` — must work unchanged against a compiled tachyon
/// router, since `CompiledRouter` implements `tower::Service`.
#[tokio::test]
async fn test_compiled_router_oneshot() {
    use tachyon_web::get;
    use tower::ServiceExt;

    async fn hello() -> &'static str {
        "hello from oneshot"
    }

    let router = Router::new()
        .route("/", get(hello))
        .with_state::<()>(())
        .compile()
        .expect("compile");

    let req = Request::builder()
        .method("GET")
        .uri("/")
        .body(Body::empty())
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_to_string(resp.into_body()).await;
    assert_eq!(body, "hello from oneshot");
}

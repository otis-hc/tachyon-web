#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::uninlined_format_args,
    clippy::items_after_statements,
    clippy::use_self,
    clippy::semicolon_if_nothing_returned,
    clippy::similar_names,
    clippy::let_underscore_future,
    clippy::option_if_let_else
)]

use cookie::Cookie;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tachyon_web::http::response::{Body, Html, Json};
use tachyon_web::routing::extract::{Cookies, Form};
use tachyon_web::{Router, Server, get, post};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct AppState {
    pub _counter: usize,
}

#[derive(Debug, Deserialize, Serialize)]
struct SubmitData {
    username: String,
    age: u8,
}

// 1. Cookies Test
async fn handle_cookies(mut cookies: Cookies) -> (Cookies, Html<String>) {
    let visited = if let Some(cookie) = cookies.get("visited") {
        cookie.value().to_string()
    } else {
        "no".to_string()
    };

    cookies.add(Cookie::new("visited", "yes"));

    (cookies, Html(format!("Visited before: {}", visited)))
}

// 2. Form Extractor Test
async fn handle_form(Form(data): Form<SubmitData>) -> Json<SubmitData> {
    Json(data)
}

// 3. Streaming Body Test
async fn handle_stream() -> hyper::Response<Body> {
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use tokio_stream::wrappers::ReceiverStream;

    let (sender, receiver) = tokio::sync::mpsc::channel::<
        Result<Frame<bytes::Bytes>, tachyon_web::http::error::Error>,
    >(2);

    let _handle = tokio::spawn(async move {
        sender
            .send(Ok(Frame::data(bytes::Bytes::from("Chunk 1\n"))))
            .await
            .expect("expected result");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        sender
            .send(Ok(Frame::data(bytes::Bytes::from("Chunk 2\n"))))
            .await
            .expect("expected result");
    });

    let body = StreamBody::new(ReceiverStream::new(receiver));

    hyper::Response::builder()
        .status(200)
        .body(Body::stream(body))
        .expect("expected result")
}

#[tokio::test]
async fn test_advanced_features() {
    // Create nested API router
    let api_router = Router::new()
        .route("/form", post(handle_form))
        .route("/stream", get(handle_stream));

    // Create main app router
    let app = Router::new()
        .route("/cookies", get(handle_cookies))
        .nest("/api/v1", api_router)
        .with_state(AppState::default());

    let compiled = app.compile().expect("compile router");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("expected result");
    let port = listener.local_addr().expect("expected result").port();

    let server = Server::new(compiled);
    let _handle = tokio::spawn(async move {
        server.serve_http(listener).await.expect("expected result");
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // Use a client that stores cookies automatically
    let client = Client::builder()
        .cookie_store(true)
        .build()
        .expect("expected result");

    let base_url = format!("http://127.0.0.1:{}", port);

    // Test Cookies
    let res = client
        .get(format!("{}/cookies", base_url))
        .send()
        .await
        .expect("expected result");
    assert_eq!(
        res.text().await.expect("expected result"),
        "Visited before: no"
    );

    let res2 = client
        .get(format!("{}/cookies", base_url))
        .send()
        .await
        .expect("expected result");
    assert_eq!(
        res2.text().await.expect("expected result"),
        "Visited before: yes"
    );

    // Test Nested Form
    let form_data = [("username", "hacer"), ("age", "30")];
    let res_form = client
        .post(format!("{}/api/v1/form", base_url))
        .form(&form_data)
        .send()
        .await
        .expect("expected result");
    let response_data: SubmitData = res_form.json().await.expect("expected result");
    assert_eq!(response_data.username, "hacer");
    assert_eq!(response_data.age, 30);

    // Test Nested Stream
    let res_stream = client
        .get(format!("{}/api/v1/stream", base_url))
        .send()
        .await
        .expect("expected result");
    assert_eq!(
        res_stream.text().await.expect("expected result"),
        "Chunk 1\nChunk 2\n"
    );
}

#[tokio::test]
#[cfg(feature = "tls")]
async fn test_custom_crypto_provider() {
    use std::sync::Arc;
    let router = Router::<()>::new().compile().unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _server = Server::new(router).crypto_provider(provider);
}

#[tokio::test]
async fn test_hoop_middleware() {
    use tachyon_web::routing::middleware::Next;
    use hyper::{Request, Response};
    use bytes::Bytes;
    
    async fn add_header(req: Request<Bytes>, next: Next<()>) -> Response<Body> {
        let mut res = next.run(req).await;
        let _ = res.headers_mut().insert(hyper::header::SERVER, hyper::header::HeaderValue::from_static("Tachyon"));
        res
    }

    async fn handler() -> &'static str {
        "hello"
    }

    let app = Router::new()
        .route("/hello", get(handler))
        .hoop(add_header)
        .compile()
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = Server::new(app);
    let _ = tokio::spawn(async move {
        server.serve_http(listener).await.unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let res = reqwest::get(format!("http://127.0.0.1:{}/hello", port))
        .await
        .unwrap();
    
    assert_eq!(res.headers().get("server").unwrap(), "Tachyon");
    assert_eq!(res.text().await.unwrap(), "hello");
}

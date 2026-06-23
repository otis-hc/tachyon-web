//! Response utilities and the `IntoResponse` trait.

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONTENT_TYPE, HeaderMap};
use hyper::{Response, StatusCode};
use serde::Serialize;
use std::pin::Pin;
use std::task::{Context, Poll};
use hyper::body::{Body as HyperBody, Frame, SizeHint};
use http_body_util::combinators::BoxBody;
use http_body_util::BodyExt;

/// The unified body type for Tachyon-Web responses.
#[derive(Default)]
pub enum Body {
    /// A single full chunk of bytes in memory.
    Full(Full<Bytes>),
    /// An empty body.
    #[default]
    Empty,
    /// A boxed stream body for streaming data (like SSE or large files).
    Stream(BoxBody<Bytes, crate::http::error::Error>),
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Body::Full(full) => f.debug_tuple("Full").field(full).finish(),
            Body::Empty => f.write_str("Empty"),
            Body::Stream(_) => f.debug_tuple("Stream").field(&"<stream>").finish(),
        }
    }
}

impl Body {
    /// Create a new empty body.
    pub fn empty() -> Self {
        Body::Empty
    }

    /// Create a new body from a single chunk of bytes.
    pub fn full(bytes: Bytes) -> Self {
        Body::Full(Full::new(bytes))
    }

    /// Create a streaming body from an implementation.
    pub fn stream<B>(body: B) -> Self
    where
        B: HyperBody<Data = Bytes> + Send + Sync + 'static,
        B::Error: Into<crate::http::error::Error>,
    {
        Body::Stream(BoxBody::new(body.map_err(|e| e.into())))
    }
}

impl HyperBody for Body {
    type Data = Bytes;
    type Error = crate::http::error::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Body::Full(full) => match Pin::new(full).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(crate::http::error::Error::Internal(e.to_string())))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Body::Empty => Poll::Ready(None),
            Body::Stream(stream) => Pin::new(stream).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Body::Full(full) => full.is_end_stream(),
            Body::Empty => true,
            Body::Stream(stream) => stream.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Body::Full(full) => full.size_hint(),
            Body::Empty => SizeHint::with_exact(0),
            Body::Stream(stream) => stream.size_hint(),
        }
    }
}

/// Trait for generating an HTTP response.
pub trait IntoResponse {
    /// Convert the type into a `Response<Body>`.
    fn into_response(self) -> Response<Body>;
}

impl IntoResponse for Response<Body> {
    fn into_response(self) -> Self {
        self
    }
}

impl IntoResponse for Response<Full<Bytes>> {
    fn into_response(self) -> Response<Body> {
        let (parts, body) = self.into_parts();
        Response::from_parts(parts, Body::Full(body))
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(self)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

impl IntoResponse for String {
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::full(Bytes::from(self)))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

impl IntoResponse for &'static str {
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::full(Bytes::from_static(self.as_bytes())))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

impl IntoResponse for Vec<u8> {
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Body::full(Bytes::from(self)))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

impl IntoResponse for &'static [u8] {
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Body::full(Bytes::from_static(self)))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

/// An HTML response.
#[derive(Debug, Clone)]
pub struct Html<T>(pub T);

impl<T> IntoResponse for Html<T>
where
    T: Into<Bytes>,
{
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::full(self.0.into()))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

/// A JSON response.
#[derive(Debug, Clone)]
pub struct Json<T>(pub T);

impl<T> IntoResponse for Json<T>
where
    T: Serialize,
{
    fn into_response(self) -> Response<Body> {
        match serde_json::to_vec(&self.0) {
            Ok(bytes) => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json; charset=utf-8")
                .body(Body::full(Bytes::from(bytes)))
                .unwrap_or_else(|_| Response::new(Body::empty())),
            Err(err) => Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::full(Bytes::from(format!(
                    "Failed to serialize JSON: {err}"
                ))))
                .unwrap_or_else(|_| Response::new(Body::empty())),
        }
    }
}

impl<R> IntoResponse for (StatusCode, R)
where
    R: IntoResponse,
{
    fn into_response(self) -> Response<Body> {
        let (status, res) = self;
        let mut response = res.into_response();
        *response.status_mut() = status;
        response
    }
}

impl<R> IntoResponse for (HeaderMap, R)
where
    R: IntoResponse,
{
    fn into_response(self) -> Response<Body> {
        let (headers, res) = self;
        let mut response = res.into_response();
        response.headers_mut().extend(headers);
        response
    }
}

impl<R> IntoResponse for (StatusCode, HeaderMap, R)
where
    R: IntoResponse,
{
    fn into_response(self) -> Response<Body> {
        let (status, headers, res) = self;
        let mut response = res.into_response();
        *response.status_mut() = status;
        response.headers_mut().extend(headers);
        response
    }
}

impl<R> IntoResponse for (crate::routing::extract::Cookies, R)
where
    R: IntoResponse,
{
    fn into_response(self) -> Response<Body> {
        let (cookies, res) = self;
        let mut response = res.into_response();
        for cookie in cookies.jar.delta() {
            if let Ok(header_val) = hyper::header::HeaderValue::from_str(&cookie.encoded().to_string()) {
                let _ = response.headers_mut().append(hyper::header::SET_COOKIE, header_val);
            }
        }
        response
    }
}

impl<R> IntoResponse for (StatusCode, crate::routing::extract::Cookies, R)
where
    R: IntoResponse,
{
    fn into_response(self) -> Response<Body> {
        let (status, cookies, res) = self;
        let mut response = res.into_response();
        *response.status_mut() = status;
        for cookie in cookies.jar.delta() {
            if let Ok(header_val) = hyper::header::HeaderValue::from_str(&cookie.encoded().to_string()) {
                let _ = response.headers_mut().append(hyper::header::SET_COOKIE, header_val);
            }
        }
        response
    }
}

impl IntoResponse for () {
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

impl<T, E> IntoResponse for Result<T, E>
where
    T: IntoResponse,
    E: IntoResponse,
{
    fn into_response(self) -> Response<Body> {
        match self {
            Ok(value) => value.into_response(),
            Err(err) => err.into_response(),
        }
    }
}

impl IntoResponse for std::convert::Infallible {
    fn into_response(self) -> Response<Body> {
        match self {}
    }
}

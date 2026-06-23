//! Response utilities and the `IntoResponse` trait.

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONTENT_TYPE, HeaderMap};
use hyper::{Response, StatusCode};
use serde::Serialize;

/// Trait for generating an HTTP response.
pub trait IntoResponse {
    /// Convert the type into a `Response<Full<Bytes>>`.
    fn into_response(self) -> Response<Full<Bytes>>;
}

impl IntoResponse for Response<Full<Bytes>> {
    fn into_response(self) -> Self {
        self
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> Response<Full<Bytes>> {
        Response::builder()
            .status(self)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

impl IntoResponse for String {
    fn into_response(self) -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from(self)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

impl IntoResponse for &'static str {
    fn into_response(self) -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(self.as_bytes())))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

impl IntoResponse for Vec<u8> {
    fn into_response(self) -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Full::new(Bytes::from(self)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

impl IntoResponse for &'static [u8] {
    fn into_response(self) -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Full::new(Bytes::from_static(self)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

/// An HTML response.
#[derive(Debug, Clone)]
pub struct Html<T>(pub T);

impl<T> IntoResponse for Html<T>
where
    T: Into<Bytes>,
{
    fn into_response(self) -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Full::new(self.0.into()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

/// A JSON response.
#[derive(Debug, Clone)]
pub struct Json<T>(pub T);

impl<T> IntoResponse for Json<T>
where
    T: Serialize,
{
    fn into_response(self) -> Response<Full<Bytes>> {
        match serde_json::to_vec(&self.0) {
            Ok(bytes) => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json; charset=utf-8")
                .body(Full::new(Bytes::from(bytes)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
            Err(err) => Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Full::new(Bytes::from(format!(
                    "Failed to serialize JSON: {err}"
                ))))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        }
    }
}

impl<R> IntoResponse for (StatusCode, R)
where
    R: IntoResponse,
{
    fn into_response(self) -> Response<Full<Bytes>> {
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
    fn into_response(self) -> Response<Full<Bytes>> {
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
    fn into_response(self) -> Response<Full<Bytes>> {
        let (status, headers, res) = self;
        let mut response = res.into_response();
        *response.status_mut() = status;
        response.headers_mut().extend(headers);
        response
    }
}

impl IntoResponse for () {
    fn into_response(self) -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

impl<T, E> IntoResponse for Result<T, E>
where
    T: IntoResponse,
    E: IntoResponse,
{
    fn into_response(self) -> Response<Full<Bytes>> {
        match self {
            Ok(value) => value.into_response(),
            Err(err) => err.into_response(),
        }
    }
}

impl IntoResponse for std::convert::Infallible {
    fn into_response(self) -> Response<Full<Bytes>> {
        match self {}
    }
}

//! Type-safe request extractors.

use crate::http::error::Error;
use bytes::Bytes;
use hyper::header::HeaderMap;
use hyper::{Method, StatusCode, Uri};
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::convert::Infallible;

/// Trait for extracting data from a request synchronously.
pub trait FromRequest<S>: Sized + Send {
    /// The rejection type returned if extraction fails.
    type Rejection: crate::http::response::IntoResponse + Send + 'static;

    /// Extract this type from the request and state.
    fn from_request(req: &mut hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection>;
}

/// Helper trait to obtain sub-state from app state.
pub trait FromRef<S> {
    /// Extract a reference/clone from the parent state.
    fn from_ref(state: &S) -> Self;
}

impl<T: Clone> FromRef<T> for T {
    fn from_ref(state: &T) -> Self {
        state.clone()
    }
}

/// Extractor for application state.
#[derive(Debug, Clone, Copy)]
pub struct State<T>(pub T);

impl<S, T> FromRequest<S> for State<T>
where
    T: FromRef<S> + Send + Sync + 'static,
{
    type Rejection = Infallible;

    fn from_request(_req: &mut hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection> {
        Ok(State(T::from_ref(state)))
    }
}

/// Extractor for path parameters.
#[derive(Debug, Clone)]
pub struct Path<T>(pub T);

/// Internal path parameters container stored in request extensions.
#[derive(Debug, Clone)]
pub struct PathParams(pub HashMap<String, String>);

impl<S, T> FromRequest<S> for Path<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let params = req
            .extensions()
            .get::<PathParams>()
            .map(|p| &p.0)
            .ok_or_else(|| Error::Rejection {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: "No path parameters found in request extensions".to_string(),
            })?;

        let mut query_buf = String::new();
        for (i, (k, v)) in params.iter().enumerate() {
            if i > 0 {
                query_buf.push('&');
            }
            query_buf.push_str(k);
            query_buf.push('=');
            query_buf.push_str(v);
        }

        serde_urlencoded::from_str::<T>(&query_buf)
            .map(Path)
            .map_err(|e| Error::Rejection {
                status: StatusCode::BAD_REQUEST,
                message: format!("Failed to deserialize path parameters: {e}"),
            })
    }
}

/// Extractor for query parameters.
#[derive(Debug, Clone)]
pub struct Query<T>(pub T);

impl<S, T> FromRequest<S> for Query<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let query_str = req.uri().query().unwrap_or("");
        serde_urlencoded::from_str::<T>(query_str)
            .map(Query)
            .map_err(|e| Error::Rejection {
                status: StatusCode::BAD_REQUEST,
                message: format!("Failed to deserialize query parameters: {e}"),
            })
    }
}

/// Extractor for JSON payloads.
#[derive(Debug, Clone)]
pub struct Json<T>(pub T);

impl<S, T> FromRequest<S> for Json<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let body = std::mem::take(req.body_mut());
        serde_json::from_slice::<T>(&body)
            .map(Json)
            .map_err(|e| Error::Rejection {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: format!("Failed to deserialize JSON payload: {e}"),
            })
    }
}

impl<S> FromRequest<S> for HeaderMap {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req.headers().clone())
    }
}

impl<S> FromRequest<S> for Method {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req.method().clone())
    }
}

impl<S> FromRequest<S> for Uri {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req.uri().clone())
    }
}

impl<S> FromRequest<S> for Bytes {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(std::mem::take(req.body_mut()))
    }
}

impl<S> FromRequest<S> for String {
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let body = std::mem::take(req.body_mut());
        String::from_utf8(body.to_vec()).map_err(|e| Error::Rejection {
            status: StatusCode::BAD_REQUEST,
            message: format!("Request body is not valid UTF-8: {e}"),
        })
    }
}

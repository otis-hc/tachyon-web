//! Type-safe request extractors.

use crate::http::error::Error;
use bytes::Bytes;
use hyper::header::HeaderMap;
use hyper::{Method, StatusCode, Uri};
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::convert::Infallible;
use cookie::{Cookie, CookieJar};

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

        let cap = params.iter().map(|(k, v)| k.len() + v.len() + 2).sum::<usize>();
        let mut query_buf = String::with_capacity(cap);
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
        let mut body_vec = body.to_vec();
        simd_json::from_slice::<T>(&mut body_vec)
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

/// Extractor for form-urlencoded payloads.
#[derive(Debug, Clone)]
pub struct Form<T>(pub T);

impl<S, T> FromRequest<S> for Form<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let body = std::mem::take(req.body_mut());
        serde_urlencoded::from_bytes::<T>(&body)
            .map(Form)
            .map_err(|e| Error::Rejection {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: format!("Failed to deserialize form payload: {e}"),
            })
    }
}

/// Extractor for request-local extensions.
#[derive(Debug, Clone, Copy)]
pub struct Extension<T>(pub T);

impl<S, T> FromRequest<S> for Extension<T>
where
    T: Clone + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        req.extensions()
            .get::<T>()
            .cloned()
            .map(Extension)
            .ok_or_else(|| Error::Rejection {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!("Missing extension: {}", std::any::type_name::<T>()),
            })
    }
}

/// Extractor for reading and managing Cookies.
#[derive(Debug, Clone)]
pub struct Cookies {
    /// The internal cookie jar
    pub jar: CookieJar,
}

impl Cookies {
    /// Get a cookie by name.
    pub fn get(&self, name: &str) -> Option<&Cookie<'static>> {
        self.jar.get(name)
    }

    /// Add a new cookie to the jar.
    pub fn add(&mut self, cookie: Cookie<'static>) {
        self.jar.add(cookie);
    }

    /// Remove a cookie from the jar.
    pub fn remove(&mut self, cookie: Cookie<'static>) {
        self.jar.remove(cookie);
    }
}

impl<S> FromRequest<S> for Cookies {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let mut jar = CookieJar::new();
        if let Some(cookie_header) = req.headers().get(hyper::header::COOKIE) {
            if let Ok(cookie_str) = cookie_header.to_str() {
                for c in Cookie::split_parse_encoded(cookie_str.to_string()).flatten() {
                    jar.add_original(c.into_owned());
                }
            }
        }
        Ok(Cookies { jar })
    }
}

impl<S> FromRequest<S> for hyper::Request<Bytes> {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let mut new_req = hyper::Request::new(std::mem::take(req.body_mut()));
        *new_req.method_mut() = req.method().clone();
        *new_req.uri_mut() = req.uri().clone();
        *new_req.version_mut() = req.version();
        *new_req.headers_mut() = req.headers().clone();
        
        // Clone extensions if possible, or just copy PathParams
        if let Some(params) = req.extensions().get::<PathParams>() {
            let _ = new_req.extensions_mut().insert(params.clone());
        }
        Ok(new_req)
    }
}

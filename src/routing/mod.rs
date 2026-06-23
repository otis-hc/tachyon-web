//! Axum-compatible Routing and Handler traits.
//! 
//! The routing module provides the core mechanism for matching incoming HTTP requests to 
//! asynchronous handlers. It embraces an **Axum-like API**, allowing you to build highly 
//! readable and modular applications using `Router` and `MethodRouter`.
//! 
//! By chaining methods like `.route("/", get(handler))` and `.with_state(state)`, you can 
//! effortlessly create scalable web endpoints that automatically extract parameters, state, 
//! and payloads with zero-allocation abstractions.

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub mod extract;

use crate::routing::extract::{FromRequest, PathParams};
use crate::http::response::IntoResponse;

/// Future type returned by handler wrappers.
pub type BoxedFuture = Pin<Box<dyn Future<Output = Response<Full<Bytes>>> + Send + 'static>>;

/// A type-erased asynchronous handler.
pub type BoxedHandler<S> = Arc<dyn Fn(Request<Bytes>, S) -> BoxedFuture + Send + Sync + 'static>;

/// Trait for types that can handle HTTP requests.
pub trait Handler<T, S>: Clone + Send + Sync + 'static {
    /// Call the handler with the given request and state.
    fn call(self, req: Request<Bytes>, state: S) -> BoxedFuture;
}

// ----------------------------------------------------------------------
// Handler implementations for various function arities
// ----------------------------------------------------------------------

// Arity 0
impl<F, Fut, S, Res> Handler<(), S> for F
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
{
    fn call(self, _req: Request<Bytes>, _state: S) -> BoxedFuture {
        Box::pin(async move { self().await.into_response() })
    }
}

// Arity 1
impl<F, Fut, S, Res, A1> Handler<(A1,), S> for F
where
    F: Fn(A1) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
    A1: FromRequest<S> + Send + 'static,
{
    fn call(self, req: Request<Bytes>, state: S) -> BoxedFuture {
        let mut req = req;
        let a1 = match A1::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        Box::pin(async move { self(a1).await.into_response() })
    }
}

// Arity 2
impl<F, Fut, S, Res, A1, A2> Handler<(A1, A2), S> for F
where
    F: Fn(A1, A2) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
    A1: FromRequest<S> + Send + 'static,
    A2: FromRequest<S> + Send + 'static,
{
    fn call(self, req: Request<Bytes>, state: S) -> BoxedFuture {
        let mut req = req;
        let a1 = match A1::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        let a2 = match A2::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        Box::pin(async move { self(a1, a2).await.into_response() })
    }
}

// Arity 3
impl<F, Fut, S, Res, A1, A2, A3> Handler<(A1, A2, A3), S> for F
where
    F: Fn(A1, A2, A3) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
    A1: FromRequest<S> + Send + 'static,
    A2: FromRequest<S> + Send + 'static,
    A3: FromRequest<S> + Send + 'static,
{
    fn call(self, req: Request<Bytes>, state: S) -> BoxedFuture {
        let mut req = req;
        let a1 = match A1::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        let a2 = match A2::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        let a3 = match A3::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        Box::pin(async move { self(a1, a2, a3).await.into_response() })
    }
}

// Arity 4
impl<F, Fut, S, Res, A1, A2, A3, A4> Handler<(A1, A2, A3, A4), S> for F
where
    F: Fn(A1, A2, A3, A4) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
    A1: FromRequest<S> + Send + 'static,
    A2: FromRequest<S> + Send + 'static,
    A3: FromRequest<S> + Send + 'static,
    A4: FromRequest<S> + Send + 'static,
{
    fn call(self, req: Request<Bytes>, state: S) -> BoxedFuture {
        let mut req = req;
        let a1 = match A1::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        let a2 = match A2::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        let a3 = match A3::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        let a4 = match A4::from_request(&mut req, &state) {
            Ok(val) => val,
            Err(rej) => return Box::pin(async move { rej.into_response() }),
        };
        Box::pin(async move { self(a1, a2, a3, a4).await.into_response() })
    }
}

// ----------------------------------------------------------------------
// MethodRouter implementation
// ----------------------------------------------------------------------

/// Router that dispatches requests to different handlers based on the HTTP method.
#[derive(Clone)]
pub struct MethodRouter<S> {
    get: Option<BoxedHandler<S>>,
    post: Option<BoxedHandler<S>>,
    put: Option<BoxedHandler<S>>,
    delete: Option<BoxedHandler<S>>,
    options: Option<BoxedHandler<S>>,
    head: Option<BoxedHandler<S>>,
    patch: Option<BoxedHandler<S>>,
}

impl<S> std::fmt::Debug for MethodRouter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MethodRouter")
            .field("get", &self.get.is_some())
            .field("post", &self.post.is_some())
            .field("put", &self.put.is_some())
            .field("delete", &self.delete.is_some())
            .field("options", &self.options.is_some())
            .field("head", &self.head.is_some())
            .field("patch", &self.patch.is_some())
            .finish()
    }
}

impl<S> Default for MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<S> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Create a new empty `MethodRouter`.
    pub fn new() -> Self {
        Self {
            get: None,
            post: None,
            put: None,
            delete: None,
            options: None,
            head: None,
            patch: None,
        }
    }

    /// Add a handler for HTTP GET requests.
    pub fn get<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.get = Some(Arc::new(move |req, state| handler.clone().call(req, state)));
        self
    }

    /// Add a handler for HTTP POST requests.
    pub fn post<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.post = Some(Arc::new(move |req, state| handler.clone().call(req, state)));
        self
    }

    /// Add a handler for HTTP PUT requests.
    pub fn put<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.put = Some(Arc::new(move |req, state| handler.clone().call(req, state)));
        self
    }

    /// Add a handler for HTTP DELETE requests.
    pub fn delete<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.delete = Some(Arc::new(move |req, state| handler.clone().call(req, state)));
        self
    }

    /// Add a handler for HTTP OPTIONS requests.
    pub fn options<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.options = Some(Arc::new(move |req, state| handler.clone().call(req, state)));
        self
    }

    /// Add a handler for HTTP HEAD requests.
    pub fn head<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.head = Some(Arc::new(move |req, state| handler.clone().call(req, state)));
        self
    }

    /// Add a handler for HTTP PATCH requests.
    pub fn patch<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.patch = Some(Arc::new(move |req, state| handler.clone().call(req, state)));
        self
    }
}

// MethodRouter shortcuts
/// Helper to construct a GET-only route.
pub fn get<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().get(handler)
}

/// Helper to construct a POST-only route.
pub fn post<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().post(handler)
}

/// Helper to construct a PUT-only route.
pub fn put<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().put(handler)
}

/// Helper to construct a DELETE-only route.
pub fn delete<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().delete(handler)
}

/// Helper to construct a PATCH-only route.
pub fn patch<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().patch(handler)
}

// ----------------------------------------------------------------------
// Router implementation
// ----------------------------------------------------------------------

/// Axum-like routing table using `matchit` under the hood.
#[derive(Clone)]
pub struct Router<S = ()> {
    routes: Vec<(String, MethodRouter<S>)>,
    fallback: Option<Arc<dyn Fn(Request<Bytes>) -> BoxedFuture + Send + Sync + 'static>>,
    state: Arc<S>,
}

impl<S> std::fmt::Debug for Router<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("routes", &self.routes)
            .field("has_fallback", &self.fallback.is_some())
            .finish()
    }
}

impl<S> Default for Router<S>
where
    S: Clone + Send + Sync + 'static + Default,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<S> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Create a new empty `Router`.
    pub fn new() -> Self
    where
        S: Default,
    {
        Self {
            routes: Vec::new(),
            fallback: None,
            state: Arc::new(S::default()),
        }
    }

    /// Set the application state for this router.
    pub fn with_state(mut self, state: S) -> Self {
        self.state = Arc::new(state);
        self
    }

    /// Add a route to the router.
    pub fn route(mut self, path: &str, method_router: MethodRouter<S>) -> Self {
        self.routes.push((path.to_string(), method_router));
        self
    }

    /// Set a custom fallback handler for requests that don't match any route.
    pub fn fallback<F, Fut, Res>(mut self, fallback: F) -> Self
    where
        F: Fn(Request<Bytes>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse + Send + 'static,
    {
        self.fallback = Some(Arc::new(move |req| {
            let fallback = fallback.clone();
            Box::pin(async move { fallback(req).await.into_response() })
        }));
        self
    }

    /// Build and compile the routing tree, returning a `CompiledRouter`.
    pub fn compile(self) -> Result<CompiledRouter<S>, matchit::InsertError> {
        let mut matcher = matchit::Router::new();
        for (path, method_router) in self.routes {
            matcher.insert(path, method_router)?;
        }
        Ok(CompiledRouter {
            matcher,
            fallback: self.fallback,
            state: self.state,
        })
    }
}

/// A compiled routing table ready to serve requests.
#[derive(Clone)]
pub struct CompiledRouter<S> {
    matcher: matchit::Router<MethodRouter<S>>,
    fallback: Option<Arc<dyn Fn(Request<Bytes>) -> BoxedFuture + Send + Sync + 'static>>,
    state: Arc<S>,
}

impl<S> std::fmt::Debug for CompiledRouter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRouter")
            .field("has_fallback", &self.fallback.is_some())
            .finish()
    }
}

impl<S> CompiledRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Route an incoming request, returning the resulting HTTP response.
    pub async fn handle_request(&self, req: Request<Bytes>) -> Response<Full<Bytes>> {
        let mut req = req;
        let path = req.uri().path().to_string();

        let path_without_slash = if path.ends_with('/') && path.len() > 1 {
            Some(path[..path.len() - 1].to_string())
        } else {
            None
        };

        let path_with_slash = if !path.ends_with('/') {
            Some(format!("{}/", path))
        } else {
            None
        };

        let path_lower = path.to_lowercase();
        let path_lower_without = if path_lower.ends_with('/') && path_lower.len() > 1 {
            Some(path_lower[..path_lower.len() - 1].to_string())
        } else {
            None
        };
        
        let path_lower_with = if !path_lower.ends_with('/') {
            Some(format!("{}/", path_lower))
        } else {
            None
        };

        // Attempt exact match first. If it fails, fallback to trailing slash variations,
        // then try lowercase variations to ensure maximum UX flexibility.
        let match_res_opt = self.matcher.at(&path).ok()
            .or_else(|| path_without_slash.as_ref().and_then(|p| self.matcher.at(p).ok()))
            .or_else(|| path_with_slash.as_ref().and_then(|p| self.matcher.at(p).ok()))
            .or_else(|| self.matcher.at(&path_lower).ok())
            .or_else(|| path_lower_without.as_ref().and_then(|p| self.matcher.at(p).ok()))
            .or_else(|| path_lower_with.as_ref().and_then(|p| self.matcher.at(p).ok()));

        match match_res_opt {
            Some(match_res) => {
                // Extract path parameters and store them in the request extensions
                let mut params = HashMap::new();
                for (key, val) in match_res.params.iter() {
                    let _ = params.insert(key.to_string(), val.to_string());
                }
                let _ = req.extensions_mut().insert(PathParams(params));

                let method_router = match_res.value;
                let handler = match *req.method() {
                    Method::GET => &method_router.get,
                    Method::POST => &method_router.post,
                    Method::PUT => &method_router.put,
                    Method::DELETE => &method_router.delete,
                    Method::OPTIONS => &method_router.options,
                    Method::HEAD => &method_router.head,
                    Method::PATCH => &method_router.patch,
                    _ => &None,
                };

                if let Some(h) = handler {
                    h(req, (*self.state).clone()).await
                } else {
                    Response::builder()
                        .status(StatusCode::METHOD_NOT_ALLOWED)
                        .body(Full::new(Bytes::from_static(b"Method Not Allowed")))
                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                }
            }
            None => {
                if let Some(fb) = &self.fallback {
                    fb(req).await
                } else {
                    Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::from_static(b"Not Found")))
                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::extract::Path;
    use crate::routing::get;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct IdParam {
        id: u32,
    }

    async fn handle_root() -> &'static str {
        "root"
    }

    async fn handle_id(Path(params): Path<IdParam>) -> String {
        format!("id: {}", params.id)
    }

    #[tokio::test]
    async fn test_routing() {
        let app = Router::new()
            .route("/", get(handle_root))
            .route("/user/:id", get(handle_id))
            .with_state(());

        let compiled = app.compile().expect("Failed to compile router");

        // Test root route
        let req = Request::builder()
            .uri("/")
            .body(Bytes::new())
            .expect("Valid request");
        let resp = compiled.handle_request(req).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Test parameter route
        let req = Request::builder()
            .uri("/user/123")
            .body(Bytes::new())
            .expect("Valid request");
        let resp = compiled.handle_request(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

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
use hyper::{Method, Request, Response, StatusCode};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub mod extract;
/// Module for serving static directories with compile-time-like performance.
pub mod static_dir;

use crate::routing::extract::{FromRequest, PathParams};
use crate::http::response::{Body, IntoResponse};

/// Future type returned by handler wrappers.
pub type BoxedFuture = Pin<Box<dyn Future<Output = Response<Body>> + Send + 'static>>;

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

fn normalize_route_pattern(path: &str) -> String {
    let segments: Vec<String> = path.split('/').map(|segment| {
        if segment.starts_with(':') && segment.len() > 1 {
            format!("{{{}}}", &segment[1..])
        } else if segment.starts_with('*') && segment.len() > 1 {
            format!("{{{}}}", segment)
        } else {
            segment.to_string()
        }
    }).collect();
    segments.join("/")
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
        let normalized = normalize_route_pattern(path);
        self.routes.push((normalized, method_router));
        self
    }

    /// Serve an entire static directory natively at the given prefix.
    /// This completely abstracts away wildcard management, guaranteeing both the root 
    /// prefix and all deeply nested files are caught by the highly-optimized `ServeDir`.
    pub fn serve_dir(mut self, prefix: &str, serve_dir: static_dir::ServeDir) -> Self {
        let prefix = prefix.trim_end_matches('/');
        let exact_route = if prefix.is_empty() { "/" } else { prefix };
        let wildcard_route = format!("{}/*path", prefix);

        self = self.route(exact_route, serve_dir.clone().into_method_router());
        self = self.route(&wildcard_route, serve_dir.into_method_router());
        self
    }

    /// Natively serve a specific file on a specific route.
    /// This reads the file completely into memory at startup, guaranteeing hyper-fast, 
    /// zero-allocation, zero-IO responses that rival compile-time embedding macros!
    #[allow(clippy::panic)]
    pub fn serve_file(self, path: &str, file_path: &str) -> Self {
        let content = std::fs::read(file_path)
            .unwrap_or_else(|_| panic!("serve_file: Critical missing file at {}", file_path));
        let content_bytes = Bytes::from(content);
        let mime_type = mime_guess::from_path(file_path).first_raw().unwrap_or("application/octet-stream");

        self.route(path, get(move |_req: Request<Bytes>| {
            let body_content = content_bytes.clone();
            async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(hyper::header::CONTENT_TYPE, mime_type)
                    .body(Body::full(body_content))
                    .expect("valid response")
            }
        }))
    }

    /// Natively serve a specific file on a specific route dynamically.
    /// The file is read from disk on every request. This is ideal for large files 
    /// or files that change frequently, where startup preloading is undesirable.
    pub fn serve_file_dynamic(self, path: &str, file_path: &str) -> Self {
        let file_path_str = file_path.to_string();
        let mime_type = mime_guess::from_path(file_path).first_raw().unwrap_or("application/octet-stream");

        self.route(path, get(move |_req: Request<Bytes>| {
            let fp = file_path_str.clone();
            async move {
                match tokio::fs::read(&fp).await {
                    Ok(content) => {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, mime_type)
                            .body(Body::full(Bytes::from(content)))
                            .expect("valid response")
                    }
                    Err(_) => {
                        Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::empty())
                            .expect("valid response")
                    }
                }
            }
        }))
    }

    /// Nest another router under a given path prefix.
    /// This seamlessly merges all routes from the sub-router into this router.
    pub fn nest(mut self, prefix: &str, mut router: Router<S>) -> Self {
        let prefix = prefix.trim_end_matches('/');
        for (path, method_router) in router.routes.drain(..) {
            let nested_path = if path == "/" || path.is_empty() {
                prefix.to_string()
            } else {
                format!("{}{}", prefix, path)
            };
            // Default to "/" if the resulting path is empty
            let final_path = if nested_path.is_empty() {
                "/".to_string()
            } else {
                nested_path
            };
            self.routes.push((final_path, method_router));
        }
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
    pub async fn handle_request(&self, req: Request<Bytes>) -> Response<Body> {
        let mut req = req;
        let path_str = req.uri().path().to_string(); // Need to own it because we mutate req later, but we use references

        let mut extracted_params = None;
        let mut extracted_router = None;

        // Try exact match first
        if let Ok(m) = self.matcher.at(&path_str) {
            if !m.params.is_empty() {
                let mut params = HashMap::with_capacity(m.params.len());
                for (k, v) in m.params.iter() {
                    let _ = params.insert(k.to_string(), v.to_string());
                }
                extracted_params = Some(params);
            }
            extracted_router = Some(m.value.clone());
        }

        // Fallbacks
        if extracted_router.is_none() {
            let has_slash = path_str.ends_with('/');
            let fallback_matched = if has_slash && path_str.len() > 1 {
                if let Ok(m) = self.matcher.at(&path_str[..path_str.len() - 1]) {
                    extracted_router = Some(m.value.clone());
                    if !m.params.is_empty() {
                        let mut params = HashMap::with_capacity(m.params.len());
                        for (k, v) in m.params.iter() { let _ = params.insert(k.to_string(), v.to_string()); }
                        extracted_params = Some(params);
                    }
                    true
                } else { false }
            } else if !has_slash {
                let mut p = String::with_capacity(path_str.len() + 1);
                p.push_str(&path_str);
                p.push('/');
                if let Ok(m) = self.matcher.at(&p) {
                    extracted_router = Some(m.value.clone());
                    if !m.params.is_empty() {
                        let mut params = HashMap::with_capacity(m.params.len());
                        for (k, v) in m.params.iter() { let _ = params.insert(k.to_string(), v.to_string()); }
                        extracted_params = Some(params);
                    }
                    true
                } else { false }
            } else { false };

            if !fallback_matched {
                let path_lower = path_str.to_lowercase();
                if let Ok(m) = self.matcher.at(&path_lower) {
                    extracted_router = Some(m.value.clone());
                    if !m.params.is_empty() {
                        let mut params = HashMap::with_capacity(m.params.len());
                        for (k, v) in m.params.iter() { let _ = params.insert(k.to_string(), v.to_string()); }
                        extracted_params = Some(params);
                    }
                } else {
                    let has_slash_lower = path_lower.ends_with('/');
                    if has_slash_lower && path_lower.len() > 1 {
                        if let Ok(m) = self.matcher.at(&path_lower[..path_lower.len() - 1]) {
                            extracted_router = Some(m.value.clone());
                            if !m.params.is_empty() {
                                let mut params = HashMap::with_capacity(m.params.len());
                                for (k, v) in m.params.iter() { let _ = params.insert(k.to_string(), v.to_string()); }
                                extracted_params = Some(params);
                            }
                        }
                    } else if !has_slash_lower {
                        let mut p = String::with_capacity(path_lower.len() + 1);
                        p.push_str(&path_lower);
                        p.push('/');
                        if let Ok(m) = self.matcher.at(&p) {
                            extracted_router = Some(m.value.clone());
                            if !m.params.is_empty() {
                                let mut params = HashMap::with_capacity(m.params.len());
                                for (k, v) in m.params.iter() { let _ = params.insert(k.to_string(), v.to_string()); }
                                extracted_params = Some(params);
                            }
                        }
                    }
                }
            }
        }

        if let Some(method_router) = extracted_router {
            if let Some(params) = extracted_params {
                if !params.is_empty() {
                    let _ = req.extensions_mut().insert(PathParams(params));
                }
            }
            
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
                    .body(Body::full(Bytes::from_static(b"Method Not Allowed")))
                    .unwrap_or_else(|_| Response::new(Body::empty()))
            }
        } else {
            if let Some(fb) = &self.fallback {
                fb(req).await
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::full(Bytes::from_static(b"Not Found")))
                    .unwrap_or_else(|_| Response::new(Body::empty()))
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

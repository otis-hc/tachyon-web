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
use std::future::Future;
use std::sync::Arc;

pub mod extract;
pub mod handler;
/// Middleware primitives like the `Next` continuation struct.
pub mod middleware;
/// Module for serving static directories with compile-time-like performance.
pub mod static_dir;

use crate::http::response::{Body, IntoResponse};
use crate::routing::extract::PathParams;
pub use handler::{BoxedFuture, BoxedHandler, Handler};

// ─── Method array indices ─────────────────────────────────────────────────────

const IDX_GET: usize = 0;
const IDX_POST: usize = 1;
const IDX_PUT: usize = 2;
const IDX_DELETE: usize = 3;
const IDX_OPTIONS: usize = 4;
const IDX_HEAD: usize = 5;
const IDX_PATCH: usize = 6;
const IDX_TRACE: usize = 7;
const METHOD_COUNT: usize = 8;

#[inline]
const fn method_index(m: &Method) -> Option<usize> {
    match *m {
        Method::GET => Some(IDX_GET),
        Method::POST => Some(IDX_POST),
        Method::PUT => Some(IDX_PUT),
        Method::DELETE => Some(IDX_DELETE),
        Method::OPTIONS => Some(IDX_OPTIONS),
        Method::HEAD => Some(IDX_HEAD),
        Method::PATCH => Some(IDX_PATCH),
        Method::TRACE => Some(IDX_TRACE),
        _ => None,
    }
}

// ─── MethodRouter ─────────────────────────────────────────────────────────────

/// Router that dispatches requests to different handlers based on the HTTP method.
#[derive(Clone)]
pub struct MethodRouter<S> {
    handlers: [Option<middleware::MethodHandler<S>>; METHOD_COUNT],
}

impl<S> std::fmt::Debug for MethodRouter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let methods = [
            "GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE",
        ];
        let mut dbg = f.debug_struct("MethodRouter");
        for (i, name) in methods.iter().enumerate() {
            let _ = dbg.field(name, &self.handlers[i].is_some());
        }
        dbg.finish()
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
    #[must_use]
    pub const fn new() -> Self {
        Self {
            handlers: [None, None, None, None, None, None, None, None],
        }
    }

    fn set<H, T>(mut self, idx: usize, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.handlers[idx] = Some(middleware::MethodHandler::new(Arc::new(
            move |req, state| handler.clone().call(req, state),
        )));
        self
    }

    /// Add a handler for HTTP GET requests.
    #[must_use]
    pub fn get<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_GET, handler)
    }
    /// Add a handler for HTTP POST requests.
    #[must_use]
    pub fn post<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_POST, handler)
    }
    /// Add a handler for HTTP PUT requests.
    #[must_use]
    pub fn put<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_PUT, handler)
    }
    /// Add a handler for HTTP DELETE requests.
    #[must_use]
    pub fn delete<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_DELETE, handler)
    }
    /// Add a handler for HTTP OPTIONS requests.
    #[must_use]
    pub fn options<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_OPTIONS, handler)
    }
    /// Add a handler for HTTP HEAD requests.
    #[must_use]
    pub fn head<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_HEAD, handler)
    }
    /// Add a handler for HTTP PATCH requests.
    #[must_use]
    pub fn patch<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_PATCH, handler)
    }
    /// Add a handler for HTTP TRACE requests.
    #[must_use]
    pub fn trace<H, T>(self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.set(IDX_TRACE, handler)
    }

    /// Returns the `Allow` header value listing all registered HTTP methods.
    ///
    /// Builds the string with a single pre-sized allocation and avoids
    /// an intermediate `Vec` — called only on 405 responses.
    fn allow_header(&self) -> String {
        const NAMES: [&str; METHOD_COUNT] = [
            "GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE",
        ];
        let mut out = String::with_capacity(48);
        for (i, name) in NAMES.iter().enumerate() {
            if self.handlers[i].is_some() {
                if !out.is_empty() {
                    out.push_str(", ");
                }
                out.push_str(name);
            }
        }
        out
    }

    /// Apply a middleware handler to all endpoints registered in this `MethodRouter`.
    ///
    /// Middleware takes a `Request` and a `Next<S>` continuation.
    #[must_use]
    pub fn hoop<F, Fut, Res>(self, middleware: F) -> Self
    where
        F: Fn(Request<Bytes>, middleware::Next<S>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse + Send + 'static,
    {
        self.hoop_at(middleware::MiddlewarePosition::First, middleware)
    }

    /// Apply a middleware handler to all endpoints registered in this `MethodRouter` at a specific position (First/Last).
    #[must_use]
    pub fn hoop_at<F, Fut, Res>(
        mut self,
        position: middleware::MiddlewarePosition,
        middleware: F,
    ) -> Self
    where
        F: Fn(Request<Bytes>, middleware::Next<S>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse + Send + 'static,
    {
        let boxed: middleware::BoxedMiddleware<S> = Arc::new(move |req, next| {
            let fut = middleware(req, next);
            crate::routing::handler::ResponseFuture::Boxed(Box::pin(async move {
                fut.await.into_response()
            }))
        });
        for i in 0..METHOD_COUNT {
            if let Some(handler) = &mut self.handlers[i] {
                match position {
                    middleware::MiddlewarePosition::First => {
                        handler.middlewares.insert(0, boxed.clone());
                    }
                    middleware::MiddlewarePosition::Last => {
                        handler.middlewares.push(boxed.clone());
                    }
                }
                handler.compiled = None;
            }
        }
        self
    }

    /// Compile all handler middleware chains in-place.
    pub fn compile_in_place(&mut self) {
        for i in 0..METHOD_COUNT {
            if let Some(handler) = &mut self.handlers[i] {
                handler.compile_in_place();
            }
        }
    }

    /// Capture a state and transition this method router to another state type.
    #[must_use]
    pub fn with_state<S2>(self, state: &Arc<S>) -> MethodRouter<S2>
    where
        S2: Clone + Send + Sync + 'static,
        S: Clone + Send + Sync + 'static,
    {
        let mut new_handlers: [Option<middleware::MethodHandler<S2>>; METHOD_COUNT] =
            [None, None, None, None, None, None, None, None];
        for (i, opt_handler) in self.handlers.iter().enumerate() {
            if let Some(handler) = opt_handler {
                let mut compiled_h = handler.clone();
                compiled_h.compile_in_place();
                let compiled_raw = compiled_h.compiled.unwrap_or(compiled_h.raw);
                let state = state.clone();
                let new_h: BoxedHandler<S2> =
                    Arc::new(move |req, _parent_state| compiled_raw(req, state.clone()));
                new_handlers[i] = Some(middleware::MethodHandler::new(new_h));
            }
        }
        MethodRouter {
            handlers: new_handlers,
        }
    }
}

// ─── MethodRouter shortcuts ───────────────────────────────────────────────────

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

/// Helper to construct an OPTIONS-only route.
pub fn options<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().options(handler)
}

/// Helper to construct a HEAD-only route.
pub fn head<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().head(handler)
}

/// Helper to construct a TRACE-only route.
pub fn trace<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().trace(handler)
}

// ─── Router ──────────────────────────────────────────────────────────────────

/// Axum-like routing table using `matchit` under the hood.
#[derive(Clone)]
pub struct Router<S = ()> {
    routes: Vec<(String, MethodRouter<S>)>,
    fallback: Option<BoxedHandler<S>>,
    state: Option<Arc<S>>,
}

impl<S> std::fmt::Debug for Router<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("route_count", &self.routes.len())
            .field("has_fallback", &self.fallback.is_some())
            .finish_non_exhaustive()
    }
}

impl<S> Default for Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

/// Convert an Axum-style `:param` segment to a `matchit` `{param}` segment,
/// and `*wildcard` to `{*wildcard}`.
///
/// Only converts leading `:` and `*` – pure literal segments are left unchanged.
fn normalize_route_pattern(path: &str) -> String {
    // Fast path: no special characters at all.
    if !path.contains(':') && !path.contains('*') {
        return path.to_string();
    }
    let segments: Vec<String> = path
        .split('/')
        .map(|segment| {
            if segment.starts_with(':') && segment.len() > 1 {
                format!("{{{}}}", &segment[1..])
            } else if segment.starts_with('*') && segment.len() > 1 {
                // matchit wildcard syntax: {*name}
                format!("{{{segment}}}")
            } else {
                segment.to_string()
            }
        })
        .collect();
    segments.join("/")
}

impl<S> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Create a new empty `Router`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            routes: Vec::new(),
            fallback: None,
            state: None,
        }
    }

    /// Set the application state for this router.
    #[must_use]
    pub fn with_state(self, state: S) -> Router<()> {
        let state_arc = Arc::new(state);

        let new_routes = self
            .routes
            .into_iter()
            .map(|(path, method_router)| (path, method_router.with_state(&state_arc)))
            .collect();

        let new_fallback = self.fallback.map(|fallback| {
            let state_arc = state_arc.clone();
            let new_handler: BoxedHandler<()> =
                Arc::new(move |req, _parent_state| fallback(req, state_arc.clone()));
            new_handler
        });

        Router {
            routes: new_routes,
            fallback: new_fallback,
            state: None,
        }
    }

    /// Add a route to the router.
    ///
    /// If the same path is registered twice, the second registration wins
    /// (it replaces the first during `compile()`).
    #[must_use]
    pub fn route(mut self, path: &str, method_router: MethodRouter<S>) -> Self {
        let normalized = normalize_route_pattern(path);
        self.routes.push((normalized, method_router));
        self
    }

    /// A dummy/compatibility method that returns the router itself, matching Axum's API
    /// when preparing a router to be run with a server listener.
    #[must_use]
    pub const fn into_make_service(self) -> Self {
        self
    }

    /// Serve an entire directory as static files — the simplest, Nginx-like API.
    ///
    /// # Example
    /// ```rust,no_run
    /// use tachyon_web::Router;
    ///
    /// // Serve ./public/ at /, with index.html as the default.
    /// let router = Router::new()
    ///     .serve_static("./public");
    /// # let _ = router.with_state(());
    /// ```
    #[must_use]
    pub fn serve_static(self, dir_path: impl AsRef<std::path::Path>) -> Self {
        let sd = static_dir::ServeDir::new(&dir_path).index("index.html");
        self.serve_dir("/", sd)
    }

    /// Serve an entire static directory under a URL prefix with full configuration control.
    ///
    /// Registers both an exact route (`prefix`) and a wildcard route (`prefix/*path`).
    /// Use `serve_static()` for the common case of serving a dir at `/`.
    #[must_use]
    pub fn serve_dir(mut self, prefix: &str, serve_dir: static_dir::ServeDir) -> Self {
        let prefix = prefix.trim_end_matches('/');
        let exact_route = if prefix.is_empty() { "/" } else { prefix };
        let wildcard_route = format!("{prefix}/*path");

        self = self.route(exact_route, serve_dir.clone().into_method_router());
        self = self.route(&wildcard_route, serve_dir.into_method_router());
        self
    }

    /// Natively serve a specific file on a specific route.
    ///
    /// The file is read **once at startup** into a `Bytes` buffer. Every subsequent
    /// request is served from that buffer with **zero I/O and zero allocations**,
    /// rivalling `include_bytes!` without inflating the binary.
    ///
    /// # Errors
    /// Returns an `Err` if the file cannot be read at startup.
    pub fn serve_file(self, path: &str, file_path: &str) -> Result<Self, std::io::Error> {
        let content = std::fs::read(file_path)?;
        let content_bytes = Bytes::from(content);
        let mime_type = static_dir::guess_mime_type(std::path::Path::new(file_path));

        Ok(self.route(
            path,
            get(move |_req: Request<Bytes>| {
                let body_content = content_bytes.clone();
                async move {
                    let mut resp = Response::new(Body::full(body_content));
                    let mime_val = hyper::header::HeaderValue::from_static(mime_type);
                    let _ = resp
                        .headers_mut()
                        .insert(hyper::header::CONTENT_TYPE, mime_val);
                    resp
                }
            }),
        ))
    }

    /// Natively serve a specific file on a specific route dynamically.
    ///
    /// The file is read from disk on every request. Ideal for large files that
    /// change frequently where startup preloading is undesirable.
    #[must_use]
    pub fn serve_file_dynamic(self, path: &str, file_path: &str) -> Self {
        let file_path_str = file_path.to_string();
        let mime_type = static_dir::guess_mime_type(std::path::Path::new(file_path));

        self.route(
            path,
            get(move |_req: Request<Bytes>| {
                let fp = file_path_str.clone();
                async move {
                    let Ok(content) = tokio::fs::read(&fp).await else {
                        let mut resp = Response::new(Body::empty());
                        *resp.status_mut() = StatusCode::NOT_FOUND;
                        return resp;
                    };
                    let mut resp = Response::new(Body::full(Bytes::from(content)));
                    let mime_val = hyper::header::HeaderValue::from_static(mime_type);
                    let _ = resp
                        .headers_mut()
                        .insert(hyper::header::CONTENT_TYPE, mime_val);
                    resp
                }
            }),
        )
    }

    /// Nest another router under a given path prefix.
    ///
    /// Seamlessly merges all routes from the sub-router into this router.
    #[must_use]
    pub fn nest(mut self, prefix: &str, mut router: Self) -> Self {
        let prefix = prefix.trim_end_matches('/');
        for (path, method_router) in router.routes.drain(..) {
            let nested_path = if path == "/" || path.is_empty() {
                prefix.to_string()
            } else {
                format!("{prefix}{path}")
            };
            let final_path = if nested_path.is_empty() {
                "/".to_string()
            } else {
                nested_path
            };
            self.routes.push((final_path, method_router));
        }
        self
    }

    /// Merge another router's routes into this router.
    #[must_use]
    pub fn merge(mut self, mut other: Self) -> Self {
        for (path, method_router) in other.routes.drain(..) {
            self.routes.push((path, method_router));
        }
        self
    }

    /// Set a custom fallback handler for requests that don't match any route.
    #[must_use]
    pub fn fallback<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.fallback = Some(Arc::new(move |req, state| {
            let handler = handler.clone();
            handler.call(req, state)
        }));
        self
    }

    /// Apply a middleware handler to ALL routes and the fallback registered in this `Router`.
    #[must_use]
    pub fn hoop<F, Fut, Res>(self, middleware: F) -> Self
    where
        F: Fn(Request<Bytes>, middleware::Next<S>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse + Send + 'static,
    {
        self.hoop_at(middleware::MiddlewarePosition::First, middleware)
    }

    /// Apply a middleware handler at a specific position (First/Last) to ALL routes and the fallback.
    #[must_use]
    pub fn hoop_at<F, Fut, Res>(
        mut self,
        position: middleware::MiddlewarePosition,
        middleware: F,
    ) -> Self
    where
        F: Fn(Request<Bytes>, middleware::Next<S>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse + Send + 'static,
    {
        for (_path, method_router) in &mut self.routes {
            let mw = middleware.clone();
            let old_mr = std::mem::take(method_router);
            *method_router = old_mr.hoop_at(position, mw);
        }

        if let Some(fallback) = self.fallback.take() {
            let mw = middleware;
            self.fallback = Some(Arc::new(move |req, state| {
                let next = middleware::Next {
                    handler: fallback.clone(),
                    state,
                };
                let fut = mw(req, next);
                crate::routing::handler::ResponseFuture::Boxed(Box::pin(async move {
                    fut.await.into_response()
                }))
            }));
        }

        self
    }

    /// Route an incoming request directly, compiling the router on the fly.
    /// Primarily useful for testing.
    ///
    /// # Panics
    /// Panics if router compilation fails (e.g. a duplicate route was registered).
    #[allow(clippy::expect_used)]
    pub async fn handle_request(&self, req: Request<Bytes>) -> Response<Body>
    where
        S: Default,
    {
        let compiled = self.clone().compile().expect("Router compilation failed");
        compiled.handle_request(req).await
    }

    /// Build and compile the routing tree, returning a `CompiledRouter`.
    ///
    /// # Errors
    /// Returns `RouterError::DuplicateRoute` if the same path is registered twice.
    pub fn compile(self) -> Result<CompiledRouter<S>, RouterError>
    where
        S: Default,
    {
        let mut matcher: matchit::Router<MethodRouter<S>> = matchit::Router::new();

        let mut seen = std::collections::HashSet::new();
        for (path, mut method_router) in self.routes {
            if !seen.insert(path.clone()) {
                return Err(RouterError::DuplicateRoute(path));
            }
            method_router.compile_in_place();
            matcher.insert(path, method_router)?;
        }

        let state = self.state.unwrap_or_else(|| Arc::new(S::default()));

        Ok(CompiledRouter {
            matcher,
            fallback: self.fallback,
            state,
        })
    }
}

/// Errors that can occur during router construction or compilation.
#[derive(Debug)]
pub enum RouterError {
    /// Duplicate route registered.
    DuplicateRoute(String),
    /// matchit insert error.
    Insert(matchit::InsertError),
}

impl std::fmt::Display for RouterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateRoute(path) => write!(f, "Duplicate route path registered: '{path}'"),
            Self::Insert(e) => write!(f, "Router insert error: {e}"),
        }
    }
}

impl std::error::Error for RouterError {}

impl From<matchit::InsertError> for RouterError {
    fn from(e: matchit::InsertError) -> Self {
        Self::Insert(e)
    }
}

// ─── CompiledRouter ───────────────────────────────────────────────────────────

/// A compiled routing table ready to serve requests.
#[derive(Clone)]
pub struct CompiledRouter<S> {
    matcher: matchit::Router<MethodRouter<S>>,
    fallback: Option<BoxedHandler<S>>,
    state: Arc<S>,
}

impl<S> std::fmt::Debug for CompiledRouter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRouter")
            .field("has_fallback", &self.fallback.is_some())
            .finish_non_exhaustive()
    }
}

/// Zero-allocation percent-decoding helper for path parameters.
///
/// Returns `None` if the input contains invalid percent encoding.
pub(crate) fn percent_decode(s: &str) -> Option<std::borrow::Cow<'_, str>> {
    let bytes = s.as_bytes();
    if !bytes.contains(&b'%') {
        return Some(std::borrow::Cow::Borrowed(s));
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len() {
                let hex = &bytes[i + 1..i + 3];
                if let Ok(hex_str) = std::str::from_utf8(hex)
                    && let Ok(val) = u8::from_str_radix(hex_str, 16)
                {
                    decoded.push(val);
                    i += 3;
                    continue;
                }
            }
            return None; // invalid percent encoding
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let s = String::from_utf8(decoded).ok()?;
    Some(std::borrow::Cow::Owned(s))
}

impl<S> CompiledRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Route an incoming request, returning the resulting HTTP response.
    ///
    /// # Trailing-slash handling
    ///
    /// Tachyon follows the same semantics as Axum: routes are matched **exactly**.
    /// If no exact match is found, we attempt a single trailing-slash normalisation
    /// (add or strip one `/`) **without redirecting** — we just try the other variant
    /// in-process. We do **not** perform case-folding, which would silently obscure
    /// bugs and change observable behavior.
    /// Route an incoming request, returning the resulting HTTP response.
    ///
    /// This is the hot path: the `matchit` radix-tree lookup is `O(path_len)`,
    /// challenge interception is a single prefix check, and method dispatch
    /// is an array index — all zero-allocation on the happy path.
    #[inline]
    pub async fn handle_request(&self, req: Request<Bytes>) -> Response<Body> {
        let mut req = req;
        let path = req.uri().path();

        #[cfg(feature = "lets-encrypt")]
        if path.starts_with("/.well-known/acme-challenge/") {
            use hyper::StatusCode;
            let token = path
                .strip_prefix("/.well-known/acme-challenge/")
                .unwrap_or("");
            if let Some(key_auth) = crate::tls::acme::get_challenge(token) {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(hyper::header::CONTENT_TYPE, "text/plain")
                    .body(Body::full(Bytes::copy_from_slice(key_auth.as_bytes())))
                    .unwrap_or_else(|_| Response::new(Body::empty()));
            }
        }

        let (method_router, params): RouteResolution<'_, S> = if let Some(r) = self.resolve(path) {
            r
        } else {
            // Try with trailing slash toggled: strip if ends with /, else add /
            let alt = if path.ends_with('/') && path.len() > 1 {
                std::borrow::Cow::Borrowed(&path[..path.len() - 1])
            } else {
                let mut p = String::with_capacity(path.len() + 1);
                p.push_str(path);
                p.push('/');
                std::borrow::Cow::Owned(p)
            };
            match self.resolve(&alt) {
                Some(r) => r,
                None => {
                    return if let Some(fb) = &self.fallback {
                        fb(req, self.state.clone()).await
                    } else {
                        Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::full(Bytes::from_static(b"Not Found")))
                            .unwrap_or_else(|_| Response::new(Body::empty()))
                    };
                }
            }
        };

        // Insert path params into extensions before handing off to the handler.
        // Skip the extension insert entirely on parameterless routes (common case).
        if !params.is_empty() {
            let _ = req.extensions_mut().insert(PathParams(params));
        }

        let method = req.method();
        let idx = method_index(method);

        // HEAD falls back to GET handler — respond with empty body after GET runs.
        let is_head = *method == Method::HEAD;
        let effective_idx = if is_head { Some(IDX_GET) } else { idx };

        let handler = effective_idx.and_then(|i| method_router.handlers[i].as_ref());

        if let Some(h) = handler {
            let mut resp = h.call(req, self.state.clone()).await;
            if is_head && effective_idx == Some(IDX_GET) {
                *resp.body_mut() = Body::empty();
            }
            resp
        } else {
            // Route exists but this method has no handler → 405 with Allow header.
            let allow = method_router.allow_header();
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(hyper::header::ALLOW, &allow)
                .body(Body::full(Bytes::from_static(b"Method Not Allowed")))
                .unwrap_or_else(|_| Response::new(Body::empty()))
        }
    }

    /// Internal: attempt to match `path`, returning `RouteResolution`.
    #[inline]
    fn resolve(&self, path: &str) -> Option<RouteResolution<'_, S>> {
        let m = self.matcher.at(path).ok()?;
        let params = if m.params.is_empty() {
            Vec::new()
        } else {
            let mut p = Vec::with_capacity(m.params.len());
            for (k, v) in m.params.iter() {
                let decoded = percent_decode(v)?.into_owned();
                p.push((k.to_string(), decoded));
            }
            p
        };
        Some((m.value, params))
    }
}

/// Type alias for matched route results to keep signatures clean.
pub type RouteResolution<'a, S> = (&'a MethodRouter<S>, Vec<(String, String)>);

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::routing::extract::Path;
    use bytes::Bytes;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct IdParam {
        id: u32,
    }

    async fn handle_root() -> &'static str {
        "root"
    }
    async fn handle_id(Path(p): Path<IdParam>) -> String {
        format!("id:{}", p.id)
    }
    async fn handle_post() -> &'static str {
        "post"
    }
    async fn handle_delete() -> &'static str {
        "deleted"
    }

    fn make_req(method: &str, uri: &str) -> Request<Bytes> {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Bytes::new())
            .expect("valid request")
    }

    fn compile_app() -> CompiledRouter<()> {
        Router::new()
            .route("/", get(handle_root))
            .route(
                "/user/:id",
                get(handle_id).post(handle_post).delete(handle_delete),
            )
            .with_state(())
            .compile()
            .expect("compile router")
    }

    // ── routing correctness ──────────────────────────────────────────────────

    #[tokio::test]
    async fn test_root_route() {
        let router = compile_app();
        let resp = router.handle_request(make_req("GET", "/")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_path_param_extraction() {
        use http_body_util::BodyExt;
        let router = compile_app();
        let resp = router.handle_request(make_req("GET", "/user/42")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"id:42");
    }

    #[tokio::test]
    async fn test_not_found() {
        let router = compile_app();
        let resp = router.handle_request(make_req("GET", "/nonexistent")).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_method_not_allowed_has_allow_header() {
        let router = compile_app();
        // /user/:id has GET, POST, DELETE — PATCH is not registered
        let resp = router.handle_request(make_req("PATCH", "/user/1")).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        let allow = resp
            .headers()
            .get(hyper::header::ALLOW)
            .expect("Allow header must be present");
        let allow_str = allow.to_str().expect("valid utf8");
        assert!(allow_str.contains("GET"), "Allow: {allow_str}");
        assert!(allow_str.contains("POST"), "Allow: {allow_str}");
        assert!(allow_str.contains("DELETE"), "Allow: {allow_str}");
        assert!(!allow_str.contains("PATCH"), "Allow: {allow_str}");
    }

    // ── trailing slash normalisation ─────────────────────────────────────────

    #[tokio::test]
    async fn test_trailing_slash_strip() {
        let router = compile_app();
        // "/user/5/" should match "/user/:id"
        let resp = router.handle_request(make_req("GET", "/user/5/")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_trailing_slash_add() {
        // register route with trailing slash, request without
        let router = Router::new()
            .route("/about/", get(handle_root))
            .with_state(())
            .compile()
            .expect("compile");
        let resp = router.handle_request(make_req("GET", "/about")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ── case sensitivity ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_case_sensitive_routing() {
        // Paths must match exactly — no silent case-folding.
        let router = compile_app();
        let resp = router.handle_request(make_req("GET", "/User/1")).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // ── fallback ──────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_custom_fallback() {
        let router = Router::new()
            .route("/", get(handle_root))
            .fallback(|_req: Request<Bytes>| async { (StatusCode::FOUND, "redirected") })
            .with_state(())
            .compile()
            .expect("compile");
        let resp = router.handle_request(make_req("GET", "/missing")).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
    }

    // ── route deduplication ───────────────────────────────────────────────────

    #[tokio::test]
    async fn test_duplicate_routes_fail_compile() {
        async fn v1() -> &'static str {
            "v1"
        }
        async fn v2() -> &'static str {
            "v2"
        }

        let result = Router::new()
            .route("/dup", get(v1))
            .route("/dup", get(v2))
            .with_state(())
            .compile();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, RouterError::DuplicateRoute(_)));
    }

    // ── normalize_route_pattern ───────────────────────────────────────────────

    #[test]
    fn test_normalize_no_change() {
        assert_eq!(normalize_route_pattern("/static/path"), "/static/path");
    }

    #[test]
    fn test_normalize_colon_param() {
        assert_eq!(normalize_route_pattern("/user/:id"), "/user/{id}");
    }

    #[test]
    fn test_normalize_wildcard() {
        assert_eq!(normalize_route_pattern("/files/*path"), "/files/{*path}");
    }

    #[test]
    fn test_normalize_mixed() {
        assert_eq!(
            normalize_route_pattern("/api/:version/files/*rest"),
            "/api/{version}/files/{*rest}"
        );
    }

    // ── nested routers ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_nested_router() {
        let api = Router::new().route("/status", get(handle_root));
        let app = Router::new()
            .nest("/api/v1", api)
            .with_state(())
            .compile()
            .expect("compile");

        let resp = app.handle_request(make_req("GET", "/api/v1/status")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_nested_router_root() {
        let api = Router::new().route("/", get(handle_root));
        let app = Router::new()
            .nest("/api", api)
            .with_state(())
            .compile()
            .expect("compile");

        let resp = app.handle_request(make_req("GET", "/api")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_extra_routing_features() {
        async fn dummy() -> &'static str {
            "ok"
        }

        // 1. method_index with other methods
        assert_eq!(method_index(&Method::OPTIONS), Some(4));
        assert_eq!(method_index(&Method::HEAD), Some(5));
        assert_eq!(method_index(&Method::TRACE), Some(7));
        assert_eq!(method_index(&Method::CONNECT), None);

        // 2. MethodRouter debug and default
        let mr = MethodRouter::<()>::default();
        let dbg = format!("{mr:?}");
        assert!(dbg.contains("MethodRouter"));

        // 3. MethodRouter shortcuts & helpers
        let _mr2 = MethodRouter::<()>::new()
            .options(dummy)
            .head(dummy)
            .trace(dummy)
            .put(dummy)
            .delete(dummy)
            .patch(dummy);

        let _mr3 = put::<_, _, ()>(dummy);
        let _mr4 = delete::<_, _, ()>(dummy);
        let _mr5 = patch::<_, _, ()>(dummy);

        // 4. Router debug, default, and RouterError display/from
        let r = Router::<()>::default();
        let r_dbg = format!("{r:?}");
        assert!(r_dbg.contains("Router"));

        let compiled = r.compile().unwrap();
        let cr_dbg = format!("{compiled:?}");
        assert!(cr_dbg.contains("CompiledRouter"));

        let dup_err = RouterError::DuplicateRoute("foo".to_string());
        assert!(dup_err.to_string().contains("Duplicate route"));

        // Trigger matchit InsertError
        let bad_router = Router::new()
            .route("/user/:id", get(dummy))
            .route("/user/*path", get(dummy))
            .with_state(())
            .compile();
        assert!(bad_router.is_err());
        let insert_err = bad_router.unwrap_err();
        assert!(insert_err.to_string().contains("Router insert error"));

        // 5. serve_static
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "hello static").unwrap();
        let app_static = Router::new()
            .serve_static(dir.path())
            .with_state(())
            .compile()
            .unwrap();
        let resp = app_static.handle_request(make_req("GET", "/")).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 6. serve_file_dynamic
        let file_path = dir.path().join("dynamic.txt");
        std::fs::write(&file_path, "hello dynamic").unwrap();
        let app_dynamic = Router::new()
            .serve_file_dynamic("/dyn", file_path.to_str().unwrap())
            .with_state(())
            .compile()
            .unwrap();

        let resp_dyn = app_dynamic.handle_request(make_req("GET", "/dyn")).await;
        assert_eq!(resp_dyn.status(), StatusCode::OK);

        // serve_file_dynamic error path
        let app_dyn_err = Router::new()
            .serve_file_dynamic("/dyn_err", "/nonexistent/file")
            .with_state(())
            .compile()
            .unwrap();
        let resp_dyn_err = app_dyn_err
            .handle_request(make_req("GET", "/dyn_err"))
            .await;
        assert_eq!(resp_dyn_err.status(), StatusCode::NOT_FOUND);

        // 7. Nest empty nested_path
        let sub = Router::new().route("/", get(dummy));
        let nested_empty = Router::new()
            .nest("", sub)
            .with_state(())
            .compile()
            .unwrap();
        let resp_nested = nested_empty.handle_request(make_req("GET", "/")).await;
        assert_eq!(resp_nested.status(), StatusCode::OK);

        // 8. Router merge
        let r1 = Router::new().route("/r1", get(dummy));
        let r2 = Router::new().route("/r2", get(dummy));
        let merged = r1.merge(r2).with_state(()).compile().unwrap();
        assert_eq!(
            merged.handle_request(make_req("GET", "/r1")).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            merged.handle_request(make_req("GET", "/r2")).await.status(),
            StatusCode::OK
        );
    }
}

//! Optional interop with the `tower` ecosystem (`tower::Service` / `tower::Layer`).
//!
//! This module exists so real Axum apps that mount a pre-built Tower service
//! (e.g. `tower_http::services::ServeDir`, a `tonic` gRPC service) or apply a
//! `tower::Layer` (tracing, compression, timeouts, concurrency limits) can still
//! be ported without a rewrite.
//!
//! **This is deliberately not the recommended path.** Every call into a Tower
//! `Service` goes through an extra `Box<dyn Future>` indirection and (for
//! layers) a fresh `Service` value per request — overhead the native
//! `.hoop()`/`.hoop_at()` middleware system is built to avoid. Prefer native
//! middleware; reach for this only to bridge in existing Tower/tower-http code.

use crate::http::error::Error;
use crate::http::response::{Body, IntoResponse};
use crate::routing::handler::{BoxedFuture, Handler, ResponseFuture};
use crate::routing::middleware::Next;
use bytes::Bytes;
use hyper::{Request, Response};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower::{Layer, Service, ServiceExt};

/// Marker type parameter for [`Handler`] impls backed by a raw `tower::Service`.
#[derive(Debug)]
pub struct TowerServiceMarker;

/// Wraps a `tower::Service` so it can be registered as a route handler.
///
/// Used by [`Router::route_service`](crate::routing::Router::route_service),
/// [`Router::nest_service`](crate::routing::Router::nest_service), and
/// [`Router::fallback_service`](crate::routing::Router::fallback_service).
#[derive(Debug, Clone)]
pub struct ServiceHandler<Svc> {
    pub(crate) service: Svc,
    /// When `Some(prefix)`, the request URI's path is rewritten to strip this
    /// exact leading byte sequence (used by `nest_service`, matching Axum's
    /// nested-service path rewriting).
    ///
    /// The prefix is stripped directly from the request's raw (still
    /// percent-encoded) `path()` string, and the original query string is
    /// carried over untouched — this deliberately avoids reconstructing the
    /// URI from a percent-*decoded* path segment, which would let a client
    /// smuggle a `?`/`#` past routing by percent-encoding it (e.g.
    /// `/api/foo%3Fadmin=1` decoding into a synthesized `?admin=1` query that
    /// the router never evaluated as one).
    pub(crate) strip_prefix: Option<Arc<str>>,
}

impl<Svc, RespBody, S> Handler<TowerServiceMarker, S> for ServiceHandler<Svc>
where
    S: Send + Sync + 'static,
    Svc: Service<Request<Bytes>, Response = Response<RespBody>> + Clone + Send + Sync + 'static,
    Svc::Future: Send + 'static,
    Svc::Error: Into<Error> + Send,
    RespBody: hyper::body::Body<Data = Bytes> + Send + 'static,
    RespBody::Error: Into<Error>,
{
    fn call(self, mut req: Request<Body>, _state: Arc<S>) -> BoxedFuture {
        if let Some(prefix) = &self.strip_prefix {
            let path = req.uri().path();
            let stripped = path.strip_prefix(prefix.as_ref()).unwrap_or(path);
            let new_path = if stripped.starts_with('/') {
                stripped.to_string()
            } else {
                format!("/{stripped}")
            };
            let path_and_query = match req.uri().query() {
                Some(q) if !q.is_empty() => format!("{new_path}?{q}"),
                _ => new_path,
            };
            let mut parts = req.uri().clone().into_parts();
            if let Ok(pq) = path_and_query.parse() {
                parts.path_and_query = Some(pq);
            }
            if let Ok(new_uri) = hyper::Uri::from_parts(parts) {
                *req.uri_mut() = new_uri;
            }
        }

        let mut service = self.service;
        ResponseFuture::Boxed(Box::pin(async move {
            // Tower services conventionally expect a fully-buffered body; only
            // native tachyon handlers (via `BodyStream`/`Request<Body>`) get the
            // option of true streaming.
            let limit = crate::routing::extract::max_body_size(req.extensions());
            let (parts, body) = req.into_parts();
            let bytes = match body.collect_bytes(limit).await {
                Ok(b) => b,
                Err(e) => return e.into_response(),
            };
            let req = Request::from_parts(parts, bytes);
            match service.ready().await {
                Ok(ready) => match ready.call(req).await {
                    Ok(resp) => {
                        let (parts, body) = resp.into_parts();
                        Response::from_parts(parts, Body::stream(body))
                    }
                    Err(e) => Into::<Error>::into(e).into_response(),
                },
                Err(e) => Into::<Error>::into(e).into_response(),
            }
        }))
    }
}

/// A one-shot `tower::Service` adapter over a [`Next`] continuation — lets a
/// `tower::Layer` wrap "the rest of the tachyon pipeline" for this request.
pub struct NextService<S> {
    next: Option<Next<S>>,
}

impl<S> std::fmt::Debug for NextService<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NextService").finish_non_exhaustive()
    }
}

impl<S> NextService<S> {
    pub(crate) const fn new(next: Next<S>) -> Self {
        Self { next: Some(next) }
    }
}

impl<S: Send + Sync + 'static> Service<Request<Bytes>> for NextService<S> {
    type Response = Response<Body>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Body>, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Bytes>) -> Self::Future {
        let next = self.next.take();
        Box::pin(async move {
            let Some(next) = next else {
                unreachable!("NextService called more than once for the same request")
            };
            let (parts, bytes) = req.into_parts();
            Ok(next.run(Request::from_parts(parts, Body::full(bytes))).await)
        })
    }
}

/// Adapts a `tower::Layer` into a native tachyon middleware closure, so it can
/// be installed via the same `.hoop_at()` machinery as any other middleware.
pub(crate) fn from_tower_layer<L, S, RespBody>(
    layer: L,
) -> impl Fn(Request<Body>, Next<S>) -> ResponseFuture + Clone + Send + Sync + 'static
where
    S: Send + Sync + 'static,
    L: Layer<NextService<S>> + Clone + Send + Sync + 'static,
    L::Service: Service<Request<Bytes>, Response = Response<RespBody>> + Send + 'static,
    <L::Service as Service<Request<Bytes>>>::Future: Send + 'static,
    <L::Service as Service<Request<Bytes>>>::Error: Into<Error> + Send,
    RespBody: hyper::body::Body<Data = Bytes> + Send + 'static,
    RespBody::Error: Into<Error>,
{
    move |req, next| {
        let layer = layer.clone();
        ResponseFuture::Boxed(Box::pin(async move {
            // As with `ServiceHandler`, the Tower side of the bridge always sees a
            // fully-buffered body.
            let limit = crate::routing::extract::max_body_size(req.extensions());
            let (parts, body) = req.into_parts();
            let bytes = match body.collect_bytes(limit).await {
                Ok(b) => b,
                Err(e) => return e.into_response(),
            };
            let req = Request::from_parts(parts, bytes);
            let mut layered = layer.layer(NextService::new(next));
            match layered.ready().await {
                Ok(ready) => match ready.call(req).await {
                    Ok(resp) => {
                        let (parts, body) = resp.into_parts();
                        Response::from_parts(parts, Body::stream(body))
                    }
                    Err(e) => Into::<Error>::into(e).into_response(),
                },
                Err(e) => Into::<Error>::into(e).into_response(),
            }
        }))
    }
}

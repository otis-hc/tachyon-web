//! Handler trait and its implementations for async functions of various arities.
//!
//! This module provides the `Handler` trait, which is implemented automatically for
//! `async fn`s with 0 to 8 extractors. The macro-generated impls are repetitive by
//! necessity – Rust has no variadic generics yet – but are confined here to keep
//! `routing/mod.rs` focused on routing logic.

use bytes::Bytes;
use hyper::{Request, Response};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use crate::http::response::{Body, IntoResponse};
use crate::routing::extract::{FromRequest, FromRequestParts};

/// A future that might be immediately ready, avoiding heap allocation.
pub enum ResponseFuture {
    /// The response was resolved immediately without any async waiting.
    Ready(Option<Response<Body>>),
    /// The response is pending and boxed.
    Boxed(Pin<Box<dyn Future<Output = Response<Body>> + Send + 'static>>),
}

impl std::fmt::Debug for ResponseFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(res) => f.debug_tuple("Ready").field(res).finish(),
            Self::Boxed(_) => f.debug_tuple("Boxed").field(&"<future>").finish(),
        }
    }
}

impl Future for ResponseFuture {
    type Output = Response<Body>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Self::Ready(res) => Poll::Ready(res.take().expect("ResponseFuture polled after completion")),
            Self::Boxed(fut) => fut.as_mut().poll(cx),
        }
    }
}

struct DummyWake;
impl std::task::Wake for DummyWake {
    fn wake(self: Arc<Self>) {}
}

fn noop_waker() -> Waker {
    Waker::from(Arc::new(DummyWake))
}

/// A pinned, boxed, `Send` future returning an HTTP response, or an immediately resolved response.
pub type BoxedFuture = ResponseFuture;

/// A type-erased handler: `Arc<dyn Fn(Request<Bytes>, Arc<S>) -> BoxedFuture>`.
pub type BoxedHandler<S> = Arc<dyn Fn(Request<Bytes>, Arc<S>) -> BoxedFuture + Send + Sync + 'static>;

/// Marker for asynchronous handlers.
#[derive(Debug)]
pub struct AsyncHandler<T>(std::marker::PhantomData<T>);

/// Marker for synchronous handlers.
#[derive(Debug)]
pub struct SyncHandler<T>(std::marker::PhantomData<T>);

/// Trait for types that can handle an HTTP request.
///
/// This is blanket-implemented for both `async fn`s (which are marked with `AsyncHandler`) and 
/// synchronous `fn`/closures (which are marked with `SyncHandler`).
///
/// # Performance & Zero-Allocation Routing
/// - **Synchronous Handlers**: Execute instantly, return the response wrapped in `ResponseFuture::Ready`, 
///   and bypass future polling and heap box allocations entirely.
/// - **Eager-Polled Async Handlers**: For 0-arity async handlers, Tachyon eagerly polls the future once 
///   on the stack. If it is immediately ready (no `.await` yielding occurred), it returns `ResponseFuture::Ready` 
///   directly, avoiding box allocations. If it yields, it falls back to a boxed future (`ResponseFuture::Boxed`).
///
/// # ⚠️ Thread Starvation & Blocking Warning
/// Because Tachyon runs on a cooperative async thread pool (Tokio), blocking any worker thread 
/// with long-running synchronous code (e.g. `std::fs::read` or blocking database calls) will stall the event loop.
/// - **DO**: Use sync handlers ONLY for instant CPU operations (e.g., formatting data, static templates, or simple state reads).
/// - **DON'T**: Do heavy or blocking I/O synchronously inside sync handlers. Instead, use async versions or offload 
///   blocking calls to `tokio::task::spawn_blocking`.
pub trait Handler<T, S>: Clone + Send + Sync + 'static {
    /// Consume `self` and produce a future that resolves to the response.
    fn call(self, req: Request<Bytes>, state: Arc<S>) -> BoxedFuture;
}

// ─── arity 0 ─────────────────────────────────────────────────────────────────

// Async version
impl<F, Fut, S, Res> Handler<AsyncHandler<()>, S> for F
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
    S: Send + Sync + 'static,
{
    fn call(self, _req: Request<Bytes>, _state: Arc<S>) -> BoxedFuture {
        let fut = self();
        // Pin it on the stack to poll it once safely using std::pin::pin!
        let mut pinned = std::pin::pin!(fut);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(res) => ResponseFuture::Ready(Some(res.into_response())),
            Poll::Pending => {
                // If it is pending, discard the polled stack future, 
                // call the handler again to get a fresh future, 
                // and box it.
                let fresh_fut = (self)();
                ResponseFuture::Boxed(Box::pin(async move {
                    fresh_fut.await.into_response()
                }))
            }
        }
    }
}

// Sync version
impl<F, S, Res> Handler<SyncHandler<()>, S> for F
where
    F: Fn() -> Res + Clone + Send + Sync + 'static,
    Res: IntoResponse + Send + 'static,
    S: Send + Sync + 'static,
{
    fn call(self, _req: Request<Bytes>, _state: Arc<S>) -> BoxedFuture {
        ResponseFuture::Ready(Some(self().into_response()))
    }
}

// ─── arities 1-8 (macro-generated) ──────────────────────────────────────────

macro_rules! impl_handler {
    ( $($ty:ident),* ; $last:ident ) => {
        // Async version
        impl<F, Fut, S, Res, $($ty,)* $last> Handler<AsyncHandler<( $($ty,)* $last, )>, S> for F
        where
            F: Fn($($ty,)* $last) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = Res> + Send + 'static,
            Res: IntoResponse + Send + 'static,
            $( $ty: FromRequestParts<S> + Send + 'static, )*
            $last: FromRequest<S> + Send + 'static,
            S: Send + Sync + 'static,
        {
            #[allow(non_snake_case, unused_mut)]
            fn call(self, req: Request<Bytes>, state: Arc<S>) -> BoxedFuture {
                let (mut parts, body) = req.into_parts();
                $(
                    let $ty = match <$ty as FromRequestParts<S>>::from_request_parts(&mut parts, &*state) {
                        Ok(v) => v,
                        Err(r) => return ResponseFuture::Ready(Some(r.into_response())),
                    };
                )*
                let req = Request::from_parts(parts, body);
                let $last = match <$last as FromRequest<S>>::from_request(req, &*state) {
                    Ok(v) => v,
                    Err(r) => return ResponseFuture::Ready(Some(r.into_response())),
                };
                ResponseFuture::Boxed(Box::pin(async move { self($($ty,)* $last).await.into_response() }))
            }
        }

        // Sync version
        impl<F, S, Res, $($ty,)* $last> Handler<SyncHandler<( $($ty,)* $last, )>, S> for F
        where
            F: Fn($($ty,)* $last) -> Res + Clone + Send + Sync + 'static,
            Res: IntoResponse + Send + 'static,
            $( $ty: FromRequestParts<S> + Send + 'static, )*
            $last: FromRequest<S> + Send + 'static,
            S: Send + Sync + 'static,
        {
            #[allow(non_snake_case, unused_mut)]
            fn call(self, req: Request<Bytes>, state: Arc<S>) -> BoxedFuture {
                let (mut parts, body) = req.into_parts();
                $(
                    let $ty = match <$ty as FromRequestParts<S>>::from_request_parts(&mut parts, &*state) {
                        Ok(v) => v,
                        Err(r) => return ResponseFuture::Ready(Some(r.into_response())),
                    };
                )*
                let req = Request::from_parts(parts, body);
                let $last = match <$last as FromRequest<S>>::from_request(req, &*state) {
                    Ok(v) => v,
                    Err(r) => return ResponseFuture::Ready(Some(r.into_response())),
                };
                ResponseFuture::Ready(Some(self($($ty,)* $last).into_response()))
            }
        }
    };
}

impl_handler!(; A1);
impl_handler!(A1; A2);
impl_handler!(A1, A2; A3);
impl_handler!(A1, A2, A3; A4);
impl_handler!(A1, A2, A3, A4; A5);
impl_handler!(A1, A2, A3, A4, A5; A6);
impl_handler!(A1, A2, A3, A4, A5, A6; A7);
impl_handler!(A1, A2, A3, A4, A5, A6, A7; A8);

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    struct FailParts;
    impl<S> FromRequestParts<S> for FailParts {
        type Rejection = crate::http::error::Error;
        fn from_request_parts(
            _parts: &mut hyper::http::request::Parts,
            _state: &S,
        ) -> Result<Self, Self::Rejection> {
            Err(crate::http::error::Error::Rejection {
                status: hyper::StatusCode::BAD_REQUEST,
                message: "parts fail".to_string(),
            })
        }
    }

    struct FailReq;
    impl<S> FromRequest<S> for FailReq {
        type Rejection = crate::http::error::Error;
        fn from_request(_req: Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
            Err(crate::http::error::Error::Rejection {
                status: hyper::StatusCode::BAD_REQUEST,
                message: "req fail".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn test_handler_failures() {
        async fn h1(_p: FailParts, _r: FailReq) -> &'static str {
            "ok"
        }

        let req = Request::builder().body(Bytes::new()).unwrap();
        let fut = h1.call(req, Arc::new(()));
        let res = fut.await;
        assert_eq!(res.status(), hyper::StatusCode::BAD_REQUEST);
    }
}

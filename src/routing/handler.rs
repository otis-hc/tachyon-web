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

use crate::http::response::{Body, IntoResponse};
use crate::routing::extract::FromRequest;

/// A pinned, boxed, `Send` future returning an HTTP response.
pub type BoxedFuture = Pin<Box<dyn Future<Output = Response<Body>> + Send + 'static>>;

/// A type-erased handler: `Arc<dyn Fn(Request<Bytes>, &S) -> BoxedFuture>`.
pub type BoxedHandler<S> =
    Arc<dyn Fn(Request<Bytes>, &S) -> BoxedFuture + Send + Sync + 'static>;

/// Trait for types that can asynchronously handle an HTTP request.
///
/// This is blanket-implemented for `async fn`s whose arguments all implement
/// [`FromRequest<S>`].
pub trait Handler<T, S>: Clone + Send + Sync + 'static {
    /// Consume `self` and produce a future that resolves to the response.
    fn call(self, req: Request<Bytes>, state: &S) -> BoxedFuture;
}

// ─── arity 0 ─────────────────────────────────────────────────────────────────

impl<F, Fut, S, Res> Handler<(), S> for F
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
    S: Send + Sync + 'static,
{
    fn call(self, _req: Request<Bytes>, _state: &S) -> BoxedFuture {
        Box::pin(async move { self().await.into_response() })
    }
}

// ─── arities 1-8 (macro-generated) ──────────────────────────────────────────

macro_rules! impl_handler {
    // single extractor
    ($t1:ident) => {
        impl<F, Fut, S, Res, $t1> Handler<($t1,), S> for F
        where
            F: Fn($t1) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = Res> + Send + 'static,
            Res: IntoResponse + Send + 'static,
            $t1: FromRequest<S> + Send + 'static,
            S: Send + Sync + 'static,
        {
            fn call(self, req: Request<Bytes>, state: &S) -> BoxedFuture {
                let mut req = req;
                let a1 = match $t1::from_request(&mut req, state) {
                    Ok(v) => v,
                    Err(r) => return Box::pin(async move { r.into_response() }),
                };
                Box::pin(async move { self(a1).await.into_response() })
            }
        }
    };

    // two or more extractors
    ($t1:ident, $($rest:ident),+) => {
        impl<F, Fut, S, Res, $t1, $($rest),+> Handler<($t1, $($rest),+), S> for F
        where
            F: Fn($t1, $($rest),+) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = Res> + Send + 'static,
            Res: IntoResponse + Send + 'static,
            $t1: FromRequest<S> + Send + 'static,
            $($rest: FromRequest<S> + Send + 'static,)+
            S: Send + Sync + 'static,
        {
            #[allow(non_snake_case)]
            fn call(self, req: Request<Bytes>, state: &S) -> BoxedFuture {
                let mut req = req;
                let $t1 = match $t1::from_request(&mut req, state) {
                    Ok(v) => v,
                    Err(r) => return Box::pin(async move { r.into_response() }),
                };
                $(
                    let $rest = match $rest::from_request(&mut req, state) {
                        Ok(v) => v,
                        Err(r) => return Box::pin(async move { r.into_response() }),
                    };
                )+
                Box::pin(async move { self($t1, $($rest),+).await.into_response() })
            }
        }

        // recurse to cover sub-arities
        impl_handler!($($rest),+);
    };
}

// Generate impls for arities 1 through 8.
impl_handler!(A1, A2, A3, A4, A5, A6, A7, A8);

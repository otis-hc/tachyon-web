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
use crate::routing::extract::{FromRequest, FromRequestParts};

/// A pinned, boxed, `Send` future returning an HTTP response.
pub type BoxedFuture = Pin<Box<dyn Future<Output = Response<Body>> + Send + 'static>>;

/// A type-erased handler: `Arc<dyn Fn(Request<Bytes>, Arc<S>) -> BoxedFuture>`.
pub type BoxedHandler<S> = Arc<dyn Fn(Request<Bytes>, Arc<S>) -> BoxedFuture + Send + Sync + 'static>;

/// Trait for types that can asynchronously handle an HTTP request.
///
/// This is blanket-implemented for `async fn`s whose arguments all implement
/// [`FromRequestParts<S>`] (except possibly the last one, which may implement [`FromRequest<S>`]).
pub trait Handler<T, S>: Clone + Send + Sync + 'static {
    /// Consume `self` and produce a future that resolves to the response.
    fn call(self, req: Request<Bytes>, state: Arc<S>) -> BoxedFuture;
}

// ─── arity 0 ─────────────────────────────────────────────────────────────────

impl<F, Fut, S, Res> Handler<(), S> for F
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse + Send + 'static,
    S: Send + Sync + 'static,
{
    fn call(self, _req: Request<Bytes>, _state: Arc<S>) -> BoxedFuture {
        Box::pin(async move { self().await.into_response() })
    }
}

// ─── arities 1-8 (macro-generated) ──────────────────────────────────────────

macro_rules! impl_handler {
    ( $($ty:ident),* ; $last:ident ) => {
        impl<F, Fut, S, Res, $($ty,)* $last> Handler<( $($ty,)* $last, ), S> for F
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
                        Err(r) => return Box::pin(async move { r.into_response() }),
                    };
                )*
                let req = Request::from_parts(parts, body);
                let $last = match <$last as FromRequest<S>>::from_request(req, &*state) {
                    Ok(v) => v,
                    Err(r) => return Box::pin(async move { r.into_response() }),
                };
                Box::pin(async move { self($($ty,)* $last).await.into_response() })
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

use crate::http::response::Body;
use crate::routing::handler::BoxedHandler;
use hyper::{Request, Response};
use std::sync::Arc;

/// The continuation for the next handler or middleware in the chain.
///
/// Middleware functions take `Next` and call `next.run(req).await` to execute
/// the remaining pipeline.
pub struct Next<S> {
    pub(crate) handler: BoxedHandler<S>,
    pub(crate) state: Arc<S>,
}

impl<S> std::fmt::Debug for Next<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Next").finish_non_exhaustive()
    }
}

impl<S: Send + Sync + 'static> Next<S> {
    /// Executes the next handler in the pipeline.
    #[inline]
    pub async fn run(self, req: Request<bytes::Bytes>) -> Response<Body> {
        let Self { handler, state } = self;
        handler(req, state).await
    }

    /// Access the shared application state from within a middleware.
    #[inline]
    #[must_use]
    pub fn state(&self) -> &S {
        &self.state
    }
}

/// A boxed middleware closure.
pub type BoxedMiddleware<S> = Arc<
    dyn Fn(Request<bytes::Bytes>, Next<S>) -> crate::routing::handler::BoxedFuture + Send + Sync,
>;

/// Position of the middleware in the execution chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MiddlewarePosition {
    /// Execute this middleware first (outermost layer).
    First,
    /// Execute this middleware last (innermost layer, right before the route handler).
    Last,
}

/// A wrapper around a route handler and its associated middlewares.
#[derive(Clone)]
pub struct MethodHandler<S> {
    pub(crate) raw: BoxedHandler<S>,
    pub(crate) middlewares: Vec<BoxedMiddleware<S>>,
    pub(crate) compiled: Option<BoxedHandler<S>>,
}

impl<S> std::fmt::Debug for MethodHandler<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MethodHandler")
            .field("middlewares_count", &self.middlewares.len())
            .field("compiled", &self.compiled.is_some())
            .finish_non_exhaustive()
    }
}

impl<S: Send + Sync + 'static> MethodHandler<S> {
    /// Create a new `MethodHandler`.
    pub fn new(raw: BoxedHandler<S>) -> Self {
        Self {
            raw,
            middlewares: Vec::new(),
            compiled: None,
        }
    }

    /// Compile the middleware chain into a single boxed handler.
    pub fn compile_in_place(&mut self) {
        if self.compiled.is_none() {
            let mut handler = self.raw.clone();
            for mw in self.middlewares.iter().rev() {
                let h = handler.clone();
                let mw_clone = mw.clone();
                handler = Arc::new(move |req, state| {
                    let next = Next {
                        handler: h.clone(),
                        state,
                    };
                    mw_clone(req, next)
                });
            }
            self.compiled = Some(handler);
        }
    }

    /// Execute the handler chain.
    pub async fn call(&self, req: Request<bytes::Bytes>, state: Arc<S>) -> Response<Body> {
        if let Some(compiled) = &self.compiled {
            compiled(req, state).await
        } else {
            let mut handler = self.raw.clone();
            for mw in self.middlewares.iter().rev() {
                let h = handler.clone();
                let mw_clone = mw.clone();
                handler = Arc::new(move |req, state| {
                    let next = Next {
                        handler: h.clone(),
                        state,
                    };
                    mw_clone(req, next)
                });
            }
            handler(req, state).await
        }
    }
}

use crate::routing::handler::BoxedHandler;
use hyper::{Request, Response};
use crate::http::response::Body;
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
}

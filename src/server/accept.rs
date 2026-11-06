//! The connection-concurrency limit shared by every transport.
//!
//! A permit is moved into the stream it admits and released when that stream is dropped, so no
//! transport has to release it by hand on each of its exit paths — and a stream hyper upgrades
//! and hands to the app (a WebSocket) keeps counting after its HTTP connection has ended.

use std::future::Future;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Applies the per-connection socket tuning every TCP accept path shares.
pub(crate) fn tune_tcp_stream(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
}

/// Whether an accept error is an ordinary vanished-peer case rather than a listener fault.
///
/// Routine and remote-triggerable, so it must not be logged at `error!`: any peer could drive
/// unbounded log volume.
pub(crate) fn is_connection_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

/// Bounds how many connections a transport serves concurrently.
///
/// A limiter may carry a *share*: a sub-budget one transport alone draws from, on top of the
/// pool every transport uses. The port-80 redirect listener runs on one (see
/// [`Limits::redirect_share`](crate::Limits::redirect_share)), so cheap plaintext connections
/// can't hold permits the TLS listener needs. A shared connection holds *both* permits, so the
/// share never raises the process-wide ceiling.
#[derive(Debug, Clone)]
pub(crate) struct ConnectionLimit {
    pool: Arc<Semaphore>,
    size: usize,
    share: Option<Arc<Semaphore>>,
    /// One per connection task: what the shutdown drain waits for. Upgraded streams outlive
    /// their task and are the app's to close, as with `axum::serve`.
    tasks: Arc<Semaphore>,
}

/// The permits one connection holds for its lifetime.
#[derive(Debug)]
pub(crate) struct ConnectionPermit {
    _pool: OwnedSemaphorePermit,
    _share: Option<OwnedSemaphorePermit>,
}

impl ConnectionLimit {
    /// A limiter allowing `max_conns` connections in flight at once.
    pub(crate) fn new(max_conns: usize) -> Self {
        Self {
            pool: Arc::new(Semaphore::new(max_conns)),
            size: max_conns,
            share: None,
            tasks: Arc::new(Semaphore::new(max_conns)),
        }
    }

    /// Waits until every connection task has ended.
    pub(crate) async fn drain(&self) {
        let permits = u32::try_from(self.size).unwrap_or(u32::MAX);
        let _ = self.tasks.acquire_many(permits).await;
    }

    /// The same pool, additionally capped at `permits` connections for the transports that
    /// use the returned limiter.
    #[cfg(any(feature = "tls", feature = "tor", feature = "i2p"))]
    pub(crate) fn with_share(&self, permits: usize) -> Self {
        Self {
            share: Some(Arc::new(Semaphore::new(permits))),
            ..self.clone()
        }
    }

    /// Waits for capacity, yielding the permits to hold for one connection's lifetime.
    ///
    /// Callers acquire after accepting, so an idle listener never reserves a pool permit
    /// another transport needs. The share is taken first for the same reason: waiting on it
    /// while holding a pool permit would starve everyone else.
    pub(crate) async fn acquire(&self) -> ConnectionPermit {
        let share = match &self.share {
            Some(share) => Some(acquire(share).await),
            None => None,
        };
        ConnectionPermit {
            _pool: acquire(&self.pool).await,
            _share: share,
        }
    }

    /// Serves one connection on its own task, which the shutdown drain waits for. `conn` owns
    /// the connection's [`ConnectionPermit`], and should hand it to its stream.
    pub(crate) fn spawn(&self, conn: impl Future<Output = ()> + Send + 'static) {
        // Fails only once the drain holds every task permit: the connection is dropped then.
        let Ok(task) = Arc::clone(&self.tasks).try_acquire_owned() else {
            return;
        };
        drop(tokio::spawn(async move {
            conn.await;
            drop(task);
        }));
    }
}

async fn acquire(semaphore: &Arc<Semaphore>) -> OwnedSemaphorePermit {
    match Arc::clone(semaphore).acquire_owned().await {
        Ok(permit) => permit,
        // Only a closed semaphore fails, and these are private and never closed.
        Err(_) => std::future::pending().await,
    }
}

#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::ConnectionLimit;
    use std::time::Duration;

    /// The starvation guard: a share-limited listener stops at its own sub-budget while the
    /// rest of the pool stays available to everything else.
    #[tokio::test(start_paused = true)]
    async fn a_share_limited_listener_cannot_drain_the_pool_it_draws_from() {
        let pool = ConnectionLimit::new(10);
        let redirect = pool.with_share(2);

        let _first = redirect.acquire().await;
        let _second = redirect.acquire().await;

        assert!(
            tokio::time::timeout(Duration::from_secs(1), redirect.acquire())
                .await
                .is_err(),
            "the shared listener must stop at its share even with the pool far from full"
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(1), pool.acquire())
                .await
                .is_ok(),
            "the pool's remaining permits must stay reachable by every other transport"
        );
    }

    /// A shared connection holds a pool permit too, so the share caps one listener rather than
    /// handing the process a second budget on top of `max_connections`.
    #[tokio::test(start_paused = true)]
    async fn a_share_does_not_widen_the_pool() {
        let pool = ConnectionLimit::new(2);
        let redirect = pool.with_share(2);

        let _first = redirect.acquire().await;
        let _second = redirect.acquire().await;

        assert!(
            tokio::time::timeout(Duration::from_secs(1), pool.acquire())
                .await
                .is_err(),
            "two shared connections must have consumed the whole two-permit pool"
        );
    }
}

//! The connection-concurrency limit shared by every transport.
//!
//! A permit is moved into the stream it admits and released when that stream is dropped, so no
//! transport has to release it by hand on each of its exit paths — and a stream hyper upgrades
//! and hands to the app (a WebSocket) keeps counting after its HTTP connection has ended.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::server::IpNetwork;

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

/// Connection tasks the drain can wait for: far past any pool, and within a semaphore on 32-bit
/// targets too.
const TASKS: usize = 1 << 28;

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
    share: Option<Arc<Semaphore>>,
    peers: Arc<PeerLimit>,
    /// One per connection task: what the shutdown drain waits for. Upgraded streams outlive
    /// their task and are the app's to close, as with `axum::serve`. Sized apart from `pool`:
    /// a task ends just after its stream frees the pool permit, so at `pool`'s size a new
    /// connection could find the old task's permit still held.
    tasks: Arc<Semaphore>,
}

/// The permits one connection holds for its lifetime.
#[derive(Debug)]
pub(crate) struct ConnectionPermit {
    _pool: OwnedSemaphorePermit,
    _share: Option<OwnedSemaphorePermit>,
    _peer: Option<PeerSlot>,
}

impl ConnectionPermit {
    /// Also holds `slot` for the connection's lifetime.
    pub(crate) fn with_peer(self, slot: PeerSlot) -> Self {
        Self {
            _peer: Some(slot),
            ..self
        }
    }
}

/// How many of a resource each client address holds, so one host cannot take all of it.
#[derive(Debug)]
pub(crate) struct PeerLimit {
    max: usize,
    /// Trusted proxies: every client behind one shares its address.
    exempt: Arc<[IpNetwork]>,
    held: Mutex<HashMap<IpAddr, usize>>,
}

/// One connection's share of its client address's quota, given back when dropped.
#[derive(Debug)]
pub(crate) struct PeerSlot(Option<(Arc<PeerLimit>, IpAddr)>);

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let Some((limit, key)) = &self.0 else {
            return;
        };
        let mut held = limit.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let std::collections::hash_map::Entry::Occupied(mut count) = held.entry(*key) {
            *count.get_mut() = count.get().saturating_sub(1);
            if *count.get() == 0 {
                let _ = count.remove();
            }
        }
    }
}

/// The address a client is counted under: an IPv6 client by its /64, the smallest block a
/// host is routinely assigned, so cycling through its own addresses gains nothing.
fn peer_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
            IpAddr::V4,
        ),
    }
}

impl PeerLimit {
    /// At most `max` held by one client address, unless it is in `exempt`.
    pub(crate) fn new(max: usize, exempt: Arc<[IpNetwork]>) -> Arc<Self> {
        Arc::new(Self {
            max,
            exempt,
            held: Mutex::new(HashMap::new()),
        })
    }

    /// Takes one of `peer`'s slots, or `None` when it already holds its quota.
    pub(crate) fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<PeerSlot> {
        if self.exempt.iter().any(|network| network.contains(peer)) {
            return Some(PeerSlot(None));
        }
        let key = peer_key(peer);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(key).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count = count.saturating_add(1);
        drop(held);
        Some(PeerSlot(Some((self.clone(), key))))
    }
}

impl ConnectionLimit {
    /// A limiter allowing `max_conns` connections in flight at once, at most `max_per_peer`
    /// of them from one client address unless it is in `exempt`.
    pub(crate) fn new(max_conns: usize, max_per_peer: usize, exempt: Arc<[IpNetwork]>) -> Self {
        Self {
            pool: Arc::new(Semaphore::new(max_conns)),
            share: None,
            peers: PeerLimit::new(max_per_peer, exempt),
            tasks: Arc::new(Semaphore::new(TASKS)),
        }
    }

    /// Takes one of `peer`'s connection slots, or `None` when it already holds its quota.
    pub(crate) fn admit(&self, peer: IpAddr) -> Option<PeerSlot> {
        self.peers.admit(peer)
    }

    /// Waits until every connection task has ended.
    pub(crate) async fn drain(&self) {
        let _ = self
            .tasks
            .acquire_many(u32::try_from(TASKS).unwrap_or(u32::MAX))
            .await;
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
            _peer: None,
        }
    }

    /// As [`acquire`](Self::acquire), but `None` at once when the pool is full.
    #[cfg(feature = "http3")]
    pub(crate) fn try_acquire(&self) -> Option<ConnectionPermit> {
        let share = match &self.share {
            Some(share) => Some(share.clone().try_acquire_owned().ok()?),
            None => None,
        };
        Some(ConnectionPermit {
            _pool: self.pool.clone().try_acquire_owned().ok()?,
            _share: share,
            _peer: None,
        })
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
    use std::sync::Arc;
    use std::time::Duration;

    /// The starvation guard: a share-limited listener stops at its own sub-budget while the
    /// rest of the pool stays available to everything else.
    #[tokio::test(start_paused = true)]
    async fn a_share_limited_listener_cannot_drain_the_pool_it_draws_from() {
        let pool = ConnectionLimit::new(10, usize::MAX, Arc::from([]));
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
        let pool = ConnectionLimit::new(2, usize::MAX, Arc::from([]));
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

#[cfg(test)]
mod peer_tests {
    use super::ConnectionLimit;
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::Arc;

    /// One address, or one IPv6 /64, holds at most its quota; a trusted proxy holds any number.
    #[test]
    fn a_client_address_holds_at_most_its_quota() {
        let quota = rand::random_range(1..16);
        let proxy: IpAddr = std::net::Ipv4Addr::from(rand::random::<u32>()).into();
        let trusted = crate::server::IpNetwork::new(proxy, 32).expect("valid network");
        let limit = ConnectionLimit::new(1024, quota, Arc::from([trusted]));
        let prefix = rand::random::<u128>() & !u128::from(u64::MAX);
        let host = |id: u64| IpAddr::V6(Ipv6Addr::from(prefix | u128::from(id)));

        let held: Vec<_> = (0..quota)
            .map(|_| limit.admit(host(rand::random())).expect("within quota"))
            .collect();
        assert!(
            limit.admit(host(rand::random())).is_none(),
            "one /64 is one client"
        );
        let other = IpAddr::V6(Ipv6Addr::from(prefix ^ (1 << 64)));
        assert!(
            limit.admit(other).is_some(),
            "another /64 has its own quota"
        );
        let proxied: Option<Vec<_>> = (0..=quota).map(|_| limit.admit(proxy)).collect();
        assert!(proxied.is_some(), "a trusted proxy is never capped");

        drop(held);
        assert!(
            limit.admit(host(rand::random())).is_some(),
            "slots come back"
        );
    }
}

//! [`Limits`]: the size and concurrency ceilings a [`Server`](crate::Server) enforces.

/// The size and concurrency ceilings a [`Server`](crate::Server) enforces, shared across every
/// transport it runs so adding listeners does not multiply them.
///
/// A plain value: set the fields you care about, in any order, and hand it to
/// [`Server::limits`](crate::Server::limits). A zero count is read as one, so a mistake cannot
/// stop the server accepting anything; `usize::MAX` is read as the largest count supported.
///
/// ```rust
/// use tachyon_web::Limits;
///
/// let limits = Limits::default()
///     .max_body_size(64 * 1024 * 1024)
///     .max_connections(1_024);
/// assert_eq!(limits.max_body_size, 64 * 1024 * 1024);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Limits {
    /// Largest request body, in bytes. Enforced on the wire *and* applied as the app's
    /// `DefaultBodyLimit`, so `Json`, `Bytes` and friends accept the same size. A route's own
    /// `DefaultBodyLimit` still overrides it downward. Default: 2 MiB.
    pub max_body_size: usize,
    /// Concurrent connections across every transport, upgraded ones included until the app
    /// drops them. Idle connections are closed: HTTP/1.1 after 30 seconds
    /// without a request, HTTP/2 and HTTP/3 after a minute. Default: 4,096.
    pub max_connections: usize,
    /// Concurrent connections one client address may hold, across every transport, so a
    /// single host cannot take the whole pool. An IPv6 client is counted by its /64. Peers in
    /// [`SecurityPolicy::trusted_proxies`](crate::SecurityPolicy::trusted_proxies) are exempt,
    /// and Tor and I2P peers have no address: [`anonymous_share`](Self::anonymous_share) bounds
    /// those. Excess connections are closed on accept. Default: 256.
    pub max_connections_per_ip: usize,
    /// Handlers running at once; excess requests get an immediate `503` rather than a queue.
    /// Default: 1,024.
    pub max_active_requests: usize,
    /// Handlers one client address may hold running at once, so a single host cannot take
    /// every slot of [`max_active_requests`](Self::max_active_requests): HTTP/2 and HTTP/3
    /// carry hundreds of requests per connection, and a request whose body trickles in holds
    /// its slot for as long as the body takes. Counted like
    /// [`max_connections_per_ip`](Self::max_connections_per_ip), with the same exemptions;
    /// Tor and I2P peers are bounded by [`anonymous_share`](Self::anonymous_share). Excess
    /// requests get an immediate `503`. Default: 64.
    pub max_active_requests_per_ip: usize,
    /// TLS-over-TCP handshakes in flight; excess connections are dropped before any asymmetric
    /// crypto. On HTTP/3, the QUIC handshakes in flight per endpoint from addresses not yet
    /// validated; past it, new clients are sent a stateless Retry to prove theirs first
    /// (RFC 9000 §8.1). Default: 1,024.
    pub max_tls_handshakes: usize,
    /// HTTP/3 requests in flight per QUIC connection, advertised as its stream limit so
    /// clients wait rather than get refused. Default: 32.
    pub max_h3_streams: usize,
    /// Percentage of `max_connections` the port-80 redirect listener may hold, so cheap
    /// plaintext connections cannot starve TLS. Never less than one connection. Default: 15.
    pub redirect_share: u8,
    /// Percentage of `max_connections`, `max_active_requests` and `max_tls_handshakes` the Tor
    /// and I2P transports may hold together when the server also serves clearnet: their peers cannot be told apart
    /// or blocked, so they must not be able to starve it. Never less than one. Default: 50.
    pub anonymous_share: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body_size: 2 * 1024 * 1024,
            max_connections: 4_096,
            max_connections_per_ip: 256,
            max_active_requests: 1_024,
            max_active_requests_per_ip: 64,
            max_tls_handshakes: 1_024,
            max_h3_streams: 32,
            redirect_share: 15,
            anonymous_share: 50,
        }
    }
}

impl Limits {
    /// Sets [`max_body_size`](Self::max_body_size).
    #[must_use]
    pub const fn max_body_size(mut self, bytes: usize) -> Self {
        self.max_body_size = bytes;
        self
    }

    /// Sets [`max_connections`](Self::max_connections).
    #[must_use]
    pub const fn max_connections(mut self, limit: usize) -> Self {
        self.max_connections = limit;
        self
    }

    /// Sets [`max_connections_per_ip`](Self::max_connections_per_ip).
    #[must_use]
    pub const fn max_connections_per_ip(mut self, limit: usize) -> Self {
        self.max_connections_per_ip = limit;
        self
    }

    /// Sets [`max_active_requests`](Self::max_active_requests).
    #[must_use]
    pub const fn max_active_requests(mut self, limit: usize) -> Self {
        self.max_active_requests = limit;
        self
    }

    /// Sets [`max_active_requests_per_ip`](Self::max_active_requests_per_ip).
    #[must_use]
    pub const fn max_active_requests_per_ip(mut self, limit: usize) -> Self {
        self.max_active_requests_per_ip = limit;
        self
    }

    /// Sets [`max_tls_handshakes`](Self::max_tls_handshakes).
    #[must_use]
    pub const fn max_tls_handshakes(mut self, limit: usize) -> Self {
        self.max_tls_handshakes = limit;
        self
    }

    /// Sets [`max_h3_streams`](Self::max_h3_streams).
    #[must_use]
    pub const fn max_h3_streams(mut self, limit: usize) -> Self {
        self.max_h3_streams = limit;
        self
    }

    /// Sets [`redirect_share`](Self::redirect_share), clamped to 100.
    #[must_use]
    pub const fn redirect_share(mut self, percent: u8) -> Self {
        self.redirect_share = if percent > 100 { 100 } else { percent };
        self
    }

    /// Sets [`anonymous_share`](Self::anonymous_share), clamped to 100.
    #[must_use]
    pub const fn anonymous_share(mut self, percent: u8) -> Self {
        self.anonymous_share = if percent > 100 { 100 } else { percent };
        self
    }

    /// Every count raised to at least one and capped at what a semaphore (and a `u32`
    /// `acquire_many` drain) can hold, so `usize::MAX` means "as many as possible", not a panic.
    pub(crate) fn sanitized(self) -> Self {
        let max = tokio::sync::Semaphore::MAX_PERMITS
            .min(usize::try_from(u32::MAX).unwrap_or(usize::MAX));
        Self {
            max_connections: self.max_connections.clamp(1, max),
            max_connections_per_ip: self.max_connections_per_ip.max(1),
            max_active_requests: self.max_active_requests.clamp(1, max),
            max_active_requests_per_ip: self.max_active_requests_per_ip.max(1),
            max_tls_handshakes: self.max_tls_handshakes.clamp(1, max),
            max_h3_streams: self.max_h3_streams.clamp(1, max),
            redirect_share: self.redirect_share.min(100),
            anonymous_share: self.anonymous_share.min(100),
            ..self
        }
    }

    /// The redirect listener's slice of the pool, in connections.
    #[cfg(feature = "tls")]
    pub(crate) fn redirect_connections(self) -> usize {
        percent_of(self.max_connections, self.redirect_share)
    }

    /// The Tor and I2P transports' slice of the pool, in connections.
    #[cfg(any(feature = "tor", feature = "i2p"))]
    pub(crate) fn anonymous_connections(self) -> usize {
        percent_of(self.max_connections, self.anonymous_share)
    }

    /// The Tor and I2P transports' slice of the handler slots.
    #[cfg(any(feature = "tor", feature = "i2p"))]
    pub(crate) fn anonymous_requests(self) -> usize {
        percent_of(self.max_active_requests, self.anonymous_share)
    }

    /// The Tor and I2P transports' slice of the TLS handshake budget.
    #[cfg(all(feature = "tls", any(feature = "tor", feature = "i2p")))]
    pub(crate) fn anonymous_handshakes(self) -> usize {
        percent_of(self.max_tls_handshakes, self.anonymous_share)
    }
}

/// `percent` of `total`: rounded down, floored at one.
#[cfg(any(test, feature = "tls", feature = "tor", feature = "i2p"))]
fn percent_of(total: usize, percent: u8) -> usize {
    // Multiplying first can saturate even a sanitized pool on 32-bit targets.
    let percent = usize::from(percent);
    let whole = (total / 100).saturating_mul(percent);
    let fraction = (total % 100).saturating_mul(percent) / 100;
    whole.saturating_add(fraction).max(1)
}

#[cfg(test)]
mod tests {
    use super::Limits;

    #[test]
    fn large_shares_preserve_the_remainder() {
        let total = rand::random_range(usize::MAX / 2..=usize::MAX);
        assert_eq!(super::percent_of(total, 50), total / 2);
        assert_eq!(super::percent_of(total, 100), total);
    }

    #[test]
    fn counts_are_clamped_and_shares_keep_one_connection() {
        let limits = Limits::default()
            .max_connections(0)
            .max_connections_per_ip(0)
            .max_active_requests(0)
            .max_active_requests_per_ip(0)
            .max_tls_handshakes(0)
            .max_h3_streams(0)
            .redirect_share(0)
            .anonymous_share(0)
            .sanitized();
        assert_eq!(limits.max_connections, 1);
        assert_eq!(limits.max_connections_per_ip, 1);
        assert_eq!(limits.max_active_requests, 1);
        assert_eq!(limits.max_active_requests_per_ip, 1);
        assert_eq!(limits.max_tls_handshakes, 1);
        assert_eq!(limits.max_h3_streams, 1);
        #[cfg(feature = "tls")]
        assert_eq!(limits.redirect_connections(), 1);
        #[cfg(any(feature = "tor", feature = "i2p"))]
        assert_eq!(limits.anonymous_connections(), 1);

        let connections = rand::random_range(100..100_000);
        let limits = Limits::default()
            .max_connections(connections)
            .redirect_share(200)
            .anonymous_share(200);
        assert_eq!(limits.redirect_share, 100);
        assert_eq!(limits.anonymous_share, 100);
        #[cfg(feature = "tls")]
        assert_eq!(limits.sanitized().redirect_connections(), connections);
        #[cfg(any(feature = "tor", feature = "i2p"))]
        assert_eq!(limits.sanitized().anonymous_connections(), connections);

        let limits = Limits::default()
            .max_connections(rand::random_range(usize::MAX / 2..=usize::MAX))
            .sanitized();
        assert!(limits.max_connections <= tokio::sync::Semaphore::MAX_PERMITS);
        assert!(u32::try_from(limits.max_connections).is_ok());
    }
}

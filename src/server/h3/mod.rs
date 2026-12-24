//! HTTP/3 over QUIC beside every HTTPS endpoint.

mod quic;
#[cfg(feature = "webtransport")]
pub mod webtransport;

use bytes::{Buf, Bytes};
use http_body_util::BodyExt as _;
use hyper::Response;
use hyper::body::{Frame, SizeHint};
use quinn::VarInt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::sync::Semaphore;

use crate::server::conn::{Either, race};
use crate::server::shared::{Origin, Shared};
use crate::server::{IDLE_TIMEOUT, MAX_HEADER_LIST_SIZE, REQUEST_TIMEOUT, RESPONSE_WRITE_TIMEOUT};
use crate::tls::backend::quic as crypto;

type SendStream = h3::server::RequestStream<quic::SendStream, Bytes>;
type RecvStream = h3::server::RequestStream<quic::RecvStream, Bytes>;

/// Aggressive, to reject slow clients quickly: each handshake holds a connection permit.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// RFC 9114 §8.1.
const H3_NO_ERROR: VarInt = VarInt::from_u32(0x100);
/// RFC 9114 §8.1.
const H3_EXCESSIVE_LOAD: VarInt = VarInt::from_u32(0x107);
/// Well inside the 30 seconds most clients time a QUIC connection out after, so a request
/// waiting quietly on its handler keeps the connection: neither side sends anything meanwhile.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// Packets buffered per connection attempt beyond its first: a fragmented post-quantum
/// `ClientHello` fits several times over. 0-RTT is never accepted, so nothing else needs room.
const INCOMING_BUFFER: u64 = 64 * 1024;
const INCOMING_BUFFER_TOTAL: u64 = 8 * 1024 * 1024;
/// Per connection and direction. Past it, the oldest datagrams are dropped.
const DATAGRAM_BUFFER: Option<usize> = if cfg!(feature = "webtransport") {
    Some(256 * 1024)
} else {
    None
};
const REBIND_BACKOFF: Duration = Duration::from_secs(5);

/// Builds the QUIC endpoint HTTP/3 is served over, from the TCP listener's rustls config and a
/// bind address.
pub(crate) fn build_quic_server(
    tcp: &rustls::ServerConfig,
    policy: &crate::tls::TlsPolicy,
    addr: SocketAddr,
    limits: &crate::Limits,
) -> Result<quinn::Endpoint, Box<dyn std::error::Error + Send + Sync>> {
    let crypto =
        crypto::ServerCrypto::new(policy.quic_server_config(tcp)?, policy.offers_aes_128())?;

    // 1 MB flow-control windows match H/2 settings and saturate LAN pipes.
    let window = VarInt::from_u32(1_048_576);
    let mut transport = quinn::TransportConfig::default();
    transport
        .receive_window(window)
        .stream_receive_window(window)
        .initial_rtt(Duration::from_millis(100))
        // quinn's default, pinned: a peer gone silent is dropped this long after its last packet.
        // `IDLE_TIMEOUT` is a different bound, on a connection that answers but sends no request.
        .max_idle_timeout(Some(quinn::IdleTimeout::try_from(REQUEST_TIMEOUT)?))
        .keep_alive_interval(Some(KEEP_ALIVE))
        // quinn accepts ~1.25 MB of DATAGRAM frames per connection by default, outside flow
        // control. Only WebTransport reads them: unread, they were memory any peer could pin.
        .datagram_receive_buffer_size(DATAGRAM_BUFFER)
        .datagram_send_buffer_size(DATAGRAM_BUFFER.unwrap_or(0))
        // Equal to the per-connection budget `handle_h3_connection` enforces, so QUIC flow
        // control applies the backpressure instead of us resetting streams on arrival.
        .max_concurrent_bidi_streams(
            u64::try_from(limits.max_h3_streams)
                .ok()
                .and_then(|n| VarInt::from_u64(n).ok())
                .unwrap_or(VarInt::MAX),
        );

    let mut server =
        quinn::ServerConfig::new(Arc::new(crypto), Arc::new(crypto::TokenKey::generate()?));
    server
        .transport_config(Arc::new(transport))
        // Saves the per-path state tracking.
        .migration(false)
        // quinn queues up to 65,536 connection attempts and 100 MiB of their packets by
        // default. `serve_h3` disposes of each at once, so only a burst ever waits here.
        .max_incoming(limits.max_tls_handshakes.saturating_mul(2))
        .incoming_buffer_size(INCOMING_BUFFER)
        .incoming_buffer_size_total(INCOMING_BUFFER_TOTAL);
    let mut endpoint = quinn::EndpointConfig::new(Arc::new(crypto::ResetKey::generate()?));
    endpoint.supported_versions(vec![crypto::VERSION_1]);
    Ok(quinn::Endpoint::new(
        endpoint,
        Some(server),
        std::net::UdpSocket::bind(addr)?,
        Arc::new(quinn::TokioRuntime),
    )?)
}

/// Bounds one response-write await by [`RESPONSE_WRITE_TIMEOUT`], collapsing a stall into the
/// same `Err` the caller already handles by abandoning the stream.
async fn write_within<T, E>(
    write: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, ()> {
    match tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, write).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(()),
        Err(_) => {
            crate::telemetry_debug!("[h3] response write stalled; abandoning stream");
            Err(())
        }
    }
}

/// Sends a response head with a `Date` (RFC 9110 §6.6.1), as hyper adds on HTTP/1.1 and HTTP/2
/// and `h3` does not. One the app set is kept.
async fn send_head(stream: &mut SendStream, mut response: Response<()>) -> Result<(), ()> {
    let now = crate::tls::der::format_http_date(std::time::SystemTime::now());
    if let Ok(date) = hyper::header::HeaderValue::try_from(now) {
        let _ = response
            .headers_mut()
            .entry(hyper::header::DATE)
            .or_insert(date);
    }
    write_within(stream.send_response(response)).await
}

/// A request body read straight off its QUIC stream, so QUIC flow control bounds what a peer
/// can make the server hold, not `max_h3_streams × max_body_size` of buffers. A body that
/// disagrees with its `Content-Length` fails, as RFC 9114 §4.1.2 makes it malformed.
struct H3Body {
    recv: RecvStream,
    progress: Arc<quic::Progress>,
    /// What `Content-Length` still promises.
    remaining: Option<u64>,
    data_done: bool,
    finished: bool,
}

impl H3Body {
    const fn new(
        recv: RecvStream,
        progress: Arc<quic::Progress>,
        content_length: Option<u64>,
    ) -> Self {
        Self {
            recv,
            progress,
            remaining: content_length,
            data_done: false,
            finished: false,
        }
    }

    fn fail(
        &mut self,
        reason: impl Into<axum::BoxError>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::BoxError>>> {
        self.finished = true;
        self.recv.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
        Poll::Ready(Some(Err(reason.into())))
    }
}

impl hyper::body::Body for H3Body {
    type Data = Bytes;
    type Error = axum::BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        while !this.data_done {
            match ready!(this.recv.poll_recv_data(cx)) {
                Ok(Some(mut chunk)) => {
                    this.progress.yielded();
                    let data = chunk.copy_to_bytes(chunk.remaining());
                    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    if let Some(remaining) = &mut this.remaining {
                        let Some(left) = remaining.checked_sub(len) else {
                            return this.fail("request body exceeds its Content-Length");
                        };
                        *remaining = left;
                    }
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                // h3 also ends the body at an empty DATA frame, which only the client's FIN does.
                Ok(None) if !this.progress.finished() => {}
                Ok(None) if this.remaining.is_some_and(|left| left > 0) => {
                    return this.fail("request body is shorter than its Content-Length");
                }
                Ok(None) => this.data_done = true,
                Err(e) => return this.fail(e),
            }
        }
        let trailers = ready!(this.recv.poll_recv_trailers(cx));
        this.finished = true;
        match trailers {
            Ok(Some(trailers)) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
            Ok(None) => Poll::Ready(None),
            Err(e) => Poll::Ready(Some(Err(e.into()))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> SizeHint {
        self.remaining
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

impl Drop for H3Body {
    /// RFC 9114 §4.1: a server done with a request it has not read asks the client to stop
    /// sending with `H3_NO_ERROR`; quinn's own drop would send code 0.
    fn drop(&mut self) {
        if !self.finished {
            self.recv.stop_sending(h3::error::Code::H3_NO_ERROR);
        }
    }
}

/// Serves HTTP/3 on `endpoint` until the future is dropped. Stops accepting on shutdown,
/// but keeps the endpoint open: the connections still draining live on it.
///
/// quinn gives an endpoint up for good on any UDP receive error but `ECONNRESET`. A new one is
/// then bound from `tls`, while HTTPS over TCP keeps serving.
pub(crate) async fn serve_h3(
    shared: Arc<Shared>,
    mut endpoint: quinn::Endpoint,
    tls: Arc<rustls::ServerConfig>,
) {
    let addr = endpoint.local_addr().ok();
    // A spoofed source never finishes its handshake, yet held a connection permit until it
    // timed out: a cheap UDP flood pinned the pool every transport shares. Past this many
    // unproven sources, a stateless Retry makes each prove its address first (RFC 9000 §8.1).
    let unvalidated = Arc::new(Semaphore::new(shared.limits.max_tls_handshakes));
    while accept_h3(&shared, &endpoint, &unvalidated, addr.map(|a| a.port())).await {
        let Some(addr) = addr else {
            crate::telemetry_error!("[h3] endpoint failed, and its address is unknown");
            break;
        };
        crate::telemetry_error!("[h3] endpoint on {addr} failed; binding a new one");
        // Its connections hold the old socket until they close, so the port frees up shortly.
        drop(endpoint);
        endpoint = loop {
            tokio::time::sleep(REBIND_BACKOFF).await;
            match build_quic_server(&tls, &shared.tls_policy, addr, &shared.limits) {
                Ok(endpoint) => break endpoint,
                Err(e) => crate::telemetry_warn!("[h3] binding {addr} failed: {e}; retrying"),
            }
        };
    }
    std::future::pending::<()>().await;
}

/// Accepts connections on `endpoint`: `false` once shutdown is requested, `true` if quinn gave
/// the endpoint up.
async fn accept_h3(
    shared: &Arc<Shared>,
    endpoint: &quinn::Endpoint,
    unvalidated: &Arc<Semaphore>,
    port: Option<u16>,
) -> bool {
    let connections = shared.connections.clone();
    loop {
        let incoming = match race(shared.shutdown.requested(), endpoint.accept()).await {
            Either::Left(()) => return false,
            Either::Right(incoming) => incoming,
        };
        let Some(incoming) = incoming else {
            return true;
        };
        // A validated address is the peer's own and counts against its quota now; an
        // unvalidated one may be spoofed, so it counts once the handshake proves it.
        let (probation, slot) = if incoming.remote_address_validated() {
            let peer = incoming.remote_address();
            let Some(slot) = crate::server::http::admit(&connections, peer, "h3") else {
                incoming.refuse();
                continue;
            };
            (None, Some(slot))
        } else if let Ok(permit) = unvalidated.clone().try_acquire_owned() {
            (Some(permit), None)
        } else {
            let _ = incoming.retry();
            continue;
        };
        // Never waits: while this loop waited, quinn kept queueing attempts behind it.
        let Some(permit) = connections.try_acquire() else {
            incoming.refuse();
            continue;
        };
        let shared = shared.clone();
        let quota = connections.clone();
        connections.spawn(async move {
            let Ok(connecting) = incoming.accept() else {
                return;
            };
            let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await;
            drop(probation);
            let Ok(Ok(conn)) = handshake else {
                crate::telemetry_debug!("[h3] QUIC handshake failed or timed out");
                return;
            };
            let slot =
                slot.or_else(|| crate::server::http::admit(&quota, conn.remote_address(), "h3"));
            let Some(slot) = slot else {
                conn.close(H3_EXCESSIVE_LOAD, b"");
                return;
            };
            let _permit = permit.with_peer(slot);
            shared.handle_h3_connection(conn, port).await;
        });
    }
}

/// A request stream h3 has accepted and not read yet.
struct Incoming {
    resolver: h3::server::RequestResolver<quic::Connection, Bytes>,
    progress: Arc<quic::Progress>,
    #[cfg(feature = "webtransport")]
    session: webtransport::Slot,
}

impl Shared {
    async fn handle_h3_connection(self: Arc<Self>, conn: quinn::Connection, port: Option<u16>) {
        let origin = Origin {
            peer: Some(conn.remote_address()),
            secure: true,
            h3_port: port,
            #[cfg(feature = "ja4")]
            ja4: crypto::ja4(&conn),
        };

        // h3 defaults to no header limit at all; past this it answers `431`.
        let mut builder = h3::server::builder();
        let _ = builder.max_field_section_size(u64::from(MAX_HEADER_LIST_SIZE));
        // `quic` keeps WebTransport's streams from h3, whose own queue for them is unbounded by
        // default.
        let _ = builder.max_buffered_extension_streams(0);
        #[cfg(feature = "webtransport")]
        let _ = builder
            .enable_webtransport(true)
            .enable_extended_connect(true)
            .enable_datagram(true)
            .max_webtransport_sessions(webtransport::MAX_SESSIONS);
        #[cfg(feature = "webtransport")]
        let hub = Arc::<webtransport::Hub>::default();
        let transport = quic::Connection::new(
            conn.clone(),
            #[cfg(feature = "webtransport")]
            hub.clone(),
        );
        let last_accepted = transport.last_accepted();
        // Bounded because this holds a connection permit: a peer could otherwise complete the
        // QUIC handshake, keep it alive with PINGs, and never open its HTTP/3 control stream.
        let setup = tokio::time::timeout(REQUEST_TIMEOUT, builder.build(transport));
        let Ok(Ok(mut h3_server)) = setup.await else {
            crate::telemetry_debug!("[h3] connection setup failed or timed out");
            return;
        };

        let stream_semaphore = Arc::new(Semaphore::new(self.limits.max_h3_streams));
        let streams = u32::try_from(self.limits.max_h3_streams).unwrap_or(u32::MAX);

        let mut draining = false;
        loop {
            // `accept()` also drives the control stream, QPACK and GOAWAY, so it must run every
            // iteration rather than wait behind the stream semaphore — otherwise a peer holding
            // every stream open would stall the connection's control plane.
            let accepted = if draining {
                // After our GOAWAY, h3's `accept` only ends once the *client* closes too, which
                // an idle one never does: the drain is over when our own requests are.
                match race(stream_semaphore.acquire_many(streams), h3_server.accept()).await {
                    Either::Left(_) => break,
                    Either::Right(accepted) => accepted,
                }
            } else {
                // Idle means no request in flight: a long download or event stream must not be
                // cut by a GOAWAY just because no *new* request arrived beside it.
                let idle = async {
                    loop {
                        tokio::time::sleep(IDLE_TIMEOUT).await;
                        if stream_semaphore.available_permits() == self.limits.max_h3_streams {
                            break;
                        }
                    }
                };
                match race(race(self.shutdown.requested(), idle), h3_server.accept()).await {
                    Either::Left(_) => {
                        draining = true;
                        // GOAWAY carries the first stream ID *not* processed (RFC 9114 §5.2), so
                        // it must count the last accepted request in: with `0`, the client reads
                        // that in-flight request as unprocessed and abandons or retries it.
                        // A write like any other: a peer holding the control stream's window
                        // shut would otherwise hold this connection open forever.
                        if write_within(h3_server.shutdown(1)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    Either::Right(accepted) => accepted,
                }
            };
            match accepted {
                // Past our GOAWAY, `h3` still hands over the stream at exactly its ID, which the
                // client already counts as unprocessed and retries elsewhere: never serve it.
                Ok(Some(resolver)) if draining => drop(resolver),
                Ok(Some(resolver)) => {
                    let (Some(control), Ok(permit)) = (
                        last_accepted.take(),
                        stream_semaphore.clone().try_acquire_owned(),
                    ) else {
                        // At the in-flight limit: dropping the resolver cancels the stream, like
                        // h2's `REFUSED_STREAM`.
                        crate::telemetry_debug!(
                            "[h3] refusing stream: connection is at its in-flight limit"
                        );
                        continue;
                    };
                    let request = Incoming {
                        resolver,
                        progress: control.progress,
                        #[cfg(feature = "webtransport")]
                        session: webtransport::Slot::new(&conn, &hub),
                    };
                    let shared = self.clone();
                    tokio::spawn(async move {
                        // Pinned here, once: the future is large, and `race` would move it.
                        let handled = std::pin::pin!(shared.handle_h3_request(request, origin));
                        // hyper drops a request its client gave up on; without this, a handler
                        // sitting on a long poll held the stream permit, and so the
                        // connection's, until it next produced something.
                        // Second in line: what arrived before the connection was lost, such as
                        // why a session closed, still counts.
                        let _ = race(handled, control.cancelled).await;
                        drop(permit);
                    });
                }
                Ok(None) => break,
                Err(e) => {
                    crate::telemetry_debug!("[h3] connection closed: {e}");
                    break;
                }
            }
        }
        // Requests run on their own tasks; hold the connection permit until they finish, or
        // the shutdown drain returns while responses are still being written.
        let _ = stream_semaphore.acquire_many(streams).await;
        // A finished stream may still be unacknowledged, and closing discards it: give the peer
        // a few round trips to close first.
        let round_trips = conn.rtt().saturating_mul(3);
        let linger = round_trips.clamp(Duration::from_millis(100), HANDSHAKE_TIMEOUT);
        let _ = tokio::time::timeout(linger, async {
            while let Ok(Some(_refused)) = h3_server.accept().await {}
        })
        .await;
        conn.close(H3_NO_ERROR, b"");
    }

    async fn handle_h3_request(self: Arc<Self>, incoming: Incoming, origin: Origin) {
        let resolved = incoming.resolver.resolve_request();
        let Ok(Ok((req, stream))) = tokio::time::timeout(REQUEST_TIMEOUT, resolved).await else {
            return;
        };
        incoming.progress.yielded();
        let (mut stream, recv) = stream.split();
        #[cfg(feature = "webtransport")]
        if webtransport::is_connect(&req) {
            let connect = H3Body::new(recv, incoming.progress, None);
            incoming
                .session
                .serve(self, req, origin, stream, connect)
                .await;
            return;
        }
        // A malformed length is refused by the policy before the body is read.
        let content_length = crate::server::security::content_length(req.headers())
            .ok()
            .flatten();
        let req = req.map(|()| H3Body::new(recv, incoming.progress, content_length));
        let Ok(response) = crate::server::http::hyper_handler(self, req, origin).await else {
            stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return;
        };
        if let Err(code) = send_response(&mut stream, response).await {
            stream.stop_stream(code);
        }
    }
}

/// Writes `response` to `stream`, or the code to reset it with if it can't be.
///
/// Each write is bounded, but `body.frame()` deliberately is not: that await is the handler
/// producing data, which an SSE or long-poll route is entitled to sit on indefinitely. Only the
/// *write* is something a peer can stall, by holding its flow-control window shut, and
/// `coalesce` keeps each one to 16 KiB, so one deadline covers one record's progress.
async fn send_response(
    stream: &mut SendStream,
    response: Response<axum::body::Body>,
) -> Result<(), h3::error::Code> {
    let (parts, mut body) = response.into_parts();
    let cancelled = |()| h3::error::Code::H3_REQUEST_CANCELLED;
    send_head(stream, Response::from_parts(parts, ()))
        .await
        .map_err(cancelled)?;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| h3::error::Code::H3_INTERNAL_ERROR)?;
        match frame.into_data() {
            Ok(data) => write_within(stream.send_data(data)).await,
            Err(frame) => match frame.into_trailers() {
                Ok(trailers) => write_within(stream.send_trailers(trailers)).await,
                Err(_) => Ok(()),
            },
        }
        .map_err(cancelled)?;
    }
    write_within(stream.finish()).await.map_err(cancelled)
}

#[cfg(test)]
mod tests;

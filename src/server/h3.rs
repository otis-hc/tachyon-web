//! HTTP/3 over QUIC beside every HTTPS endpoint.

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
use crate::tls::backend::quic;

type SendStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvStream = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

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
const REBIND_BACKOFF: Duration = Duration::from_secs(5);

/// Builds the QUIC endpoint HTTP/3 is served over, from the TCP listener's rustls config and a
/// bind address.
pub(crate) fn build_quic_server(
    tcp: &rustls::ServerConfig,
    policy: &crate::tls::TlsPolicy,
    addr: SocketAddr,
    limits: &crate::Limits,
) -> Result<quinn::Endpoint, Box<dyn std::error::Error + Send + Sync>> {
    let crypto = quic::ServerCrypto::new(policy.quic_server_config(tcp)?, policy.offers_aes_128())?;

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
        // control, and h3 never reads them: unread, they were memory any peer could pin.
        .datagram_receive_buffer_size(None)
        // Equal to the per-connection budget `handle_h3_connection` enforces, so QUIC flow
        // control applies the backpressure instead of us resetting streams on arrival.
        .max_concurrent_bidi_streams(
            u64::try_from(limits.max_h3_streams)
                .ok()
                .and_then(|n| VarInt::from_u64(n).ok())
                .unwrap_or(VarInt::MAX),
        );

    let mut server =
        quinn::ServerConfig::new(Arc::new(crypto), Arc::new(quic::TokenKey::generate()?));
    server
        .transport_config(Arc::new(transport))
        // Saves the per-path state tracking.
        .migration(false)
        // quinn queues up to 65,536 connection attempts and 100 MiB of their packets by
        // default. `serve_h3` disposes of each at once, so only a burst ever waits here.
        .max_incoming(limits.max_tls_handshakes.saturating_mul(2))
        .incoming_buffer_size(INCOMING_BUFFER)
        .incoming_buffer_size_total(INCOMING_BUFFER_TOTAL);
    let mut endpoint = quinn::EndpointConfig::new(Arc::new(quic::ResetKey::generate()?));
    endpoint.supported_versions(vec![quic::VERSION_1]);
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
    /// What `Content-Length` still promises.
    remaining: Option<u64>,
    data_done: bool,
    finished: bool,
}

impl H3Body {
    const fn new(recv: RecvStream, content_length: Option<u64>) -> Self {
        Self {
            recv,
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
        if !this.data_done {
            match ready!(this.recv.poll_recv_data(cx)) {
                Ok(Some(mut chunk)) => {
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

impl Shared {
    async fn handle_h3_connection(self: Arc<Self>, conn: quinn::Connection, port: Option<u16>) {
        let origin = Origin {
            peer: Some(conn.remote_address()),
            secure: true,
            h3_port: port,
            #[cfg(feature = "ja4")]
            ja4: crate::tls::backend::quic::ja4(&conn),
        };

        // h3 defaults to no header limit at all; past this it answers `431`.
        let mut builder = h3::server::builder();
        let _ = builder.max_field_section_size(u64::from(MAX_HEADER_LIST_SIZE));
        // No extension (WebTransport) is served, so none of its streams may queue; h3's default
        // is unbounded.
        let _ = builder.max_buffered_extension_streams(0);
        // Bounded because this holds a connection permit: a peer could otherwise complete the
        // QUIC handshake, keep it alive with PINGs, and never open its HTTP/3 control stream.
        let setup = tokio::time::timeout(
            REQUEST_TIMEOUT,
            builder.build(h3_quinn::Connection::new(conn.clone())),
        );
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
                    if let Ok(stream_permit) = stream_semaphore.clone().try_acquire_owned() {
                        let state = self.clone();
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            // hyper drops a request whose connection died; without this, a
                            // handler sitting on a long poll held the stream permit, and so the
                            // connection's, until it next produced something.
                            let _ = race(conn.closed(), state.handle_h3_request(resolver, origin))
                                .await;
                            drop(stream_permit);
                        });
                    } else {
                        // At the in-flight limit: dropping the resolver cancels the stream, like
                        // h2's `REFUSED_STREAM`.
                        crate::telemetry_debug!(
                            "[h3] refusing stream: connection is at its in-flight limit"
                        );
                        drop(resolver);
                    }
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
        let linger = conn
            .rtt()
            .saturating_mul(3)
            .clamp(Duration::from_millis(100), HANDSHAKE_TIMEOUT);
        let _ = tokio::time::timeout(linger, async {
            while let Ok(Some(_refused)) = h3_server.accept().await {}
        })
        .await;
        conn.close(H3_NO_ERROR, b"");
    }

    async fn handle_h3_request(
        self: Arc<Self>,
        resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
        origin: Origin,
    ) {
        let request = tokio::time::timeout(REQUEST_TIMEOUT, resolver.resolve_request()).await;
        let Ok(Ok((req, stream))) = request else {
            return;
        };
        let (mut stream, recv) = stream.split();
        // A malformed length is refused by the policy before the body is read.
        let content_length = crate::server::security::content_length(req.headers())
            .ok()
            .flatten();
        let req = req.map(|()| H3Body::new(recv, content_length));
        let Ok(response) = crate::server::http::hyper_handler(self, req, origin).await else {
            stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return;
        };
        // quinn finishes a dropped stream, so a response cut short must be reset: a client would
        // otherwise read the truncated body as complete.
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
mod tests {
    use crate::Limits;
    use crate::server::shared::Shared;
    use axum::{
        Router,
        routing::{get, post},
    };
    use bytes::{Buf, Bytes};
    use std::sync::Arc;

    async fn hello() -> &'static str {
        "hello from h3"
    }

    async fn echo(body: Bytes) -> Vec<u8> {
        body.to_vec()
    }

    /// A running `serve_h3`; dropping it requests shutdown.
    struct H3Server {
        addr: std::net::SocketAddr,
        cert_pem: String,
        trigger: tokio::sync::watch::Sender<bool>,
        shared: Arc<Shared>,
    }

    /// A QUIC endpoint on loopback (OS-assigned port) with a fresh self-signed certificate,
    /// that certificate's PEM, and the TLS config it was built from.
    fn quic_endpoint(
        limits: Limits,
        policy: &crate::tls::TlsPolicy,
    ) -> (quinn::Endpoint, String, Arc<rustls::ServerConfig>) {
        let tls = crate::tls::Tls::new()
            .domains(["localhost"])
            .self_signed(crate::tls::KeyAlgorithm::EcdsaP384);
        let built = crate::tls::certs::build(
            &tls,
            policy,
            &["localhost".to_string()],
            "https://localhost",
            crate::server::alpn(),
        )
        .expect("build tls");
        let cert_pem = built
            .store
            .infos()
            .first()
            .map(|info| info.pem.clone())
            .expect("certificate");
        let quic_server =
            super::build_quic_server(&built.config, policy, ([127, 0, 0, 1], 0).into(), &limits)
                .expect("start quic server");
        (quic_server, cert_pem, built.config)
    }

    /// Serves `app` over HTTP/3 on [`quic_endpoint`].
    fn start_h3_server(app: Router<()>, limits: Limits, hosts: Option<Vec<String>>) -> H3Server {
        let (quic_server, cert_pem, tls) = quic_endpoint(limits, &crate::tls::TlsPolicy::new());
        let addr = quic_server.local_addr().expect("local addr");

        let (trigger, shutdown) = crate::server::conn::Shutdown::new();
        let shared = Arc::new(Shared::new(
            app,
            limits,
            crate::SecurityPolicy::new(),
            crate::ServerInfo::new(),
            shutdown,
            crate::tls::TlsPolicy::new(),
        ));
        shared.set_hosts(hosts);
        drop(tokio::spawn(super::serve_h3(
            shared.clone(),
            quic_server,
            tls,
        )));
        H3Server {
            addr,
            cert_pem,
            trigger,
            shared,
        }
    }

    /// A QUIC connection from a loopback client to `addr`, trusting `cert_pem`.
    async fn quic_connect(addr: std::net::SocketAddr, cert_pem: &str) -> quinn::Connection {
        let mut client = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
        client.set_default_client_config(quic_client_config(cert_pem));
        client
            .connect(addr, "localhost")
            .expect("connect")
            .await
            .expect("quic connect")
    }

    /// A client offering the policy's ciphers, then the AES-128-GCM rustls requires for QUIC.
    fn quic_client_config(cert_pem: &str) -> quinn::ClientConfig {
        let mut provider = (*crate::tls::TlsPolicy::new().provider()).clone();
        provider.cipher_suites.push(AES_128);
        quic_client_config_with(cert_pem, provider)
    }

    const AES_128: rustls::SupportedCipherSuite =
        crate::tls::backend::provider::cipher_suite::TLS13_AES_128_GCM_SHA256;

    fn quic_client_config_with(
        cert_pem: &str,
        provider: rustls::crypto::CryptoProvider,
    ) -> quinn::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        for cert in crate::tls::pem::certs(cert_pem.as_bytes()).expect("certificate PEM") {
            roots.add(cert).expect("trust anchor");
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let initial = crate::tls::backend::quic::initial_suite().expect("initial suite");
        let quic = quinn::crypto::rustls::QuicClientConfig::with_initial(Arc::new(tls), initial)
            .expect("QUIC client config");
        quinn::ClientConfig::new(Arc::new(quic))
    }

    /// Connects a real HTTP/3 client (over loopback UDP) to `addr`, trusting `cert_pem`. The
    /// returned `JoinHandle` drives the connection's control/QPACK streams in the background —
    /// per `h3::client::Connection`'s own docs, this must stay alive and polled for the
    /// connection to make progress while requests are in flight.
    async fn h3_connect(
        addr: std::net::SocketAddr,
        cert_pem: &str,
    ) -> (
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        tokio::task::JoinHandle<()>,
    ) {
        let quic_conn = quic_connect(addr, cert_pem).await;
        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .expect("h3 client new");
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        (send_request, driver_task)
    }

    /// Reads all remaining `DATA` frames off a response stream into a `Vec<u8>`.
    async fn recv_all<S>(stream: &mut h3::client::RequestStream<S, Bytes>) -> Vec<u8>
    where
        S: h3::quic::RecvStream,
    {
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.expect("recv_data") {
            while chunk.has_remaining() {
                let n = chunk.remaining();
                body.extend_from_slice(&chunk.copy_to_bytes(n));
            }
        }
        body
    }

    /// Full loopback HTTP/3 round trip: a real `quinn`/`h3` client speaking QUIC to a real
    /// `serve_h3`. Exercises `handle_h3_connection`'s setup and accept loop,
    /// `read_h3_body` for both a bodyless GET and a Content-Length-driven POST, and
    /// `handle_h3_request`'s full response path (`send_response`, the `frame()`/`send_data()`
    /// loop, and `finish()`).
    #[tokio::test]
    async fn h3_get_and_post_round_trip() {
        let app = Router::new()
            .route("/", get(hello))
            .route("/echo", post(echo));
        let server = start_h3_server(app, Limits::default(), None);

        let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;

        // GET / — a finished stream with no DATA frames, so `read_h3_body`'s recv loop ends
        // on the first `Ok(None)`.
        let get_req = hyper::Request::builder()
            .method("GET")
            .uri("https://localhost/")
            .body(())
            .expect("build GET request");
        let mut get_stream = send_request
            .send_request(get_req)
            .await
            .expect("send GET request");
        get_stream
            .finish()
            .await
            .expect("finish GET request stream");
        let get_response = get_stream.recv_response().await.expect("recv GET response");
        assert_eq!(get_response.status(), hyper::StatusCode::OK);
        assert!(get_response.headers().contains_key(hyper::header::DATE));
        let get_body = recv_all(&mut get_stream).await;
        assert_eq!(get_body, b"hello from h3");

        // POST /echo with an exact Content-Length under `max_body_size` — covers the
        // `recv_data` accumulation loop and the pre-allocation branch in `read_h3_body`.
        let payload: Vec<u8> = (0..rand::random_range(1..64 * 1024))
            .map(|_| rand::random())
            .collect();
        let post_req = hyper::Request::builder()
            .method("POST")
            .uri("https://localhost/echo")
            .header(hyper::header::CONTENT_LENGTH, payload.len())
            .body(())
            .expect("build POST request");
        let mut post_stream = send_request
            .send_request(post_req)
            .await
            .expect("send POST request");
        post_stream
            .send_data(Bytes::from(payload.clone()))
            .await
            .expect("send POST body");
        post_stream
            .finish()
            .await
            .expect("finish POST request stream");
        let post_response = post_stream
            .recv_response()
            .await
            .expect("recv POST response");
        assert_eq!(post_response.status(), hyper::StatusCode::OK);
        let post_body = recv_all(&mut post_stream).await;
        assert_eq!(post_body, payload);

        drop(send_request);
        driver_task.abort();
    }

    /// Handlers on HTTP/3 see the QUIC `ClientHello`'s fingerprint, read off the CRYPTO frames.
    #[cfg(feature = "ja4")]
    #[tokio::test]
    async fn h3_requests_carry_the_quic_ja4() {
        let app = Router::new().route(
            "/",
            get(|ja4: crate::tls::Ja4| async move { ja4.to_string() }),
        );
        let server = start_h3_server(app, Limits::default(), None);
        let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;

        let req = hyper::Request::get("https://localhost/")
            .body(())
            .expect("request");
        let mut stream = send_request.send_request(req).await.expect("send");
        stream.finish().await.expect("finish");
        assert_eq!(
            stream.recv_response().await.expect("response").status(),
            hyper::StatusCode::OK
        );
        let ja4 = String::from_utf8(recv_all(&mut stream).await).expect("ASCII");
        // QUIC, TLS 1.3, SNI `localhost`, ALPN `h3`.
        assert!(ja4.starts_with("q13d"), "{ja4}");
        assert_eq!(ja4.get(8..11), Some("h3_"), "{ja4}");

        drop(send_request);
        driver_task.abort();
    }

    /// Past its budget of unproven sources, `serve_h3` answers with a Retry. The token is sealed
    /// and opened by this crate's own `TokenKey`, so a broken one would lock every client out
    /// exactly when the server is busiest.
    #[tokio::test]
    async fn a_retried_client_proves_its_address_and_connects() {
        let (server, cert_pem, _) = quic_endpoint(Limits::default(), &crate::tls::TlsPolicy::new());
        let addr = server.local_addr().expect("local addr");
        let accepting = async {
            let first = server.accept().await.expect("first Initial");
            assert!(!first.remote_address_validated());
            first.retry().expect("a fresh Initial may be retried");
            let second = server.accept().await.expect("retried Initial");
            assert!(
                second.remote_address_validated(),
                "the Retry token did not open"
            );
            second.accept().expect("accept").await.expect("handshake")
        };

        let (_client, _server_side) = tokio::join!(quic_connect(addr, &cert_pem), accepting);
    }

    /// A client address past its quota is shut out once its handshake proves the address,
    /// while its connections within the quota keep working.
    #[tokio::test]
    async fn a_client_past_its_connection_quota_is_closed() {
        let quota = rand::random_range(1..4);
        let limits = Limits::default().max_connections_per_ip(quota);
        let server = start_h3_server(Router::new(), limits, None);
        let mut held = Vec::new();
        for _ in 0..quota {
            held.push(quic_connect(server.addr, &server.cert_pem).await);
        }

        let excess = quic_connect(server.addr, &server.cert_pem).await;
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), excess.closed());
        let quinn::ConnectionError::ApplicationClosed(close) = closed.await.expect("closed") else {
            panic!("expected an application close");
        };
        assert_eq!(close.error_code, super::H3_EXCESSIVE_LOAD);
        assert!(held.iter().all(|conn| conn.close_reason().is_none()));
    }

    /// With the pool full, an attempt is refused on arrival rather than queued for a permit.
    #[tokio::test]
    async fn an_attempt_past_a_full_pool_is_refused() {
        let server = start_h3_server(Router::new(), Limits::default().max_connections(1), None);
        let held = quic_connect(server.addr, &server.cert_pem).await;

        let mut client = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
        client.set_default_client_config(quic_client_config(&server.cert_pem));
        let attempt = client.connect(server.addr, "localhost").expect("connect");
        let refused = tokio::time::timeout(std::time::Duration::from_secs(5), attempt);
        let Err(quinn::ConnectionError::ConnectionClosed(close)) = refused.await.expect("answered")
        else {
            panic!("expected a refusal");
        };
        assert_eq!(
            close.error_code,
            quinn::TransportErrorCode::CONNECTION_REFUSED
        );
        assert!(held.close_reason().is_none());
    }

    /// h3 never reads QUIC DATAGRAM frames, which quinn buffers outside flow control: the
    /// endpoint must not advertise them at all.
    #[tokio::test]
    async fn datagrams_are_not_advertised() {
        let server = start_h3_server(Router::new(), Limits::default(), None);
        let client = quic_connect(server.addr, &server.cert_pem).await;
        assert_eq!(client.max_datagram_size(), None);
    }

    /// AES-128-GCM protects Initial packets only unless the policy names it: by default, a
    /// client offering nothing stronger is refused.
    #[tokio::test]
    async fn a_client_offering_only_aes_128_is_refused() {
        let server = start_h3_server(Router::new(), Limits::default(), None);
        let provider = rustls::crypto::CryptoProvider {
            cipher_suites: vec![AES_128],
            ..(*crate::tls::TlsPolicy::new().provider()).clone()
        };
        let mut client = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
        client.set_default_client_config(quic_client_config_with(&server.cert_pem, provider));
        let refused = client.connect(server.addr, "localhost").expect("connect");
        assert!(refused.await.is_err());
    }

    /// A policy that names AES-128-GCM negotiates it over QUIC too.
    #[tokio::test]
    async fn a_policy_naming_aes_128_accepts_it() {
        let policy = crate::tls::TlsPolicy::new().ciphers([crate::tls::Cipher::Aes128Gcm]);
        let (server, cert_pem, _) = quic_endpoint(Limits::default(), &policy);
        let addr = server.local_addr().expect("local addr");
        let provider = rustls::crypto::CryptoProvider {
            cipher_suites: vec![AES_128],
            ..(*policy.provider()).clone()
        };
        let mut client = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
        client.set_default_client_config(quic_client_config_with(&cert_pem, provider));
        let accepting = async {
            let incoming = server.accept().await.expect("Initial");
            incoming.accept().expect("accept").await.expect("handshake")
        };
        let connecting = async {
            let connecting = client.connect(addr, "localhost").expect("connect");
            connecting.await.expect("client handshake")
        };
        let (_client, _server_side) = tokio::join!(connecting, accepting);
    }

    /// A body that doesn't match its declared `Content-Length` is malformed (RFC 9114 §4.1.2)
    /// and must be rejected in *both* directions.
    ///
    /// Over-sending is the tighter of the two bounds: the declared length caps buffering well
    /// below `max_body_size`, so a client can't declare one byte and then stream megabytes at
    /// the server before the generic limit notices. Under-sending matters for a different
    /// reason — a truncated body used to reach the handler silently, looking like a short but
    /// perfectly well-formed request, where HTTP/1.1 and HTTP/2 both fail it at the framing
    /// layer.
    #[tokio::test]
    async fn h3_content_length_mismatch_is_rejected_in_both_directions() {
        let app = Router::new().route("/echo", post(echo));
        // Generous body limit, so it's the declared length doing the rejecting, not `413`.
        let server = start_h3_server(app, Limits::default().max_body_size(1024 * 1024), None);

        let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;

        for (declared, actual) in [(1usize, 4096usize), (4096, 16)] {
            let req = hyper::Request::builder()
                .method("POST")
                .uri("https://localhost/echo")
                .header(hyper::header::CONTENT_LENGTH, declared)
                .body(())
                .expect("build POST request");
            let mut stream = send_request
                .send_request(req)
                .await
                .expect("send POST request");
            stream
                .send_data(Bytes::from(vec![b'x'; actual]))
                .await
                .expect("send POST body");
            stream.finish().await.expect("finish POST request stream");

            let response = stream.recv_response().await.expect("recv response");
            assert_eq!(
                response.status(),
                hyper::StatusCode::BAD_REQUEST,
                "declared {declared}, sent {actual}"
            );
        }

        drop(send_request);
        driver_task.abort();
    }

    /// A POST body exceeding `max_body_size` — covers the `PAYLOAD_TOO_LARGE` branch in
    /// `read_h3_body`'s `recv_data` loop.
    #[tokio::test]
    async fn h3_post_over_max_body_size_is_rejected() {
        let app = Router::new().route("/echo", post(echo));
        let server = start_h3_server(app, Limits::default().max_body_size(8), None);

        let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;

        let payload = vec![b'x'; 64];
        let req = hyper::Request::builder()
            .method("POST")
            .uri("https://localhost/echo")
            .header(hyper::header::CONTENT_LENGTH, payload.len())
            .body(())
            .expect("build POST request");
        let mut stream = send_request
            .send_request(req)
            .await
            .expect("send POST request");
        stream
            .send_data(Bytes::from(payload))
            .await
            .expect("send POST body");
        stream.finish().await.expect("finish POST request stream");
        let response = stream.recv_response().await.expect("recv response");
        assert_eq!(response.status(), hyper::StatusCode::PAYLOAD_TOO_LARGE);

        drop(send_request);
        driver_task.abort();
    }

    /// A request that needs no body is answered from its head alone, whether the policy refuses
    /// it or its handler ignores the body. The body is declared but never sent, so a server that
    /// buffered it first would sit out the body deadline instead.
    #[tokio::test]
    async fn h3_requests_are_answered_without_waiting_for_their_body() {
        let app = Router::new().route("/", post(hello));
        let refusing = Some(vec!["example.invalid".to_string()]);
        for (hosts, status) in [
            (refusing, hyper::StatusCode::MISDIRECTED_REQUEST),
            (None, hyper::StatusCode::OK),
        ] {
            let server = start_h3_server(app.clone(), Limits::default(), hosts);
            let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;

            let req = hyper::Request::post("https://localhost/")
                .header(
                    hyper::header::CONTENT_LENGTH,
                    rand::random_range(1..1 << 20),
                )
                .body(())
                .expect("build POST request");
            let mut stream = send_request
                .send_request(req)
                .await
                .expect("send POST request");

            let response =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.recv_response())
                    .await
                    .expect("answered without waiting for the body")
                    .expect("recv response");
            assert_eq!(response.status(), status);
            assert!(response.headers().contains_key(hyper::header::DATE));

            drop(send_request);
            driver_task.abort();
        }
    }

    /// A handler still waiting when its client goes away is dropped, as hyper drops one on
    /// HTTP/1.1 and HTTP/2, instead of holding the connection's permit until it returns.
    #[tokio::test]
    async fn a_closed_connection_cancels_its_pending_requests() {
        let started = Arc::new(tokio::sync::Notify::new());
        let handler = started.clone();
        let app = Router::new().route(
            "/",
            get(move || async move {
                handler.notify_one();
                std::future::pending::<()>().await;
            }),
        );
        let server = start_h3_server(app, Limits::default(), None);
        let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;

        let req = hyper::Request::get("https://localhost/")
            .body(())
            .expect("build GET request");
        let mut stream = send_request.send_request(req).await.expect("send GET");
        stream.finish().await.expect("finish GET");
        started.notified().await;
        drop((stream, send_request));
        driver_task.abort();

        let _ = server.trigger.send(true);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.shared.connections.drain(),
        )
        .await
        .expect("a request on a closed connection held the shutdown drain open");
    }

    /// h3 sets no header limit by default; ours is advertised in SETTINGS, so a client that
    /// has read them refuses an oversized request itself, and one that ignores them gets `431`.
    #[tokio::test]
    async fn h3_advertises_the_header_limit() {
        let server = start_h3_server(
            Router::new().route("/", get(hello)),
            Limits::default(),
            None,
        );
        let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;
        let get = |value: String| {
            hyper::Request::get("https://localhost/")
                .header("x-padding", value)
                .body(())
                .expect("build GET request")
        };

        let mut stream = send_request
            .send_request(get(String::new()))
            .await
            .expect("send");
        stream.finish().await.expect("finish GET");
        assert_eq!(
            stream.recv_response().await.expect("response").status(),
            200
        );

        let limit = usize::try_from(crate::server::MAX_HEADER_LIST_SIZE).expect("fits");
        let oversized = "x".repeat(rand::random_range(limit..limit * 2));
        let refused = send_request.send_request(get(oversized)).await;
        assert!(
            matches!(refused, Err(h3::error::StreamError::HeaderTooBig { max_size, .. })
                if max_size == u64::from(crate::server::MAX_HEADER_LIST_SIZE)),
            "the server's header limit was not advertised"
        );

        drop(send_request);
        driver_task.abort();
    }

    /// GOAWAY alone ends nothing: h3 keeps accepting until the *client* closes. An idle client
    /// must not hold the shutdown drain, and its connection permit, open.
    #[tokio::test]
    async fn shutdown_closes_an_idle_h3_connection() {
        let app = Router::new().route("/", get(hello));
        let server = start_h3_server(app, Limits::default(), None);
        let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;

        let req = hyper::Request::get("https://localhost/")
            .body(())
            .expect("build GET request");
        let mut stream = send_request.send_request(req).await.expect("send GET");
        stream.finish().await.expect("finish GET");
        let response = stream.recv_response().await.expect("recv response");
        assert_eq!(response.status(), hyper::StatusCode::OK);
        assert_eq!(recv_all(&mut stream).await, b"hello from h3");

        let _ = server.trigger.send(true);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.shared.connections.drain(),
        )
        .await
        .expect("an idle HTTP/3 client held the shutdown drain open");

        drop(send_request);
        driver_task.abort();
    }
}

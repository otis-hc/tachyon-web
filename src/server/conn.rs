//! Serving one HTTP connection over any byte stream — TCP, TLS, a Tor stream or an I2P stream —
//! so HTTP/1.1-vs-HTTP/2 negotiation and graceful shutdown exist exactly once.

#[cfg(feature = "http1")]
use crate::server::tuning::tune_http1;
#[cfg(feature = "http2")]
use crate::server::tuning::tune_http2;
use axum::body::Body;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

use crate::server::{IDLE_TIMEOUT, RESPONSE_WRITE_TIMEOUT};

/// A signal every connection watches: once it fires, each finishes its in-flight requests,
/// refuses new ones (HTTP/1.1 closes after the current response, HTTP/2 sends `GOAWAY`), and
/// ends. It also fires if the server future is dropped.
#[derive(Clone, Debug)]
pub(crate) struct Shutdown(tokio::sync::watch::Receiver<bool>);

impl Shutdown {
    pub(crate) fn new() -> (tokio::sync::watch::Sender<bool>, Self) {
        let (trigger, signal) = tokio::sync::watch::channel(false);
        (trigger, Self(signal))
    }

    pub(crate) async fn requested(&self) {
        let _ = self.0.clone().wait_for(|stop| *stop).await;
    }
}

/// The output of whichever [`race`] future finished first.
pub(crate) enum Either<L, R> {
    Left(L),
    Right(R),
}

/// Runs both futures until one finishes, dropping the other. Biased: `left` is polled first.
pub(crate) async fn race<L: Future, R: Future>(left: L, right: R) -> Either<L::Output, R::Output> {
    let mut left = std::pin::pin!(left);
    let mut right = std::pin::pin!(right);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(output) = left.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either::Left(output));
        }
        right.as_mut().poll(cx).map(Either::Right)
    })
    .await
}

/// The HTTP version a connection is served with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    #[cfg(feature = "http1")]
    Http1,
    /// By ALPN, or in a build without HTTP/1.1.
    #[cfg(all(feature = "http2", any(feature = "tls", not(feature = "http1"))))]
    Http2,
    /// Either, told apart by the client's first bytes: plaintext with h2c allowed.
    #[cfg(all(feature = "http1", feature = "http2"))]
    Sniff,
}

impl Protocol {
    /// A plaintext stream: HTTP/1.1, with h2c beside it only when `h2c` is allowed.
    #[cfg(feature = "http1")]
    pub(crate) const fn plain(h2c: bool) -> Self {
        #[cfg(feature = "http2")]
        if h2c {
            return Self::Sniff;
        }
        #[cfg(not(feature = "http2"))]
        let _ = h2c;
        Self::Http1
    }

    /// A plaintext stream: h2c when allowed, and nothing otherwise.
    #[cfg(not(feature = "http1"))]
    pub(crate) const fn plain(h2c: bool) -> Option<Self> {
        if h2c { Some(Self::Http2) } else { None }
    }

    /// The protocol TLS negotiated, which is definitive (RFC 7301 §3.2). With none, HTTP/1.1:
    /// HTTP/2 over TLS requires ALPN (RFC 9113 §3.3). `None` for anything else, such as an ACME
    /// TLS-ALPN-01 validation, which is over once the handshake is (RFC 8737 §3).
    #[cfg(feature = "tls")]
    pub(crate) const fn negotiated(alpn: Option<&[u8]>) -> Option<Self> {
        match alpn {
            #[cfg(feature = "http2")]
            Some(b"h2") => Some(Self::Http2),
            #[cfg(feature = "http1")]
            Some(b"http/1.1") | None => Some(Self::Http1),
            _ => None,
        }
    }
}

/// One connection's requests in flight, response bodies included, signalled at every start
/// and end.
#[derive(Debug, Default)]
struct Activity {
    in_flight: AtomicUsize,
    changed: Notify,
    /// Response bodies with data that hyper hasn't asked for: not polled yet, or polled to a
    /// frame and not since. On HTTP/2, what a peer holding its flow-control window shut leaves
    /// waiting.
    blocked: AtomicUsize,
    /// Signalled whenever a body is created, polled or dropped.
    moved: Notify,
}

/// Counts one request in flight until dropped, along with its response body.
struct InFlight(Arc<Activity>);

impl InFlight {
    fn new(activity: &Arc<Activity>) -> Self {
        activity.in_flight.fetch_add(1, Ordering::Relaxed);
        activity.changed.notify_one();
        Self(activity.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
        self.0.changed.notify_one();
    }
}

pin_project_lite::pin_project! {
    /// A response body that keeps its request [`InFlight`] while it streams.
    struct Tracked {
        #[pin]
        body: Body,
        in_flight: InFlight,
        blocked: bool,
    }

    impl PinnedDrop for Tracked {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            this.in_flight.0.moved(*this.blocked, false);
        }
    }
}

impl Tracked {
    fn new(body: Body, in_flight: InFlight) -> Self {
        // hyper never polls a body it knows is empty.
        let blocked = !hyper::body::Body::is_end_stream(&body);
        in_flight.0.moved(false, blocked);
        Self {
            body,
            in_flight,
            blocked,
        }
    }
}

impl Activity {
    /// A response body went from `was` to `now` blocked on the peer.
    fn moved(&self, was: bool, now: bool) {
        match (was, now) {
            (false, true) => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
            }
            (true, false) => {
                self.blocked.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
        self.moved.notify_one();
    }
}

impl hyper::body::Body for Tracked {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let polled = this.body.poll_frame(cx);
        // `Pending` waits on the app, which may take as long as it likes.
        let blocked = matches!(polled, std::task::Poll::Ready(Some(Ok(_))));
        this.in_flight
            .0
            .moved(std::mem::replace(this.blocked, blocked), blocked);
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// Returns once the connection has had no request in flight for [`IDLE_TIMEOUT`]. A long
/// download or event stream is not idle: a `GOAWAY` beside it only costs the client a new
/// connection.
async fn idle(activity: &Activity) {
    loop {
        let quiet = tokio::time::timeout(IDLE_TIMEOUT, activity.changed.notified())
            .await
            .is_err();
        if quiet && activity.in_flight.load(Ordering::Relaxed) == 0 {
            return;
        }
    }
}

/// Returns once a response has waited [`RESPONSE_WRITE_TIMEOUT`] for the peer to take more of
/// it, with no response on the connection moving meanwhile. [`WriteDeadline`] can't see this on
/// HTTP/2: a peer that keeps its window shut and answers PINGs never stalls the socket.
///
/// [`WriteDeadline`]: crate::server::stall::WriteDeadline
async fn stalled(activity: &Activity) {
    loop {
        if activity.blocked.load(Ordering::Relaxed) == 0 {
            activity.moved.notified().await;
            continue;
        }
        let moved = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, activity.moved.notified()).await;
        if moved.is_err() && activity.blocked.load(Ordering::Relaxed) > 0 {
            return;
        }
    }
}

/// Drives a hyper connection future, switching it to graceful shutdown when `stop` fires, and
/// dropping it once `activity` has [`stalled`] — during the drain too.
/// A macro because the connection types share `graceful_shutdown` by name, not by trait.
macro_rules! serve_gracefully {
    ($stop:expr, $activity:expr, $conn:expr) => {{
        let conn = $conn;
        tokio::pin!(conn);
        let served = async {
            match race($stop, conn.as_mut()).await {
                Either::Left(()) => {
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
                Either::Right(result) => result,
            }
        };
        let result: Result<(), Box<dyn std::error::Error + Send + Sync>> =
            match race(stalled($activity), served).await {
                Either::Left(()) => Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "peer stopped reading",
                ))),
                Either::Right(result) => result.map_err(Into::into),
            };
        result
    }};
}

/// Serves one hyper connection over `io` as `protocol`, or closes it at once for `None`.
///
/// `io` should already be wrapped in [`WriteDeadline`](crate::server::stall::WriteDeadline) at
/// its lowest layer — under TLS, not over it.
pub(crate) async fn serve_connection<IO, Svc>(
    io: IO,
    svc: Svc,
    protocol: impl Into<Option<Protocol>>,
    shutdown: &Shutdown,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Svc: hyper::service::Service<
            Request<hyper::body::Incoming>,
            Response = Response<Body>,
            Error = std::io::Error,
        > + Send
        + 'static,
    Svc::Future: Send,
{
    let Some(protocol) = protocol.into() else {
        return Ok(());
    };
    let io = TokioIo::new(io);
    // Bounds what no protocol timer covers: HTTP/2 between requests, and the protocol sniff
    // before the first one, during which a silent peer held its permit forever.
    let activity = Arc::new(Activity::default());
    let stop = async {
        let _ = race(shutdown.requested(), idle(&activity)).await;
    };
    let tracker = activity.clone();
    let svc = hyper::service::service_fn(move |req| {
        let in_flight = InFlight::new(&tracker);
        let response = svc.call(req);
        async move {
            let response = response.await?;
            Ok::<_, std::io::Error>(response.map(|body| Body::new(Tracked::new(body, in_flight))))
        }
    });

    match protocol {
        #[cfg(all(feature = "http1", feature = "http2"))]
        Protocol::Sniff => {
            let mut builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            tune_http1!(builder.http1());
            tune_http2!(builder.http2());
            serve_gracefully!(
                stop,
                &activity,
                builder.serve_connection_with_upgrades(io, svc)
            )
        }
        #[cfg(feature = "http1")]
        Protocol::Http1 => {
            let mut builder = hyper::server::conn::http1::Builder::new();
            tune_http1!(builder);
            serve_gracefully!(
                stop,
                &activity,
                builder.serve_connection(io, svc).with_upgrades()
            )
        }
        #[cfg(all(feature = "http2", any(feature = "tls", not(feature = "http1"))))]
        Protocol::Http2 => {
            let mut builder =
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
            tune_http2!(builder);
            serve_gracefully!(stop, &activity, builder.serve_connection(io, svc))
        }
    }
}

#[cfg(all(test, feature = "http1"))]
mod tests {
    use super::*;
    use hyper::service::service_fn;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Drives `serve_connection` over an in-memory duplex pipe — the helper every transport
    /// calls, so this covers the negotiation they share.
    #[tokio::test]
    async fn serve_connection_round_trips_a_request_over_a_duplex_pipe() {
        let (mut client_io, server_io) = tokio::io::duplex(8 * 1024);

        let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
            Ok::<_, std::io::Error>(Response::new(Body::from(bytes::Bytes::from_static(
                b"hello from conn",
            ))))
        });

        let (_trigger, shutdown) = Shutdown::new();
        let server = tokio::spawn(async move {
            serve_connection(server_io, svc, Protocol::plain(true), &shutdown).await
        });

        client_io
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");

        let mut buf = Vec::new();
        client_io
            .read_to_end(&mut buf)
            .await
            .expect("read response");
        let response = String::from_utf8_lossy(&buf);

        assert!(response.contains("200"), "unexpected response: {response}");
        assert!(
            response.contains("hello from conn"),
            "unexpected response: {response}"
        );

        server
            .await
            .expect("server task join")
            .expect("serve_connection ok");
    }

    /// A slow reader of a large body frame is still reading. hyper writes such a frame without
    /// polling the body again, which the stall check took for a peer that had stopped.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_of_a_large_frame_keeps_its_connection() {
        let len = rand::random_range(1 << 20..4 << 20);
        let large = bytes::Bytes::from(vec![rand::random::<u8>(); len]);
        let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
            let frames = [large.clone(), bytes::Bytes::from_static(b"end")]
                .map(|data| Ok::<_, std::io::Error>(hyper::body::Frame::data(data)));
            let body = Body::new(http_body_util::StreamBody::new(tokio_stream::iter(frames)));
            let body = crate::server::coalesce::Coalesced::wrap(body);
            async move { Ok::<_, std::io::Error>(Response::new(body)) }
        });
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (_trigger, shutdown) = Shutdown::new();
        let server = tokio::spawn(async move {
            serve_connection(server_io, svc, Protocol::plain(false), &shutdown).await
        });

        client_io
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        let (mut received, mut buf) = (0, vec![0_u8; 64 * 1024]);
        loop {
            let read = client_io.read(&mut buf).await.expect("read response");
            if read == 0 {
                break;
            }
            received += read;
            tokio::time::advance(RESPONSE_WRITE_TIMEOUT.saturating_sub(Duration::from_secs(1)))
                .await;
        }
        assert!(received > len, "cut off after {received} of {len} bytes");
        server
            .await
            .expect("server task join")
            .expect("serve_connection ok");
    }

    /// The parser follows ALPN, not the bytes: an `http/1.1` connection opening with the HTTP/2
    /// preface, or an `h2` one sending an HTTP/1.1 request, is not answered in the other.
    #[cfg(all(feature = "tls", feature = "http2"))]
    #[tokio::test]
    async fn the_negotiated_protocol_decides_the_parser() {
        let h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
        let h1_request = b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
        for (alpn, request) in [(&b"http/1.1"[..], &h2_preface[..]), (b"h2", h1_request)] {
            let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
                Ok::<_, std::io::Error>(Response::new(Body::from("served")))
            });
            let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
            let (_trigger, shutdown) = Shutdown::new();
            let protocol = Protocol::negotiated(Some(alpn));
            let server =
                tokio::spawn(
                    async move { serve_connection(server_io, svc, protocol, &shutdown).await },
                );
            client_io.write_all(request).await.expect("write request");
            let mut response = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_secs(5), client_io.read_to_end(&mut response))
                    .await;
            // hyper's HTTP/1.1 parser closes on the preface; HTTP/2 opens with its SETTINGS.
            let spoke_http1 = response.is_empty() || response.starts_with(b"HTTP/1.1 ");
            assert_eq!(
                spoke_http1,
                alpn == b"http/1.1",
                "{} was answered in the other protocol: {:?}",
                String::from_utf8_lossy(alpn),
                String::from_utf8_lossy(&response)
            );
            drop(server);
        }
    }

    /// Every transport must use `tune_http2!`. Its window/frame/stream values match hyper's
    /// defaults, so `enable_connect_protocol` (off in hyper) is what tells the two apart.
    #[cfg(all(feature = "http1", feature = "http2"))]
    #[tokio::test]
    async fn serve_connection_applies_the_shared_http2_tuning() {
        // RFC 9113 §6.5.2 and RFC 8441 §3 setting identifiers.
        const MAX_CONCURRENT_STREAMS: u16 = 0x3;
        const INITIAL_WINDOW_SIZE: u16 = 0x4;
        const ENABLE_CONNECT_PROTOCOL: u16 = 0x8;
        const SETTINGS_FRAME: u8 = 0x4;
        const ACK: u8 = 0x1;

        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
            Ok::<_, std::io::Error>(Response::new(Body::empty()))
        });
        let (_trigger, shutdown) = Shutdown::new();
        drop(tokio::spawn(async move {
            serve_connection(server_io, svc, Protocol::plain(true), &shutdown).await
        }));

        // Client connection preface + an empty SETTINGS frame, so the server finishes its
        // half of the handshake and flushes the SETTINGS we want to inspect.
        client_io
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .expect("write preface");
        client_io
            .write_all(&[0, 0, 0, SETTINGS_FRAME, 0, 0, 0, 0, 0])
            .await
            .expect("write empty settings");

        let mut header = [0u8; 9];
        let mut settings = Vec::new();
        // The server's SETTINGS is the first frame it sends; spare iterations cover a
        // WINDOW_UPDATE or PING arriving first.
        for _ in 0..4u8 {
            client_io
                .read_exact(&mut header)
                .await
                .expect("read frame header");
            let len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
                .expect("frame length fits usize");
            let mut payload = vec![0u8; len];
            client_io
                .read_exact(&mut payload)
                .await
                .expect("read frame payload");

            if header[3] != SETTINGS_FRAME || header[4] & ACK != 0 {
                continue;
            }
            for entry in payload.as_chunks::<6>().0 {
                settings.push((
                    u16::from_be_bytes([entry[0], entry[1]]),
                    u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]),
                ));
            }
            break;
        }

        let get = |id: u16| settings.iter().find(|(k, _)| *k == id).map(|(_, v)| *v);
        assert_eq!(
            get(ENABLE_CONNECT_PROTOCOL),
            Some(1),
            "serve_connection must go through tuning::tune_http2!, which enables RFC 8441 \
             CONNECT; hyper leaves it off, so this is what tells the two apart. Got {settings:?}"
        );
        assert_eq!(
            get(INITIAL_WINDOW_SIZE),
            Some(1024 * 1024),
            "got {settings:?}"
        );
        assert_eq!(get(MAX_CONCURRENT_STREAMS), Some(200), "got {settings:?}");
    }

    /// A peer that answers keep-alive PINGs but starts no request is still idle: HTTP/2 has no
    /// header timeout to end it, so without an idle bound it held its permit forever. A
    /// response still streaming is not idle, however long it runs.
    #[cfg(feature = "http2")]
    #[tokio::test(start_paused = true)]
    async fn an_http2_connection_is_idle_only_with_no_response_in_flight() {
        type Chunk = Result<hyper::body::Frame<bytes::Bytes>, std::io::Error>;

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (chunks, rx) = tokio::sync::mpsc::channel::<Chunk>(1);
        let streaming = std::sync::Mutex::new(Some(rx));
        let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
            let body = streaming
                .lock()
                .unwrap()
                .take()
                .map_or_else(Body::empty, |rx| {
                    Body::new(http_body_util::StreamBody::new(
                        tokio_stream::wrappers::ReceiverStream::new(rx),
                    ))
                });
            async move { Ok::<_, std::io::Error>(Response::new(body)) }
        });
        let (_trigger, shutdown) = Shutdown::new();
        let server = tokio::spawn(async move {
            serve_connection(server_io, svc, Protocol::plain(true), &shutdown).await
        });

        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(client_io),
        )
        .await
        .expect("h2 handshake");
        drop(tokio::spawn(connection));
        let get = || {
            Request::get("http://localhost/")
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .expect("request")
        };

        let _streaming = sender
            .send_request(get())
            .await
            .expect("streaming response");
        tokio::time::sleep(crate::server::IDLE_TIMEOUT.saturating_mul(2)).await;
        let response = sender
            .send_request(get())
            .await
            .expect("a streaming response let its connection go idle");
        assert_eq!(response.status(), hyper::StatusCode::OK);

        drop(chunks);
        let bound = crate::server::IDLE_TIMEOUT.saturating_mul(4);
        // The client hangs up once GOAWAY leaves it nothing to wait for, so how it ended varies.
        let _ended = tokio::time::timeout(bound, server)
            .await
            .expect("an idle HTTP/2 connection outlived the idle timeout")
            .expect("server task join");
    }

    /// A peer that keeps its HTTP/2 window shut and answers PINGs never stalls the socket, so
    /// without the body-level deadline it held its connection permit forever.
    #[cfg(feature = "http2")]
    #[tokio::test(start_paused = true)]
    async fn an_http2_peer_that_stops_reading_loses_its_connection() {
        let body = bytes::Bytes::from(vec![0_u8; rand::random_range(1..=64 * 1024)]);
        let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
            let body = body.clone();
            async move { Ok::<_, std::io::Error>(Response::new(Body::from(body))) }
        });
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (_trigger, shutdown) = Shutdown::new();
        let server = tokio::spawn(async move {
            serve_connection(server_io, svc, Protocol::plain(true), &shutdown).await
        });

        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .initial_stream_window_size(0)
                .handshake(TokioIo::new(client_io))
                .await
                .expect("h2 handshake");
        drop(tokio::spawn(connection));
        let request = Request::get("http://localhost/")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("request");
        let _unread = sender.send_request(request).await.expect("response head");

        let err = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT.saturating_mul(2), server)
            .await
            .expect("a peer that stopped reading kept its connection")
            .expect("server task join")
            .expect_err("the stalled connection is dropped");
        assert_eq!(err.to_string(), "peer stopped reading");
    }
}

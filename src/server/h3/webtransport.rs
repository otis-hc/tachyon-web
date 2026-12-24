//! WebTransport sessions over HTTP/3: many independent streams and unreliable datagrams on one
//! connection, for browsers and native clients.
//!
//! Every HTTPS endpoint of a build with the `webtransport` feature accepts them. A session starts
//! as a request like any other, routed by path and subject to the same
//! [`SecurityPolicy`](crate::SecurityPolicy) and [`Limits`](crate::Limits). Take a
//! [`WebTransportUpgrade`] in the handler and hand it the session's code:
//!
//! ```rust,no_run
//! use axum::{Router, response::Response, routing::any};
//! use tachyon_web::webtransport::{Session, WebTransportUpgrade};
//!
//! async fn echo(upgrade: WebTransportUpgrade) -> Response {
//!     upgrade.on_session(|session: Session| async move {
//!         while let Some((mut send, mut recv)) = session.accept_bi().await {
//!             tokio::spawn(async move {
//!                 let _ = tokio::io::copy(&mut recv, &mut send).await;
//!                 let _ = send.finish();
//!             });
//!         }
//!     })
//! }
//!
//! let app: Router = Router::new().route("/echo", any(echo));
//! ```
//!
//! In the browser:
//!
//! ```js
//! const session = new WebTransport("https://example.com/echo");
//! await session.ready;
//! const { readable, writable } = await session.createBidirectionalStream();
//! ```
//!
//! # Security
//!
//! - **Origin:** a browser lets any page open a session to any server. One from another origin
//!   is refused with `403` unless [`WebTransportUpgrade::allow_origins`] names it.
//! - **Stalls:** a write the client takes nothing of for 30 seconds fails.
//! - **Memory:** unread streams are bounded by QUIC flow control, 1 MiB per connection, and
//!   unread datagrams by 256 KiB, past which the oldest are dropped.
//! - **Lifetime:** a session counts as a connection until it ends. Bound how long one may last
//!   yourself, as for a WebSocket.
//!
//! # Limits
//!
//! - One session at a time per connection. Browsers open a connection for each.
//! - A session holds one of the connection's [`max_h3_streams`](crate::Limits::max_h3_streams), and
//!   so does each bidirectional stream the client opens.
//! - Graceful shutdown closes every session at once.
//!
//! # Compatibility
//!
//! The protocol is still an IETF draft. This is the
//! [draft-02](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-02) handshake, which
//! Chrome, Edge and Firefox speak. Clients that offer only a later draft are not supported.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Extensions, HeaderValue, StatusCode, header, request::Parts};
use axum::response::{IntoResponse as _, Response};
use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use h3::error::Code;
use http_body_util::BodyExt as _;
use hyper::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::Sleep;

use super::{H3Body, send_head, send_response, write_within};
use crate::server::conn::{Either, race};
use crate::server::security::{authorities_match, empty_response};
use crate::server::shared::{Origin, Shared};
use crate::server::{RESPONSE_WRITE_TIMEOUT, stall};

mod wire;

pub(super) use wire::{BIDI_STREAM, Header, UNI_STREAM, stream_header};
use wire::{
    BUFFERED_STREAM_REJECTED, Capsules, MAX_REASON, Malformed, SESSION_GONE, http3_code,
    put_varint, read_varint,
};

/// Per connection: without the draft's own flow control, one session could starve another.
pub(super) const MAX_SESSIONS: u64 = 1;
/// Streams waiting for the application to accept them, of each kind. QUIC's own stream limits
/// are usually lower; past this one, a stream is refused.
const MAX_WAITING: usize = 128;
/// How long a closed session waits for the client to end its side.
const CLOSE_GRACE: Duration = Duration::from_secs(1);
/// How draft-02 clients and servers name their version to each other.
const DRAFT_02_OFFER: &str = "sec-webtransport-http3-draft02";
const DRAFT_02: (&str, HeaderValue) = (
    "sec-webtransport-http3-draft",
    HeaderValue::from_static("draft02"),
);

/// A stream of `session` that no one has accepted yet. It may overtake the request that opens the
/// session.
pub(super) struct Arrived {
    pub(super) session: u64,
    /// `None` if the stream is unidirectional.
    pub(super) send: Option<quinn::SendStream>,
    /// What came along with the stream's header.
    pub(super) first: Bytes,
    pub(super) recv: quinn::RecvStream,
}

impl Arrived {
    fn reject(mut self, code: quinn::VarInt) {
        if let Some(send) = &mut self.send {
            let _ = send.reset(code);
        }
        let _ = self.recv.stop(code);
    }
}

struct Queue {
    arrived: mpsc::Sender<Arrived>,
    waiting: tokio::sync::Mutex<mpsc::Receiver<Arrived>>,
}

impl Default for Queue {
    fn default() -> Self {
        let (arrived, waiting) = mpsc::channel(MAX_WAITING);
        Self {
            arrived,
            waiting: waiting.into(),
        }
    }
}

impl Queue {
    /// The next stream of `session`. Those of any other are leftovers: one is open at a time.
    async fn next(&self, session: u64) -> Option<Arrived> {
        let mut waiting = self.waiting.lock().await;
        let mut next = waiting.recv().await;
        while let Some(leftover) = next.take_if(|stream| stream.session != session) {
            leftover.reject(SESSION_GONE);
            next = waiting.recv().await;
        }
        drop(waiting);
        next
    }

    fn clear(&self) {
        if let Ok(mut waiting) = self.waiting.try_lock() {
            while let Ok(stream) = waiting.try_recv() {
                stream.reject(SESSION_GONE);
            }
        }
    }
}

/// One connection's WebTransport streams, on their way from [`quic`](super::quic) to its session.
pub(super) struct Hub {
    session: Arc<Semaphore>,
    bi: Queue,
    uni: Queue,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            session: Arc::new(Semaphore::new(1)),
            bi: Queue::default(),
            uni: Queue::default(),
        }
    }
}

impl Hub {
    pub(super) fn push(&self, stream: Arrived) {
        let queue = if stream.send.is_some() {
            &self.bi
        } else {
            &self.uni
        };
        if let Err(full) = queue.arrived.try_send(stream) {
            full.into_inner().reject(BUFFERED_STREAM_REJECTED);
        }
    }
}

/// The connection's one session, freed for the next when dropped.
struct Active {
    hub: Arc<Hub>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.hub.bi.clear();
        self.hub.uni.clear();
    }
}

/// Where the handler of a session's request picks up the [`Session`], once it is accepted.
#[derive(Clone)]
struct Offer(Arc<Mutex<Option<oneshot::Receiver<Session>>>>);

/// Whether these are the extensions of a request to open a session.
pub(crate) fn is_offered(extensions: &Extensions) -> bool {
    extensions.get::<Offer>().is_some()
}

pub(super) fn is_connect(req: &Request<()>) -> bool {
    req.method() == hyper::Method::CONNECT
        && req.extensions().get() == Some(&h3::ext::Protocol::WEB_TRANSPORT)
}

/// What a request needs to become a session on its connection.
pub(super) struct Slot {
    conn: quinn::Connection,
    hub: Arc<Hub>,
}

impl Slot {
    pub(super) fn new(conn: &quinn::Connection, hub: &Arc<Hub>) -> Self {
        Self {
            conn: conn.clone(),
            hub: hub.clone(),
        }
    }

    /// Answers a session's request through the app, then runs the session if it was accepted.
    pub(super) async fn serve(
        self,
        shared: Arc<Shared>,
        mut req: Request<()>,
        origin: Origin,
        mut stream: super::SendStream,
        mut connect: H3Body,
    ) {
        let Ok(permit) = self.hub.session.clone().try_acquire_owned() else {
            stream.stop_stream(Code::H3_REQUEST_REJECTED);
            return;
        };
        let active = Active {
            hub: self.hub,
            _permit: permit,
        };
        let draft_02 = req.headers().contains_key(DRAFT_02_OFFER);
        let (accepted, offer) = oneshot::channel();
        let _ = req
            .extensions_mut()
            .insert(Offer(Arc::new(Mutex::new(Some(offer)))));
        let req = req.map(|()| Body::empty());
        let answered = crate::server::http::hyper_handler(shared.clone(), req, origin).await;
        let Ok(mut response) = answered else {
            stream.stop_stream(Code::H3_INTERNAL_ERROR);
            return;
        };
        if response.status().is_success() && accepted.is_closed() {
            // A handler for any method answered without taking the session.
            response = empty_response(StatusCode::NOT_IMPLEMENTED);
            shared.finalize(&mut response, origin);
        }
        if !response.status().is_success() {
            if let Err(code) = send_response(&mut stream, response).await {
                stream.stop_stream(code);
            }
            return;
        }
        if draft_02 {
            let _ = response.headers_mut().insert(DRAFT_02.0, DRAFT_02.1);
        }
        if send_head(&mut stream, response.map(drop)).await.is_err() {
            stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            return;
        }

        let (closing, close_requested) = watch::channel(None);
        let (closed, on_closed) = watch::channel(None);
        let session = Session {
            id: stream.send_id().into_inner(),
            conn: self.conn,
            hub: active.hub.clone(),
            closing,
            closed: on_closed,
        };
        let _ = accepted.send(session);
        let ended = run(&shared, &mut stream, &mut connect, close_requested).await;
        // First, so that whoever sees the session closed can open the next.
        drop(active);
        if let Some(reason) = ended {
            let _ = closed.send_replace(Some(reason));
            // The client ends its side in answer. Stopped before that, it may never read why the
            // session closed.
            let _ = tokio::time::timeout(CLOSE_GRACE, async {
                while let Some(Ok(_)) = connect.frame().await {}
            })
            .await;
        }
    }
}

/// Runs a session until either side closes it; `None` if the client broke it off instead.
async fn run(
    shared: &Shared,
    stream: &mut super::SendStream,
    connect: &mut H3Body,
    mut close_requested: watch::Receiver<Option<SessionClose>>,
) -> Option<SessionClose> {
    let ours = async {
        match race(
            shared.shutdown.requested(),
            close_requested.wait_for(Option::is_some),
        )
        .await
        {
            Either::Left(()) => SessionClose {
                code: 0,
                reason: "server shutting down".to_string(),
            },
            // The application dropped the session without a word: it is done.
            Either::Right(close) => close.ok().and_then(|c| c.clone()).unwrap_or_default(),
        }
    };
    match race(ours, client_close(connect)).await {
        Either::Left(close) => {
            let _ = write_within(stream.send_data(close.to_capsule())).await;
            let _ = write_within(stream.finish()).await;
            Some(close)
        }
        Either::Right(Ok(close)) => {
            let _ = write_within(stream.finish()).await;
            Some(close)
        }
        Either::Right(Err(code)) => {
            stream.stop_stream(code);
            None
        }
    }
}

/// Reads the client's capsules (RFC 9297 §3.2) until it closes the session. Ending the stream
/// without a word closes it too. Otherwise, the code to reset our side with.
async fn client_close(connect: &mut H3Body) -> Result<SessionClose, Code> {
    let mut capsules = Capsules::default();
    while let Some(frame) = connect.frame().await {
        let frame = frame.map_err(|_| Code::H3_REQUEST_CANCELLED)?;
        if let Ok(data) = frame.into_data()
            && let Some(close) = capsules
                .feed(&data)
                .map_err(|Malformed| Code::H3_MESSAGE_ERROR)?
        {
            return Ok(close);
        }
    }
    Ok(SessionClose::default())
}

/// Why a [`Session`] ended, as whichever side closed it put it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionClose {
    /// An error code with whatever meaning the application gives it; `0` when none was given.
    pub code: u32,
    /// An explanation, up to 1,024 bytes; empty when none was given.
    pub reason: String,
}

/// Extracts a WebTransport session's request, to accept it with [`on_session`](Self::on_session).
///
/// Route it with [`any`](axum::routing::any) or [`connect`](axum::routing::connect). Any other
/// request is answered `400`.
///
/// # Examples
///
/// Sessions for this site's own pages, and for one other site's:
///
/// ```rust
/// use axum::{Router, response::Response, routing::any};
/// use tachyon_web::webtransport::WebTransportUpgrade;
///
/// async fn clock(upgrade: WebTransportUpgrade) -> Response {
///     upgrade
///         .allow_origins(["https://app.example.com"])
///         .on_session(|session| async move {
///             let _ = session.send_datagram("tick".into());
///             session.closed().await;
///         })
/// }
///
/// let app: Router = Router::new().route("/clock", any(clock));
/// ```
#[derive(Debug)]
#[must_use = "a session is refused unless `on_session` accepts it"]
pub struct WebTransportUpgrade {
    session: oneshot::Receiver<Session>,
    origin: Option<HeaderValue>,
    origin_allowed: bool,
}

impl WebTransportUpgrade {
    /// The page's origin, such as `https://example.com`. Browsers always send one; other clients
    /// need not.
    #[must_use]
    pub const fn origin(&self) -> Option<&HeaderValue> {
        self.origin.as_ref()
    }

    /// Also accepts sessions from pages of these origins, each spelled `https://host` or
    /// `https://host:port`. By default only the server's own pages, and clients that send no
    /// `Origin`, are accepted.
    pub fn allow_origins<'a>(mut self, origins: impl IntoIterator<Item = &'a str>) -> Self {
        if let Some(origin) = &self.origin {
            self.origin_allowed |= origins
                .into_iter()
                .any(|allowed| allowed.as_bytes().eq_ignore_ascii_case(origin.as_bytes()));
        }
        self
    }

    /// Accepts sessions from pages of any origin. Only for a public service: any site its users
    /// visit can then open sessions from their browsers and networks.
    pub const fn allow_any_origin(mut self) -> Self {
        self.origin_allowed = true;
        self
    }

    /// Accepts the session, running `callback` with it on its own task, and returns the response
    /// to answer the request with. A page of an origin that is not allowed gets `403` instead.
    ///
    /// The session closes when `callback` drops it. It never starts if middleware turns the
    /// response into an error.
    #[must_use = "the session starts once the handler returns this response"]
    pub fn on_session<F, Fut>(self, callback: F) -> Response
    where
        F: FnOnce(Session) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if !self.origin_allowed {
            return StatusCode::FORBIDDEN.into_response();
        }
        drop(tokio::spawn(async move {
            if let Ok(session) = self.session.await {
                callback(session).await;
            }
        }));
        StatusCode::OK.into_response()
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for WebTransportUpgrade {
    type Rejection = (StatusCode, &'static str);

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let session = parts.extensions.get::<Offer>().and_then(|offer| {
            let mut offer = offer.0.lock().unwrap_or_else(PoisonError::into_inner);
            offer.take()
        });
        let origin = parts.headers.get(header::ORIGIN).cloned();
        let same_origin = |origin: &HeaderValue| {
            let origin = origin.to_str().ok()?.strip_prefix("https://")?;
            let authority = parts.uri.authority()?.as_str();
            Some(authorities_match(authority, origin, Some("https")))
        };
        let origin_allowed = origin
            .as_ref()
            .is_none_or(|origin| same_origin(origin).unwrap_or(false));
        std::future::ready(
            session
                .map(|session| Self {
                    session,
                    origin,
                    origin_allowed,
                })
                .ok_or((
                    StatusCode::BAD_REQUEST,
                    "this is not a WebTransport session request",
                )),
        )
    }
}

/// An open WebTransport session.
///
/// Every method takes `&self`: share it between tasks in an [`Arc`]. Dropping it closes the
/// session, and with it every stream the client still has open, so wait for
/// [`closed`](Self::closed) if the client is to read them to their end.
pub struct Session {
    id: u64,
    conn: quinn::Connection,
    hub: Arc<Hub>,
    closing: watch::Sender<Option<SessionClose>>,
    /// Holds a reason once closed; its sender is gone once the connection is.
    closed: watch::Receiver<Option<SessionClose>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("peer", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

impl Session {
    fn over(&self) -> Over {
        let mut closed = self.closed.clone();
        Box::pin(async move {
            let _ = closed.wait_for(Option::is_some).await;
        })
    }

    /// `work`'s output, or `None` once the session is over.
    async fn while_open<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        match race(self.closed(), work).await {
            Either::Left(_) => None,
            Either::Right(output) => Some(output),
        }
    }

    /// The next bidirectional stream the client opens, or `None` once the session is over.
    /// Cancel-safe.
    pub async fn accept_bi(&self) -> Option<(SendStream, RecvStream)> {
        let stream = self.while_open(self.hub.bi.next(self.id)).await??;
        let recv = RecvStream::new(stream.first, stream.recv, self.over());
        Some((SendStream::new(stream.send?, self.over()), recv))
    }

    /// The next unidirectional stream the client opens, or `None` once the session is over.
    /// Cancel-safe.
    pub async fn accept_uni(&self) -> Option<RecvStream> {
        let stream = self.while_open(self.hub.uni.next(self.id)).await??;
        Some(RecvStream::new(stream.first, stream.recv, self.over()))
    }

    /// Opens a bidirectional stream, waiting while the client allows no more of them.
    ///
    /// # Errors
    ///
    /// If the session is over, or the client reads nothing for 30 seconds.
    pub async fn open_bi(&self) -> io::Result<(SendStream, RecvStream)> {
        let opened = self.while_open(self.conn.open_bi()).await;
        let (send, recv) = opened.ok_or(io::ErrorKind::NotConnected)??;
        let send = self.start(send, BIDI_STREAM).await?;
        Ok((send, RecvStream::new(Bytes::new(), recv, self.over())))
    }

    /// Opens a unidirectional stream, waiting while the client allows no more of them.
    ///
    /// # Errors
    ///
    /// If the session is over, or the client reads nothing for 30 seconds.
    pub async fn open_uni(&self) -> io::Result<SendStream> {
        let opened = self.while_open(self.conn.open_uni()).await;
        let send = opened.ok_or(io::ErrorKind::NotConnected)??;
        self.start(send, UNI_STREAM).await
    }

    async fn start(&self, mut stream: quinn::SendStream, kind: u64) -> io::Result<SendStream> {
        let mut header = BytesMut::new();
        put_varint(&mut header, kind);
        put_varint(&mut header, self.id);
        tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, stream.write_all(&header)).await??;
        Ok(SendStream::new(stream, self.over()))
    }

    /// Queues an unreliable datagram: it may be lost, or arrive out of order. When datagrams are
    /// queued faster than the network takes them, the oldest are dropped.
    ///
    /// # Errors
    ///
    /// If `data` is longer than [`max_datagram_size`](Self::max_datagram_size), or the connection
    /// is lost.
    pub fn send_datagram(&self, data: Bytes) -> io::Result<()> {
        let mut datagram = BytesMut::with_capacity(data.len().saturating_add(8));
        // RFC 9297 §2.1: the session's stream ID, a multiple of four, divided by four.
        put_varint(&mut datagram, self.id / 4);
        datagram.put(data);
        self.conn
            .send_datagram(datagram.freeze())
            .map_err(io::Error::other)
    }

    /// The next datagram the client sent, or `None` once the session is over. Cancel-safe.
    pub async fn recv_datagram(&self) -> Option<Bytes> {
        self.while_open(async {
            loop {
                let mut datagram = self.conn.read_datagram().await.ok()?;
                if let Some((id, len)) = read_varint(&datagram)
                    && id == self.id / 4
                {
                    datagram.advance(len);
                    return Some(datagram);
                }
            }
        })
        .await?
    }

    /// The most bytes one datagram may hold: about 1,200, varying with the network path. `None` if
    /// the client takes no datagrams.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        let mut header = BytesMut::new();
        put_varint(&mut header, self.id / 4);
        self.conn.max_datagram_size()?.checked_sub(header.len())
    }

    /// The client's current address.
    #[must_use]
    pub fn remote_address(&self) -> std::net::SocketAddr {
        self.conn.remote_address()
    }

    /// Closes the session, telling the client why. `reason` is cut to 1,024 bytes. Only the first
    /// call has an effect.
    pub fn close(&self, code: u32, reason: &str) {
        let reason = reason
            .get(..reason.floor_char_boundary(MAX_REASON))
            .unwrap_or_default();
        let _ = self.closing.send_if_modified(|closing| {
            let first = closing.is_none();
            if first {
                *closing = Some(SessionClose {
                    code,
                    reason: reason.to_string(),
                });
            }
            first
        });
    }

    /// Waits until the session is over, and returns why: `None` if the client reset it or
    /// the connection was lost. Cancel-safe.
    pub async fn closed(&self) -> Option<SessionClose> {
        let mut closed = self.closed.clone();
        closed.wait_for(Option::is_some).await.ok()?.clone()
    }
}

/// Resolves once a stream's session is over, which aborts the stream; `None` from then on.
type Over = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

fn just_over(over: &mut Option<Over>, cx: &mut Context<'_>) -> bool {
    let now = over
        .as_mut()
        .is_some_and(|o| o.as_mut().poll(cx).is_ready());
    if now {
        *over = None;
    }
    now
}

/// The sending half of a stream, written through [`AsyncWrite`].
///
/// A write the client takes nothing of for 30 seconds fails. Dropping the stream finishes it, or
/// resets it if the task is panicking, so what was cut short does not read as complete.
pub struct SendStream {
    inner: quinn::SendStream,
    over: Option<Over>,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl std::fmt::Debug for SendStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SendStream").field(&self.inner.id()).finish()
    }
}

impl SendStream {
    const fn new(inner: quinn::SendStream, over: Over) -> Self {
        Self {
            inner,
            over: Some(over),
            stalled: None,
        }
    }

    /// Tells the client that everything was sent. It is still delivered after this returns.
    ///
    /// # Errors
    ///
    /// If the stream was already finished or reset.
    pub fn finish(&mut self) -> io::Result<()> {
        self.inner.finish().map_err(Into::into)
    }

    /// Abandons the stream, along with whatever of it the client has not received, giving it
    /// `code`.
    pub fn reset(mut self, code: u32) {
        let _ = self.inner.reset(http3_code(code));
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.inner.reset(http3_code(0));
        }
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if just_over(&mut this.over, cx) {
            let _ = this.inner.reset(SESSION_GONE);
        }
        let written = AsyncWrite::poll_write(Pin::new(&mut this.inner), cx, buf);
        stall::bounded(&mut this.stalled, cx, written)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The receiving half of a stream, read through [`AsyncRead`]. Dropping it before its end tells the
/// client to stop sending.
pub struct RecvStream {
    /// Arrived together with the stream's header.
    first: Bytes,
    inner: quinn::RecvStream,
    over: Option<Over>,
}

impl std::fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("RecvStream").field(&self.inner.id()).finish()
    }
}

impl RecvStream {
    const fn new(first: Bytes, inner: quinn::RecvStream, over: Over) -> Self {
        Self {
            first,
            inner,
            over: Some(over),
        }
    }

    /// Tells the client to stop sending, giving it `code`.
    pub fn stop(mut self, code: u32) {
        let _ = self.inner.stop(http3_code(code));
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        let _ = self.inner.stop(http3_code(0));
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.first.is_empty() {
            let len = this.first.len().min(buf.remaining());
            buf.put_slice(&this.first.split_to(len));
            return Poll::Ready(Ok(()));
        }
        let read = AsyncRead::poll_read(Pin::new(&mut this.inner), cx, buf);
        if read.is_pending() && just_over(&mut this.over, cx) {
            let _ = this.inner.stop(SESSION_GONE);
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        read
    }
}

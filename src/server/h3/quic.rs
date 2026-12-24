//! h3's QUIC traits over quinn.
//!
//! In place of `h3-quinn`, which keeps to itself what a server needs of each stream: whether the
//! client cancelled it, how much h3 has buffered of it, and how it ends when it is abandoned.

use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::{Buf as _, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::VarInt;

#[cfg(feature = "webtransport")]
use super::webtransport::{self, Arrived, Hub};

/// The most h3 may buffer of one stream without yielding any of it: a header section, whose
/// encoded form it holds until complete. Several times the largest one accepted, so a request
/// merely over the limit still gets its `431`; h3 itself would hold 1 MiB per stream.
const MAX_HELD: usize = 64 * 1024;

type Pending<T> = Pin<Box<dyn Future<Output = Result<T, quinn::ConnectionError>> + Send>>;

/// What the request on a stream needs to know of it that h3 does not pass on.
pub(super) struct Control {
    /// Resolves once the client no longer wants the response, or the connection is lost.
    pub(super) cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
    pub(super) progress: Arc<Progress>,
}

/// How far h3 has read a stream.
#[derive(Debug, Default)]
pub(super) struct Progress {
    held: AtomicUsize,
    finished: AtomicBool,
}

impl Progress {
    /// h3 passed on what it had buffered.
    pub(super) fn yielded(&self) {
        self.held.store(0, Ordering::Relaxed);
    }

    /// The client finished the stream, and h3 has decoded all of it.
    pub(super) fn finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }
}

/// The [`Control`] of the request stream h3 accepted last.
#[derive(Clone, Default)]
pub(super) struct LastAccepted(Arc<Mutex<Option<Control>>>);

impl LastAccepted {
    pub(super) fn take(&self) -> Option<Control> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    fn set(&self, control: Control) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(control);
    }
}

pub(super) struct Connection {
    opener: Opener,
    accept_bi: Option<Pending<(quinn::SendStream, quinn::RecvStream)>>,
    accept_uni: Option<Pending<quinn::RecvStream>>,
    accepted: LastAccepted,
    #[cfg(feature = "webtransport")]
    hub: Arc<Hub>,
}

impl Connection {
    pub(super) fn new(
        conn: quinn::Connection,
        #[cfg(feature = "webtransport")] hub: Arc<Hub>,
    ) -> Self {
        Self {
            opener: Opener::new(conn),
            accept_bi: None,
            accept_uni: None,
            accepted: LastAccepted::default(),
            #[cfg(feature = "webtransport")]
            hub,
        }
    }

    pub(super) fn last_accepted(&self) -> LastAccepted {
        self.accepted.clone()
    }
}

/// Polls the future in `slot`, first filling it if it is empty, and empties it once done.
fn poll_slot<T>(
    slot: &mut Option<Pending<T>>,
    cx: &mut Context<'_>,
    start: impl FnOnce() -> Pending<T>,
) -> Poll<Result<T, ConnectionErrorIncoming>> {
    let done = ready!(slot.get_or_insert_with(start).as_mut().poll(cx));
    *slot = None;
    Poll::Ready(done.map_err(connection_error))
}

impl quic::Connection<Bytes> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<RecvStream, ConnectionErrorIncoming>> {
        let conn = &self.opener.conn;
        let stream = ready!(poll_slot(&mut self.accept_uni, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.accept_uni().await })
        }))?;
        let recv = RecvStream::new(stream, Arc::default())?;
        #[cfg(feature = "webtransport")]
        let recv = recv.routed(webtransport::UNI_STREAM, self.hub.clone());
        Poll::Ready(Ok(recv))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream, ConnectionErrorIncoming>> {
        let conn = &self.opener.conn;
        let (send, recv) = ready!(poll_slot(&mut self.accept_bi, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.accept_bi().await })
        }))?;
        let stopped = send.stopped();
        let progress = Arc::<Progress>::default();
        self.accepted.set(Control {
            cancelled: Box::pin(async move {
                // `None` is a response the client received in full.
                if matches!(stopped.await, Ok(None)) {
                    std::future::pending::<()>().await;
                }
            }),
            progress: progress.clone(),
        });
        let recv = RecvStream::new(recv, progress)?;
        #[cfg(feature = "webtransport")]
        let recv = recv.routed(webtransport::BIDI_STREAM, self.hub.clone());
        let mut send = SendStream::new(send)?;
        // Until h3 reads the stream, nothing of the request is processed, and the client may
        // safely send it again (RFC 9114 §4.1.1).
        send.abandon = Some(Code::H3_REQUEST_REJECTED);
        Poll::Ready(Ok(BidiStream { send, recv }))
    }

    fn opener(&self) -> Opener {
        Opener::new(self.opener.conn.clone())
    }
}

impl quic::OpenStreams<Bytes> for Connection {
    type BidiStream = BidiStream;
    type SendStream = SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream, StreamErrorIncoming>> {
        self.opener.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream, StreamErrorIncoming>> {
        self.opener.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.opener.close(code, reason);
    }
}

pub(super) struct Opener {
    conn: quinn::Connection,
    bi: Option<Pending<(quinn::SendStream, quinn::RecvStream)>>,
    uni: Option<Pending<quinn::SendStream>>,
}

impl Opener {
    const fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            bi: None,
            uni: None,
        }
    }
}

impl quic::OpenStreams<Bytes> for Opener {
    type BidiStream = BidiStream;
    type SendStream = SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream, StreamErrorIncoming>> {
        let conn = &self.conn;
        let opened = ready!(poll_slot(&mut self.bi, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.open_bi().await })
        }));
        Poll::Ready(
            opened
                .and_then(|(send, recv)| {
                    Ok(BidiStream {
                        send: SendStream::new(send)?,
                        recv: RecvStream::new(recv, Arc::default())?,
                    })
                })
                .map_err(lost),
        )
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream, StreamErrorIncoming>> {
        let conn = &self.conn;
        let opened = ready!(poll_slot(&mut self.uni, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.open_uni().await })
        }));
        Poll::Ready(opened.and_then(SendStream::new).map_err(lost))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(varint(code), reason);
    }
}

pub(super) struct BidiStream {
    send: SendStream,
    recv: RecvStream,
}

impl quic::BidiStream<Bytes> for BidiStream {
    type SendStream = SendStream;
    type RecvStream = RecvStream;

    fn split(self) -> (SendStream, RecvStream) {
        (self.send, self.recv)
    }
}

impl quic::RecvStream for BidiStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.send.abandon = Some(Code::H3_INTERNAL_ERROR);
        #[cfg(feature = "webtransport")]
        if let Some((hub, mut stream)) = ready!(self.recv.poll_claimed(cx)?) {
            stream.send = self.send.stream.take();
            hub.push(stream);
            return Poll::Ready(Err(taken()));
        }
        self.recv.poll_chunk(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.recv.stop_sending(code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.id
    }
}

impl quic::SendStream<Bytes> for BidiStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.send.reset(code);
    }

    fn send_id(&self) -> StreamId {
        self.send.id
    }
}

pub(super) struct SendStream {
    id: StreamId,
    /// `None` once finished, reset, or claimed for WebTransport.
    stream: Option<quinn::SendStream>,
    writing: Option<WriteBuf<Bytes>>,
    /// The code to reset with if dropped unfinished: quinn would finish the stream, and a
    /// client read a response cut short, by a panicking handler say, as complete.
    abandon: Option<Code>,
}

impl SendStream {
    fn new(stream: quinn::SendStream) -> Result<Self, ConnectionErrorIncoming> {
        Ok(Self {
            id: stream_id(stream.id())?,
            stream: Some(stream),
            writing: None,
            abandon: None,
        })
    }
}

impl quic::SendStream<Bytes> for SendStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        let stream = self.stream.as_mut().ok_or_else(taken)?;
        while let Some(data) = &mut self.writing {
            if !data.has_remaining() {
                self.writing = None;
                break;
            }
            let written =
                ready!(Pin::new(&mut *stream).poll_write(cx, data.chunk())).map_err(write_error)?;
            data.advance(written);
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(lost(ConnectionErrorIncoming::InternalError(
                "a write was started before the last one ended".to_string(),
            )));
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        let finished = self.stream.take().ok_or_else(taken)?.finish();
        Poll::Ready(finished.map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))))
    }

    fn reset(&mut self, code: u64) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.reset(varint(code));
        }
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if let Some(code) = self.abandon {
            quic::SendStream::reset(self, code.value());
        }
    }
}

pub(super) struct RecvStream {
    id: StreamId,
    /// `None` once claimed for WebTransport.
    stream: Option<quinn::RecvStream>,
    progress: Arc<Progress>,
    /// Read to tell WebTransport's streams apart, and not passed on yet.
    #[cfg(feature = "webtransport")]
    first: Bytes,
    #[cfg(feature = "webtransport")]
    route: Option<Route>,
}

/// Where a stream goes if it opens with `kind`.
#[cfg(feature = "webtransport")]
struct Route {
    kind: u64,
    hub: Arc<Hub>,
}

/// A stream that turned out to be a session's, and where it goes.
#[cfg(feature = "webtransport")]
type Claimed = (Arc<Hub>, Arrived);

impl RecvStream {
    fn new(
        stream: quinn::RecvStream,
        progress: Arc<Progress>,
    ) -> Result<Self, ConnectionErrorIncoming> {
        Ok(Self {
            id: stream_id(stream.id())?,
            stream: Some(stream),
            progress,
            #[cfg(feature = "webtransport")]
            first: Bytes::new(),
            #[cfg(feature = "webtransport")]
            route: None,
        })
    }

    #[cfg(feature = "webtransport")]
    fn routed(mut self, kind: u64, hub: Arc<Hub>) -> Self {
        self.route = Some(Route { kind, hub });
        self
    }

    fn poll_chunk(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        #[cfg(feature = "webtransport")]
        if !self.first.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.first))));
        }
        let stream = self.stream.as_mut().ok_or_else(taken)?;
        if self.progress.held.load(Ordering::Relaxed) >= MAX_HELD {
            let _ = stream.stop(varint(Code::H3_EXCESSIVE_LOAD));
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                error_code: Code::H3_EXCESSIVE_LOAD.value(),
            }));
        }
        // Dropping an unfinished `read_chunk` loses neither data nor the wakeup.
        let chunk = ready!(pin!(stream.read_chunk(usize::MAX, true)).poll(cx));
        let chunk = chunk.map_err(read_error)?.map(|chunk| chunk.bytes);
        match &chunk {
            Some(data) => {
                let _ = self.progress.held.fetch_add(data.len(), Ordering::Relaxed);
            }
            None => self.progress.finished.store(true, Ordering::Relaxed),
        }
        Poll::Ready(Ok(chunk))
    }

    /// Reads as far as it takes to tell whether the stream is a WebTransport session's, and
    /// takes it from h3 if so. h3 gets every byte of one that is not.
    #[cfg(feature = "webtransport")]
    fn poll_claimed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Claimed>, StreamErrorIncoming>> {
        while let Some(route) = &self.route {
            match webtransport::stream_header(&self.first, route.kind) {
                webtransport::Header::Partial => {
                    let first = std::mem::take(&mut self.first);
                    let Poll::Ready(read) = self.poll_chunk(cx) else {
                        self.first = first;
                        return Poll::Pending;
                    };
                    match read? {
                        Some(chunk) if first.is_empty() => self.first = chunk,
                        Some(chunk) => self.first = [first, chunk].concat().into(),
                        None => {
                            self.first = first;
                            self.route = None;
                        }
                    }
                }
                webtransport::Header::Session { id, len } => {
                    self.first.advance(len);
                    if let (Some(route), Some(recv)) = (self.route.take(), self.stream.take()) {
                        let stream = Arrived {
                            session: id,
                            send: None,
                            first: std::mem::take(&mut self.first),
                            recv,
                        };
                        return Poll::Ready(Ok(Some((route.hub, stream))));
                    }
                }
                webtransport::Header::Other => self.route = None,
            }
        }
        Poll::Ready(Ok(None))
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        #[cfg(feature = "webtransport")]
        if let Some((hub, stream)) = ready!(self.poll_claimed(cx)?) {
            hub.push(stream);
            return Poll::Ready(Err(taken()));
        }
        self.poll_chunk(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        if let Some(stream) = &mut self.stream {
            let _ = stream.stop(varint(code));
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

/// What h3 reads from a stream that is no longer its own: it lets go of one the peer reset.
const fn taken() -> StreamErrorIncoming {
    StreamErrorIncoming::StreamTerminated {
        error_code: Code::H3_NO_ERROR.value(),
    }
}

const fn lost(connection_error: ConnectionErrorIncoming) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming { connection_error }
}

fn varint(code: impl Into<u64>) -> VarInt {
    VarInt::from_u64(code.into()).unwrap_or(VarInt::MAX)
}

fn stream_id(id: quinn::StreamId) -> Result<StreamId, ConnectionErrorIncoming> {
    StreamId::try_from(u64::from(VarInt::from(id)))
        .map_err(|e| ConnectionErrorIncoming::InternalError(e.to_string()))
}

fn connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: close.error_code.into_inner(),
            }
        }
        quinn::ConnectionError::ConnectionClosed(close) => {
            ConnectionErrorIncoming::ConnectionClosed {
                error_code: close.error_code.into(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        e => ConnectionErrorIncoming::Undefined(Arc::new(e)),
    }
}

fn read_error(e: quinn::ReadError) -> StreamErrorIncoming {
    match e {
        quinn::ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::ReadError::ConnectionLost(e) => lost(connection_error(e)),
        e => StreamErrorIncoming::Unknown(Box::new(e)),
    }
}

fn write_error(e: quinn::WriteError) -> StreamErrorIncoming {
    match e {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(e) => lost(connection_error(e)),
        e => StreamErrorIncoming::Unknown(Box::new(e)),
    }
}

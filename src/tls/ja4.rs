//! JA4 TLS client fingerprints, taken from each connection's `ClientHello` (RFC 8446 §4.1.2)
//! as it is read, and computed by the [`ja4`] crate.

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// RFC 8446 §5.1: `ContentType.handshake`.
const HANDSHAKE_RECORD: u8 = 22;
/// RFC 8446 §4: `HandshakeType.client_hello`.
const CLIENT_HELLO: u8 = 1;
/// RFC 8446 §4: `msg_type` and the 24-bit length.
const HANDSHAKE_HEADER: usize = 4;

/// Real `ClientHello`s, post-quantum key shares included, stay well under this; a larger one is
/// served without a fingerprint rather than buffered.
const MAX_HELLO: usize = 16 * 1024;
/// [`MAX_HELLO`] with room for the record headers of a fragmented `ClientHello`.
const MAX_PENDING: usize = 2 * MAX_HELLO;

/// The JA4 fingerprint of the TLS `ClientHello` a connection opened with, e.g.
/// `t13d1516h2_8daaf6152771_e5627efa2ab1`.
///
/// Every request on a TLS connection carries its connection's fingerprint: HTTPS, HTTP/3 (with
/// a `q` prefix) and TLS over Tor and I2P alike. Plaintext connections have none. Take it as an
/// extractor in a handler, or read it from the request's extensions in middleware:
///
/// ```rust,no_run
/// use axum::{Router, extract::Request, middleware::Next, response::Response, routing::get};
/// use tachyon_web::tls::Ja4;
///
/// async fn whoami(ja4: Option<Ja4>) -> String {
///     ja4.map_or_else(|| "plaintext".to_string(), |ja4| ja4.to_string())
/// }
///
/// async fn block_curl(req: Request, next: Next) -> Result<Response, axum::http::StatusCode> {
///     match req.extensions().get::<Ja4>() {
///         Some(ja4) if ja4.as_str().starts_with("t13d3112h2") => {
///             Err(axum::http::StatusCode::FORBIDDEN)
///         }
///         _ => Ok(next.run(req).await),
///     }
/// }
///
/// let app: Router = Router::new()
///     .route("/", get(whoami))
///     .layer(axum::middleware::from_fn(block_curl));
/// ```
///
/// Taking `Ja4` rather than `Option<Ja4>` answers `400` to requests without one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ja4(ja4::Ja4Result);

impl Ja4 {
    /// The fingerprint, as its 36 ASCII characters.
    #[must_use]
    pub const fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Display for Ja4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Debug for Ja4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Ja4").field(&self.as_str()).finish()
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Ja4 {
    type Rejection = (axum::http::StatusCode, &'static str);

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(parts.extensions.get::<Self>().copied().ok_or((
            axum::http::StatusCode::BAD_REQUEST,
            "this connection has no JA4 fingerprint",
        )))
    }
}

impl<S: Send + Sync> axum::extract::OptionalFromRequestParts<S> for Ja4 {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Option<Self>, Self::Rejection>> + Send {
        std::future::ready(Ok(parts.extensions.get::<Self>().copied()))
    }
}

/// What carries the `ClientHello`: TLS records over TCP, or QUIC's CRYPTO frames (RFC 9001 §4),
/// which hold handshake messages bare.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Transport {
    Tcp,
    #[cfg(feature = "http3")]
    Quic,
}

/// A connection's first bytes, buffered until they hold its whole `ClientHello`.
#[derive(Debug)]
pub(crate) struct Capture {
    transport: Transport,
    /// `None` once the `ClientHello` was fingerprinted, or never can be, which frees its
    /// buffers for the rest of the connection.
    pending: Option<Pending>,
    ja4: Option<Ja4>,
}

#[derive(Debug)]
struct Pending {
    read: Vec<u8>,
    /// TCP: how much of `read` is unwrapped into `messages`.
    unwrapped: usize,
    messages: Vec<u8>,
}

impl Capture {
    pub(crate) const fn new(transport: Transport) -> Self {
        Self {
            transport,
            pending: Some(Pending {
                read: Vec::new(),
                unwrapped: 0,
                messages: Vec::new(),
            }),
            ja4: None,
        }
    }

    /// Takes the next bytes the peer sent; a no-op once the `ClientHello` is complete.
    pub(crate) fn feed(&mut self, data: &[u8]) {
        let Some(pending) = &mut self.pending else {
            return;
        };
        pending.read.extend_from_slice(data);
        let ja4 = match self.transport {
            Transport::Tcp => {
                reassemble(&pending.read, &mut pending.unwrapped, &mut pending.messages)
                    .map(|record| record.map(|r| ja4::parse_ja4(&r, false)))
            }
            #[cfg(feature = "http3")]
            Transport::Quic => {
                client_hello(&pending.read).map(|hello| hello.map(|h| ja4::parse_ja4(h, true)))
            }
        };
        match ja4 {
            Ok(None) if pending.read.len() <= MAX_PENDING => return,
            Ok(Some(ja4)) => self.ja4 = ja4.map(Ja4),
            Ok(None) | Err(Unfit) => {}
        }
        self.pending = None;
    }

    pub(crate) const fn ja4(&self) -> Option<Ja4> {
        self.ja4
    }
}

pin_project_lite::pin_project! {
    /// A stream under TLS, fingerprinting the `ClientHello` as rustls reads it.
    #[derive(Debug)]
    pub(crate) struct Tap<IO> {
        #[pin]
        io: IO,
        hello: Capture,
    }
}

impl<IO> Tap<IO> {
    pub(crate) const fn new(io: IO) -> Self {
        Self {
            io,
            hello: Capture::new(Transport::Tcp),
        }
    }

    /// Complete once the TLS handshake is: no handshake finishes before its `ClientHello` is read.
    pub(crate) const fn ja4(&self) -> Option<Ja4> {
        self.hello.ja4()
    }
}

impl<IO: AsyncRead> AsyncRead for Tap<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.project();
        let before = buf.filled().len();
        let polled = this.io.poll_read(cx, buf);
        if let Some(read) = buf.filled().get(before..) {
            this.hello.feed(read);
        }
        polled
    }
}

impl<IO: AsyncWrite> AsyncWrite for Tap<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.project().io.poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.project().io.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().io.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().io.poll_shutdown(cx)
    }
}

/// Bytes that will never hold a fingerprintable `ClientHello`.
struct Unfit;

/// The `ClientHello` message, header included, once `messages` holds all of it.
fn client_hello(messages: &[u8]) -> Result<Option<&[u8]>, Unfit> {
    let Some((&[kind, high, mid, low], _)) = messages.split_first_chunk::<HANDSHAKE_HEADER>()
    else {
        return Ok(None);
    };
    let len = usize::try_from(u32::from_be_bytes([0, high, mid, low])).map_err(|_| Unfit)?;
    if kind != CLIENT_HELLO || len > MAX_HELLO {
        return Err(Unfit);
    }
    Ok(messages.get(..HANDSHAKE_HEADER.checked_add(len).ok_or(Unfit)?))
}

/// The `ClientHello` as the one record [`ja4::parse_ja4`] takes, once the TLS records in
/// `records` (RFC 8446 §5.1) hold all of it. Only records completed since the last call are
/// unwrapped into `messages`, so a peer sending many tiny records costs linear time.
fn reassemble(
    records: &[u8],
    unwrapped: &mut usize,
    messages: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, Unfit> {
    let mut rest = records.get(*unwrapped..).unwrap_or_default();
    while let Some((&[kind, _, _, high, low], body)) = rest.split_first_chunk::<5>() {
        if kind != HANDSHAKE_RECORD {
            return Err(Unfit);
        }
        let Some((fragment, after)) =
            body.split_at_checked(usize::from(u16::from_be_bytes([high, low])))
        else {
            break;
        };
        messages.extend_from_slice(fragment);
        if let Some(hello) = client_hello(messages)? {
            let len = u16::try_from(hello.len()).map_err(|_| Unfit)?;
            return Ok(Some(
                [&[HANDSHAKE_RECORD, 3, 1][..], &len.to_be_bytes(), hello].concat(),
            ));
        }
        *unwrapped = records.len().saturating_sub(after.len());
        rest = after;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{Capture, Transport};

    /// The worked example of the JA4 specification.
    const CIPHERS: &[u16] = &[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    const EXTENSIONS: &[u16] = &[
        0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
        0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
    ];
    const SIGNATURE_ALGORITHMS: &[u16] = &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    const JA4: &str = "13d1516h2_8daaf6152771_e5627efa2ab1";

    fn grease() -> u16 {
        let byte = rand::random_range(0..16u8).wrapping_shl(4) | 0x0a;
        u16::from_be_bytes([byte, byte])
    }

    fn random_bytes(max: usize) -> Vec<u8> {
        (0..rand::random_range(0..=max))
            .map(|_| rand::random())
            .collect()
    }

    fn vec8(data: &[u8]) -> Vec<u8> {
        [&[u8::try_from(data.len()).unwrap()], data].concat()
    }

    fn vec16(data: &[u8]) -> Vec<u8> {
        [&u16::try_from(data.len()).unwrap().to_be_bytes(), data].concat()
    }

    fn u16s(values: &[u16]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_be_bytes())
            .collect()
    }

    fn with_grease(values: &[u16]) -> Vec<u16> {
        let mut values = values.to_vec();
        values.insert(rand::random_range(0..=values.len()), grease());
        values
    }

    /// The specification's example as a `ClientHello` handshake message, with GREASE as browsers send
    /// it, with random contents wherever JA4 must not look.
    fn client_hello() -> Vec<u8> {
        let extension =
            |kind: u16, data: &[u8]| [&kind.to_be_bytes(), vec16(data).as_slice()].concat();
        let extensions: Vec<u8> = with_grease(EXTENSIONS)
            .into_iter()
            .flat_map(|kind| match kind {
                0x0000 => extension(
                    kind,
                    &vec16(&[&[0], vec16(b"example.com").as_slice()].concat()),
                ),
                0x0010 => extension(kind, &vec16(&[vec8(b"h2"), vec8(b"http/1.1")].concat())),
                0x000d => extension(kind, &vec16(&u16s(SIGNATURE_ALGORITHMS))),
                0x002b => extension(kind, &vec8(&u16s(&with_grease(&[0x0304, 0x0303])))),
                _ => extension(kind, &random_bytes(64)),
            })
            .collect();
        let random: [u8; 32] = rand::random();
        let body = [
            &[3, 3],
            random.as_slice(),
            &vec8(&random_bytes(32)),
            &vec16(&u16s(&with_grease(CIPHERS))),
            &[1, 0],
            &vec16(&extensions),
        ]
        .concat();
        let [_, len @ ..] = u32::try_from(body.len()).unwrap().to_be_bytes();
        [&[1], len.as_slice(), &body].concat()
    }

    /// Splits `data` into random pieces, none empty.
    fn pieces(mut data: &[u8]) -> Vec<&[u8]> {
        let mut pieces = Vec::new();
        while !data.is_empty() {
            let (piece, rest) = data.split_at(rand::random_range(1..=data.len()));
            pieces.push(piece);
            data = rest;
        }
        pieces
    }

    /// However the `ClientHello` is fragmented into records and reads, and whatever follows it,
    /// both transports reach the specification's fingerprint.
    #[test]
    fn matches_the_specification_example_on_both_transports() {
        let hello = client_hello();

        let mut records: Vec<u8> = pieces(&hello)
            .into_iter()
            .flat_map(|fragment| [&[22, 3, 1], vec16(fragment).as_slice()].concat())
            .collect();
        // A middlebox-compatibility ChangeCipherSpec, which must not spoil a complete hello.
        records.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        let mut tcp = Capture::new(Transport::Tcp);
        for read in pieces(&records) {
            tcp.feed(read);
        }
        assert_eq!(
            tcp.ja4().map(|ja4| ja4.to_string()),
            Some(format!("t{JA4}"))
        );

        #[cfg(feature = "http3")]
        {
            let mut quic = Capture::new(Transport::Quic);
            for read in pieces(&hello) {
                quic.feed(read);
            }
            assert_eq!(
                quic.ja4().map(|ja4| ja4.to_string()),
                Some(format!("q{JA4}"))
            );
        }
    }

    /// Hostile input never panics, and buffering stops once it can't be a `ClientHello`: a
    /// corrupted hello in valid framing, and an endless trickle of tiny records.
    #[test]
    fn hostile_input_is_bounded_and_never_panics() {
        for _ in 0..256 {
            let mut hello = client_hello();
            for _ in 0..rand::random_range(1..8) {
                let at = rand::random_range(4..hello.len());
                if let Some(byte) = hello.get_mut(at) {
                    *byte = rand::random();
                }
            }
            let records: Vec<u8> = pieces(&hello)
                .into_iter()
                .flat_map(|fragment| [&[22, 3, 1], vec16(fragment).as_slice()].concat())
                .collect();
            let mut tcp = Capture::new(Transport::Tcp);
            for read in pieces(&records) {
                tcp.feed(read);
            }
            #[cfg(feature = "http3")]
            Capture::new(Transport::Quic).feed(&hello);
        }

        let mut trickle = Capture::new(Transport::Tcp);
        trickle.feed(&[22, 3, 1, 0, 4, 1, 0, 0x3f, 0xff]);
        let filler = [22, 3, 1, 0, 1, 0];
        for _ in 0..=super::MAX_PENDING / filler.len() {
            trickle.feed(&filler);
        }
        assert!(trickle.pending.is_none());
        assert!(trickle.ja4().is_none());
    }
}

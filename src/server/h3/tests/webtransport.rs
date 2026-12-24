//! WebTransport sessions, with a client that frames their streams, datagrams and capsules itself.

use super::{H3Server, hello, quic_connect, start_h3_server};
use crate::Limits;
use crate::webtransport::{Session, SessionClose, WebTransportUpgrade};
use axum::{Router, response::Response, routing::any};
use bytes::{Buf, Bytes};
use h3::error::Code;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt as _;
use tokio::sync::mpsc;

type Connect = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// One connection, whose HTTP/3 side is only driven while [`Client::open`] runs: afterwards, the
/// server's streams are the test's to accept.
struct Client {
    conn: quinn::Connection,
    driver: h3::client::Connection<h3_quinn::Connection, Bytes>,
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Client {
    async fn new(server: &H3Server) -> Self {
        let conn = quic_connect(server.addr, &server.cert_pem).await;
        let (driver, requests) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .expect("h3 client");
        Self {
            conn,
            driver,
            requests,
        }
    }

    /// Asks for a session on `path`, as a page of `origin`: its ID, and the response.
    async fn open(
        &mut self,
        path: &str,
        origin: &str,
    ) -> Result<(u64, hyper::Response<()>, Connect), h3::error::StreamError> {
        let req = hyper::Request::connect(format!("https://localhost{path}"))
            .extension(h3::ext::Protocol::WEB_TRANSPORT)
            .header("origin", origin)
            .header("sec-webtransport-http3-draft02", "1")
            .body(())
            .expect("CONNECT request");
        let answered = async {
            let mut stream = self.requests.send_request(req).await?;
            let response = stream.recv_response().await?;
            Ok((stream.id().into_inner(), response, stream))
        };
        tokio::select! {
            answered = answered => answered,
            e = self.driver.wait_idle() => panic!("connection lost: {e}"),
        }
    }
}

/// Runs `test` within a deadline no working server comes near.
async fn within<T>(test: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), test)
        .await
        .expect("timed out")
}

/// An app that accepts every session on `/` and hands it to the test.
fn handing_over() -> (Router, mpsc::Receiver<Session>) {
    let (sender, sessions) = mpsc::channel(8);
    let accept = async move |upgrade: WebTransportUpgrade| -> Response {
        upgrade.on_session(async move |session| sender.send(session).await.expect("test is over"))
    };
    (Router::new().route("/", any(accept)), sessions)
}

fn random_bytes(max: usize) -> Vec<u8> {
    let mut data = vec![0; rand::random_range(1..max)];
    rand::fill(&mut data);
    data
}

fn close_capsule(code: u32, reason: &str) -> Vec<u8> {
    let mut value = code.to_be_bytes().to_vec();
    value.extend_from_slice(reason.as_bytes());
    let len = match u16::try_from(value.len()).expect("fits") {
        len @ 0..64 => len.to_be_bytes()[1..].to_vec(),
        len => (len | 0x4000).to_be_bytes().to_vec(),
    };
    [&[0x68, 0x43], &len[..], &value].concat()
}

#[tokio::test]
async fn streams_and_datagrams_flow_both_ways() {
    let (app, mut sessions) = handing_over();
    let server = start_h3_server(app, Limits::default(), None);
    let mut client = Client::new(&server).await;
    let (id, response, _connect) = client
        .open("/", "https://localhost")
        .await
        .expect("session");
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["sec-webtransport-http3-draft"],
        "draft02"
    );
    let session = within(sessions.recv()).await.expect("session");
    let session_id = u8::try_from(id).expect("one byte");
    let data = random_bytes(200_000);

    // The client's streams, their header split at any point.
    let (mut send, mut recv) = client.conn.open_bi().await.expect("open");
    for byte in [0x40, 0x41, session_id] {
        send.write_all(&[byte]).await.expect("header");
        tokio::time::sleep(Duration::from_millis(rand::random_range(0..5))).await;
    }
    let echo = async {
        let (mut send, mut recv) = session.accept_bi().await.expect("stream");
        tokio::io::copy(&mut recv, &mut send).await.expect("echo");
        send.finish().expect("finish");
    };
    let request = async {
        send.write_all(&data).await.expect("send");
        send.finish().expect("finish");
    };
    let ((), (), echoed) =
        within(async { tokio::join!(echo, request, recv.read_to_end(1 << 20)) }).await;
    assert_eq!(echoed.expect("echo"), data);

    let mut send = client.conn.open_uni().await.expect("open");
    let framed = [&[0x40, 0x54, session_id], &data[..]].concat();
    let received = async {
        let mut recv = session.accept_uni().await.expect("stream");
        let mut received = Vec::new();
        recv.read_to_end(&mut received).await.expect("read");
        received
    };
    let (finished, received) = within(async {
        tokio::join!(
            async {
                send.write_all(&framed).await.expect("send");
                send.finish()
            },
            received
        )
    })
    .await;
    finished.expect("finish");
    assert_eq!(received, data);

    // The server's, which name the session too.
    let (mut send, _recv) = within(session.open_bi()).await.expect("open");
    send.finish().expect("finish");
    let (_send, mut recv) = within(client.conn.accept_bi()).await.expect("accept");
    let header = recv.read_to_end(16).await.expect("header");
    assert_eq!(header, [0x40, 0x41, session_id]);
    let mut send = within(session.open_uni()).await.expect("open");
    send.finish().expect("finish");
    // HTTP/3's own streams may still be waiting here: each opens with a type below 0x40.
    let mut kind = [0];
    let mut recv = loop {
        let mut recv = within(client.conn.accept_uni()).await.expect("accept");
        within(recv.read_exact(&mut kind)).await.expect("type");
        if kind == [0x40] {
            break recv;
        }
    };
    let header = recv.read_to_end(16).await.expect("header");
    assert_eq!(header, [0x54, session_id]);

    let limit = session.max_datagram_size().expect("datagrams");
    let data = Bytes::from(random_bytes(limit));
    let quarter = session_id / 4;
    let framed = Bytes::from([&[quarter], &data[..]].concat());
    // Another session's datagrams are not this one's.
    let stray = Bytes::from_static(&[63, 1, 2, 3]);
    client.conn.send_datagram(stray).expect("send");
    client.conn.send_datagram(framed.clone()).expect("send");
    let received = within(session.recv_datagram()).await;
    assert_eq!(received.expect("datagram"), data);
    session.send_datagram(data).expect("send");
    let received = within(client.conn.read_datagram()).await;
    assert_eq!(received.expect("datagram"), framed);
}

/// A close carries its code and reason to the other side, and takes the session's streams along.
#[tokio::test]
async fn either_side_closes_a_session() {
    let (app, mut sessions) = handing_over();
    let server = start_h3_server(app, Limits::default(), None);
    let mut client = Client::new(&server).await;
    let close = SessionClose {
        code: rand::random(),
        reason: "b\u{fc}e".repeat(rand::random_range(0..200)),
    };
    let capsule = close_capsule(close.code, &close.reason);

    let (id, _, mut connect) = client
        .open("/", "https://localhost")
        .await
        .expect("session");
    let session = within(sessions.recv()).await.expect("session");
    let (mut sending, _receiving) = client.conn.open_bi().await.expect("open");
    let header = [0x40, 0x41, u8::try_from(id).expect("one byte")];
    sending.write_all(&header).await.expect("header");
    let (mut send, mut recv) = within(session.accept_bi()).await.expect("stream");
    let (start, end) = capsule.split_at(rand::random_range(0..capsule.len()));
    // An unknown capsule first, which is skipped (RFC 9297 §3.2).
    let unknown = Bytes::from_static(&[0x17, 3, 1, 2, 3]);
    for part in [unknown, start.to_vec().into(), end.to_vec().into()] {
        connect.send_data(part).await.expect("send");
    }
    assert_eq!(within(session.closed()).await.as_ref(), Some(&close));
    assert!(within(session.accept_bi()).await.is_none());
    assert!(within(session.recv_datagram()).await.is_none());
    within(session.open_uni())
        .await
        .expect_err("session is over");
    within(recv.read_u8()).await.expect_err("session is over");
    let write = tokio::io::AsyncWriteExt::write_all(&mut send, b"x");
    within(write).await.expect_err("session is over");

    // The connection takes the next session now.
    let (_, _, mut connect) = client
        .open("/", "https://localhost")
        .await
        .expect("session");
    let session = within(sessions.recv()).await.expect("session");
    session.close(close.code, &close.reason);
    session.close(0, "too late");
    let mut received = Vec::new();
    while let Some(mut data) = within(connect.recv_data()).await.expect("capsule") {
        received.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    assert_eq!(received, capsule);
    assert_eq!(within(session.closed()).await, Some(close));
    // Chrome and Firefox lose the reason if their side is stopped before they end it.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let write = connect.send_data(Bytes::new()).await;
    write.expect("stopped too early");
}

/// Not to be mistaken for a clean close with code 0.
#[tokio::test]
async fn a_lost_connection_gives_no_reason() {
    let (app, mut sessions) = handing_over();
    let server = start_h3_server(app, Limits::default(), None);
    let mut client = Client::new(&server).await;
    let _connect = client
        .open("/", "https://localhost")
        .await
        .expect("session");
    let session = within(sessions.recv()).await.expect("session");
    client.conn.close(0_u32.into(), b"");
    assert_eq!(within(session.closed()).await, None);
}

#[tokio::test]
async fn only_allowed_origins_open_sessions() {
    let friends = async |upgrade: WebTransportUpgrade| -> Response {
        upgrade
            .allow_origins(["https://friend.example"])
            .on_session(async |session| drop(session.closed().await))
    };
    let public = async |upgrade: WebTransportUpgrade| -> Response {
        upgrade
            .allow_any_origin()
            .on_session(async |session| drop(session.closed().await))
    };
    let app = Router::new()
        .route("/", any(friends))
        .route("/public", any(public));
    let server = start_h3_server(app, Limits::default(), None);
    for (path, origin, status) in [
        ("/", "https://localhost", 200),
        ("/", "https://localhost:443", 200),
        ("/", "https://friend.example", 200),
        ("/", "http://localhost", 403),
        ("/", "https://localhost:444", 403),
        ("/", "https://localhost.evil.example", 403),
        ("/", "null", 403),
        ("/public", "https://evil.example", 200),
    ] {
        let mut client = Client::new(&server).await;
        let (_, response, _connect) = client.open(path, origin).await.expect("response");
        assert_eq!(response.status(), status, "{path} from {origin}");
    }
}

/// Without the draft's per-session flow control, sessions sharing a connection could starve each
/// other: a second one is refused in a way that lets the client retry it elsewhere.
#[tokio::test]
async fn a_connection_carries_one_session_at_a_time() {
    let (app, mut sessions) = handing_over();
    let server = start_h3_server(app, Limits::default(), None);
    let mut client = Client::new(&server).await;
    let (_, _, _connect) = client
        .open("/", "https://localhost")
        .await
        .expect("session");
    let _session = within(sessions.recv()).await.expect("session");
    let refused = within(client.open("/", "https://localhost")).await;
    assert!(matches!(
        refused.map(drop),
        Err(h3::error::StreamError::RemoteTerminate { code, .. }) if code == Code::H3_REQUEST_REJECTED
    ));
}

/// A `200` from a handler that never took the session would leave the client talking to no one.
#[tokio::test]
async fn a_route_that_takes_no_session_refuses_it() {
    let (app, _sessions) = handing_over();
    let app = app.route("/page", any(hello));
    let server = start_h3_server(app, Limits::default(), None);
    let mut client = Client::new(&server).await;
    let origin = "https://localhost";
    let (_, response, _) = client.open("/page", origin).await.expect("response");
    assert_eq!(response.status(), 501);
    let (_, response, _) = client.open("/none", origin).await.expect("response");
    assert_eq!(response.status(), 404);

    let (mut requests, driver) = super::h3_connect(server.addr, &server.cert_pem).await;
    let req = hyper::Request::get("https://localhost/")
        .body(())
        .expect("GET");
    let mut stream = requests.send_request(req).await.expect("send");
    stream.finish().await.expect("finish");
    let response = stream.recv_response().await.expect("response");
    assert_eq!(response.status(), 400);
    driver.abort();
}

/// Neither a session nor a stream nobody accepts may hold the shutdown drain open.
#[tokio::test]
async fn shutdown_closes_sessions() {
    let (app, mut sessions) = handing_over();
    let server = start_h3_server(app, Limits::default(), None);
    let mut client = Client::new(&server).await;
    let (id, _, mut connect) = client
        .open("/", "https://localhost")
        .await
        .expect("session");
    let session = within(sessions.recv()).await.expect("session");
    let (mut send, _recv) = client.conn.open_bi().await.expect("open");
    let id = u8::try_from(id).expect("one byte");
    send.write_all(&[0x40, 0x41, id]).await.expect("header");

    let _ = server.trigger.send(true);
    let close = within(session.closed()).await.expect("a reason");
    assert_eq!(close.reason, "server shutting down");
    let capsule = within(connect.recv_data()).await.expect("capsule");
    let mut capsule = capsule.expect("capsule");
    assert_eq!(
        capsule.copy_to_bytes(capsule.remaining()),
        close_capsule(0, &close.reason)
    );
    within(server.shared.connections.drain()).await;
}

/// A peer may open streams for a session that never comes, or that no one serves: past the
/// queue, they are refused rather than held.
#[tokio::test]
async fn streams_nobody_accepts_are_bounded() {
    let (app, mut sessions) = handing_over();
    let server = start_h3_server(app, Limits::default().max_h3_streams(400), None);
    let mut client = Client::new(&server).await;
    let (id, _, _connect) = client
        .open("/", "https://localhost")
        .await
        .expect("session");
    let session = Arc::new(within(sessions.recv()).await.expect("session"));
    let id = u8::try_from(id).expect("one byte");
    let mut streams = Vec::new();
    for _ in 0..200 {
        let (mut send, recv) = client.conn.open_bi().await.expect("open");
        send.write_all(&[0x40, 0x41, id]).await.expect("header");
        streams.push((send, recv));
    }
    let (last, _) = streams.last_mut().expect("streams");
    let refused = within(last.stopped()).await.expect("connection is up");
    assert_eq!(refused.expect("code").into_inner(), 0x3994_bd84);
    within(session.accept_bi()).await.expect("a waiting stream");
}

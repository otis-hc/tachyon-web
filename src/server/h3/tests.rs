//! HTTP/3 over loopback UDP, against an independent `h3-quinn` client.

use crate::Limits;
use crate::server::shared::Shared;
use axum::{
    Router,
    routing::{get, post},
};
use bytes::{Buf, Bytes};
use futures::StreamExt as _;
use std::sync::Arc;

#[cfg(feature = "webtransport")]
mod webtransport;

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

/// Only WebTransport reads QUIC DATAGRAM frames, which quinn buffers outside flow control: no
/// other endpoint may advertise them.
#[cfg(not(feature = "webtransport"))]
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

/// A client that cancels a request still waiting on its handler gets the stream back: a
/// browser navigating away from its event streams otherwise used up the connection.
#[tokio::test]
async fn a_cancelled_request_frees_its_stream() {
    let started = Arc::new(tokio::sync::Semaphore::new(0));
    let handler = started.clone();
    let app = Router::new().route("/", get(hello)).route(
        "/wait",
        get(move || async move {
            handler.add_permits(1);
            std::future::pending::<()>().await;
        }),
    );
    let streams = rand::random_range(1..8);
    let limits = Limits::default().max_h3_streams(streams);
    let server = start_h3_server(app, limits, None);
    let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;
    let get = |path: &str| {
        hyper::Request::get(format!("https://localhost{path}"))
            .body(())
            .expect("build GET request")
    };

    let mut waiting = Vec::new();
    for _ in 0..streams {
        let mut stream = send_request.send_request(get("/wait")).await.expect("send");
        stream.finish().await.expect("finish GET");
        waiting.push(stream);
    }
    let all = u32::try_from(streams).expect("fits");
    drop(started.acquire_many(all).await.expect("handlers started"));
    for stream in &mut waiting {
        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }

    let next = async {
        let mut stream = send_request.send_request(get("/")).await.expect("send");
        stream.finish().await.expect("finish GET");
        stream.recv_response().await.expect("response").status()
    };
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), next)
        .await
        .expect("cancelled requests held every stream of the connection");
    assert_eq!(status, 200);
    driver_task.abort();
}

/// A request head is refused once it outgrows what a legal one could take, not buffered up
/// to h3's own 1 MiB per stream while the rest is awaited.
#[tokio::test]
async fn an_oversized_request_head_is_not_buffered() {
    let server = start_h3_server(Router::new(), Limits::default(), None);
    let conn = quic_connect(server.addr, &server.cert_pem).await;
    let mut control = conn.open_uni().await.expect("control stream");
    control.write_all(&[0, 4, 0]).await.expect("SETTINGS");

    let (mut send, _recv) = conn.open_bi().await.expect("request stream");
    // HEADERS, announcing 1 MiB (RFC 9000 §16) that never completes.
    send.write_all(&[1, 0x80, 0x10, 0, 0])
        .await
        .expect("frame header");
    let head = vec![0; rand::random_range(256 * 1024..1024 * 1024)];
    let written = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        send.write_all(&head).await?;
        send.stopped()
            .await
            .map_err(|_| quinn::WriteError::ClosedStream)?;
        Ok::<_, quinn::WriteError>(())
    });
    let refused = written.await.expect("an endless request head was buffered");
    assert!(matches!(
        refused,
        Ok(()) | Err(quinn::WriteError::Stopped(_))
    ));
    assert!(
        conn.close_reason().is_none(),
        "one bad request cost the connection"
    );
}

/// A response cut short by a panic is reset, never finished: a client would read what
/// arrived as the whole body.
#[tokio::test]
async fn a_panicking_body_resets_its_response() {
    let app = Router::new().route(
        "/",
        get(|| async {
            let chunks = futures::stream::iter(0..2_u8).then(|n| async move {
                if n > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    panic!("the test's own panic");
                }
                Ok::<_, std::io::Error>("partial")
            });
            axum::body::Body::from_stream(chunks)
        }),
    );
    let server = start_h3_server(app, Limits::default(), None);
    let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;
    let req = hyper::Request::get("https://localhost/")
        .body(())
        .expect("request");
    let mut stream = send_request.send_request(req).await.expect("send");
    stream.finish().await.expect("finish GET");
    assert_eq!(
        stream.recv_response().await.expect("response").status(),
        200
    );

    let read = async {
        while let Some(chunk) = stream.recv_data().await? {
            drop(chunk);
        }
        Ok::<_, h3::error::StreamError>(())
    };
    assert!(read.await.is_err(), "a truncated body read as complete");
    driver_task.abort();
}

/// An empty DATA frame is a legal part of a body (RFC 9114 §7.2.1), not its end.
#[tokio::test]
async fn an_empty_data_frame_does_not_end_the_body() {
    let app = Router::new().route("/", post(echo));
    let server = start_h3_server(app, Limits::default(), None);
    let (mut send_request, driver_task) = h3_connect(server.addr, &server.cert_pem).await;
    let req = hyper::Request::post("https://localhost/")
        .body(())
        .expect("request");
    let mut stream = send_request.send_request(req).await.expect("send");
    for part in ["one ", "", "two"] {
        stream.send_data(part.into()).await.expect("send");
    }
    let mut trailers = hyper::HeaderMap::new();
    let _ = trailers.insert("x-checksum", "1".parse().expect("value"));
    stream.send_trailers(trailers).await.expect("trailers");
    stream.finish().await.expect("finish");
    let status = stream.recv_response().await.expect("response").status();
    assert_eq!(status, 200);
    assert_eq!(recv_all(&mut stream).await, b"one two");
    driver_task.abort();
}

/// Trailers count toward no body limit, so they need one of their own.
#[tokio::test]
async fn oversized_trailers_are_not_buffered() {
    let app = Router::new().route("/", post(echo));
    let server = start_h3_server(app, Limits::default(), None);
    let conn = quic_connect(server.addr, &server.cert_pem).await;
    // Never driven, so it never learns the server's limit and sends trailers past it.
    let (_driver, mut send_request) =
        h3::client::new::<_, h3_quinn::OpenStreams>(h3_quinn::Connection::new(conn))
            .await
            .expect("h3 client");
    let req = hyper::Request::post("https://localhost/")
        .body(())
        .expect("request");
    let mut stream = send_request.send_request(req).await.expect("send");
    let len = rand::random_range(256 * 1024..900 * 1024);
    let mut trailers = hyper::HeaderMap::new();
    let _ = trailers.insert("x-padding", "x".repeat(len).parse().expect("value"));
    let _ = stream.send_trailers(trailers).await;
    let _ = stream.finish().await;
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), stream.recv_response());
    let status = response
        .await
        .expect("timed out")
        .expect("response")
        .status();
    assert_eq!(status, 400);
}

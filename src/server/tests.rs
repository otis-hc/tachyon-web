//! Tests for server configuration and shared helpers.

use super::*;
use crate::Error;

/// An idle listener must not reserve the only connection permit, or a server with a limit of
/// one serves whichever listener wins a startup race and starves the others for good.
#[cfg(feature = "http1")]
#[tokio::test]
async fn idle_listeners_do_not_hoard_connection_permits() {
    use axum::routing::get;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    let idle = TcpListener::bind("127.0.0.1:0").await.expect("bind idle");
    let active = TcpListener::bind("127.0.0.1:0").await.expect("bind active");
    let active_addr = active.local_addr().expect("active address");
    let server = Server::new(Router::new().route("/", get(|| async { "ok" })))
        .limits(Limits::default().max_connections(1))
        .http(idle)
        .http(active);
    let task = tokio::spawn(server.serve().into_future());

    let exchange = async {
        let mut stream = tokio::net::TcpStream::connect(active_addr).await?;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        Ok::<_, std::io::Error>(response)
    };
    let response = tokio::time::timeout(Duration::from_secs(2), exchange)
        .await
        .expect("active listener was starved")
        .expect("request succeeds");

    task.abort();
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
}

/// An eepsite whose router cannot start is retried in the background; the clearnet keeps
/// serving rather than the whole server stopping with it.
#[cfg(all(feature = "http1", feature = "i2p"))]
#[tokio::test]
async fn a_failed_anonymous_transport_leaves_the_server_serving() {
    use axum::routing::get;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // A file where the router expects its data directory: the start fails at once.
    let blocked = std::env::temp_dir().join(format!("tachyon-{:x}", rand::random::<u64>()));
    std::fs::write(&blocked, b"").expect("write file");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let server = Server::new(Router::new().route("/", get(|| async { "ok" })))
        .http(listener)
        .i2p(i2p::I2pConfig::new("site").data_dir(&blocked));
    let mut task = tokio::spawn(server.serve().into_future());

    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut task)
            .await
            .is_err(),
        "the server stopped with its eepsite"
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("send");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");

    task.abort();
    let _ = std::fs::remove_file(&blocked);
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
}

/// One client address holds at most its quota of running handlers: HTTP/2 alone carries 200
/// requests per connection, so a handful of connections answered every other client `503`.
#[tokio::test]
async fn one_client_cannot_take_every_handler_slot() {
    use axum::http::StatusCode;
    use axum::routing::get;
    use futures::poll;
    use std::net::{Ipv4Addr, SocketAddr};

    let quota = rand::random_range(1..16);
    let (release, released) = tokio::sync::watch::channel(false);
    let app = Router::new().route(
        "/",
        get(move || {
            let mut released = released.clone();
            async move {
                let _ = released.wait_for(|done| *done).await;
            }
        }),
    );
    let (_trigger, shutdown) = conn::Shutdown::new();
    let shared = shared::Shared::new(
        app,
        Limits::default().max_active_requests_per_ip(quota),
        SecurityPolicy::new(),
        ServerInfo::new(),
        shutdown,
        #[cfg(feature = "tls")]
        crate::tls::TlsPolicy::new(),
    );
    let get_from = |ip: u32| {
        let peer = SocketAddr::new(Ipv4Addr::from(ip).into(), 443);
        let request = axum::http::Request::get("/")
            .header("host", "localhost")
            .body(axum::body::Body::empty())
            .expect("request");
        let response = shared.dispatch(request, shared::Origin::plain(Some(peer)));
        Box::pin(async move { response.await.status() })
    };
    let client = rand::random::<u32>();

    let mut held: Vec<_> = (0..quota).map(|_| get_from(client)).collect();
    for request in &mut held {
        assert!(poll!(request.as_mut()).is_pending(), "within quota");
    }
    assert_eq!(get_from(client).await, StatusCode::SERVICE_UNAVAILABLE);
    let mut other = get_from(client ^ 1);
    assert!(
        poll!(other.as_mut()).is_pending(),
        "another client is served"
    );

    let _ = release.send(true);
    for request in held {
        assert_eq!(request.await, StatusCode::OK);
    }
    assert_eq!(other.await, StatusCode::OK);
    assert_eq!(get_from(client).await, StatusCode::OK, "slots come back");
}

/// An upgraded connection — a WebSocket — is still a connection. hyper ends the HTTP connection
/// once it hands the stream to the app, so a permit released then let `max_connections` bound
/// no WebSocket at all.
#[cfg(feature = "http1")]
#[tokio::test]
async fn an_upgraded_connection_keeps_its_permit() {
    use axum::extract::ws::WebSocketUpgrade;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let router = Router::new().route("/", get(|| async { "ok" })).route(
        "/ws",
        get(|ws: WebSocketUpgrade| async move {
            ws.on_upgrade(|mut socket| async move { while socket.recv().await.is_some() {} })
        }),
    );
    let server = Server::new(router)
        .limits(Limits::default().max_connections(1))
        .http(listener);
    let task = tokio::spawn(server.serve().into_future());

    let mut websocket = tokio::net::TcpStream::connect(addr).await.expect("connect");
    websocket
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .expect("upgrade request");
    let mut head = [0; 12];
    websocket
        .read_exact(&mut head)
        .await
        .expect("upgrade response");
    assert_eq!(&head, b"HTTP/1.1 101");

    let get = || async {
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        Ok::<_, std::io::Error>(response)
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(500), get())
            .await
            .is_err(),
        "the WebSocket's permit was released while it is still open"
    );
    drop(websocket);
    let response = tokio::time::timeout(Duration::from_secs(2), get())
        .await
        .expect("a closed WebSocket gives its permit back")
        .expect("request succeeds");
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
    task.abort();
}

/// Contradictions are reported before anything is bound, not silently ignored.
#[tokio::test]
async fn contradictory_configurations_fail_before_binding() {
    let config_error = |result: Result<(), Error>| matches!(result, Err(Error::Config(_)));

    assert!(config_error(Server::new(Router::new()).serve().await));
    assert!(config_error(
        Server::new(Router::new())
            .security(SecurityPolicy::new().allowed_hosts(Vec::<String>::new()))
            .http("127.0.0.1:0")
            .serve()
            .await
    ));
    let host = format!("{:x}.example", rand::random::<u64>());
    assert!(config_error(
        Server::new(Router::new())
            .security(SecurityPolicy::new().allowed_hosts([format!("https://{host}")]))
            .http("127.0.0.1:0")
            .serve()
            .await
    ));
    #[cfg(feature = "tls")]
    {
        use crate::tls::{KeyAlgorithm, Tls};
        assert!(config_error(
            Server::new(Router::new())
                .redirect("127.0.0.1:0")
                .serve()
                .await
        ));
        assert!(config_error(
            Server::new(Router::new())
                .https("127.0.0.1:0", Tls::new())
                .serve()
                .await
        ));
        let tls = Tls::new()
            .domains(["localhost"])
            .self_signed(KeyAlgorithm::EcdsaP384);
        assert!(config_error(
            Server::new(Router::new())
                .https("127.0.0.1:0", tls)
                .redirect("127.0.0.1:0")
                .redirect("127.0.0.1:0")
                .serve()
                .await
        ));
        assert!(config_error(
            Server::new(Router::new())
                .https(
                    "127.0.0.1:0",
                    Tls::new().self_signed(KeyAlgorithm::EcdsaP384)
                )
                .serve()
                .await
        ));
    }
    #[cfg(feature = "tor")]
    {
        let onion = || tor::OnionConfig::new(format!("a{:x}", rand::random::<u64>()));
        assert!(config_error(
            Server::new(Router::new())
                .onion(onion())
                .onion(onion())
                .serve()
                .await
        ));
    }
    #[cfg(feature = "i2p")]
    assert!(config_error(
        Server::new(Router::new())
            .i2p(i2p::I2pConfig::new(format!("a{:x}", rand::random::<u64>())))
            .i2p(i2p::I2pConfig::new(format!("b{:x}", rand::random::<u64>())))
            .serve()
            .await
    ));
    #[cfg(feature = "acme")]
    {
        use crate::tls::{Acme, Tls};
        let tls = Tls::new()
            .domains(["example.com"])
            .store("/nonexistent")
            .acme(Acme::lets_encrypt());
        assert!(config_error(
            Server::new(Router::new())
                .https("127.0.0.1:0", tls)
                .serve()
                .await
        ));
    }
}

#[test]
fn authority_host_strips_the_port_and_keeps_ipv6_brackets() {
    use crate::server::security::authority_host;
    assert_eq!(authority_host("example.com:8443"), Some("example.com"));
    assert_eq!(authority_host("example.com"), Some("example.com"));
    assert_eq!(authority_host("[::1]:8443"), Some("[::1]"));
    assert_eq!(authority_host("[2001:db8::1]:443"), Some("[2001:db8::1]"));
    assert_eq!(authority_host("[::1"), None);
    assert_eq!(authority_host("[::1]junk"), None);
    assert_eq!(authority_host("[::1]8443"), None);
    assert_eq!(authority_host("example.com:not-a-port"), None);
    assert_eq!(authority_host("example.com:65536"), None);
    assert_eq!(authority_host("user@example.com"), None);
}

/// The open-redirect guard: an inbound `Host` is only echoed into `Location` when allowed,
/// matched the way the security policy matches it.
#[cfg(feature = "tls")]
#[test]
fn redirects_only_ever_target_an_allowed_host() {
    use crate::server::redirect::resolve_redirect_host;

    let allowed = vec![
        "example.com".to_string(),
        "::1".to_string(),
        "*.example.org".to_string(),
    ];
    assert_eq!(
        resolve_redirect_host("EXAMPLE.com:80", &allowed),
        Some("example.com")
    );
    // Bracketed request host, unbracketed entry; `::1` isn't first, so only a match yields it.
    assert_eq!(resolve_redirect_host("[::1]:8443", &allowed), Some("::1"));
    assert_eq!(
        resolve_redirect_host("www.example.org", &allowed),
        Some("www.example.org")
    );
    let evil = format!("{:x}.evil.example:80", rand::random::<u64>());
    assert_eq!(resolve_redirect_host(&evil, &allowed), Some("example.com"));
    assert_eq!(
        resolve_redirect_host(&evil, &["*.example.org".to_string()]),
        None
    );
    assert_eq!(resolve_redirect_host(&evil, &[]), None);
}

#[test]
fn is_resource_exhaustion_matches_only_known_codes() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    for code in [23, 24, 12, 105] {
        assert!(is_resource_exhaustion(&std::io::Error::from_raw_os_error(
            code
        )));
    }
    assert!(!is_resource_exhaustion(&std::io::Error::from_raw_os_error(
        2
    )));
    assert!(!is_resource_exhaustion(&std::io::Error::other(
        "not an os error"
    )));
}

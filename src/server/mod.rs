//! High-performance Web Server Engine supporting HTTP/1.1, HTTP/2, and HTTP/3.
//! 
//! The `server` module provides the `Server` struct, which takes a `CompiledRouter` and gracefully 
//! handles incoming network streams, seamlessly decoding HTTP variants and dispatching them 
//! into your highly optimized application logic.
//! 
//! Tachyon-Web removes the complexity of managing completely separate APIs for TLS and QUIC.
//! You can listen on standard `TcpListener` with or without TLS wrappers, or inject an `s2n-quic` 
//! instance to natively support HTTP/3 over UDP.

use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::HeaderMap;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::routing::CompiledRouter;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Main server configuration and runner.
#[derive(Debug)]
pub struct Server<S> {
    router: CompiledRouter<S>,
    max_body_size: usize,
}

impl<S> Server<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Create a new Server instance using a compiled routing table.
    pub fn new(router: CompiledRouter<S>) -> Self {
        Self {
            router,
            max_body_size: 10 * 1024 * 1024, // 10 MB default
        }
    }

    /// Set the maximum permitted request body size in bytes.
    pub fn max_body_size(mut self, size: usize) -> Self {
        self.max_body_size = size;
        self
    }

    /// A unified, simplified API to spin up HTTP/3 (QUIC), HTTP/2, and HTTP/1.1 servers
    /// automatically. This handles TCP and UDP bindings, ALPN configuration, and 
    /// optimally redirects HTTP traffic to HTTPS if an HTTP address is provided.
    pub async fn start_all(
        self,
        https_addr: &str,
        http_addr: Option<&str>,
        cert_pem: String,
        key_pem: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Parse PEM to DER for tokio-rustls
        use rustls_pemfile::{certs, private_key};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        
        let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
        let cert_chain: Vec<CertificateDer<'static>> = certs(&mut cert_reader)
            .filter_map(|r| r.ok())
            .collect();

        let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
        let key_der: PrivateKeyDer<'static> = private_key(&mut key_reader)
            .expect("Valid private key read")
            .expect("Valid private key found");

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .expect("Valid TLS config");
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let https_port = https_addr.split(':').next_back().unwrap_or("443").parse::<u16>().unwrap_or(443);

        // Start HTTP redirect if specified
        if let Some(http_addr) = http_addr {
            let http_listener = TcpListener::bind(http_addr).await?;
            let _handle = tokio::spawn(async move {
                let builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                while let Ok((stream, _)) = http_listener.accept().await {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let _ = builder.serve_connection(io, service_fn(move |req: Request<hyper::body::Incoming>| {
                        let host = req.headers().get("host").and_then(|h| h.to_str().ok()).unwrap_or("localhost");
                        let host = host.split(':').next().unwrap_or("localhost");
                        let port_suffix = if https_port == 443 { "".to_string() } else { format!(":{}", https_port) };
                        let uri = format!("https://{}{}{}", host, port_suffix, req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or("/"));
                        let resp = Response::builder()
                            .status(301)
                            .header("Location", uri)
                            .body(Full::new(Bytes::new()))
                            .expect("Valid redirect response");
                        std::future::ready(Ok::<_, std::convert::Infallible>(resp))
                    })).await;
                }
            });
        }

        // Start HTTP/3 QUIC Server
        let quic_tls = s2n_quic::provider::tls::rustls::Server::builder()
            .with_certificate(cert_pem.as_str(), key_pem.as_str())?
            .with_application_protocols(["h3"].iter())?
            .build()?;

        let quic_server = s2n_quic::Server::builder()
            .with_tls(quic_tls)?
            .with_io(https_addr)?
            .start()?;

        let server_h3 = Self { router: self.router.clone(), max_body_size: self.max_body_size };
        let _h3_handle = tokio::spawn(async move {
            let _ = server_h3.serve_h3(quic_server).await;
        });

        // Start HTTPS Listener (blocks the current thread)
        let https_listener = TcpListener::bind(https_addr).await?;
        self.serve_https(https_listener, tls_acceptor).await?;

        Ok(())
    }

    /// Serve HTTP/1.1 and HTTP/2 over plaintext TCP on the given listener.
    pub async fn serve_http(self, listener: TcpListener) -> Result<(), std::io::Error> {
        let state = Arc::new(self);
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("[http] Accept error: {}", e);
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let state = state.clone();

            let _handle = tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = service_fn(move |req| hyper_handler(state.clone(), req, peer));

                let mut builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                let _ = builder
                    .http1()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(REQUEST_TIMEOUT);

                if let Err(e) = builder.serve_connection(io, svc).await {
                    tracing::debug!("[http] Connection error: {}", e);
                }
            });
        }
    }

    /// Serve HTTP/1.1 and HTTP/2 over TLS (HTTPS) on the given listener and acceptor.
    pub async fn serve_https(
        self,
        listener: TcpListener,
        acceptor: TlsAcceptor,
    ) -> Result<(), std::io::Error> {
        let state = Arc::new(self);
        loop {
            let (tcp_stream, peer) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("[https] Accept error: {}", e);
                    continue;
                }
            };
            let _ = tcp_stream.set_nodelay(true);
            let acceptor = acceptor.clone();
            let state = state.clone();

            let _handle =
                tokio::spawn(async move {
                    let tls_stream =
                        match tokio::time::timeout(REQUEST_TIMEOUT, acceptor.accept(tcp_stream))
                            .await
                        {
                            Ok(Ok(s)) => s,
                            _ => return,
                        };

                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let svc = service_fn(move |req| hyper_handler(state.clone(), req, peer));

                    let mut builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    let _ = builder
                        .http1()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(REQUEST_TIMEOUT);

                    if let Err(e) = builder.serve_connection(io, svc).await {
                        tracing::debug!("[https] Connection error: {}", e);
                    }
                });
        }
    }

    /// Serve HTTP/3 over QUIC using the given s2n-quic server.
    pub async fn serve_h3(self, mut quic_server: s2n_quic::Server) -> Result<(), std::io::Error> {
        let state = Arc::new(self);
        while let Some(conn) = quic_server.accept().await {
            let state = state.clone();
            let _handle = tokio::spawn(async move {
                let _peer = match conn.remote_addr() {
                    Ok(addr) => addr,
                    Err(_) => return,
                };

                let h3_conn = s2n_quic_h3::Connection::new(conn);
                let mut h3_server = match tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    h3::server::Connection::new(h3_conn),
                )
                .await
                {
                    Ok(Ok(c)) => c,
                    _ => return,
                };

                loop {
                    match h3_server.accept().await {
                        Ok(Some(resolver)) => {
                            let state = state.clone();
                            let _handle = tokio::spawn(async move {
                                let (req, mut stream) = match resolver.resolve_request().await {
                                    Ok(res) => res,
                                    Err(_) => return,
                                };

                                let (parts, _) = req.into_parts();

                                if let Err(status) = validate_request(&parts.method, &parts.headers)
                                {
                                    let resp = Response::builder()
                                        .status(status)
                                        .body(())
                                        .expect("Valid response");
                                    let _ = stream.send_response(resp).await;
                                    let _ = stream.finish().await;
                                    return;
                                }

                                // Collect body
                                let mut body_vec = Vec::new();
                                let timeout_res = tokio::time::timeout(REQUEST_TIMEOUT, async {
                                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                        let data = chunk.chunk();
                                        if body_vec.len() + data.len() > state.max_body_size {
                                            return Err(StatusCode::PAYLOAD_TOO_LARGE);
                                        }
                                        body_vec.extend_from_slice(data);
                                        chunk.advance(data.len());
                                    }
                                    Ok(())
                                })
                                .await;

                                match timeout_res {
                                    Ok(Err(status)) => {
                                        let _ = stream
                                            .send_response(
                                                Response::builder()
                                                    .status(status)
                                                    .body(())
                                                    .expect("valid response body"),
                                            )
                                            .await;
                                        let _ = stream.finish().await;
                                        return;
                                    }
                                    Err(_) => {
                                        let _ = stream
                                            .send_response(
                                                Response::builder()
                                                    .status(StatusCode::REQUEST_TIMEOUT)
                                                    .body(())
                                                    .expect("valid response body"),
                                            )
                                            .await;
                                        let _ = stream.finish().await;
                                        return;
                                    }
                                    _ => {}
                                }

                                let rebuild_req = Request::from_parts(parts, Bytes::from(body_vec));
                                let full_resp = state.router.handle_request(rebuild_req).await;

                                let (resp_parts, body) = full_resp.into_parts();
                                let resp = Response::from_parts(resp_parts, ());

                                if stream.send_response(resp).await.is_ok() {
                                    let body_bytes = match body.collect().await {
                                        Ok(collected) => collected.to_bytes(),
                                        Err(_) => Bytes::new(),
                                    };
                                    let _ = stream.send_data(body_bytes).await;
                                }
                                let _ = stream.finish().await;
                            });
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let err_str = e.to_string();
                            if !err_str.contains("application error")
                                && !err_str.contains("ConnectionError")
                            {
                                tracing::debug!("[h3] Stream accept error: {}", e);
                            }
                            break;
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

fn validate_request(method: &Method, headers: &HeaderMap) -> Result<(), StatusCode> {
    if method == Method::GET || method == Method::HEAD {
        if headers
            .get(hyper::header::CONTENT_LENGTH)
            .is_some_and(|cl| cl != "0")
        {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if headers.contains_key(hyper::header::TRANSFER_ENCODING) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    Ok(())
}

async fn hyper_handler<S>(
    state: Arc<Server<S>>,
    req: Request<hyper::body::Incoming>,
    _peer: std::net::SocketAddr,
) -> Result<Response<Full<Bytes>>, std::io::Error>
where
    S: Clone + Send + Sync + 'static,
{
    let (parts, incoming_body) = req.into_parts();

    if let Err(status) = validate_request(&parts.method, &parts.headers) {
        return Ok(Response::builder()
            .status(status)
            .body(Full::new(Bytes::new()))
            .expect("Valid status response"));
    }

    let body_bytes = if parts.method == Method::GET || parts.method == Method::HEAD {
        Bytes::new()
    } else {
        let limited_body = Limited::new(incoming_body, state.max_body_size);
        match tokio::time::timeout(REQUEST_TIMEOUT, limited_body.collect()).await {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(e)) => {
                let status = if e.to_string().contains("length limit exceeded") {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                return Ok(Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::new()))
                    .expect("Valid error response"));
            }
            Err(_) => {
                return Ok(Response::builder()
                    .status(StatusCode::REQUEST_TIMEOUT)
                    .body(Full::new(Bytes::new()))
                    .expect("Valid timeout response"));
            }
        }
    };

    let rebuild_req = Request::from_parts(parts, body_bytes);
    let resp = state.router.handle_request(rebuild_req).await;
    Ok(resp)
}

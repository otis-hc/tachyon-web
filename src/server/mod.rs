//! High-performance Web Server Engine supporting HTTP/1.1, HTTP/2, and HTTP/3.
//!
//! The `server` module provides the `Server` struct, which takes a `CompiledRouter` and gracefully
//! handles incoming network streams, seamlessly decoding HTTP variants and dispatching them
//! into your highly optimized application logic.
//!
//! Tachyon-Web removes the complexity of managing completely separate APIs for TLS and QUIC.
//! You can listen on standard `TcpListener` with or without TLS wrappers, or inject an `s2n-quic`
//! instance to natively support HTTP/3 over UDP.

#[cfg(feature = "http3")]
mod h3;
mod http;

use crate::routing::CompiledRouter;
use std::time::Duration;

#[cfg(feature = "tls")]
use crate::http::response::Body;
#[cfg(feature = "tls")]
use hyper::service::service_fn;
#[cfg(feature = "tls")]
use hyper::{Request, Response};
#[cfg(feature = "tls")]
use std::sync::Arc;
#[cfg(feature = "tls")]
use tokio::net::TcpListener;
#[cfg(feature = "tls")]
use tokio_rustls::TlsAcceptor;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Main server configuration and runner.
#[derive(Debug)]
pub struct Server<S> {
    pub(crate) router: CompiledRouter<S>,
    /// Maximum permitted request body size in bytes.
    pub max_body_size: usize,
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
    #[cfg(feature = "cert-gen")]
    pub async fn start_all(
        self,
        https_addr: &str,
        http_addr: Option<&str>,
        cert_pem: String,
        key_pem: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Parse PEM to DER for tokio-rustls
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use rustls_pemfile::{certs, private_key};

        let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
        let cert_chain: Vec<CertificateDer<'static>> =
            certs(&mut cert_reader).filter_map(|r| r.ok()).collect();

        let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
        let key_der: PrivateKeyDer<'static> = private_key(&mut key_reader)
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Failed to read private key: {}", e),
                )
            })?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "No private key found in PEM",
                )
            })?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Failed to configure TLS 1.3: {}", e),
                )
            })?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Invalid certificate or key: {}", e),
                )
            })?;

        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let https_port = https_addr
            .split(':')
            .next_back()
            .unwrap_or("443")
            .parse::<u16>()
            .unwrap_or(443);

        // Start HTTP redirect if specified
        if let Some(http_addr) = http_addr {
            let http_listener = TcpListener::bind(http_addr).await?;
            let _handle = tokio::spawn(async move {
                let builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                while let Ok((stream, _)) = http_listener.accept().await {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let _ = builder
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let path = req.uri().path();
                                #[cfg(feature = "lets-encrypt")]
                                if path.starts_with("/.well-known/acme-challenge/") {
                                    let token = path.strip_prefix("/.well-known/acme-challenge/").unwrap_or("");
                                    if let Some(key_auth) = crate::tls::acme::get_challenge(token) {
                                        let resp = Response::builder()
                                            .status(200)
                                            .header("Content-Type", "text/plain")
                                            .body(Body::full(bytes::Bytes::copy_from_slice(key_auth.as_bytes())))
                                            .unwrap_or_else(|_| Response::new(Body::empty()));
                                        return std::future::ready(Ok::<_, std::convert::Infallible>(resp));
                                    }
                                }

                                let host = req
                                    .headers()
                                    .get("host")
                                    .and_then(|h| h.to_str().ok())
                                    .unwrap_or("localhost");
                                let host = host.split(':').next().unwrap_or("localhost");
                                let port_suffix = if https_port == 443 {
                                    "".to_string()
                                } else {
                                    format!(":{}", https_port)
                                };
                                let uri = format!(
                                    "https://{}{}{}",
                                    host,
                                    port_suffix,
                                    req.uri()
                                        .path_and_query()
                                        .map(|pq| pq.as_str())
                                        .unwrap_or("/")
                                );
                                let resp = Response::builder()
                                    .status(301)
                                    .header("Location", uri)
                                    .body(Body::empty())
                                    .expect("Valid redirect response");
                                std::future::ready(Ok::<_, std::convert::Infallible>(resp))
                            }),
                        )
                        .await;
                }
            });
        }

        // Start HTTP/3 QUIC Server
        #[cfg(feature = "http3")]
        {
            let quic_tls = s2n_quic::provider::tls::rustls::Server::builder()
                .with_certificate(cert_pem.as_str(), key_pem.as_str())?
                .with_application_protocols(["h3"].iter())?
                .build()?;

            let quic_server = s2n_quic::Server::builder()
                .with_tls(quic_tls)?
                .with_io(https_addr)?
                .start()?;

            let server_h3 = Self {
                router: self.router.clone(),
                max_body_size: self.max_body_size,
            };
            let _h3_handle = tokio::spawn(async move {
                let _ = server_h3.serve_h3(quic_server).await;
            });
        }

        // Start HTTPS Listener (blocks the current thread)
        let https_listener = TcpListener::bind(https_addr).await?;
        self.serve_https(https_listener, tls_acceptor).await?;

        Ok(())
    }
}

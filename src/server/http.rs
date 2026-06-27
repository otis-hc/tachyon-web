use crate::http::response::Body;
use crate::server::{REQUEST_TIMEOUT, Server};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use std::sync::Arc;
use tokio::net::TcpListener;
#[cfg(feature = "tls")]
use tokio_rustls::TlsAcceptor;

impl<S> Server<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Serve HTTP/1.1 over plaintext TCP on the given listener.
    ///
    /// Uses `hyper::server::conn::http1::Builder` directly — no ALPN negotiation,
    /// no `auto` dispatch overhead. The `Builder` is constructed once and cloned
    /// per connection (cheap: only pointer-sized fields).
    pub async fn serve_http(self, listener: TcpListener) -> Result<(), std::io::Error> {
        crate::server::enforce_fips_compliance()?;
        let state = Arc::new(self);
        // Build once outside the loop — `clone()` inside is a few pointer copies.
        let http1_builder = {
            let mut b = hyper::server::conn::http1::Builder::new();
            let _ = b
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(REQUEST_TIMEOUT)
                .keep_alive(true);
            b
        };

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
            let builder = http1_builder.clone();

            let _handle = tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = service_fn(move |req| hyper_handler(state.clone(), req, peer));
                if let Err(e) = builder.serve_connection(io, svc).await {
                    tracing::debug!("[http] Connection error: {}", e);
                }
            });
        }
    }

    /// Serve HTTP/1.1 and HTTP/2 over TLS (HTTPS) on the given listener and acceptor.
    #[cfg(feature = "tls")]
    pub async fn serve_https(
        self,
        listener: TcpListener,
        acceptor: TlsAcceptor,
    ) -> Result<(), std::io::Error> {
        crate::server::enforce_fips_compliance()?;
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

    /// Serve HTTP/1.1 and HTTP/2 over TLS (HTTPS) on the given listener with a custom `rustls::ServerConfig`.
    #[cfg(feature = "tls")]
    pub async fn serve_https_config(
        self,
        listener: TcpListener,
        config: rustls::ServerConfig,
    ) -> Result<(), std::io::Error> {
        crate::server::enforce_fips_compliance()?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        self.serve_https(listener, acceptor).await
    }
}

async fn hyper_handler<S>(
    state: Arc<Server<S>>,
    req: Request<hyper::body::Incoming>,
    peer: std::net::SocketAddr,
) -> Result<Response<Body>, std::io::Error>
where
    S: Clone + Send + Sync + 'static,
{
    let (parts, incoming_body) = req.into_parts();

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
                    .body(Body::empty())
                    .expect("Valid error response"));
            }
            Err(_) => {
                return Ok(Response::builder()
                    .status(StatusCode::REQUEST_TIMEOUT)
                    .body(Body::empty())
                    .expect("Valid timeout response"));
            }
        }
    };

    let mut rebuild_req = Request::from_parts(parts, body_bytes);
    let _ = rebuild_req
        .extensions_mut()
        .insert(crate::routing::extract::ConnectInfo(peer));

    let orig_uri = rebuild_req.uri().clone();
    let _ = rebuild_req
        .extensions_mut()
        .insert(crate::routing::extract::OriginalUri(orig_uri));

    let resp = state.router.handle_request(rebuild_req).await;
    Ok(resp)
}

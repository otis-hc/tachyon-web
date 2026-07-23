use bytes::{Buf, Bytes};
use hyper::{Request, Response, StatusCode};
use std::sync::Arc;

use crate::server::{REQUEST_TIMEOUT, Server};

impl<S> Server<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Serve HTTP/3 over QUIC using the given s2n-quic server.
    ///
    /// # Errors
    ///
    /// Returns an error if the server fails to initialize or run.
    pub async fn serve_h3(self, mut quic_server: s2n_quic::Server) -> Result<(), std::io::Error> {
        let state = Arc::new(self);
        let connection_semaphore = Arc::new(tokio::sync::Semaphore::new(state.max_connections));

        while let Some(conn) = quic_server.accept().await {
            let Ok(permit) = connection_semaphore.clone().acquire_owned().await else {
                break;
            };
            let state = state.clone();
            tokio::spawn(async move {
                state.handle_h3_connection(conn).await;
                drop(permit);
            });
        }
        Ok(())
    }

    async fn handle_h3_connection(self: Arc<Self>, conn: s2n_quic::Connection) {
        let Ok(peer) = conn.remote_addr() else {
            return;
        };

        let h3_conn = s2n_quic_h3::Connection::new(conn);
        let Ok(mut h3_server) = h3::server::Connection::new(h3_conn).await else {
            return;
        };

        // Limit concurrent streams per connection for DoS protection.
        let stream_semaphore = Arc::new(tokio::sync::Semaphore::new(256));

        loop {
            let Ok(stream_permit) = stream_semaphore.clone().acquire_owned().await else {
                break;
            };
            match h3_server.accept().await {
                Ok(Some(resolver)) => {
                    let state = self.clone();
                    tokio::spawn(async move {
                        state.handle_h3_request(resolver, peer).await;
                        drop(stream_permit);
                    });
                }
                Ok(None) => {
                    drop(stream_permit);
                    break;
                }
                Err(e) => {
                    drop(stream_permit);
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
    }

    async fn read_h3_body(
        &self,
        parts: &hyper::http::request::Parts,
        stream: &mut h3::server::RequestStream<s2n_quic_h3::BidiStream<Bytes>, Bytes>,
    ) -> Result<Bytes, StatusCode> {
        let method = &parts.method;
        if method == hyper::Method::GET || method == hyper::Method::HEAD {
            return Ok(Bytes::new());
        }

        let content_length = parts
            .headers
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);

        let cap = if content_length > 0 && content_length <= self.max_body_size {
            content_length
        } else {
            0
        };

        // Strictly enforce zero-trust client allocation limits (DoS prevention).
        // Pre-allocate up to 256 KiB directly to avoid reallocations for standard payloads.
        let initial_allocation = if cap > 0 && cap <= 256 * 1024 {
            cap
        } else {
            std::cmp::min(cap, 64 * 1024)
        };
        let mut body_vec = Vec::with_capacity(initial_allocation);

        let timeout_res = tokio::time::timeout(REQUEST_TIMEOUT, async {
            loop {
                match stream.recv_data().await {
                    Ok(Some(mut chunk)) => {
                        while chunk.has_remaining() {
                            let data = chunk.chunk();
                            if body_vec.len() + data.len() > self.max_body_size {
                                return Err(StatusCode::PAYLOAD_TOO_LARGE);
                            }
                            body_vec.extend_from_slice(data);
                            let len = data.len();
                            chunk.advance(len);
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return Err(StatusCode::BAD_REQUEST),
                }
            }
            Ok(())
        })
        .await;

        match timeout_res {
            Ok(Err(status)) => Err(status),
            Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
            Ok(Ok(())) => Ok(Bytes::from(body_vec)),
        }
    }

    async fn handle_h3_request(
        self: Arc<Self>,
        resolver: h3::server::RequestResolver<s2n_quic_h3::Connection, Bytes>,
        peer: std::net::SocketAddr,
    ) {
        let resolve_res = tokio::time::timeout(REQUEST_TIMEOUT, resolver.resolve_request()).await;

        let Ok(Ok((req, mut stream))) = resolve_res else {
            return;
        };

        let (parts, ()) = req.into_parts();

        let body_bytes = match self.read_h3_body(&parts, &mut stream).await {
            Ok(bytes) => bytes,
            Err(status) => {
                let _ = stream
                    .send_response(
                        Response::builder()
                            .status(status)
                            .body(())
                            .unwrap_or_else(|_| Response::new(())),
                    )
                    .await;
                let _ = stream.finish().await;
                return;
            }
        };

        // HTTP/3 stream frames aren't a standard `hyper::body::Body`, so (unlike the
        // HTTP/1.1 and HTTP/2 paths) this body is fully buffered up front by
        // `read_h3_body` rather than streamed lazily. It's still wrapped in the same
        // unified `Body` type so it flows through the same extractor pipeline —
        // `BodyStream`/`Request<Body>` handlers work identically, they just don't get
        // the zero-buffering benefit over HTTP/3 in this version.
        let mut rebuild_req =
            Request::from_parts(parts, crate::http::response::Body::full(body_bytes));
        #[cfg(feature = "original-uri")]
        {
            let orig_uri = rebuild_req.uri().clone();
            rebuild_req
                .extensions_mut()
                .insert(crate::routing::extract::OriginalUri(orig_uri));
        }
        rebuild_req
            .extensions_mut()
            .insert(crate::routing::extract::ConnectInfo(peer));
        rebuild_req
            .extensions_mut()
            .insert(crate::routing::extract::MaxBodySize(self.max_body_size));

        let full_resp = self.router.handle_request(rebuild_req).await;

        let (resp_parts, body) = full_resp.into_parts();
        let resp = Response::from_parts(resp_parts, ());

        if stream.send_response(resp).await.is_ok() {
            use http_body_util::BodyExt;
            let mut body = body;
            while let Some(frame_res) = body.frame().await {
                if let Ok(frame) = frame_res {
                    let send_res = if let Some(data) = frame.data_ref() {
                        stream.send_data(data.clone()).await
                    } else if let Some(trailers) = frame.trailers_ref() {
                        stream.send_trailers(trailers.clone()).await
                    } else {
                        Ok(())
                    };

                    if send_res.is_err() {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        let _ = stream.finish().await;
    }
}

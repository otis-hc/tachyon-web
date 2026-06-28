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

        while let Some(conn) = quic_server.accept().await {
            let state = state.clone();
            drop(tokio::spawn(async move {
                state.handle_h3_connection(conn).await;
            }));
        }
        Ok(())
    }

    async fn handle_h3_connection(self: Arc<Self>, conn: s2n_quic::Connection) {
        let Ok(peer) = conn.remote_addr() else { return; };

        let h3_conn = s2n_quic_h3::Connection::new(conn);
        let Ok(mut h3_server) = h3::server::Connection::new(h3_conn).await else {
            return;
        };

        // Per-stream dispatch: accept streams from the connection until it closes.
        loop {
            match h3_server.accept().await {
                Ok(Some(resolver)) => {
                    let state = self.clone();
                    drop(tokio::spawn(async move {
                        state.handle_h3_request(resolver, peer).await;
                    }));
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
    }

    async fn handle_h3_request(
        self: Arc<Self>,
        resolver: h3::server::RequestResolver<s2n_quic_h3::Connection, Bytes>,
        peer: std::net::SocketAddr,
    ) {
        let Ok((req, mut stream)) = resolver.resolve_request().await else {
            return;
        };

        let (parts, ()) = req.into_parts();

        // --- Body collection ---
        // For GET/HEAD (the vast majority of H3 requests in benchmarks / APIs) skip all allocation: no body to read.
        let method = &parts.method;
        let body_bytes = if method == hyper::Method::GET || method == hyper::Method::HEAD {
            Bytes::new()
        } else {
            // Use Content-Length hint to avoid one reallocation.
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

            let mut body_vec = Vec::with_capacity(cap);
            let timeout_res = tokio::time::timeout(REQUEST_TIMEOUT, async {
                while let Ok(Some(mut chunk)) = stream.recv_data().await {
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
                                .unwrap_or_else(|_| Response::new(())),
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
                                .unwrap_or_else(|_| Response::new(())),
                        )
                        .await;
                    let _ = stream.finish().await;
                    return;
                }
                Ok(Ok(())) => {}
            }

            Bytes::from(body_vec)
        };

        let rebuild_req = Request::from_parts(parts, body_bytes);
        let orig_uri = rebuild_req.uri().clone();

        let info = crate::routing::extract::RequestInfo {
            peer_addr: peer,
            original_uri: orig_uri,
        };

        let full_resp = crate::routing::extract::CURRENT_REQUEST_INFO
            .scope(info, async move {
                self.router.handle_request(rebuild_req).await
            })
            .await;

        let (resp_parts, body) = full_resp.into_parts();
        let resp = Response::from_parts(resp_parts, ());

        if stream.send_response(resp).await.is_ok() {
            use http_body_util::BodyExt;
            let mut body = body;
            while let Some(frame_res) = body.frame().await {
                if let Ok(frame) = frame_res {
                    if let Some(data) = frame.data_ref()
                        && stream.send_data(data.clone()).await.is_err()
                    {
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

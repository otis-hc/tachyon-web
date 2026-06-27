use bytes::{Buf, Bytes};
use hyper::{Request, Response, StatusCode};
use std::sync::Arc;

use crate::server::{REQUEST_TIMEOUT, Server};

impl<S> Server<S>
where
    S: Clone + Send + Sync + 'static,
{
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

                                // Collect body
                                let content_length = parts
                                    .headers
                                    .get(hyper::header::CONTENT_LENGTH)
                                    .and_then(|v| v.to_str().ok())
                                    .and_then(|s| s.parse::<usize>().ok())
                                    .unwrap_or(0);

                                let cap = if content_length > 0
                                    && content_length <= state.max_body_size
                                {
                                    content_length
                                } else {
                                    0
                                };

                                let mut body_vec = Vec::with_capacity(cap);
                                let timeout_res = tokio::time::timeout(REQUEST_TIMEOUT, async {
                                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                        while chunk.has_remaining() {
                                            let data = chunk.chunk();
                                            if body_vec.len() + data.len() > state.max_body_size {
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

                                let mut rebuild_req =
                                    Request::from_parts(parts, Bytes::from(body_vec));
                                let _ = rebuild_req
                                    .extensions_mut()
                                    .insert(crate::routing::extract::ConnectInfo(_peer));

                                let orig_uri = rebuild_req.uri().clone();
                                let _ = rebuild_req
                                    .extensions_mut()
                                    .insert(crate::routing::extract::OriginalUri(orig_uri));

                                let full_resp = state.router.handle_request(rebuild_req).await;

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

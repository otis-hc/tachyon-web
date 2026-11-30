//! Merging the small response frames a body has ready at once.
//!
//! HTTP/2 and HTTP/3 send each body frame as its own DATA frame, and on HTTP/2 the connection
//! task usually flushes each as soon as it arrives: a body streamed in 1 KiB chunks cost one
//! TLS record and one `writev` per KiB. Only frames already ready are merged, so a stream that
//! pauses (SSE, long polls) still sends each event the moment it exists.

use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use bytes::{Bytes, BytesMut};
use hyper::body::{Body as HyperBody, Frame, SizeHint};

/// Merged frames stop growing here: one full TLS record, and the DATA frame size every HTTP/2
/// peer accepts (RFC 9113 §4.2).
const TARGET: usize = 16 * 1024;

type Polled = Option<Result<Frame<Bytes>, axum::Error>>;

/// A response body whose ready data frames reach the transport merged, up to [`TARGET`].
pub(crate) struct Coalesced {
    inner: Body,
    /// What the inner body yielded that did not fit the last merged frame.
    held: Option<Polled>,
}

impl Coalesced {
    /// `body`, merging its ready frames; one known to fit a single frame is returned as is.
    pub(crate) fn wrap(body: Body) -> Body {
        if body
            .size_hint()
            .exact()
            .is_some_and(|len| usize::try_from(len).is_ok_and(|len| len <= TARGET))
        {
            return body;
        }
        Body::new(Self {
            inner: body,
            held: None,
        })
    }
}

impl HyperBody for Coalesced {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Polled> {
        let this = self.get_mut();
        if let Some(held) = this.held.take() {
            return Poll::Ready(held);
        }
        let mut first: Option<Bytes> = None;
        let mut merged = BytesMut::new();
        loop {
            let polled = match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending if first.is_none() => return Poll::Pending,
                Poll::Pending => break,
                Poll::Ready(polled) => polled,
            };
            let data = match polled {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => data,
                    Err(frame) => {
                        if first.is_none() {
                            return Poll::Ready(Some(Ok(frame)));
                        }
                        this.held = Some(Some(Ok(frame)));
                        break;
                    }
                },
                other => {
                    if first.is_none() {
                        return Poll::Ready(other);
                    }
                    this.held = Some(other);
                    break;
                }
            };
            let Some(head) = &first else {
                if data.len() >= TARGET {
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                first = Some(data);
                continue;
            };
            let len = head.len().saturating_add(merged.len());
            if len.saturating_add(data.len()) > TARGET {
                this.held = Some(Some(Ok(Frame::data(data))));
                break;
            }
            if merged.is_empty() {
                merged.reserve(TARGET);
                merged.extend_from_slice(head);
            }
            merged.extend_from_slice(&data);
        }
        let data = if merged.is_empty() {
            first.unwrap_or_default()
        } else {
            merged.freeze()
        };
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.held
            .as_ref()
            .map_or_else(|| self.inner.is_end_stream(), Option::is_none)
    }

    fn size_hint(&self) -> SizeHint {
        let held = match &self.held {
            Some(Some(Ok(frame))) => frame.data_ref().map_or(0, Bytes::len),
            Some(_) => return SizeHint::with_exact(0),
            None => 0,
        };
        let held = u64::try_from(held).unwrap_or(u64::MAX);
        let inner = self.inner.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(held));
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper.saturating_add(held));
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::{Coalesced, TARGET};
    use axum::body::Body;
    use bytes::Bytes;
    use http_body_util::{BodyExt as _, StreamBody};
    use hyper::body::Frame;
    use std::time::Duration;
    use tokio_stream::wrappers::UnboundedReceiverStream;

    /// Ready frames merge without waiting for more; a large frame and trailers pass untouched.
    #[tokio::test]
    async fn merges_only_what_is_ready_and_keeps_every_byte() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<_, std::io::Error>>();
        let mut body =
            Coalesced::wrap(Body::new(StreamBody::new(UnboundedReceiverStream::new(rx))));
        let mut next = async || {
            tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("a ready frame is never held back")
        };

        let chunks: Vec<Bytes> = (0..rand::random_range(2..200))
            .map(|_| {
                (0..rand::random_range(1..=4096))
                    .map(|_| rand::random::<u8>())
                    .collect()
            })
            .collect();
        for chunk in &chunks {
            tx.send(Ok(Frame::data(chunk.clone()))).unwrap();
        }
        let sent = chunks.concat();
        let (mut received, mut frames) = (Vec::new(), 0);
        while received.len() < sent.len() {
            let data = next().await.unwrap().unwrap().into_data().unwrap();
            assert!(data.len() <= TARGET);
            received.extend_from_slice(&data);
            frames += 1;
        }
        assert_eq!(received, sent);
        assert!(frames < chunks.len());

        let large = Bytes::from(vec![
            rand::random::<u8>();
            rand::random_range(TARGET..4 * TARGET)
        ]);
        let mut trailers = hyper::HeaderMap::new();
        let _ = trailers.insert("x-check", rand::random::<u32>().into());
        tx.send(Ok(Frame::data(large.clone()))).unwrap();
        tx.send(Ok(Frame::trailers(trailers.clone()))).unwrap();
        drop(tx);
        assert_eq!(next().await.unwrap().unwrap().into_data().unwrap(), large);
        assert_eq!(
            next().await.unwrap().unwrap().into_trailers().unwrap(),
            trailers
        );
        assert!(next().await.is_none());
    }
}

#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::mpsc;

#[derive(Debug)]
pub enum TapMessage {
    Chunk(Bytes),
    Trailers(http::HeaderMap),
    Done,
}

/// Zero-buffer streaming body wrapper: forwards every chunk immediately to the downstream client
/// while sending a cheap `Bytes` ref-counted clone to the collector channel.
pub struct StreamTapBody<B> {
    inner: Pin<Box<B>>,
    tx: Option<mpsc::UnboundedSender<TapMessage>>,
}

impl<B> StreamTapBody<B> {
    pub fn new(inner: B) -> (Self, mpsc::UnboundedReceiver<TapMessage>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Self {
                inner: Box::pin(inner),
                tx: Some(tx),
            },
            rx,
        )
    }
}

impl<B> Body for StreamTapBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.inner.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(tx) = &self.tx {
                    if let Some(data) = frame.data_ref() {
                        let _ = tx.send(TapMessage::Chunk(data.clone()));
                    } else if let Some(trailers) = frame.trailers_ref() {
                        let _ = tx.send(TapMessage::Trailers(trailers.clone()));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                if let Some(tx) = self.tx.take() {
                    let _ = tx.send(TapMessage::Done);
                }
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                if let Some(tx) = self.tx.take() {
                    let _ = tx.send(TapMessage::Done);
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<B> Drop for StreamTapBody<B> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(TapMessage::Done);
        }
    }
}

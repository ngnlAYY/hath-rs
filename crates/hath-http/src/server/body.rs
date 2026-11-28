//! 响应的正文：要么一次给全，要么由另一个任务一块一块地送来。

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::{Bytes, Frame, SizeHint};
use tokio::sync::mpsc;

use super::Session;
use crate::throttle::{MAX_CHUNK, Throttle};

/// 一块数据这么久还送不出去，就认定对端不再读了。
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) enum Body {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl Body {
    pub(crate) fn empty() -> Self {
        Self::Full(None)
    }

    pub(crate) fn full(content: impl Into<Bytes>) -> Self {
        Self::Full(Some(content.into()))
    }
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Full(content) => {
                Poll::Ready(content.take().map(|content| Ok(Frame::data(content))))
            }
            Self::Stream(chunks) => chunks
                .poll_recv(cx)
                .map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(content) => {
                let length = content.as_ref().map_or(0, Bytes::len);
                SizeHint::with_exact(u64::try_from(length).unwrap_or(u64::MAX))
            }
            // 长度由 Content-Length 头给出
            Self::Stream(_) => SizeHint::default(),
        }
    }
}

/// 流式正文的写入端：按限速把数据一块一块地送给连接。
pub(crate) struct Sink {
    chunks: mpsc::Sender<Bytes>,
    throttle: Option<Arc<Throttle>>,
    session: Arc<Session>,
}

impl Sink {
    /// 每一块数据该有多大。
    pub(crate) fn chunk_size(&self) -> usize {
        self.throttle
            .as_ref()
            .map_or(MAX_CHUNK, |throttle| throttle.chunk_size())
    }

    /// 送出一块数据。返回 false 表示连接已经没了，或者对端太久不读，不用再送。
    pub(crate) async fn send(&self, chunk: Bytes) -> bool {
        let delivery = async {
            if let Some(throttle) = &self.throttle {
                throttle.acquire(chunk.len()).await;
            }
            self.chunks.send(chunk).await.is_ok()
        };
        match tokio::time::timeout(STALL_TIMEOUT, delivery).await {
            Ok(delivered) => delivered,
            Err(_) => {
                self.session.stalled.notify_one();
                false
            }
        }
    }
}

/// 一个流式正文的两端。读出端交给 Body::Stream；里面最多攒一块数据，对端读得慢时
/// 写入端就跟着慢下来。
pub(crate) fn channel(
    throttle: Option<Arc<Throttle>>,
    session: Arc<Session>,
) -> (Sink, mpsc::Receiver<Bytes>) {
    let (chunks, receiver) = mpsc::channel(1);
    (
        Sink {
            chunks,
            throttle,
            session,
        },
        receiver,
    )
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_reading_is_reported_as_stalled() {
        let session = Arc::new(Session::default());
        let (sink, _unread) = channel(None, session.clone());
        let start = Instant::now();

        assert!(sink.send(Bytes::from_static(b"buffered")).await);
        assert!(!sink.send(Bytes::from_static(b"stuck")).await);
        assert_eq!(start.elapsed(), STALL_TIMEOUT);
        session.stalled.notified().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_connection_ends_the_stream_at_once() {
        let (sink, receiver) = channel(None, Arc::new(Session::default()));
        drop(receiver);
        let start = Instant::now();

        assert!(!sink.send(Bytes::from_static(b"late")).await);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn chunks_wait_for_their_turn_under_the_throttle() {
        let throttle = Throttle::new(100_000).map(Arc::new);
        let (sink, mut receiver) = channel(throttle, Arc::new(Session::default()));
        assert_eq!(sink.chunk_size(), 2000);
        tokio::spawn(async move { while receiver.recv().await.is_some() {} });
        let start = Instant::now();

        assert!(sink.send(Bytes::from(vec![0; 2000])).await);
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(sink.send(Bytes::from(vec![0; 2000])).await);
        assert_eq!(start.elapsed(), Duration::from_millis(20));
    }
}

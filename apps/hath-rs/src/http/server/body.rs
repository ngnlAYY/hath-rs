//! 响应正文：整块（Full）或流式（Stream）发送，以及字节数和耗时统计。

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::metrics::Metrics;
use crate::throttle::Throttle;
use hyper::body::{Bytes, Frame, SizeHint};
use tokio::sync::mpsc;

use super::Session;
use crate::http::throttle::{self, MAX_CHUNK};

const STALL_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const CHANNEL_CAPACITY: usize = 4;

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
            Self::Stream(chunks) => {
                chunks.poll_recv(cx).map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk))))
            }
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
            Self::Stream(_) => SizeHint::default(),
        }
    }
}

pub(crate) struct Accounted {
    body: Body,
    sent: u64,
    since: Instant,
    metrics: Arc<Metrics>,
}

impl Accounted {
    pub(crate) fn new(body: Body, since: Instant, metrics: Arc<Metrics>) -> Self {
        Self { body, sent: 0, since, metrics }
    }
}

impl hyper::body::Body for Accounted {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        let frame = Pin::new(&mut this.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &frame
            && let Some(data) = frame.data_ref()
        {
            this.sent += u64::try_from(data.len()).unwrap_or(u64::MAX);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Accounted {
    fn drop(&mut self) {
        self.metrics.response_finished(self.sent, self.since.elapsed());
    }
}

pub(crate) struct Sink {
    chunks: mpsc::Sender<Bytes>,
    throttles: Vec<Arc<Throttle>>,
    session: Arc<Session>,
}

impl Sink {
    pub(crate) fn chunk_size(&self) -> usize {
        self.throttles.iter().map(|t| throttle::chunk_size(t)).min().unwrap_or(MAX_CHUNK)
    }

    pub(crate) async fn turn(&self, length: usize) -> Option<mpsc::Permit<'_, Bytes>> {
        let waiting = async {
            // 先等连接腾出位置，再占限速额度
            let turn = self.chunks.reserve().await.ok()?;
            for throttle in &self.throttles {
                throttle.acquire(length).await;
            }
            Some(turn)
        };
        match tokio::time::timeout(STALL_TIMEOUT, waiting).await {
            Ok(turn) => turn,
            Err(_) => {
                self.session.stalled.notify_one();
                None
            }
        }
    }
}

pub(crate) fn channel(
    throttles: Vec<Arc<Throttle>>,
    session: Arc<Session>,
) -> (Sink, mpsc::Receiver<Bytes>) {
    let (chunks, receiver) = mpsc::channel(CHANNEL_CAPACITY);
    (Sink { chunks, throttles, session }, receiver)
}

#[cfg(test)]
mod tests {
    use hyper::body::Body as _;
    use tokio::time::Instant;

    use super::*;

    fn reading(metrics: &Metrics, name: &str) -> String {
        let readings = crate::metrics::Readings {
            connections: 0,
            static_ranges: 0,
            cache_capacity: 0,
            cache_count: 0,
            cache_size: 0,
        };
        let text = metrics.encode(&readings).unwrap();
        text.lines()
            .find(|line| line.starts_with(name))
            .unwrap()
            .rsplit(' ')
            .next()
            .unwrap()
            .to_owned()
    }

    fn drain(mut receiver: mpsc::Receiver<Bytes>) {
        tokio::spawn(async move { while receiver.recv().await.is_some() {} });
    }

    #[tokio::test]
    async fn what_was_sent_is_reported_when_the_body_is_done_with() {
        let metrics = Arc::new(Metrics::new());
        let (sink, chunks) = channel(Vec::new(), Arc::new(Session::default()));
        let mut body =
            Accounted::new(Body::Stream(chunks), std::time::Instant::now(), metrics.clone());

        for chunk in ["first", "second"] {
            sink.turn(chunk.len()).await.unwrap().send(Bytes::from_static(chunk.as_bytes()));
            let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
            assert_eq!(frame.unwrap().unwrap().into_data().unwrap(), chunk);
        }
        drop(body);

        assert_eq!(reading(&metrics, "hath_cache_sent_size_bytes_total"), "11");
        assert_eq!(reading(&metrics, "hath_cache_sent_duration_seconds_count"), "1");
    }

    #[tokio::test(start_paused = true)]
    async fn stall_and_close_detection() {
        let session = Arc::new(Session::default());
        let (sink, _unread) = channel(Vec::new(), session.clone());
        let start = Instant::now();
        for _ in 0..CHANNEL_CAPACITY {
            sink.turn(8).await.unwrap().send(Bytes::from_static(b"buffered"));
        }
        assert!(sink.turn(5).await.is_none());
        assert_eq!(start.elapsed(), STALL_TIMEOUT);
        session.stalled.notified().await;

        let (sink, receiver) = channel(Vec::new(), Arc::new(Session::default()));
        drop(receiver);
        let start = Instant::now();
        assert!(sink.turn(4).await.is_none());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn throttle_pacing_and_stalled_peer_isolation() {
        let limit = |rate| Arc::new(Throttle::new(rate).unwrap());
        let shared = limit(100_000);

        let (single, rx) = channel(vec![limit(100_000)], Arc::new(Session::default()));
        assert_eq!(single.chunk_size(), 2000);
        drain(rx);
        let start = Instant::now();
        single.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        assert_eq!(start.elapsed(), Duration::ZERO);
        single.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        assert_eq!(start.elapsed(), Duration::from_millis(20));

        let sinks = [200_000, 400_000].map(|own| {
            let (sink, rx) =
                channel(vec![limit(own), shared.clone()], Arc::new(Session::default()));
            drain(rx);
            sink
        });
        assert_eq!(sinks[0].chunk_size(), 2000);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let start = Instant::now();
        for round in 0..3 {
            for (place, sink) in sinks.iter().enumerate() {
                sink.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
                let chunks_before = u64::try_from(round * 2 + place).unwrap();
                assert_eq!(start.elapsed(), Duration::from_millis(20 * chunks_before));
            }
        }

        let (alone, rx) = channel(vec![limit(50_000), shared], Arc::new(Session::default()));
        drain(rx);
        assert_eq!(alone.chunk_size(), 1460);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let resumed = Instant::now();
        for chunk in 0..3 {
            alone.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
            assert_eq!(resumed.elapsed(), Duration::from_millis(40 * chunk));
        }

        let throttle = limit(100_000);
        let (stuck, _unread) = channel(vec![throttle.clone()], Arc::new(Session::default()));
        let (sink, rx) = channel(vec![throttle], Arc::new(Session::default()));
        drain(rx);
        for _ in 0..CHANNEL_CAPACITY {
            stuck.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        }
        let start = Instant::now();
        tokio::spawn(async move { stuck.turn(2000).await.is_none() });
        tokio::task::yield_now().await;
        sink.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        assert_eq!(start.elapsed(), Duration::from_millis(20));
    }
}

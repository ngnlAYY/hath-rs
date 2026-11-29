//! 响应的正文：要么一次给全，要么由另一个任务一块一块地送来。

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hath_metrics::Metrics;
use hath_throttle::Throttle;
use hyper::body::{Bytes, Frame, SizeHint};
use tokio::sync::mpsc;

use super::Session;
use crate::throttle::{self, MAX_CHUNK};

/// 一块数据这么久还轮不上送，就认定对端不再读了。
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
            // 长度由 Content-Length 头给出
            Self::Stream(_) => SizeHint::default(),
        }
    }
}

/// 记着账的正文：送出了多少字节、从收到请求算起用了多久，送完或者连接没了的时候报上去。
pub(crate) struct Accounted {
    body: Body,
    sent: u64,
    since: Instant,
    metrics: Arc<Metrics>,
}

impl Accounted {
    /// since 是收到请求的时候。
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

/// 流式正文的写入端：按限速把数据一块一块地送给连接。
pub(crate) struct Sink {
    chunks: mpsc::Sender<Bytes>,
    /// 每一块数据要依次轮到的各道限速；一道也没有就是不限速。
    throttles: Vec<Arc<Throttle>>,
    session: Arc<Session>,
}

impl Sink {
    /// 每一块数据该有多大。
    pub(crate) fn chunk_size(&self) -> usize {
        let sizes = self.throttles.iter().map(|throttle| throttle::chunk_size(throttle));
        sizes.min().unwrap_or(MAX_CHUNK)
    }

    /// 等到轮得上送 length 个字节的一块数据：连接那边腾出了地方，限速也放行了。数据等轮到了再去
    /// 读，等着的时候手里就不必攥着它。返回 None 表示连接已经没了，或者对端太久不读，不用再送。
    pub(crate) async fn turn(&self, length: usize) -> Option<mpsc::Permit<'_, Bytes>> {
        let waiting = async {
            // 先等连接，再占限速的额度：额度是几条连接共用的，占了就该马上用掉，不能让一个
            // 不读的对端占着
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

/// 一个流式正文的两端。读出端交给 Body::Stream；里面最多攒一块数据，对端读得慢时
/// 写入端就跟着慢下来。
pub(crate) fn channel(
    throttles: Vec<Arc<Throttle>>,
    session: Arc<Session>,
) -> (Sink, mpsc::Receiver<Bytes>) {
    let (chunks, receiver) = mpsc::channel(1);
    (Sink { chunks, throttles, session }, receiver)
}

#[cfg(test)]
mod tests {
    use hyper::body::Body as _;
    use tokio::time::Instant;

    use super::*;

    /// 此刻的读数里，名字是 name 的那一行的值。
    fn reading(metrics: &Metrics, name: &str) -> String {
        let readings = hath_metrics::Readings {
            connections: 0,
            static_ranges: 0,
            cache_capacity: 0,
            cache_count: 0,
            cache_size: 0,
        };
        let text = metrics.encode(&readings).unwrap();
        let line = text.lines().find(|line| line.starts_with(name)).unwrap();
        line.rsplit(' ').next().unwrap().to_owned()
    }

    #[tokio::test]
    async fn what_was_sent_is_reported_when_the_body_is_done_with() {
        const SENT: &str = "hath_cache_sent_size_bytes_total";
        const DONE: &str = "hath_cache_sent_duration_seconds_count";
        let metrics = Arc::new(Metrics::new());
        let (sink, chunks) = channel(Vec::new(), Arc::new(Session::default()));
        let since = std::time::Instant::now();
        let mut body = Accounted::new(Body::Stream(chunks), since, metrics.clone());

        for chunk in ["first", "second"] {
            sink.turn(chunk.len()).await.unwrap().send(Bytes::from_static(chunk.as_bytes()));
            let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
            assert_eq!(frame.unwrap().unwrap().into_data().unwrap(), chunk);
        }
        // 对端中途走了：送出去的也就是这些
        drop(body);

        assert_eq!(reading(&metrics, SENT), "11");
        assert_eq!(reading(&metrics, DONE), "1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_reading_is_reported_as_stalled() {
        let session = Arc::new(Session::default());
        let (sink, _unread) = channel(Vec::new(), session.clone());
        let start = Instant::now();

        sink.turn(8).await.unwrap().send(Bytes::from_static(b"buffered"));
        assert!(sink.turn(5).await.is_none());
        assert_eq!(start.elapsed(), STALL_TIMEOUT);
        session.stalled.notified().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_connection_ends_the_stream_at_once() {
        let (sink, receiver) = channel(Vec::new(), Arc::new(Session::default()));
        drop(receiver);
        let start = Instant::now();

        assert!(sink.turn(4).await.is_none());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn chunks_wait_for_their_turn_under_the_throttle() {
        let throttle = Arc::new(Throttle::new(100_000).unwrap());
        let (sink, mut receiver) = channel(vec![throttle], Arc::new(Session::default()));
        assert_eq!(sink.chunk_size(), 2000);
        tokio::spawn(async move { while receiver.recv().await.is_some() {} });
        let start = Instant::now();

        sink.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        assert_eq!(start.elapsed(), Duration::ZERO);
        sink.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        assert_eq!(start.elapsed(), Duration::from_millis(20));
    }

    #[tokio::test(start_paused = true)]
    async fn under_several_limits_the_slowest_one_sets_the_pace() {
        let limit = |rate| Arc::new(Throttle::new(rate).unwrap());
        let shared = limit(100_000);
        let sinks = [200_000, 400_000].map(|own| {
            let (sink, mut receiver) =
                channel(vec![limit(own), shared.clone()], Arc::new(Session::default()));
            tokio::spawn(async move { while receiver.recv().await.is_some() {} });
            sink
        });
        // 一块数据的大小照最慢的那一道来
        assert_eq!(sinks[0].chunk_size(), 2000);
        let start = Instant::now();

        // 共用的那一道每 20 毫秒放行一块，自己的那两道都比它快：两条连接合起来也就这么快
        for round in 0..3 {
            for (place, sink) in sinks.iter().enumerate() {
                sink.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
                let chunks_before = u64::try_from(round * 2 + place).unwrap();
                assert_eq!(start.elapsed(), Duration::from_millis(20 * chunks_before));
            }
        }

        // 只剩一条连接在送，而且它自己的那一道更慢的话，照它自己的来：每 40 毫秒一块
        let (alone, mut receiver) =
            channel(vec![limit(50_000), shared], Arc::new(Session::default()));
        tokio::spawn(async move { while receiver.recv().await.is_some() {} });
        assert_eq!(alone.chunk_size(), 1460);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let resumed = Instant::now();
        for chunk in 0..3 {
            alone.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
            assert_eq!(resumed.elapsed(), Duration::from_millis(40 * chunk));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_is_not_reading_takes_nothing_from_the_speed_limit() {
        let throttle = Arc::new(Throttle::new(100_000).unwrap());
        let (stuck, _unread) = channel(vec![throttle.clone()], Arc::new(Session::default()));
        let (sink, mut receiver) = channel(vec![throttle], Arc::new(Session::default()));
        tokio::spawn(async move { while receiver.recv().await.is_some() {} });
        let start = Instant::now();

        // 这一路的对端不读：头一块占住了通道，下一块就一直轮不上
        stuck.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        tokio::spawn(async move { stuck.turn(2000).await.is_none() });
        tokio::task::yield_now().await;

        // 另一路紧跟在送出去的那一块后面，中间没有给轮不上的那一块留出空来
        sink.turn(2000).await.unwrap().send(Bytes::from(vec![0; 2000]));
        assert_eq!(start.elapsed(), Duration::from_millis(20));
    }
}

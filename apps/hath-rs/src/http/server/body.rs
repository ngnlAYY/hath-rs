//! 响应正文：整块（Full）或边产出边发（Stream），以及字节数和耗时统计。

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use crate::metrics::Metrics;
use crate::throttle::Throttle;
use hyper::body::{Bytes, Frame, SizeHint};

use super::{Flow, Session};
use crate::http::throttle::{self, MAX_CHUNK};

pub(crate) enum Body {
    Full(Option<Bytes>),
    /// 一段产出数据块的异步代码，和连接在同一个任务里：连接每来要一块，它才往下跑到交出下一块。
    Stream(Option<Pin<Box<dyn Future<Output = ()> + Send>>>, Arc<Session>),
}

impl Body {
    pub(crate) fn empty() -> Self {
        Self::Full(None)
    }

    pub(crate) fn full(content: impl Into<Bytes>) -> Self {
        Self::Full(Some(content.into()))
    }

    pub(crate) fn stream<F>(
        throttles: Vec<Arc<Throttle>>,
        session: &Arc<Session>,
        source: impl FnOnce(Sink) -> F,
    ) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let sink = Sink { throttles, session: session.clone() };
        Self::Stream(Some(Box::pin(source(sink))), session.clone())
    }
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let chunk = match self.get_mut() {
            Self::Full(content) => content.take(),
            Self::Stream(source, session) => {
                if source.as_mut().is_some_and(|source| source.as_mut().poll(cx).is_ready()) {
                    *source = None;
                }
                match session.flow.lock().chunk.take() {
                    None if source.is_some() => return Poll::Pending,
                    chunk => chunk,
                }
            }
        };
        Poll::Ready(chunk.map(|chunk| Ok(Frame::data(chunk))))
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
            Self::Stream(..) => SizeHint::default(),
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

/// 流式正文交出数据块的那一头。
pub(crate) struct Sink {
    throttles: Vec<Arc<Throttle>>,
    session: Arc<Session>,
}

impl Sink {
    pub(crate) fn chunk_size(&self) -> usize {
        self.throttles.iter().map(|t| throttle::chunk_size(t)).min().unwrap_or(MAX_CHUNK)
    }

    /// 等限速放行 length 字节。连接来要数据了才会走到这里，所以停着不收的对端占不到限速的额度。
    pub(crate) async fn turn(&self, length: usize) {
        if throttle::unlimited(&self.throttles) {
            return;
        }
        self.session.wait(true);
        for throttle in &self.throttles {
            throttle.acquire(length).await;
        }
        self.session.wait(false);
    }

    /// 交出一块，等连接来要下一块时才返回。
    pub(crate) async fn send(&self, chunk: Bytes) {
        *self.session.flow.lock() =
            Flow { chunk: Some(chunk), waiting: Some(tokio::time::Instant::now()) };
        let mut handed = false;
        poll_fn(
            |_| if std::mem::replace(&mut handed, true) { Poll::Ready(()) } else { Poll::Pending },
        )
        .await;
        self.session.wait(false);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::time::Duration;

    use hyper::body::Body as _;
    use tokio::time::Instant;

    use super::*;
    use crate::http::server::STALL_TIMEOUT;

    /// 像连接那样向正文要下一块。
    pub(crate) async fn next(
        body: &mut (impl hyper::body::Body<Data = Bytes> + Unpin),
    ) -> Option<Bytes> {
        let frame = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await?;
        frame.ok()?.into_data().ok()
    }

    /// 每块 2000 字节、一直产出的正文。
    fn endless(throttles: Vec<Arc<Throttle>>, session: &Arc<Session>) -> Body {
        Body::stream(throttles, session, |sink| async move {
            loop {
                sink.turn(2000).await;
                sink.send(Bytes::from(vec![0; 2000])).await;
            }
        })
    }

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

    #[tokio::test]
    async fn what_was_sent_is_reported_when_the_body_is_done_with() {
        let metrics = Arc::new(Metrics::new());
        let stream = Body::stream(Vec::new(), &Arc::new(Session::default()), |sink| async move {
            for chunk in ["first", "second"] {
                sink.send(Bytes::from_static(chunk.as_bytes())).await;
            }
        });
        assert!(!stream.is_end_stream());
        assert_eq!(stream.size_hint().exact(), None);
        let mut body = Accounted::new(stream, std::time::Instant::now(), metrics.clone());

        assert_eq!(next(&mut body).await.unwrap(), "first");
        assert_eq!(next(&mut body).await.unwrap(), "second");
        assert_eq!(next(&mut body).await, None);
        assert_eq!(next(&mut body).await, None);
        drop(body);

        assert_eq!(reading(&metrics, "hath_cache_sent_size_bytes_total"), "11");
        assert_eq!(reading(&metrics, "hath_cache_sent_duration_seconds_count"), "1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_stalls_when_nobody_comes_for_the_next_chunk() {
        // 一直有人来取，哪怕每块都拖到快到时限，也不算停滞；正文发完之后更不算
        let session = Arc::new(Session::default());
        let mut body = Body::stream(Vec::new(), &session, |sink| async move {
            for _ in 0..4 {
                sink.send(Bytes::from_static(b"chunk")).await;
            }
        });
        let taking = async {
            while next(&mut body).await.is_some() {
                tokio::time::sleep(STALL_TIMEOUT - Duration::from_millis(1)).await;
            }
            tokio::time::sleep(STALL_TIMEOUT * 3).await;
        };
        tokio::select! {
            () = taking => {}
            () = session.stalled() => panic!("a body that was being taken counted as stalled"),
        }

        // 取走一块之后不再来：从交出那一块算起，到时限就算停滞
        let session = Arc::new(Session::default());
        let mut body = endless(Vec::new(), &session);
        let taking = async {
            tokio::time::sleep(Duration::from_secs(7)).await;
            assert!(next(&mut body).await.is_some());
            std::future::pending::<()>().await;
        };
        let start = Instant::now();
        tokio::select! {
            () = taking => {}
            () = session.stalled() => {
                assert_eq!(start.elapsed(), Duration::from_secs(7) + STALL_TIMEOUT);
            }
        }

        // 限速下排不上也一样：从开始等算起
        let session = Arc::new(Session::default());
        let throttle = Arc::new(Throttle::new(10).unwrap());
        let mut body = endless(vec![throttle], &session);
        assert!(next(&mut body).await.is_some());
        let start = Instant::now();
        tokio::select! {
            _ = next(&mut body) => panic!("2000 bytes got through a 10 B/s limit"),
            () = session.stalled() => assert_eq!(start.elapsed(), STALL_TIMEOUT),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn throttle_pacing_and_stalled_peer_isolation() {
        let limit = |rate| Arc::new(Throttle::new(rate).unwrap());
        let shared = limit(100_000);

        let mut single = endless(vec![limit(100_000)], &Arc::default());
        let start = Instant::now();
        for chunk in 0..2 {
            assert_eq!(next(&mut single).await.unwrap().len(), 2000);
            assert_eq!(start.elapsed(), Duration::from_millis(20 * chunk));
        }

        let mut bodies = [200_000, 400_000]
            .map(|own| endless(vec![limit(own), shared.clone()], &Arc::default()));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let start = Instant::now();
        for round in 0..3 {
            for (place, body) in bodies.iter_mut().enumerate() {
                next(body).await.unwrap();
                let chunks_before = u64::try_from(round * 2 + place).unwrap();
                assert_eq!(start.elapsed(), Duration::from_millis(20 * chunks_before));
            }
        }

        let mut alone = endless(vec![limit(50_000), shared], &Arc::default());
        tokio::time::sleep(Duration::from_secs(1)).await;
        let resumed = Instant::now();
        for chunk in 0..3 {
            next(&mut alone).await.unwrap();
            assert_eq!(resumed.elapsed(), Duration::from_millis(40 * chunk));
        }

        // 停着不收的对端只占它已经取走的那一块的额度
        let throttle = limit(100_000);
        let mut stuck = endless(vec![throttle.clone()], &Arc::default());
        let mut moving = endless(vec![throttle], &Arc::default());
        next(&mut stuck).await.unwrap();
        let start = Instant::now();
        for chunk in 1..4 {
            next(&mut moving).await.unwrap();
            assert_eq!(start.elapsed(), Duration::from_millis(20 * chunk));
        }
    }

    #[test]
    fn chunks_are_sized_by_the_tightest_limit() {
        let limit = |rate| Arc::new(Throttle::new(rate).unwrap());
        let sized = |throttles| Sink { throttles, session: Arc::default() }.chunk_size();
        assert_eq!(sized(Vec::new()), MAX_CHUNK);
        assert_eq!(sized(vec![limit(100_000)]), 2000);
        assert_eq!(sized(vec![limit(200_000), limit(100_000)]), 2000);
        assert_eq!(sized(vec![limit(50_000), limit(100_000)]), 1460);
    }
}

//! 响应正文：整块（Full）或边产出边发（Stream），以及字节数和耗时统计。

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use crate::metrics::Metrics;
use crate::throttle::Throttle;
use hyper::body::{Body as _, Bytes, Frame, SizeHint};

use super::{Flow, Session};
use crate::http::throttle::{self, MAX_CHUNK};

pub(crate) enum Body {
    Full(Option<Bytes>),
    /// 一段产出数据块的异步代码，和连接在同一个任务里：连接每来要一块，它才往下跑到交出下一块。
    Stream(Option<Pin<Box<dyn Future<Output = ()> + Send>>>, Arc<Session>),
}

impl Body {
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

/// 交给连接的正文：放掉的时候把发出去的字节数和耗时记进指标。
pub(crate) struct Accounted {
    body: Body,
    /// 响应头里说好的正文长度；不带正文的（HEAD、304）是 0。
    declared: u64,
    sent: u64,
    since: Instant,
    metrics: Arc<Metrics>,
}

impl Accounted {
    pub(crate) fn new(body: Body, declared: u64, since: Instant, metrics: Arc<Metrics>) -> Self {
        Self { body, declared, sent: 0, since, metrics }
    }

    /// 正文没发够说好的长度：文件读不出来了，或者上游断了流。
    pub(crate) fn fell_short(&self) -> bool {
        self.sent < self.declared
    }

    /// 像连接那样要下一块，HTTP/3 那头就这样一块一块地取。
    pub(crate) async fn next(&mut self) -> Option<Bytes> {
        poll_fn(|cx| Pin::new(&mut *self).poll_frame(cx)).await?.ok()?.into_data().ok()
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
        let chunk = match &mut this.body {
            Body::Full(content) => content.take(),
            Body::Stream(source, session) => {
                if source.as_mut().is_some_and(|source| source.as_mut().poll(cx).is_ready()) {
                    *source = None;
                }
                match session.flow.lock().chunk.take() {
                    None if source.is_some() => return Poll::Pending,
                    chunk => chunk,
                }
            }
        };
        Poll::Ready(chunk.map(|chunk| {
            this.sent += u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            Ok(Frame::data(chunk))
        }))
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.body, Body::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match &self.body {
            Body::Full(content) => {
                let length = content.as_ref().map_or(0, Bytes::len);
                SizeHint::with_exact(u64::try_from(length).unwrap_or(u64::MAX))
            }
            Body::Stream(..) => SizeHint::default(),
        }
    }
}

impl Drop for Accounted {
    fn drop(&mut self) {
        // 连接拿够了长度就不再来取、直接放掉正文：最后那一块不是没人收，之后不该再算停滞
        if let Body::Stream(_, session) = &self.body {
            session.wait(false);
        }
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

    use tokio::time::{Instant, timeout};

    use super::*;
    use crate::http::server::STALL_TIMEOUT;

    /// 交给连接时的样子；说好的长度是 declared。
    pub(crate) fn declaring(body: Body, declared: u64) -> Accounted {
        Accounted::new(body, declared, std::time::Instant::now(), Arc::new(Metrics::new()))
    }

    /// 交给连接时的样子。
    pub(crate) fn served(body: Body) -> Accounted {
        declaring(body, 0)
    }

    /// 按限速定的块大小、一直产出的正文。
    fn endless(throttles: Vec<Arc<Throttle>>, session: &Arc<Session>) -> Accounted {
        served(Body::stream(throttles, session, |sink| async move {
            loop {
                let size = sink.chunk_size();
                sink.turn(size).await;
                sink.send(Bytes::from(vec![0; size])).await;
            }
        }))
    }

    /// 等到 session 停滞，返回从 start 算起过了多久。
    async fn stalled(session: &Session, start: Instant) -> Duration {
        session.stalled().await;
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn stalls_and_throttling_follow_what_the_connection_takes() {
        // 一直有人来取，哪怕每块都拖到快到时限，也不算停滞；正文发完之后更不算
        let session = Arc::new(Session::default());
        let mut body = served(Body::stream(Vec::new(), &session, |sink| async move {
            for _ in 0..4 {
                sink.send(Bytes::from_static(b"chunk")).await;
            }
        }));
        let taking = async {
            while body.next().await.is_some() {
                tokio::time::sleep(STALL_TIMEOUT - Duration::from_millis(1)).await;
            }
        };
        let (_, stalled_at) = tokio::join!(taking, timeout(STALL_TIMEOUT * 8, session.stalled()));
        assert!(stalled_at.is_err(), "a body that was being taken counted as stalled");

        // 取走一块之后不再来：从交出那一块算起，到时限就算停滞
        let session = Arc::new(Session::default());
        let mut body = endless(Vec::new(), &session);
        let start = Instant::now();
        let taking = async {
            tokio::time::sleep(Duration::from_secs(7)).await;
            body.next().await
        };
        let (taken, stalled_at) = tokio::join!(taking, stalled(&session, start));
        assert!(taken.is_some());
        assert_eq!(stalled_at, Duration::from_secs(7) + STALL_TIMEOUT);

        // HTTP/1 的连接拿够了长度就放掉正文，不会再来取：之后慢慢往外写不算停滞
        let session = Arc::new(Session::default());
        let mut body = endless(Vec::new(), &session);
        assert!(body.next().await.is_some());
        drop(body);
        assert!(timeout(STALL_TIMEOUT * 2, session.stalled()).await.is_err());

        // 限速下排不上也一样：从开始等算起
        let session = Arc::new(Session::default());
        let mut body = endless(vec![Arc::new(Throttle::new(10).unwrap())], &session);
        assert!(body.next().await.is_some());
        let start = Instant::now();
        let (next, stalled_at) =
            tokio::join!(timeout(STALL_TIMEOUT * 2, body.next()), stalled(&session, start));
        assert!(next.is_err(), "a chunk got through a 10 B/s limit");
        assert_eq!(stalled_at, STALL_TIMEOUT);

        // 块按几道限速里最紧的那道切；停着不收的对端只占它已经取走的那一块的额度
        let limit = |rate| Arc::new(Throttle::new(rate).unwrap());
        let shared = limit(100_000);
        let mut stuck = endless(vec![shared.clone()], &Arc::default());
        let mut moving = endless(vec![limit(400_000), shared], &Arc::default());
        stuck.next().await.unwrap();
        let start = Instant::now();
        for chunk in 1..4 {
            assert_eq!(moving.next().await.unwrap().len(), 2000);
            assert_eq!(start.elapsed(), Duration::from_millis(20 * chunk));
        }
    }
}

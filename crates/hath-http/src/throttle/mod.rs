//! 限速：所有连接共用的上行漏桶，以及给事件限频的冷却时间。

use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

/// 一次读取并发送的字节数上限，与官方客户端的文件缓冲一样大。
pub(crate) const MAX_CHUNK: usize = 64 * 1024;

/// 限速时一份数据的下限：一个 TCP 包能装下的字节数。
const MIN_CHUNK: usize = 1460;

/// 官方客户端把每秒分成这么多个时间片来限速。
const SLICES_PER_SECOND: u64 = 50;

/// 上行限速。不攒额度：闲了多久都不能突发，发出去的字节在时间上均匀排开。
pub(crate) struct Throttle {
    bytes_per_second: u64,
    /// 下一份数据最早可以发出的时刻。
    next: Mutex<Instant>,
}

impl Throttle {
    /// bytes_per_second 为 0 表示不限速。
    pub(crate) fn new(bytes_per_second: u64) -> Option<Self> {
        (bytes_per_second > 0).then(|| Self {
            bytes_per_second,
            next: Mutex::new(Instant::now()),
        })
    }

    /// 限速时一份数据该有多大：大约是一个时间片的额度。
    pub(crate) fn chunk_size(&self) -> usize {
        usize::try_from(self.bytes_per_second / SLICES_PER_SECOND)
            .unwrap_or(MAX_CHUNK)
            .clamp(MIN_CHUNK, MAX_CHUNK)
    }

    /// 等到轮到这 bytes 个字节发出。
    pub(crate) async fn acquire(&self, bytes: usize) {
        let turn = {
            let mut next = self.next.lock();
            let turn = (*next).max(Instant::now());
            *next = turn + Duration::from_secs_f64(bytes as f64 / self.bytes_per_second as f64);
            turn
        };
        tokio::time::sleep_until(turn).await;
    }
}

/// 给事件限频：每隔 interval 最多放行一次。
pub(crate) struct Cooldown {
    interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl Cooldown {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: Mutex::new(None),
        }
    }

    /// 现在可以再来一次吗？可以的话从现在起重新计时。
    pub(crate) fn ready(&self) -> bool {
        let now = Instant::now();
        let mut last = self.last.lock();
        if last.is_some_and(|last| now.duration_since(last) < self.interval) {
            return false;
        }
        *last = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_means_unlimited() {
        assert!(Throttle::new(0).is_none());
    }

    #[test]
    fn a_chunk_is_worth_one_slice_of_time() {
        let chunk_size = |rate| Throttle::new(rate).unwrap().chunk_size();
        assert_eq!(chunk_size(250_000), 5000);
        assert_eq!(chunk_size(1000), MIN_CHUNK);
        assert_eq!(chunk_size(u64::MAX), MAX_CHUNK);
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_are_spread_evenly_and_never_burst() {
        let throttle = Throttle::new(1000).unwrap();
        let start = Instant::now();
        throttle.acquire(500).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        throttle.acquire(500).await;
        assert_eq!(start.elapsed(), Duration::from_millis(500));

        // 闲了十秒也没有攒下额度：紧跟在一整秒的量后面的那个字节照样要等一秒
        tokio::time::sleep(Duration::from_secs(10)).await;
        let resumed = Instant::now();
        throttle.acquire(1000).await;
        assert_eq!(resumed.elapsed(), Duration::ZERO);
        throttle.acquire(1).await;
        assert_eq!(resumed.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_lets_one_through_per_interval() {
        let cooldown = Cooldown::new(Duration::from_secs(30));
        assert!(cooldown.ready());
        assert!(!cooldown.ready());
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(!cooldown.ready());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cooldown.ready());
    }
}

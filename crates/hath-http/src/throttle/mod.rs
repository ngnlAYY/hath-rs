//! 上行限速时一份数据该有多大，以及给事件限频的冷却时间。

use std::time::Duration;

use hath_throttle::Throttle;
use parking_lot::Mutex;
use tokio::time::Instant;

/// 一次读取并发送的字节数上限，与官方客户端的文件缓冲一样大。
pub(crate) const MAX_CHUNK: usize = 64 * 1024;

/// 限速时一份数据的下限：一个 TCP 包能装下的字节数。
const MIN_CHUNK: usize = 1460;

/// 官方客户端把每秒分成这么多个时间片来限速。
const SLICES_PER_SECOND: u64 = 50;

/// 限速时一份数据该有多大：大约是一个时间片的额度。
pub(crate) fn chunk_size(throttle: &Throttle) -> usize {
    usize::try_from(throttle.bytes_per_second() / SLICES_PER_SECOND)
        .unwrap_or(MAX_CHUNK)
        .clamp(MIN_CHUNK, MAX_CHUNK)
}

/// 给事件限频：每隔 interval 最多放行一次。
pub(crate) struct Cooldown {
    interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl Cooldown {
    pub(crate) fn new(interval: Duration) -> Self {
        Self { interval, last: Mutex::new(None) }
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
    fn a_chunk_is_worth_one_slice_of_time() {
        let at = |rate| chunk_size(&Throttle::new(rate).unwrap());
        assert_eq!(at(250_000), 5000);
        assert_eq!(at(1000), MIN_CHUNK);
        assert_eq!(at(u64::MAX), MAX_CHUNK);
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

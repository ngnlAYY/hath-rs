//! 不攒额度的漏桶：放行的字节在时间上均匀排开，先来的先走。

use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// 限速。不攒额度：闲了多久都不能突发，放行的字节在时间上均匀排开。
pub struct Throttle {
    bytes_per_second: u64,
    /// 下一份数据最早可以放行的时刻。
    next: Mutex<Instant>,
}

impl Throttle {
    /// bytes_per_second 为 0 表示不限速。
    pub fn new(bytes_per_second: u64) -> Option<Self> {
        (bytes_per_second > 0).then(|| Self { bytes_per_second, next: Mutex::new(Instant::now()) })
    }

    /// 每秒放行多少个字节。
    pub fn bytes_per_second(&self) -> u64 {
        self.bytes_per_second
    }

    /// 等到轮到这 bytes 个字节。
    pub async fn acquire(&self, bytes: usize) {
        let turn = {
            let mut next = self.next.lock();
            let turn = (*next).max(Instant::now());
            *next = turn + self.time_for(bytes);
            turn
        };
        tokio::time::sleep_until(turn).await;
    }

    /// 照这个限速，bytes 个字节要占多长时间。
    fn time_for(&self, bytes: usize) -> Duration {
        let bytes = u128::try_from(bytes).unwrap_or(u128::MAX);
        let nanos = bytes.saturating_mul(NANOS_PER_SECOND) / u128::from(self.bytes_per_second);
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_means_unlimited() {
        assert!(Throttle::new(0).is_none());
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
    async fn several_transfers_share_the_one_allowance() {
        let throttle = Throttle::new(1000).unwrap();
        let start = Instant::now();
        // 两路各要走 1000 个字节：合起来是两秒的量，不是各走各的一秒
        tokio::join!(
            async {
                throttle.acquire(500).await;
                throttle.acquire(500).await;
            },
            async {
                throttle.acquire(500).await;
                throttle.acquire(500).await;
            },
        );
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
        throttle.acquire(0).await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }
}

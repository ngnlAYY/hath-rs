//! 不攒额度的漏桶限速：放行的字节在时间上均匀排开，先来的先走。

use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const TIMER_RESOLUTION: Duration = Duration::from_millis(1);

pub(crate) struct Throttle {
    bytes_per_second: u64,
    next: Mutex<Instant>,
}

impl Throttle {
    pub(crate) fn new(bytes_per_second: u64) -> Option<Self> {
        (bytes_per_second > 0).then(|| Self { bytes_per_second, next: Mutex::new(Instant::now()) })
    }

    pub(crate) fn bytes_per_second(&self) -> u64 {
        self.bytes_per_second
    }

    pub(crate) async fn acquire(&self, bytes: usize) {
        let (turn, wait) = {
            let mut next = self.next.lock();
            let now = Instant::now();
            let turn = (*next).max(now);
            *next = turn + self.time_for(bytes);
            (turn, turn.duration_since(now))
        };
        if wait >= TIMER_RESOLUTION {
            tokio::time::sleep_until(turn).await;
        }
    }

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
        assert_eq!(throttle.bytes_per_second(), 1000);
        let start = Instant::now();
        throttle.acquire(500).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        throttle.acquire(500).await;
        assert_eq!(start.elapsed(), Duration::from_millis(500));

        tokio::time::sleep(Duration::from_secs(10)).await;
        let resumed = Instant::now();
        throttle.acquire(1000).await;
        assert_eq!(resumed.elapsed(), Duration::ZERO);
        throttle.acquire(1).await;
        assert_eq!(resumed.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn short_waits_skip_sleep_and_concurrent_transfers_share_budget() {
        let fast = Throttle::new(1_000_000).unwrap();
        let start = Instant::now();
        for _ in 0..10 {
            fast.acquire(100).await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        fast.acquire(100).await;
        assert_eq!(start.elapsed(), Duration::from_millis(1));
        for _ in 11..10_000 {
            fast.acquire(100).await;
        }
        fast.acquire(0).await;
        assert_eq!(start.elapsed(), Duration::from_secs(1));

        let shared = Throttle::new(1000).unwrap();
        let start = Instant::now();
        tokio::join!(
            async {
                shared.acquire(500).await;
                shared.acquire(500).await;
            },
            async {
                shared.acquire(500).await;
                shared.acquire(500).await;
            },
        );
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
        shared.acquire(0).await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }
}

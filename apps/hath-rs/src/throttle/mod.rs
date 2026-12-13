//! 不攒额度的漏桶限速：放行的字节在时间上均匀排开，先来的先走。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const TIMER_RESOLUTION: Duration = Duration::from_millis(1);

/// 运行中可以改的速度（字节每秒），0 是不限。跟着同一个 Rate 的限速，改一处就都照新的走。
#[derive(Clone)]
pub(crate) struct Rate(Arc<AtomicU64>);

impl Rate {
    pub(crate) fn new(bytes_per_second: u64) -> Self {
        Self(Arc::new(AtomicU64::new(bytes_per_second)))
    }

    pub(crate) fn set(&self, bytes_per_second: u64) {
        self.0.store(bytes_per_second, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub(crate) struct Throttle {
    rate: Rate,
    line: Mutex<Line>,
}

/// 队尾：下一个来的排到什么时候，排在它前面的那些是照什么速度算的。
struct Line {
    next: Instant,
    rate: u64,
}

impl Throttle {
    pub(crate) fn new(bytes_per_second: u64) -> Option<Self> {
        (bytes_per_second > 0).then(|| Self::following(Rate::new(bytes_per_second)))
    }

    /// 速度跟着 rate 走：它是 0 的时候不限，改了之后从下一次 acquire 起照新的算。
    pub(crate) fn following(rate: Rate) -> Self {
        Self { rate, line: Mutex::new(Line { next: Instant::now(), rate: 0 }) }
    }

    pub(crate) fn bytes_per_second(&self) -> u64 {
        self.rate.get()
    }

    pub(crate) async fn acquire(&self, bytes: usize) {
        let rate = self.rate.get();
        if rate == 0 {
            return;
        }
        let (turn, wait) = {
            let mut line = self.line.lock();
            let now = Instant::now();
            if rate > line.rate {
                // 提速了：排着还没轮到的那一段照新的速度重算，后来的不必等完照旧速度排出来的长队。
                // 降速时不动它：已经排上的照旧走，新的速度从它们后面算起。
                let queued = line.next.saturating_duration_since(now);
                line.next = now + rescaled(queued, line.rate, rate);
            }
            line.rate = rate;
            let turn = line.next.max(now);
            line.next = turn + time_for(bytes, rate);
            (turn, turn.duration_since(now))
        };
        if wait >= TIMER_RESOLUTION {
            tokio::time::sleep_until(turn).await;
        }
    }
}

fn time_for(bytes: usize, bytes_per_second: u64) -> Duration {
    let bytes = u128::try_from(bytes).unwrap_or(u128::MAX);
    let nanos = bytes.saturating_mul(NANOS_PER_SECOND) / u128::from(bytes_per_second);
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

fn rescaled(queued: Duration, from: u64, to: u64) -> Duration {
    let nanos = queued.as_nanos().saturating_mul(u128::from(from)) / u128::from(to);
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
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

    #[tokio::test(start_paused = true)]
    async fn a_changed_rate_holds_from_the_next_acquire_on() {
        let rate = Rate::new(1000);
        let throttle = Throttle::following(rate.clone());
        let start = Instant::now();
        throttle.acquire(1000).await;
        throttle.acquire(1000).await;
        assert_eq!(start.elapsed(), Duration::from_secs(1));

        // 降速：已经排上的那一秒照旧，后来的照新的速度
        rate.set(500);
        assert_eq!(throttle.bytes_per_second(), 500);
        throttle.acquire(500).await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        throttle.acquire(0).await;
        assert_eq!(start.elapsed(), Duration::from_secs(3));

        // 不限：不排队，也不占后面的位置
        rate.set(0);
        throttle.acquire(1_000_000).await;
        throttle.acquire(1_000_000).await;
        assert_eq!(start.elapsed(), Duration::from_secs(3));

        // 提速：照旧速度排出来的十秒，照新的速度只剩一秒
        rate.set(1000);
        throttle.acquire(10_000).await;
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        rate.set(10_000);
        throttle.acquire(10_000).await;
        assert_eq!(start.elapsed(), Duration::from_secs(4));
        throttle.acquire(0).await;
        assert_eq!(start.elapsed(), Duration::from_secs(5));

        // 两处跟着同一个 Rate：各排各的队，速度一起变
        let other = Throttle::following(rate.clone());
        rate.set(2000);
        assert_eq!((throttle.bytes_per_second(), other.bytes_per_second()), (2000, 2000));
        other.acquire(2000).await;
        other.acquire(0).await;
        assert_eq!(start.elapsed(), Duration::from_secs(6));
    }
}

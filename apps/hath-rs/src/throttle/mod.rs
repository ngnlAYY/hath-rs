//! 不攒额度的漏桶限速：放行的字节在时间上均匀排开，先来的先走。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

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
                line.next = now + scaled(queued.as_nanos(), line.rate, rate);
            }
            line.rate = rate;
            let turn = line.next.max(now);
            let bytes = u128::try_from(bytes).unwrap_or(u128::MAX);
            line.next = turn + scaled(bytes, 1_000_000_000, rate);
            (turn, turn.duration_since(now))
        };
        if wait >= TIMER_RESOLUTION {
            tokio::time::sleep_until(turn).await;
        }
    }
}

/// value × by ÷ over 纳秒，放不下时取最大值。
fn scaled(value: u128, by: u64, over: u64) -> Duration {
    let nanos = value.saturating_mul(u128::from(by)) / u128::from(over);
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn bytes_are_spread_evenly_without_bursts_and_follow_the_rate() {
        assert!(Throttle::new(0).is_none());
        let start = Instant::now();
        let at = |millis| assert_eq!(start.elapsed(), Duration::from_millis(millis));
        let rate = Rate::new(1000);
        let throttle = Throttle::following(rate.clone());
        // 均匀排开，先来的不等；闲了五秒也不攒额度
        throttle.acquire(500).await;
        at(0);
        throttle.acquire(500).await;
        at(500);
        tokio::time::sleep(Duration::from_secs(5)).await;
        throttle.acquire(1000).await;
        at(5500);
        // 降速：已经排上的那一秒照旧，后来的照新的速度
        rate.set(500);
        throttle.acquire(500).await;
        throttle.acquire(0).await;
        at(7500);
        // 不限：不排队，也不占后面的位置
        rate.set(0);
        throttle.acquire(1_000_000).await;
        throttle.acquire(1_000_000).await;
        at(7500);
        // 提速：照旧速度排出来的十秒，照新的速度只剩一秒
        rate.set(1000);
        throttle.acquire(10_000).await;
        rate.set(10_000);
        throttle.acquire(10_000).await;
        at(8500);
        // 跟着同一个 Rate 的两处各排各的队，速度一起变；同时传的分同一份额度
        let other = Throttle::following(rate.clone());
        rate.set(2000);
        assert_eq!((throttle.bytes_per_second(), other.bytes_per_second()), (2000, 2000));
        other.acquire(2000).await;
        other.acquire(0).await;
        at(9500);
        let twice = async || {
            throttle.acquire(1000).await;
            throttle.acquire(1000).await;
        };
        tokio::join!(twice(), twice());
        at(11_000);

        // 不到一毫秒的等待不睡，攒到一毫秒才睡
        let fast = Throttle::new(1_000_000).unwrap();
        let start = Instant::now();
        for _ in 0..10 {
            fast.acquire(100).await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        fast.acquire(100).await;
        assert_eq!(start.elapsed(), Duration::from_millis(1));
    }
}

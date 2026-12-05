//! 上行限速与事件冷却计时。

use std::sync::Arc;
use std::time::Duration;

use crate::throttle::Throttle;
use hath_protocol::settings::Settings;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::http::admission::Peer;
use crate::http::limits::LocalLimits;

pub(crate) const MAX_CHUNK: usize = 64 * 1024;
const MIN_CHUNK: usize = 1460;
const SLICES_PER_SECOND: u64 = 50;

pub(crate) fn chunk_size(throttle: &Throttle) -> usize {
    usize::try_from(throttle.bytes_per_second() / SLICES_PER_SECOND)
        .unwrap_or(MAX_CHUNK)
        .clamp(MIN_CHUNK, MAX_CHUNK)
}

/// 上行限速通道：服务器全局限速、本机全局限速与本机单连接限速。
pub(crate) struct Pacing {
    server: Option<Arc<Throttle>>,
    local: Option<Arc<Throttle>>,
    per_connection: u64,
}

impl Pacing {
    pub(crate) fn new(settings: &Settings, limits: &LocalLimits) -> Self {
        let rate = if settings.disable_bwm { 0 } else { settings.throttle_bytes };
        Self {
            server: Throttle::new(rate).map(Arc::new),
            local: Throttle::new(limits.upload).map(Arc::new),
            per_connection: limits.upload_per_connection,
        }
    }

    pub(crate) fn for_peer(&self, peer: Peer) -> Vec<Arc<Throttle>> {
        let mut throttles = Vec::new();
        if peer.limited() {
            throttles.extend(Throttle::new(self.per_connection).map(Arc::new));
            throttles.extend(self.local.clone());
        }
        if !peer.local {
            throttles.extend(self.server.clone());
        }
        throttles
    }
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

    fn peer(rpc_server: bool, local: bool) -> Peer {
        Peer { ip: [198, 51, 100, 1].into(), rpc_server, local }
    }

    fn rates(throttles: &[Arc<Throttle>]) -> Vec<u64> {
        throttles.iter().map(|t| t.bytes_per_second()).collect()
    }

    #[test]
    fn a_chunk_is_worth_one_slice_of_time() {
        for (rate, expected) in [(250_000, 5000), (1000, MIN_CHUNK), (u64::MAX, MAX_CHUNK)] {
            assert_eq!(chunk_size(&Throttle::new(rate).unwrap()), expected);
        }
    }

    #[tokio::test]
    async fn pacing_applies_limits_by_peer_and_settings() {
        let mut settings = Settings::default();
        settings.apply("throttle_bytes", "1000000").unwrap();
        let limits = LocalLimits {
            upload: 500_000,
            upload_per_connection: 100_000,
            ..LocalLimits::default()
        };
        let pacing = Pacing::new(&settings, &limits);
        for (rpc, local, expected) in [
            (false, false, &[100_000, 500_000, 1_000_000][..]),
            (false, true, &[]),
            (true, false, &[1_000_000]),
            (true, true, &[]),
        ] {
            assert_eq!(rates(&pacing.for_peer(peer(rpc, local))), expected);
        }

        let (one, other) =
            (pacing.for_peer(peer(false, false)), pacing.for_peer(peer(false, false)));
        assert!(!Arc::ptr_eq(&one[0], &other[0]));
        assert!(Arc::ptr_eq(&one[1], &other[1]) && Arc::ptr_eq(&one[2], &other[2]));

        let stranger = peer(false, false);
        assert!(
            Pacing::new(&Settings::default(), &LocalLimits::default())
                .for_peer(stranger)
                .is_empty()
        );

        settings.apply("disable_bwm", "true").unwrap();
        for (limits, expected) in [
            (LocalLimits { upload: 500_000, ..Default::default() }, &[500_000][..]),
            (LocalLimits { upload_per_connection: 100_000, ..Default::default() }, &[100_000]),
        ] {
            assert_eq!(rates(&Pacing::new(&settings, &limits).for_peer(stranger)), expected);
        }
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

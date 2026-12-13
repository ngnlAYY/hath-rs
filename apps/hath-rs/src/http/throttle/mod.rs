//! 上行限速与事件冷却计时。

use std::sync::Arc;
use std::time::Duration;

use crate::throttle::{Rate, Throttle};
use hath_protocol::settings::Settings;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::http::admission::Peer;
use crate::http::limits::LocalLimits;

pub(crate) const MAX_CHUNK: usize = 64 * 1024;
const MIN_CHUNK: usize = 1460;
const SLICES_PER_SECOND: u64 = 50;

pub(crate) fn chunk_size(throttle: &Throttle) -> usize {
    match throttle.bytes_per_second() {
        0 => MAX_CHUNK,
        rate => usize::try_from(rate / SLICES_PER_SECOND)
            .unwrap_or(MAX_CHUNK)
            .clamp(MIN_CHUNK, MAX_CHUNK),
    }
}

/// 眼下一个也不限：响应不必为了限速切成小块。
pub(crate) fn unlimited(throttles: &[Arc<Throttle>]) -> bool {
    throttles.iter().all(|throttle| throttle.bytes_per_second() == 0)
}

/// 上行限速通道：服务器全局限速、本机全局限速与本机单连接限速。本机的两项运行中可以改，
/// 所以受它们管的对端总是带着这两道，不限的时候它们什么也不拦。
pub(crate) struct Pacing {
    server: Option<Arc<Throttle>>,
    local: Arc<Throttle>,
    upload: Rate,
    per_connection: Rate,
}

impl Pacing {
    pub(crate) fn new(settings: &Settings, limits: &LocalLimits) -> Self {
        let rate = if settings.disable_bwm { 0 } else { settings.throttle_bytes };
        let upload = Rate::new(limits.upload);
        Self {
            server: Throttle::new(rate).map(Arc::new),
            local: Arc::new(Throttle::following(upload.clone())),
            upload,
            per_connection: Rate::new(limits.upload_per_connection),
        }
    }

    /// 换上新的本机限速：正在发的响应也从下一块起照新的走。
    pub(crate) fn limit(&self, limits: &LocalLimits) {
        self.upload.set(limits.upload);
        self.per_connection.set(limits.upload_per_connection);
    }

    pub(crate) fn for_peer(&self, peer: Peer) -> Vec<Arc<Throttle>> {
        let mut throttles = Vec::new();
        if peer.limited() {
            throttles.push(Arc::new(Throttle::following(self.per_connection.clone())));
            throttles.push(self.local.clone());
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
        let rate = Rate::new(0);
        let following = Arc::new(Throttle::following(rate.clone()));
        assert_eq!(chunk_size(&following), MAX_CHUNK);
        assert!(unlimited(&[]) && unlimited(std::slice::from_ref(&following)));
        rate.set(250_000);
        assert_eq!(chunk_size(&following), 5000);
        assert!(!unlimited(&[following]));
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

        // 没设本机限速时那两道也带着，只是不限：之后设上了，正在发的也管得到
        let stranger = peer(false, false);
        let unset = Pacing::new(&Settings::default(), &LocalLimits::default());
        assert_eq!(rates(&unset.for_peer(stranger)), [0, 0]);
        assert!(unlimited(&unset.for_peer(stranger)));
        assert!(unset.for_peer(peer(true, false)).is_empty());

        settings.apply("disable_bwm", "true").unwrap();
        for (limits, expected) in [
            (LocalLimits { upload: 500_000, ..Default::default() }, [0, 500_000]),
            (LocalLimits { upload_per_connection: 100_000, ..Default::default() }, [100_000, 0]),
        ] {
            let throttles = Pacing::new(&settings, &limits).for_peer(stranger);
            assert_eq!(rates(&throttles), expected);
            assert!(!unlimited(&throttles));
        }
    }

    #[tokio::test]
    async fn changed_limits_reach_responses_already_on_their_way() {
        let mut settings = Settings::default();
        settings.apply("throttle_bytes", "1000000").unwrap();
        let pacing = Pacing::new(&settings, &LocalLimits::default());
        let (stranger, server) = (peer(false, false), peer(true, false));
        let (sending, privileged) = (pacing.for_peer(stranger), pacing.for_peer(server));
        assert_eq!(rates(&sending), [0, 0, 1_000_000]);

        pacing.limit(&LocalLimits {
            upload: 500_000,
            upload_per_connection: 100_000,
            ..LocalLimits::default()
        });
        assert_eq!(rates(&sending), [100_000, 500_000, 1_000_000]);
        assert_eq!(rates(&pacing.for_peer(stranger)), [100_000, 500_000, 1_000_000]);
        assert_eq!(rates(&privileged), [1_000_000]);

        pacing.limit(&LocalLimits { upload: 250_000, ..LocalLimits::default() });
        assert_eq!(rates(&sending), [0, 250_000, 1_000_000]);
        pacing.limit(&LocalLimits::default());
        assert_eq!(rates(&sending), [0, 0, 1_000_000]);
        assert_eq!(rates(&pacing.for_peer(stranger)), [0, 0, 1_000_000]);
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

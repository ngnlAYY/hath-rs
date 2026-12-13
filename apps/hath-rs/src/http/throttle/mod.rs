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
        assert!(!unlimited(&[following]));
    }

    #[test]
    fn pacing_by_peer_follows_changed_limits() {
        let mut settings = Settings::default();
        settings.throttle_bytes = 1_000_000;
        let pacing = Pacing::new(&settings, &LocalLimits::default());
        let peer = |rpc_server, local| Peer { ip: [198, 51, 100, 1].into(), rpc_server, local };
        let sending = pacing.for_peer(peer(false, false));
        assert_eq!(rates(&sending), [0, 0, 1_000_000]);
        // 本机限速改了，正在发的也照新的走；单连接限速各管各的，本机总限速大家共用
        pacing.limit(&LocalLimits {
            upload: 500_000,
            upload_per_connection: 100_000,
            ..Default::default()
        });
        let other = pacing.for_peer(peer(false, false));
        assert_eq!([rates(&sending), rates(&other)], [[100_000, 500_000, 1_000_000]; 2]);
        assert!(!Arc::ptr_eq(&sending[0], &other[0]) && Arc::ptr_eq(&sending[1], &other[1]));
        // RPC 服务器只受服务器的限速，本地网络什么都不受
        for (rpc_server, local, expected) in [(true, false, &[1_000_000][..]), (false, true, &[])] {
            assert_eq!(rates(&pacing.for_peer(peer(rpc_server, local))), expected);
        }
        settings.disable_bwm = true;
        assert!(
            Pacing::new(&settings, &LocalLimits::default()).for_peer(peer(true, false)).is_empty()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_lets_one_through_per_interval() {
        let cooldown = Cooldown::new(Duration::from_secs(30));
        assert!(cooldown.ready() && !cooldown.ready());
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(!cooldown.ready());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cooldown.ready());
    }
}

//! 上行限速：一份正文要过哪几道，一份数据该有多大；以及给事件限频的冷却时间。

use std::sync::Arc;
use std::time::Duration;

use hath_protocol::settings::Settings;
use hath_throttle::Throttle;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::admission::Peer;
use crate::limits::LocalLimits;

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

/// 上行限速的各道：服务器定的一道，本机自己定的两道。各算各的，一块数据要一道一道都轮到。
/// 与官方客户端一样，启动时定下来就不再变。
pub(crate) struct Pacing {
    /// 服务器定的，所有连接共用；不限速时是 None。
    server: Option<Arc<Throttle>>,
    /// 本机定的，所有连接共用；没有定的话是 None。
    local: Option<Arc<Throttle>>,
    /// 本机定的，每条连接各有各的一道，每秒这么多字节；0 是没有定。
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

    /// 发给 peer 的一份正文要过哪几道，照这个顺序过。
    pub(crate) fn for_peer(&self, peer: Peer) -> Vec<Arc<Throttle>> {
        let mut throttles = Vec::new();
        if peer.limited() {
            // 自己的那一道排在共用的前面：共用的额度占了就该马上用掉
            throttles.extend(Throttle::new(self.per_connection).map(Arc::new));
            throttles.extend(self.local.clone());
        }
        // 与官方客户端一样，本地网络里的对端不限速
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

    fn peer(rpc_server: bool, local: bool) -> Peer {
        Peer { ip: [198, 51, 100, 1].into(), rpc_server, local }
    }

    fn rates(throttles: &[Arc<Throttle>]) -> Vec<u64> {
        throttles.iter().map(|throttle| throttle.bytes_per_second()).collect()
    }

    #[tokio::test]
    async fn a_stranger_passes_every_limit_and_the_local_network_none() {
        let mut settings = Settings::default();
        settings.apply("throttle_bytes", "1000000").unwrap();
        let limits = LocalLimits {
            upload: 500_000,
            upload_per_connection: 100_000,
            ..LocalLimits::default()
        };
        let pacing = Pacing::new(&settings, &limits);

        assert_eq!(rates(&pacing.for_peer(peer(false, false))), [100_000, 500_000, 1_000_000]);
        assert_eq!(rates(&pacing.for_peer(peer(false, true))), [0; 0]);
        // 服务器测速时，本机的限制不管它；它自己定的那一道照旧
        assert_eq!(rates(&pacing.for_peer(peer(true, false))), [1_000_000]);
        assert_eq!(rates(&pacing.for_peer(peer(true, true))), [0; 0]);

        // 两条连接：共用的是同一道，自己的各是各的
        let (one, other) =
            (pacing.for_peer(peer(false, false)), pacing.for_peer(peer(false, false)));
        assert!(!Arc::ptr_eq(&one[0], &other[0]));
        assert!(Arc::ptr_eq(&one[1], &other[1]) && Arc::ptr_eq(&one[2], &other[2]));
    }

    #[tokio::test]
    async fn each_limit_is_there_only_when_it_is_set() {
        let stranger = peer(false, false);
        let nothing = Pacing::new(&Settings::default(), &LocalLimits::default());
        assert_eq!(rates(&nothing.for_peer(stranger)), [0; 0]);

        // 不要服务器定的那一道，本机定的照样算数
        let mut settings = Settings::default();
        settings.apply("throttle_bytes", "1000000").unwrap();
        settings.apply("disable_bwm", "true").unwrap();
        let overall = LocalLimits { upload: 500_000, ..LocalLimits::default() };
        assert_eq!(rates(&Pacing::new(&settings, &overall).for_peer(stranger)), [500_000]);
        let each = LocalLimits { upload_per_connection: 100_000, ..LocalLimits::default() };
        assert_eq!(rates(&Pacing::new(&settings, &each).for_peer(stranger)), [100_000]);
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

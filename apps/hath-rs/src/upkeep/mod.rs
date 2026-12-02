//! 正常运行阶段的例行事务：定期向服务器报到，盯着时钟、证书和磁盘，淘汰缓存，清理黑名单。
//! 对应官方客户端主线程里的循环和 CachePruner。

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use hath_cache::Cache;
use hath_http::Server;
use hath_protocol::hvfile::HvFile;
use hath_protocol::rpc::RpcError;
use hath_protocol::settings::{Settings, unix_now};
use hath_rpc::RpcClient;
use parking_lot::RwLock;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};
use tracing::{debug, info, warn};

use crate::logging::Logs;

/// 每隔这么久向服务器报到一次。
const ALIVE_INTERVAL: Duration = Duration::from_secs(110);

/// 每隔这么久看一眼时钟和证书。
const WATCH_INTERVAL: Duration = Duration::from_secs(300);

/// 每隔这么久看一眼磁盘的剩余空间。
const DISK_INTERVAL: Duration = Duration::from_secs(300);

/// 每隔这么久清空最近访问表的下一段。
const LRU_INTERVAL: Duration = Duration::from_secs(10);

/// 每隔这么久看一眼设置里日志还写不写文件：服务器随时可以改它。
const LOGGING_INTERVAL: Duration = Duration::from_secs(10);

/// 每隔这么久把缓存的清单存一次。hath-rust 是 600 秒；这里短一些：没来得及好好退出（断电、
/// SIGKILL）的话，上回存过之后收进、删掉了文件的 static range 下次启动都要重新看，清点到一半
/// 的进度也只留到上回存的时候。代价是每回写一遍清单并落盘：最近访问表 2 MiB，加上每个有文件的
/// static range 30 字节。
const CACHE_STATE_INTERVAL: Duration = Duration::from_secs(60);

/// 每隔这么久给失败过的 RPC 服务器一次机会。
const FORGIVE_INTERVAL: Duration = Duration::from_secs(4 * 3600);

/// 每隔这么久清理一次黑名单里的文件，每次回看的时间比间隔长一倍。
const BLACKLIST_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const BLACKLIST_WINDOW: Duration = Duration::from_secs(12 * 3600);

/// 证书在这么多秒之内到期就算过期，与官方客户端一致。
const CERTIFICATE_MARGIN: i64 = 86400;

/// 本机时钟与服务器相差超过这么多秒就提醒。
const CLOCK_TOLERANCE: u64 = 86400;

/// 无论设置如何，磁盘上至少要留这么多空闲空间，与官方客户端一致。
const MIN_FREE_BYTES: u64 = 104_857_600;

/// 缓存上限还不知道、或者淘汰出了岔子时，过这么久再看。
const PRUNE_RETRY: Duration = Duration::from_secs(60);

/// 在阻塞线程里淘汰一轮，返回过多久该再来看。
///
/// 这个 future 被丢下（客户端要退出了）时，淘汰删完手上这个文件就停手：阻塞线程不会跟着 future
/// 一起停，不叫停的话它会接着删，退出前存下的清单就跟不上了。
async fn prune_once(cache: Arc<Cache>, limit: u64) -> Duration {
    // 只用来叫停：发送的这一头随 future 一起没了，歇着的那一下当场醒来
    let (_stop, stopped) = mpsc::channel::<()>();
    let pruning = tokio::task::spawn_blocking(move || {
        cache.prune(limit, |pause| stopped.recv_timeout(pause) == Err(RecvTimeoutError::Timeout))
    });
    pruning.await.unwrap_or_else(|error| {
        warn!("Pruning the cache failed: {error}");
        PRUNE_RETRY
    })
}

/// 服务现在出示的证书是不是已经（或者马上就要）过期。
pub(crate) fn certificate_expiring(server: &Server) -> bool {
    server.certificate_expiry() < unix_now().saturating_add(CERTIFICATE_MARGIN)
}

/// 把缓存的清单存进 state_file，下次启动时就不必把每个文件再看一遍。
pub(crate) async fn save_cache_state(cache: &Arc<Cache>, state_file: &Path) {
    let (cache, path) = (cache.clone(), state_file.to_owned());
    match tokio::task::spawn_blocking(move || cache.save(&path)).await {
        Ok(Ok(())) => debug!("Saved the cache state to {}", state_file.display()),
        Ok(Err(error)) => {
            warn!("Could not save the cache state to {}: {error}", state_file.display());
        }
        Err(error) => warn!("Saving the cache state failed: {error}"),
    }
}

/// 服务器拒绝了报到：这个失败码要是意味着客户端没法再运行，返回原因。
fn fatal_rejection(code: &str) -> Option<&'static str> {
    if code.starts_with("TERM_BAD_NETWORK") {
        Some(
            "Client is shutting down since the network is misconfigured; correct firewall/forwarding settings then restart the client.",
        )
    } else if code.starts_with("FAIL_NOT_LOGGED_IN") {
        // 官方客户端遇到它只告警，接着照常报到。可是服务器那边的会话已经没有了，报到下去
        // 也不会再有请求派过来；与 hath-rust 一样退出，由外面的重启策略重新登录
        Some(
            "The server no longer has a session for this client; start the client again to log in.",
        )
    } else {
        None
    }
}

/// 磁盘上有 free 字节空着、要留出 reserve 字节时，现在占着 cache_size 字节的缓存最多能长到多大。
fn room_for_cache(cache_size: u64, free: u64, reserve: u64) -> u64 {
    cache_size.saturating_add(free).saturating_sub(reserve)
}

/// 每隔 period 响一次，第一次在 period 之后。一轮拖得太久时下一轮顺延，不补做。
fn every(period: Duration) -> Interval {
    let mut interval = interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

/// 例行事务要用到的东西。
pub(crate) struct Upkeep<'a> {
    pub client_id: u32,
    pub settings: &'a RwLock<Settings>,
    pub rpc: &'a RpcClient,
    pub cache: &'a Arc<Cache>,
    pub server: &'a Server,
    pub cache_dir: &'a Path,
    /// 缓存的清单存在这里。
    pub cache_state: &'a Path,
    pub logs: &'a Logs,
}

impl Upkeep<'_> {
    /// 一直做下去；只有客户端没法再运行时才返回，返回值是原因。
    pub(crate) async fn run(&self) -> String {
        tokio::select! {
            reason = self.report_alive() => reason,
            reason = self.watch_clock_and_certificate() => reason,
            reason = self.watch_disk_space() => reason,
            never = self.prune_cache() => match never {},
            never = self.cycle_lru() => match never {},
            never = self.keep_cache_state() => match never {},
            never = self.forgive_rpc_servers() => match never {},
            never = self.clear_blacklisted() => match never {},
            never = self.follow_the_logging_setting() => match never {},
        }
    }

    /// 删掉最近 window 这么久之内被列入黑名单的文件。
    pub(crate) async fn process_blacklist(&self, window: Duration) {
        info!("Retrieving list of blacklisted files...");
        let fileids = match self.rpc.blacklist(window).await {
            Ok(fileids) => fileids,
            Err(error) => {
                warn!("Failed to retrieve file blacklist, will try again later: {error}");
                return;
            }
        };
        let cache = self.cache.clone();
        let deleting = tokio::task::spawn_blocking(move || {
            let mut removed = 0u32;
            for file in fileids.iter().filter_map(|fileid| HvFile::parse(fileid)) {
                match cache.delete(&file) {
                    Ok(true) => removed += 1,
                    Ok(false) => {}
                    Err(error) => warn!("Could not delete the blacklisted file {file}: {error}"),
                }
            }
            removed
        });
        match deleting.await {
            Ok(removed) => info!("{removed} blacklisted files were removed."),
            Err(error) => warn!("Deleting the blacklisted files failed: {error}"),
        }
    }

    /// 设置里说日志不写文件了，或者又要写了，就照办。
    async fn follow_the_logging_setting(&self) -> Infallible {
        loop {
            self.logs.write_out(!self.settings.read().disable_logging);
            tokio::time::sleep(LOGGING_INTERVAL).await;
        }
    }

    async fn report_alive(&self) -> String {
        let mut ticks = every(ALIVE_INTERVAL);
        loop {
            ticks.tick().await;
            match self.rpc.still_alive().await {
                Ok(()) => debug!("Successfully performed a stillAlive test for the server."),
                Err(RpcError::Rejected(code)) => match fatal_rejection(&code) {
                    Some(reason) => return reason.to_owned(),
                    None => warn!("Failed stillAlive test: ({code}) - will retry later"),
                },
                Err(error) => warn!(
                    "Failed to connect to the server for the stillAlive test ({error}). This is probably a temporary connection problem."
                ),
            }
        }
    }

    async fn watch_clock_and_certificate(&self) -> String {
        let mut ticks = every(WATCH_INTERVAL);
        loop {
            ticks.tick().await;
            if self.settings.read().server_time_delta.unsigned_abs() > CLOCK_TOLERANCE {
                warn!(
                    "Your system time seems to be off by more than 24 hours. You should shut down the client and correct your system time to ensure correct operation."
                );
            }
            if certificate_expiring(self.server) {
                // 服务器通常会提前叫我们换证书；走到这里就是没有叫到，自己去取一次
                info!(
                    "The certificate is about to expire; requesting a new one from the server..."
                );
                self.server.refresh_certificate().await;
                if certificate_expiring(self.server) {
                    return "Either the system clock is significantly wrong, or something has gone wrong with certificate renewal. Check your system clock and internet connection, then restart the client manually.".to_owned();
                }
            }
        }
    }

    async fn watch_disk_space(&self) -> String {
        let mut ticks = every(DISK_INTERVAL);
        loop {
            ticks.tick().await;
            let Some(reserve) = self.disk_reserve() else {
                continue;
            };
            match fs4::free_space(self.cache_dir) {
                Ok(free) if free < reserve => {
                    warn!("Minimum free disk space limit reached ({free} bytes free on device)");
                    return format!(
                        "The free disk space has dropped below the minimum allowed threshold. H@H cannot safely continue.\n\
                         Free up space for H@H, or reduce the cache size from the H@H settings page:\n\
                         https://e-hentai.org/hentaiathome.php?cid={}",
                        self.client_id
                    );
                }
                Ok(free) => debug!("Disk space constraints met ({free} bytes free on device)"),
                Err(error) => warn!("Could not check the free disk space: {error}"),
            }
        }
    }

    /// 磁盘上至少要留多少空闲空间；设置里说不检查时是 None。
    fn disk_reserve(&self) -> Option<u64> {
        let settings = self.settings.read();
        let reserve = settings.disk_remaining_bytes.max(MIN_FREE_BYTES);
        (!settings.skip_free_space_check).then_some(reserve)
    }

    /// 磁盘上要留够余量的话，缓存最多能有多大；不检查剩余空间、或者量不出来时不设限。
    fn room_on_disk(&self) -> u64 {
        let free = self.disk_reserve().zip(fs4::free_space(self.cache_dir).ok());
        free.map_or(u64::MAX, |(reserve, free)| {
            room_for_cache(self.cache.size_with_overhead(), free, reserve)
        })
    }

    /// 缓存逼近上限时删掉最旧的文件。删文件在阻塞线程里做，每删一个歇一下。
    ///
    /// 上限是服务器给的那个，磁盘放不下那么多时是磁盘放得下的大小：与 hath-rust 一样，磁盘
    /// 快满了就拿旧文件腾地方，不等剩余空间跌破下限、只能退出的那一刻。
    async fn prune_cache(&self) -> Infallible {
        loop {
            let limit = self.settings.read().disk_limit_bytes;
            // 上限是 0 就是服务器还没有给：这时去淘汰等于清空缓存
            let again = if limit == 0 {
                PRUNE_RETRY
            } else {
                prune_once(self.cache.clone(), limit.min(self.room_on_disk())).await
            };
            tokio::time::sleep(again).await;
        }
    }

    async fn cycle_lru(&self) -> Infallible {
        let mut ticks = every(LRU_INTERVAL);
        loop {
            ticks.tick().await;
            self.cache.cycle_lru();
        }
    }

    async fn keep_cache_state(&self) -> Infallible {
        let mut ticks = every(CACHE_STATE_INTERVAL);
        loop {
            ticks.tick().await;
            save_cache_state(self.cache, self.cache_state).await;
        }
    }

    async fn forgive_rpc_servers(&self) -> Infallible {
        let mut ticks = every(FORGIVE_INTERVAL);
        loop {
            ticks.tick().await;
            self.rpc.forgive_failed_server();
        }
    }

    async fn clear_blacklisted(&self) -> Infallible {
        let mut ticks = every(BLACKLIST_INTERVAL);
        loop {
            ticks.tick().await;
            self.process_blacklist(BLACKLIST_WINDOW).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[tokio::test]
    async fn pruning_stops_once_nobody_waits_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.apply("static_ranges", "0a1b").unwrap();
        for serial in 1..=3 {
            let file = HvFile::parse(&format!("0a1b{serial:036x}-10-jpg")).unwrap();
            let path = file.local_path(dir.path());
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, [0; 10]).unwrap();
        }
        let cache = Arc::new(Cache::open(dir.path(), &settings).unwrap());
        // 离上限不足 100 MiB、又没有超出：每删一个歇 1 秒
        let limit = cache.size_with_overhead() + 1;

        let first_gone = async {
            while cache.count() == 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            _ = prune_once(cache.clone(), limit) => panic!("all three files went without a pause"),
            () = first_gone => {}
        }
        // 不叫停的话，这么久里另外两个也删掉了
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(cache.count(), 2);
    }

    #[test]
    fn the_cache_may_grow_into_the_free_space_but_not_into_the_reserve() {
        const GIB: u64 = 1 << 30;
        assert_eq!(room_for_cache(50 * GIB, 10 * GIB, GIB), 59 * GIB);
        // 已经占进了余量：得缩回去
        assert_eq!(room_for_cache(50 * GIB, GIB / 2, GIB), 50 * GIB - GIB / 2);
        assert_eq!(room_for_cache(GIB / 4, GIB / 4, GIB), 0);
        assert_eq!(room_for_cache(u64::MAX, GIB, 0), u64::MAX);
    }

    #[test]
    fn only_some_rejections_stop_the_client() {
        assert!(fatal_rejection("TERM_BAD_NETWORK").is_some());
        assert!(fatal_rejection("FAIL_NOT_LOGGED_IN").is_some());
        assert!(fatal_rejection("FAIL_NOT_LOGGED_IN:extra").is_some());
        assert_eq!(fatal_rejection("FAIL_CONNECT_TEST"), None);
        assert_eq!(fatal_rejection(""), None);
    }
}

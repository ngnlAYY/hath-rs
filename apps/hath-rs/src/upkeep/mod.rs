//! 周期性的后台维护：保活、时钟/证书/磁盘检查、缓存淘汰、最近访问表轮转与黑名单。

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use crate::cache::Cache;
use crate::http::Server;
use crate::logging::Logs;
use crate::rpc::RpcClient;
use hath_protocol::hvfile::HvFile;
use hath_protocol::rpc::RpcError;
use hath_protocol::settings::{Settings, unix_now};
use parking_lot::RwLock;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};
use tracing::{debug, info, warn};

const ALIVE_INTERVAL: Duration = Duration::from_secs(110);
const WATCH_INTERVAL: Duration = Duration::from_secs(300);
const DISK_INTERVAL: Duration = Duration::from_secs(300);
const LRU_INTERVAL: Duration = Duration::from_secs(10);
const LOGGING_INTERVAL: Duration = Duration::from_secs(10);
const CACHE_STATE_INTERVAL: Duration = Duration::from_secs(60);
const RECOUNT_INTERVAL: Duration = Duration::from_secs(10);
const FORGIVE_INTERVAL: Duration = Duration::from_secs(4 * 3600);
const BLACKLIST_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const BLACKLIST_WINDOW: Duration = Duration::from_secs(12 * 3600);
const CERTIFICATE_MARGIN: i64 = 86400;
const CLOCK_TOLERANCE: u64 = 86400;
const MIN_FREE_BYTES: u64 = 104_857_600;
const PRUNE_RETRY: Duration = Duration::from_secs(60);
/// 收到以这些开头的拒绝码就没法再跑下去，客户端退出。
const FATAL_REJECTIONS: [(&str, &str); 2] = [
    (
        "TERM_BAD_NETWORK",
        "Client is shutting down since the network is misconfigured; correct firewall/forwarding settings then restart the client.",
    ),
    (
        "FAIL_NOT_LOGGED_IN",
        "The server no longer has a session for this client; start the client again to log in.",
    ),
];

/// 在阻塞线程里跑 work；那个线程崩了时只记一句“{what} failed”，返回 None。
async fn blocking<T: Send + 'static>(
    what: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let done = tokio::task::spawn_blocking(work).await;
    done.inspect_err(|error| warn!("{what} failed: {error}")).ok()
}

/// 在阻塞线程里淘汰一轮；等它的 future 被丢掉后，线程在下一次暂停时立刻收手。
async fn prune_once(cache: Arc<Cache>, limit: u64) -> Duration {
    let (_stop, stopped) = mpsc::channel::<()>();
    let pruning = blocking("Pruning the cache", move || {
        cache.prune(limit, &mut |pause| {
            stopped.recv_timeout(pause) == Err(RecvTimeoutError::Timeout)
        })
    });
    pruning.await.unwrap_or(PRUNE_RETRY)
}

pub(crate) fn certificate_expiring(server: &Server) -> bool {
    server.certificate_expiry() < unix_now().saturating_add(CERTIFICATE_MARGIN)
}

pub(crate) async fn save_cache_state(cache: &Arc<Cache>, state_file: &Path) {
    let (cache, path) = (cache.clone(), state_file.to_owned());
    match blocking("Saving the cache state", move || cache.save(&path)).await {
        Some(Ok(true)) => debug!("Saved the cache state to {}", state_file.display()),
        Some(Ok(false)) => {}
        Some(Err(error)) => {
            warn!("Could not save the cache state to {}: {error}", state_file.display());
        }
        None => {}
    }
}

/// 缓存目录是与别的客户端共用的话，把下一个它们也负责的 static range 重新数一遍。
async fn recount_shared(cache: &Arc<Cache>, settings: &RwLock<Settings>) {
    if cache.is_shared() {
        let (cache, settings) = (cache.clone(), settings.read().clone());
        blocking("Counting the shared cache again", move || cache.recount_next(&settings)).await;
    }
}

/// 每隔 period 跳一下的节拍，第一下在 period 之后；跟不上时往后顺延，不补。
fn ticks(period: Duration) -> Interval {
    let mut interval = interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

/// 每隔 period 跑一次 task，第一次在 period 之后。
async fn every<F: Future<Output = ()>>(
    period: Duration,
    mut task: impl FnMut() -> F,
) -> Infallible {
    let mut ticks = ticks(period);
    loop {
        ticks.tick().await;
        task().await;
    }
}

pub(crate) struct Upkeep<'a> {
    pub client_id: u32,
    pub settings: &'a RwLock<Settings>,
    pub rpc: &'a RpcClient,
    pub cache: &'a Arc<Cache>,
    pub server: &'a Server,
    pub cache_dir: &'a Path,
    pub cache_state: &'a Path,
    pub logs: &'a Logs,
}

impl Upkeep<'_> {
    pub(crate) async fn run(&self) -> String {
        let (cache, state, rpc, settings) = (self.cache, self.cache_state, self.rpc, self.settings);
        tokio::select! {
            reason = self.report_alive() => reason,
            reason = self.watch_clock_and_certificate() => reason,
            reason = self.watch_disk_space() => reason,
            never = self.prune_cache() => match never {},
            never = self.follow_the_logging_setting() => match never {},
            never = every(LRU_INTERVAL, || async { cache.cycle_lru() }) => match never {},
            never = every(CACHE_STATE_INTERVAL, || save_cache_state(cache, state)) => match never {},
            never = every(RECOUNT_INTERVAL, || recount_shared(cache, settings)) => match never {},
            never = every(FORGIVE_INTERVAL, || async { rpc.forgive_failed_server() }) => match never {},
            never = every(BLACKLIST_INTERVAL, || self.process_blacklist(BLACKLIST_WINDOW)) => {
                match never {}
            }
        }
    }

    pub(crate) async fn process_blacklist(&self, window: Duration) {
        info!("Retrieving list of blacklisted files...");
        let fileids = match self.rpc.blacklist(window).await {
            Ok(fileids) => fileids,
            Err(error) => {
                warn!("Failed to retrieve file blacklist, will try again later: {error}");
                return;
            }
        };
        let (cache, settings) = (self.cache.clone(), self.settings.read().clone());
        let deleting = blocking("Deleting the blacklisted files", move || {
            let (mut removed, mut absent) = (0u32, BTreeSet::new());
            for file in fileids.iter().filter_map(|fileid| HvFile::parse(fileid)) {
                match cache.delete(&file) {
                    Ok(true) => removed += 1,
                    Ok(false) => {
                        absent.insert(file.static_range());
                    }
                    Err(error) => warn!("Could not delete the blacklisted file {file}: {error}"),
                }
            }
            // 共用的缓存目录里，已经不在的可能是别的客户端照同一份黑名单先删掉的
            cache.recount_ranges(absent, &settings);
            removed
        });
        if let Some(removed) = deleting.await {
            info!("{removed} blacklisted files were removed.");
        }
    }

    async fn follow_the_logging_setting(&self) -> Infallible {
        loop {
            self.logs.write_out(!self.settings.read().disable_logging);
            tokio::time::sleep(LOGGING_INTERVAL).await;
        }
    }

    async fn report_alive(&self) -> String {
        let mut ticks = ticks(ALIVE_INTERVAL);
        loop {
            ticks.tick().await;
            match self.rpc.still_alive().await {
                Ok(()) => debug!("Successfully performed a stillAlive test for the server."),
                Err(RpcError::Rejected(code)) => {
                    match FATAL_REJECTIONS.iter().find(|(fatal, _)| code.starts_with(fatal)) {
                        Some((_, reason)) => return (*reason).to_owned(),
                        None => warn!("Failed stillAlive test: ({code}) - will retry later"),
                    }
                }
                Err(error) => warn!(
                    "Failed to connect to the server for the stillAlive test ({error}). This is probably a temporary connection problem."
                ),
            }
        }
    }

    async fn watch_clock_and_certificate(&self) -> String {
        let mut ticks = ticks(WATCH_INTERVAL);
        loop {
            ticks.tick().await;
            if self.settings.read().server_time_delta.unsigned_abs() > CLOCK_TOLERANCE {
                warn!(
                    "Your system time seems to be off by more than 24 hours. You should shut down the client and correct your system time to ensure correct operation."
                );
            }
            if certificate_expiring(self.server) {
                info!(
                    "The certificate is about to expire; requesting a new one from the server..."
                );
                // 换来的还是快到期的，多半是时钟不对。一时换不来的（网络、服务器的毛病），
                // 手上这张到期之前照常用，下一轮再换
                let renewed = self.server.refresh_certificate().await;
                let usable = if renewed {
                    !certificate_expiring(self.server)
                } else {
                    self.server.certificate_expiry() > unix_now()
                };
                if !usable {
                    return "Either the system clock is significantly wrong, or something has gone wrong with certificate renewal. Check your system clock and internet connection, then restart the client manually.".to_owned();
                }
                if !renewed {
                    warn!(
                        "The certificate could not be renewed; trying again in {} seconds.",
                        WATCH_INTERVAL.as_secs()
                    );
                }
            }
        }
    }

    async fn watch_disk_space(&self) -> String {
        let mut ticks = ticks(DISK_INTERVAL);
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

    fn disk_reserve(&self) -> Option<u64> {
        let settings = self.settings.read();
        let reserve = settings.disk_remaining_bytes.max(MIN_FREE_BYTES);
        (!settings.skip_free_space_check).then_some(reserve)
    }

    async fn prune_cache(&self) -> Infallible {
        loop {
            let limit = self.settings.read().disk_limit_bytes;
            let again = if limit == 0 {
                PRUNE_RETRY
            } else {
                // 磁盘上留给缓存的地方：现有的缓存加上剩余空间，再扣掉要留出的空间
                let free = self.disk_reserve().zip(fs4::free_space(self.cache_dir).ok());
                let room = free.map_or(u64::MAX, |(reserve, free)| {
                    self.cache.size_with_overhead().saturating_add(free).saturating_sub(reserve)
                });
                prune_once(self.cache.clone(), limit.min(room)).await
            };
            tokio::time::sleep(again).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::cache::roster::Roster;
    use crate::fetch::{Fetcher, Local};
    use crate::http::{Context, LocalLimits, MetricsAccess};
    use crate::logging;
    use crate::metrics::Metrics;
    use crate::rpc::mock::{
        ID, KEY, closed_addr, http_reply, param, rpc_client, serve_http, signed_ok,
    };
    use hath_protocol::sign::Credentials;
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use super::*;

    /// 用证书包 p12 起一个服务。
    async fn serving(
        p12: &[u8],
        rpc: &Arc<RpcClient>,
        cache: &Arc<Cache>,
        settings: &Arc<RwLock<Settings>>,
    ) -> Server {
        let context = Context {
            credentials: Credentials::new(ID, KEY).unwrap(),
            settings: settings.clone(),
            cache: cache.clone(),
            rpc: rpc.clone(),
            fetcher: Arc::new(Fetcher::new(None, Local::default()).unwrap()),
            temp_dir: std::env::temp_dir(),
            start_downloader: Arc::new(Notify::new()),
            server_header: false,
            sni_strict: false,
            metrics: Arc::new(Metrics::new()),
            metrics_access: MetricsAccess::Nobody,
            limits: LocalLimits::default(),
            quic: None,
        };
        Server::start(TcpListener::bind("127.0.0.1:0").await.unwrap(), p12, context).unwrap()
    }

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
        // 删掉第一个文件后线程停在一秒的暂停里；此时丢掉 future，它该立刻收手
        let pruning = tokio::spawn(prune_once(cache.clone(), cache.size_with_overhead() + 1));
        while cache.count() == 3 {
            tokio::task::yield_now().await;
        }
        pruning.abort();
        while Arc::strong_count(&cache) > 1 {
            tokio::task::yield_now().await;
        }
        assert_eq!(cache.count(), 2);
        // 线程崩了只记一句
        assert!(
            blocking("Panicking on purpose", || -> u8 { panic!("on purpose") }).await.is_none()
        );
    }

    #[tokio::test]
    async fn a_shared_cache_is_counted_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.apply("static_ranges", "0a1b").unwrap();
        let put = |serial: u8| {
            let file = HvFile::parse(&format!("0a1b{serial:036x}-10-jpg")).unwrap();
            let path = file.local_path(dir.path());
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, [0; 10]).unwrap();
        };
        put(1);
        // 没共用的缓存不去数：别的客户端放进来的文件它不知道
        let alone = Arc::new(Cache::open(dir.path(), &settings).unwrap());
        let mut cache = Cache::open(dir.path(), &settings).unwrap();
        Roster::join(dir.path(), ID + 1, [0x0a1b]).unwrap();
        cache.share(Roster::join(dir.path(), ID, settings.static_ranges()).unwrap());
        let (cache, settings) = (Arc::new(cache), RwLock::new(settings));
        put(2);
        recount_shared(&alone, &settings).await;
        recount_shared(&cache, &settings).await;
        assert_eq!((alone.count(), cache.count()), (1, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn upkeep_runs_its_chores_and_stops_on_fatal_rejection_disk_or_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("cache");
        let file = HvFile::parse(&format!("0a1b{:036x}-5-jpg", 1)).unwrap();
        let path = file.local_path(&cache_dir);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "hello").unwrap();
        let two_days_ago = std::time::SystemTime::now() - Duration::from_secs(2 * 86400);
        fs::File::open(&path).unwrap().set_modified(two_days_ago).unwrap();
        let kept = HvFile::parse(&format!("0a1b{:036x}-5-jpg", 2)).unwrap().local_path(&cache_dir);
        fs::write(&kept, "hello").unwrap();
        // 同一把钥匙签三张证书：一张能用
        let key = rcgen::KeyPair::generate().unwrap();
        let p12 = |params: rcgen::CertificateParams| {
            let cert = params.self_signed(&key).unwrap();
            let pfx = p12::PFX::new(cert.der(), &key.serialize_der(), None, KEY, "hath.network");
            pfx.unwrap().to_der()
        };
        let mut params = rcgen::CertificateParams::new(vec!["hath.network".to_owned()]).unwrap();
        let fresh = p12(params.clone());
        // 一张再过半天到期，一张早已过期
        params.not_after = (std::time::SystemTime::now() + Duration::from_secs(12 * 3600)).into();
        let soon = p12(params.clone());
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 2);
        let expired = p12(params);

        // 三种黑名单项：在缓存里的、不在的、路径上有个普通文件挡着删不掉的
        let blacklist =
            [file.to_string(), format!("{:040x}-1-jpg", 1), format!("1234{:036x}-1-jpg", 1)];
        let (alive, certs) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let (rpc_addr, _) = serve_http(move |head, _| match param(head, "act") {
            "still_alive" => match alive.fetch_add(1, Ordering::Relaxed) {
                0 => http_reply(200, signed_ok(&[])),
                1 => http_reply(200, "FAIL_TEMPORARY"),
                2..=4 => http_reply(500, ""),
                _ => http_reply(200, "FAIL_NOT_LOGGED_IN:extra"),
            },
            "get_blacklist" => http_reply(
                200,
                signed_ok(&[&blacklist[0], &blacklist[1], &blacklist[2], "not-a-file"]),
            ),
            // 头一回发来的证书不能用，第二回的能用
            "get_cert" if certs.fetch_add(1, Ordering::Relaxed) == 1 => http_reply(200, &fresh),
            _ => http_reply(200, signed_ok(&[])),
        })
        .await;

        let (rpc, settings) = rpc_client(rpc_addr);
        settings.write().apply("static_ranges", "0a1b").unwrap();
        settings.write().disk_limit_bytes = 1 << 40;
        let cache = Arc::new(Cache::open(&cache_dir, &settings.read()).unwrap());
        fs::write(cache_dir.join("12"), b"").unwrap();
        let rpc = Arc::new(rpc);
        let server = serving(&expired, &rpc, &cache, &settings).await;
        let logs = logging::test_logs();
        let unsaved = dir.path().join("missing").join("state");
        let upkeep = Upkeep {
            client_id: ID,
            settings: &settings,
            rpc: &rpc,
            cache: &cache,
            server: &server,
            cache_dir: &cache_dir,
            cache_state: &unsaved,
            logs: &logs,
        };
        // 证书过期又换不来新的时退出
        let reason = upkeep.watch_clock_and_certificate().await;
        assert!(reason.contains("certificate renewal"), "{reason}");

        // 时钟偏了只提醒；这回证书换成了，最后因为会话没了退出
        settings.write().server_time_delta = 100_000;
        let reason = upkeep.run().await;
        assert!(reason.contains("no longer has a session"), "{reason}");
        assert!(!certificate_expiring(&server) && path.exists());

        // 剩余空间连要留出的都不够时淘汰最旧的文件
        settings.write().disk_remaining_bytes = u64::MAX;
        let pruning = tokio::time::timeout(Duration::from_millis(500), upkeep.prune_cache());
        assert!(pruning.await.is_err() && !path.exists() && kept.exists());
        settings.write().disk_remaining_bytes = 0;
        fs::write(&path, "hello").unwrap();
        upkeep.process_blacklist(BLACKLIST_WINDOW).await;
        assert!(!path.exists());
        save_cache_state(&cache, &dir.path().join("state")).await;
        assert!(dir.path().join("state").exists());

        // 证书快到期、新的一时换不来：手上这张到期之前照常跑，每一轮再去换
        let soon = serving(&soon, &rpc, &cache, &settings).await;
        let patient = Upkeep { server: &soon, ..upkeep };
        let watching =
            tokio::time::timeout(3 * WATCH_INTERVAL, patient.watch_clock_and_certificate());
        assert!(certificate_expiring(&soon) && watching.await.is_err());

        // 连不上服务器时照常跑够长周期的任务，直到剩余空间不够才退出
        settings.write().disk_limit_bytes = 0;
        let (unreachable, _) = rpc_client(closed_addr());
        let offline = Upkeep { rpc: &unreachable, ..upkeep };
        let shrink = async {
            tokio::time::sleep(BLACKLIST_INTERVAL).await;
            settings.write().disk_remaining_bytes = u64::MAX;
        };
        let (reason, ()) = tokio::join!(offline.run(), shrink);
        assert!(reason.contains("free disk space has dropped below"), "{reason}");

        // 查不了或不查剩余空间时照常往下走
        let gone = dir.path().join("gone");
        let blind = Upkeep { cache_dir: &gone, ..upkeep };
        assert!(tokio::time::timeout(2 * DISK_INTERVAL, blind.watch_disk_space()).await.is_err());
        settings.write().skip_free_space_check = true;
        assert!(tokio::time::timeout(2 * DISK_INTERVAL, upkeep.watch_disk_space()).await.is_err());
    }
}

//! 周期性的后台维护：保活、时钟/证书/磁盘检查、缓存淘汰、最近访问表轮转与黑名单。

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
const FORGIVE_INTERVAL: Duration = Duration::from_secs(4 * 3600);
const BLACKLIST_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const BLACKLIST_WINDOW: Duration = Duration::from_secs(12 * 3600);
const CERTIFICATE_MARGIN: i64 = 86400;
const CLOCK_TOLERANCE: u64 = 86400;
const MIN_FREE_BYTES: u64 = 104_857_600;
const PRUNE_RETRY: Duration = Duration::from_secs(60);

/// 在阻塞线程里淘汰一轮；等它的 future 被丢掉后，线程在下一次暂停时立刻收手。
async fn prune_once(cache: Arc<Cache>, limit: u64) -> Duration {
    let (_stop, stopped) = mpsc::channel::<()>();
    let pruning = tokio::task::spawn_blocking(move || {
        let on_pause = &mut |pause| stopped.recv_timeout(pause) == Err(RecvTimeoutError::Timeout);
        cache.prune(limit, on_pause)
    });
    pruning.await.unwrap_or_else(|error| {
        warn!("Pruning the cache failed: {error}");
        PRUNE_RETRY
    })
}

pub(crate) fn certificate_expiring(server: &Server) -> bool {
    server.certificate_expiry() < unix_now().saturating_add(CERTIFICATE_MARGIN)
}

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

fn fatal_rejection(code: &str) -> Option<&'static str> {
    if code.starts_with("TERM_BAD_NETWORK") {
        Some(
            "Client is shutting down since the network is misconfigured; correct firewall/forwarding settings then restart the client.",
        )
    } else if code.starts_with("FAIL_NOT_LOGGED_IN") {
        Some(
            "The server no longer has a session for this client; start the client again to log in.",
        )
    } else {
        None
    }
}

fn room_for_cache(cache_size: u64, free: u64, reserve: u64) -> u64 {
    cache_size.saturating_add(free).saturating_sub(reserve)
}

fn every(period: Duration) -> Interval {
    let mut interval = interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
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

    fn disk_reserve(&self) -> Option<u64> {
        let settings = self.settings.read();
        let reserve = settings.disk_remaining_bytes.max(MIN_FREE_BYTES);
        (!settings.skip_free_space_check).then_some(reserve)
    }

    fn room_on_disk(&self) -> u64 {
        let free = self.disk_reserve().zip(fs4::free_space(self.cache_dir).ok());
        free.map_or(u64::MAX, |(reserve, free)| {
            room_for_cache(self.cache.size_with_overhead(), free, reserve)
        })
    }

    async fn prune_cache(&self) -> Infallible {
        loop {
            let limit = self.settings.read().disk_limit_bytes;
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::fetch::{Fetcher, Local};
    use crate::http::{Context, LocalLimits, MetricsAccess};
    use crate::logging;
    use crate::metrics::Metrics;
    use crate::rpc::mock::{
        ID, KEY, closed_addr, http_reply, issue_p12, param, rpc_client, serve_http, signed_ok,
    };
    use hath_protocol::sign::{Credentials, sha1_hex};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use super::*;

    fn test_server(
        rpc: Arc<RpcClient>,
        cache: Arc<Cache>,
        settings: Arc<RwLock<Settings>>,
        temp_dir: &Path,
        expired: bool,
    ) -> Server {
        let p12 = if expired {
            let mut params =
                rcgen::CertificateParams::new(vec!["hath.network".to_owned()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2020, 1, 2);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            p12::PFX::new(cert.der(), &key.serialize_der(), None, KEY, "hath.network")
                .unwrap()
                .to_der()
        } else {
            issue_p12(KEY)
        };
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(std_listener).unwrap();
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let ctx = Context {
            credentials: Credentials::new(ID, KEY).unwrap(),
            settings,
            cache,
            rpc,
            fetcher,
            temp_dir: temp_dir.to_owned(),
            start_downloader: Arc::new(Notify::new()),
            server_header: false,
            sni_strict: false,
            metrics: Arc::new(Metrics::new()),
            metrics_access: MetricsAccess::Nobody,
            limits: LocalLimits::default(),
            quic: None,
        };
        Server::start(listener, &p12, ctx).unwrap()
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
        let limit = cache.size_with_overhead() + 1;

        // 删掉第一个文件后线程停在一秒的暂停里；此时丢掉 future，它该立刻收手
        tokio::select! {
            _ = prune_once(cache.clone(), limit) => panic!("all three files went without a pause"),
            () = async { while cache.count() == 3 { tokio::task::yield_now().await } } => {}
        }
        while Arc::strong_count(&cache) > 1 {
            tokio::task::yield_now().await;
        }
        assert_eq!(cache.count(), 2);
    }

    #[test]
    fn room_for_cache_and_fatal_rejections() {
        const GIB: u64 = 1 << 30;
        assert_eq!(room_for_cache(50 * GIB, 10 * GIB, GIB), 59 * GIB);
        assert_eq!(room_for_cache(50 * GIB, GIB / 2, GIB), 50 * GIB - GIB / 2);
        assert_eq!(room_for_cache(GIB / 4, GIB / 4, GIB), 0);
        assert_eq!(room_for_cache(u64::MAX, GIB, 0), u64::MAX);

        assert!(fatal_rejection("TERM_BAD_NETWORK").is_some());
        assert!(fatal_rejection("FAIL_NOT_LOGGED_IN").is_some());
        assert!(fatal_rejection("FAIL_NOT_LOGGED_IN:extra").is_some());
        assert_eq!(fatal_rejection("FAIL_CONNECT_TEST"), None);
        assert_eq!(fatal_rejection(""), None);
    }

    #[tokio::test(start_paused = true)]
    async fn upkeep_runs_periodic_tasks_and_stops_on_fatal_or_disk_or_cert() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("cache");
        let temp_dir = dir.path().join("tmp");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&temp_dir).unwrap();

        let content = "hello";
        let fileid = format!("{}-{}-jpg", sha1_hex(content), content.len());
        let file = HvFile::parse(&fileid).unwrap();
        let path = file.local_path(&cache_dir);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();
        // 三种黑名单项：在缓存里的、不在的、路径上有个普通文件挡着删不掉的
        let blacklist =
            [fileid.clone(), format!("{:040x}-1-jpg", 1), format!("1234{:036x}-1-jpg", 1)];
        let (rpc_addr, _) = serve_http(move |head, _| match param(head, "act") {
            "still_alive" => match calls_srv.fetch_add(1, Ordering::Relaxed) {
                0 => http_reply(200, signed_ok(&[])),
                1 => http_reply(200, "FAIL_TEMPORARY"),
                2..=4 => http_reply(500, ""),
                _ => http_reply(200, "FAIL_NOT_LOGGED_IN"),
            },
            "get_blacklist" => http_reply(
                200,
                signed_ok(&[&blacklist[0], &blacklist[1], &blacklist[2], "not-a-file"]),
            ),
            _ => http_reply(200, signed_ok(&[])),
        })
        .await;

        let (rpc, settings) = rpc_client(rpc_addr);
        settings.write().apply("static_ranges", &format!("{:04x}", file.static_range())).unwrap();
        settings.write().server_time_delta = 100_000;
        settings.write().disk_limit_bytes = 1 << 40;
        let cache = Arc::new(Cache::open(&cache_dir, &settings.read()).unwrap());
        assert_eq!(cache.count(), 1);
        fs::write(cache_dir.join("12"), b"").unwrap();

        let rpc = Arc::new(rpc);
        let server = test_server(rpc.clone(), cache.clone(), settings.clone(), &temp_dir, false);
        assert!(!certificate_expiring(&server));

        let logs = logging::test_logs();
        let state_file = dir.path().join("state");
        let upkeep = Upkeep {
            client_id: ID,
            settings: &settings,
            rpc: &rpc,
            cache: &cache,
            server: &server,
            cache_dir: &cache_dir,
            cache_state: &state_file,
            logs: &logs,
        };
        let reason = upkeep.run().await;
        assert!(reason.contains("no longer has a session"), "{reason}");
        assert!(state_file.exists());

        // 其余的周期任务单独跑，免得 run 里跑出三百多次清单落盘。
        let _ = tokio::time::timeout(
            FORGIVE_INTERVAL + Duration::from_secs(1),
            upkeep.forgive_rpc_servers(),
        )
        .await;
        let _ = tokio::time::timeout(
            BLACKLIST_INTERVAL + Duration::from_secs(1),
            upkeep.clear_blacklisted(),
        )
        .await;
        assert_eq!(cache.count(), 0);
        let _ = tokio::time::timeout(
            WATCH_INTERVAL + Duration::from_secs(1),
            upkeep.watch_clock_and_certificate(),
        )
        .await;
        let _ =
            tokio::time::timeout(DISK_INTERVAL + Duration::from_secs(1), upkeep.watch_disk_space())
                .await;

        // 清单保存失败，以及黑名单的 RPC 失败。
        save_cache_state(&cache, &dir.path().join("missing/state")).await;
        let (bad_rpc, _) = rpc_client(closed_addr());
        let bad_upkeep = Upkeep { rpc: &bad_rpc, ..upkeep };
        bad_upkeep.process_blacklist(Duration::from_secs(10)).await;

        // 缓存目录查不了剩余空间：只警告，照常往下走。
        let gone = dir.path().join("gone");
        let blind = Upkeep { cache_dir: &gone, ..upkeep };
        let waiting =
            tokio::time::timeout(DISK_INTERVAL + Duration::from_secs(1), blind.watch_disk_space());
        assert!(waiting.await.is_err());

        // 磁盘空间不足而退出。
        settings.write().disk_remaining_bytes = u64::MAX;
        let reason = upkeep.watch_disk_space().await;
        assert!(reason.contains("free disk space has dropped below"), "{reason}");
        settings.write().skip_free_space_check = true;
        assert!(
            tokio::time::timeout(Duration::from_secs(301), upkeep.watch_disk_space())
                .await
                .is_err()
        );

        // 证书过期而退出。
        let exp_server = test_server(rpc.clone(), cache.clone(), settings.clone(), &temp_dir, true);
        assert!(certificate_expiring(&exp_server));
        let exp_upkeep = Upkeep { server: &exp_server, ..upkeep };
        let reason = exp_upkeep.watch_clock_and_certificate().await;
        assert!(reason.contains("certificate renewal"), "{reason}");
    }
}

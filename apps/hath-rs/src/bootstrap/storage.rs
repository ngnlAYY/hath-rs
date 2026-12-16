//! Directory setup/locking, leftover cleanup, cache loading/scanning, and capacity verification.

use std::fs::{self, TryLockError};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::cache::Cache;
use crate::cache::roster::{self, ROSTER_DIR, Roster};
use crate::http::TEMP_FILE_PREFIX;
use hath_protocol::settings::Settings;
use parking_lot::RwLock;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::Fallible;
use super::cli::Options;

const PERSISTENT_CACHE_FILES: [&str; 3] = ["pcache_info", "pcache_ages", "pcache_lru"];
const CACHE_STATE_FILE: &str = "hath-rs_cache_state";
const UNEXPECTED_CACHE_GRACE: Duration = Duration::from_secs(30);
const LOW_DISK: u64 = 100 * 1024 * 1024;
const GIB: u64 = 1 << 30;
const FOREGROUND_SCAN_WORKERS: usize = 16;
const BACKGROUND_SCAN_WORKERS: usize = 4;

pub(super) type Scan = JoinHandle<()>;

fn directories(options: &Options) -> [&PathBuf; 5] {
    [
        &options.data_dir,
        &options.cache_dir,
        &options.temp_dir,
        &options.download_dir,
        &options.log_dir,
    ]
}

pub(super) fn create_directories(options: &Options) -> Fallible {
    for dir in directories(options) {
        fs::create_dir_all(dir).map_err(|error| {
            format!(
                "Could not create the directory {}: {error}. Check file access permissions and free disk space.",
                dir.display()
            )
        })?;
    }
    Ok(())
}

/// 五个目录各占一把锁。`--shared-cache` 时缓存目录占的是共享锁：同样带着它的客户端进得来，没带的进不来。
pub(super) fn occupy_directories(options: &Options) -> Result<Vec<fs::File>, String> {
    let mut occupied = Vec::new();
    let mut identities = Vec::new();
    let is_cache = |dir: &PathBuf| std::ptr::eq(dir, &options.cache_dir);
    let mut dirs = directories(options);
    // 共用的缓存目录放到最后占：它若同另外四个里的哪一个是同一个目录，那时已经独占着了
    dirs.sort_by_key(|dir| options.shared_cache && is_cache(dir));
    for dir in dirs {
        let opened = fs::File::open(dir).and_then(|handle| Ok((handle.metadata()?, handle)));
        let locked = opened.map_err(TryLockError::Error).and_then(|(metadata, handle)| {
            let identity = (metadata.dev(), metadata.ino());
            if !identities.contains(&identity) {
                if options.shared_cache && is_cache(dir) {
                    handle.try_lock_shared()?;
                } else {
                    handle.try_lock()?;
                }
                identities.push(identity);
                occupied.push(handle);
            }
            Ok(())
        });
        let Err(failure) = locked else { continue };
        let hint = if is_cache(dir) {
            " A cache directory can be shared when every client that uses it is started with --shared-cache."
        } else {
            ""
        };
        return Err(match failure {
            TryLockError::WouldBlock => format!(
                "The directory {} is in use by another running client; refusing to start, because clients that share a directory delete or overwrite each other's files.{hint}",
                dir.display()
            ),
            TryLockError::Error(error) => format!(
                "Could not lock the directory {} ({error}); refusing to start, because nothing would keep a second client out of it.",
                dir.display()
            ),
        });
    }
    Ok(occupied)
}

pub(super) fn cache_state_file(options: &Options) -> PathBuf {
    options.data_dir.join(CACHE_STATE_FILE)
}

/// `--shared-cache` 时在缓存目录的名册里登记。没给它而名册里有别的客户端，就不启动：
/// 照独占的办法清点，会把它们的文件当成不该留的删掉。
fn enroll(options: &Options, settings: &Settings, client_id: u32) -> Fallible<Option<Roster>> {
    let dir = options.cache_dir.display();
    let unreadable =
        |error| format!("Could not look up which clients share the cache directory {dir}: {error}");
    if !options.shared_cache {
        if !roster::others(&options.cache_dir, client_id).map_err(unreadable)?.is_empty() {
            return Err(format!(
                "The cache directory {dir} is shared: other clients are registered in {dir}/{ROSTER_DIR}, and without --shared-cache this client would delete their files.\n\
                 Start it with --shared-cache, or delete {dir}/{ROSTER_DIR} if no other client uses this cache any more."
            )
            .into());
        }
        return Ok(None);
    }
    let roster =
        Roster::join(&options.cache_dir, client_id, settings.static_ranges()).map_err(|error| {
            format!("Could not register in the shared cache directory {dir}: {error}")
        })?;
    let others = roster.others().map_err(unreadable)?;
    let ours = settings.static_ranges();
    let both = ours.filter(|range| others.iter().any(|theirs| theirs.contains(range))).count();
    info!(
        "Cache: {dir} is shared. Other clients registered there: {}. Static ranges of this client that one of them has as well: {both} of {}",
        others.len(),
        settings.static_range_count
    );
    if roster.leaving() > 0 {
        info!(
            "Cache: static ranges no longer assigned to this client: {}. Their files are deleted unless another client has them",
            roster.leaving()
        );
    }
    Ok(Some(roster))
}

pub(super) async fn open_cache(
    options: &Options,
    settings: &Arc<RwLock<Settings>>,
    client_id: u32,
) -> Fallible<(Arc<Cache>, Scan)> {
    clear_leftovers(options);

    let snapshot = settings.read().clone();
    let roster = enroll(options, &snapshot, client_id)?;
    let entries = fs::read_dir(&options.cache_dir)?.count();
    // 共用的缓存目录里本来就有别的客户端的目录，清点也不动它们：不用等
    if roster.is_none()
        && u64::try_from(entries).unwrap_or(u64::MAX) > u64::from(snapshot.static_range_count)
    {
        warn!(
            "WARNING: There are {entries} directories in the cache directory, but the server has only assigned us {} static ranges.",
            snapshot.static_range_count
        );
        warn!("If this is NOT expected, please close H@H with Ctrl+C before this timeout expires.");
        warn!("Waiting 30 seconds before proceeding with cache cleanup...");
        tokio::time::sleep(UNEXPECTED_CACHE_GRACE).await;
    }

    let dir = options.cache_dir.clone();
    let state_file = (!options.rescan_cache).then(|| cache_state_file(options));
    let low_disk = fs4::free_space(&options.cache_dir).is_ok_and(|free| free < LOW_DISK);
    if low_disk {
        warn!("Less than 100 MiB of disk space is left; loading the whole cache before serving.");
    }
    let foreground = low_disk || (snapshot.verify_cache && !options.force_background_scan);
    let (cache, snapshot) = tokio::task::spawn_blocking(move || {
        let mut cache = match &state_file {
            Some(state_file) => Cache::resume(&dir, &snapshot, state_file)?,
            None => Cache::new(&dir, &snapshot)?,
        };
        if let Some(roster) = roster {
            cache.share(roster);
        }
        if foreground {
            cache.scan(&snapshot, FOREGROUND_SCAN_WORKERS);
        } else {
            while cache.count() < 1 && cache.scan_next(&snapshot) {}
        }
        io::Result::Ok((cache, snapshot))
    })
    .await??;
    if cache.count() < 1 && snapshot.static_range_count > 20 {
        return Err(format!(
            "This client has static ranges assigned to it, but the cache is empty. Check file permissions and file system integrity.\n\
             If the cache has been deleted or is otherwise lost, you have to manually reset your static ranges from the H@H settings page.\n\
             https://e-hentai.org/hentaiathome.php?cid={client_id}"
        )
        .into());
    }
    let cache = Arc::new(cache);
    let (scanned, settings) = (cache.clone(), settings.clone());
    let scanning = tokio::task::spawn_blocking(move || {
        if !foreground {
            scanned.scan_following(|| settings.read().clone(), BACKGROUND_SCAN_WORKERS);
        }
    });
    Ok((cache, scanning))
}

pub(super) async fn watch_scan(
    scanning: Scan,
    cache_dir: &Path,
    cache: &Cache,
    settings: &RwLock<Settings>,
    client_id: u32,
) -> String {
    if let Err(error) = scanning.await {
        return format!("Loading the cache failed: {error}");
    }
    // 读锁只在 if let 里拿着，不带进下面永远等着的 pending
    if let Err(reason) = check_capacity(cache_dir, cache, &settings.read(), client_id) {
        return reason;
    }
    std::future::pending().await
}

fn clear_leftovers(options: &Options) {
    match fs::read_dir(&options.temp_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(TEMP_FILE_PREFIX) {
                    remove(&entry.path());
                }
            }
        }
        Err(error) => warn!("Could not list the directory {}: {error}", options.temp_dir.display()),
    }
    for name in PERSISTENT_CACHE_FILES {
        remove(&options.data_dir.join(name));
    }
}

fn remove(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => debug!("Deleted the leftover file {}", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => warn!("Could not delete the leftover file {}: {error}", path.display()),
    }
}

fn check_capacity(
    cache_dir: &Path,
    cache: &Cache,
    settings: &Settings,
    client_id: u32,
) -> Result<(), String> {
    if settings.skip_free_space_check {
        return Ok(());
    }
    let measured = |space: io::Result<u64>| {
        space.map_err(|error| {
            format!("Could not measure the disk space at {}: {error}", cache_dir.display())
        })
    };
    let free = measured(fs4::free_space(cache_dir))?;
    let used = cache.size_with_overhead();
    if free < settings.disk_limit_bytes.saturating_sub(used) {
        return Err(format!(
            "The storage device does not have enough space available for the set maximum cache size.\n\
             The maximum cache size is set to {} GiB, and the total disk space currently available for the cache is {} GiB.\n\
             Free up space for H@H, or reduce the cache size from the H@H settings page:\n\
             https://e-hentai.org/hentaiathome.php?cid={client_id}",
            settings.disk_limit_bytes.div_ceil(GIB),
            free.saturating_add(used) / GIB
        ));
    }
    if free < measured(fs4::total_space(cache_dir))? / 10 {
        info!(
            "WARNING: The storage device used for the cache has less than 10% free space. This is fine for SSDs, but if this is a HDD, 10-15% free space is necessary to avoid file fragmentation issues."
        );
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::BTreeSet;

    use crate::rpc::mock::ID;
    use hath_protocol::hvfile::HvFile;
    use hath_protocol::sign::sha1_hex;

    use super::*;

    pub(in super::super) fn options_in(dir: &Path) -> Options {
        let mut options = Options::default();
        options.data_dir = dir.join("data");
        options.cache_dir = dir.join("cache");
        options.temp_dir = dir.join("tmp");
        options.download_dir = dir.join("download");
        options.log_dir = dir.join("log");
        create_directories(&options).unwrap();
        options
    }

    fn stocked_file(serial: u16) -> (HvFile, String) {
        let content = serial.to_string();
        let fileid = format!("{}-{}-jpg", sha1_hex(&content), content.len());
        (HvFile::parse(&fileid).unwrap(), content)
    }

    /// 缓存目录里放上 `count` 个文件，返回把它们所在的 static range 都分给了本客户端的设置。
    fn stocked(options: &Options, count: u16) -> Arc<RwLock<Settings>> {
        let mut ranges = BTreeSet::new();
        for serial in 0..count {
            let (file, content) = stocked_file(serial);
            let path = file.local_path(&options.cache_dir);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
            ranges.insert(format!("{:04x}", file.static_range()));
        }
        let mut settings = Settings::default();
        settings.apply("static_ranges", &ranges.into_iter().collect::<Vec<_>>().join(";")).unwrap();
        Arc::new(RwLock::new(settings))
    }

    #[test]
    fn a_directory_in_use_by_another_client_keeps_this_one_from_starting() {
        let dir = tempfile::tempdir().unwrap();
        let mut bad = options_in(&dir.path().join("bad"));
        bad.log_dir = bad.data_dir.join("file");
        fs::write(&bad.log_dir, "x").unwrap();
        assert!(create_directories(&bad).is_err());

        let first = options_in(&dir.path().join("first"));
        let occupied = occupy_directories(&first).unwrap();
        assert_eq!(occupied.len(), 5);
        for shared in directories(&first) {
            let mut second = options_in(&dir.path().join("second"));
            second.log_dir.clone_from(shared);
            let refusal = occupy_directories(&second).unwrap_err();
            assert!(refusal.contains("in use by another running client"), "{refusal}");
        }
        drop(occupied);
        // 并行的测试恰好在 fork 与 exec 之间时，子进程会短暂继承 flock 的句柄：稍等重试。
        let reopened = (0..50).find_map(|_| {
            std::thread::sleep(Duration::from_millis(2));
            occupy_directories(&first).ok()
        });
        assert_eq!(reopened.unwrap().len(), 5);
        // 套在别的客户端目录里的不算同一个
        for around in [&first.cache_dir, &first.temp_dir] {
            assert_eq!(occupy_directories(&options_in(&around.join("inner"))).unwrap().len(), 5);
        }
        // 同一个目录给了两回只锁一次
        let mut twice = options_in(&dir.path().join("twice"));
        twice.temp_dir.clone_from(&twice.data_dir);
        assert_eq!(occupy_directories(&twice).unwrap().len(), 4);
        // 目录不见了：用一组没锁过的目录，理由同上
        let mut gone = options_in(&dir.path().join("gone"));
        gone.temp_dir = dir.path().join("missing");
        let refusal = occupy_directories(&gone).unwrap_err();
        assert!(refusal.starts_with("Could not lock the directory"), "{refusal}");

        // --shared-cache：缓存目录几个客户端一起占，没带它的进不来，反过来也一样
        let sharing = |name: &str, cache_dir: &Path| {
            let mut options = options_in(&dir.path().join(name));
            options.cache_dir = cache_dir.to_owned();
            options.shared_cache = true;
            options
        };
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let held = [sharing("a", &shared), sharing("b", &shared)].map(|o| occupy_directories(&o));
        assert_eq!(held.map(|occupied| occupied.unwrap().len()), [5, 5]);
        let third = sharing("c", &shared);
        let _held = occupy_directories(&third).unwrap();
        let mut keeping = sharing("d", &shared);
        keeping.shared_cache = false;
        let alone = options_in(&dir.path().join("alone"));
        let _kept = occupy_directories(&alone).unwrap();
        for options in [&keeping, &sharing("e", &alone.cache_dir)] {
            let refusal = occupy_directories(options).unwrap_err();
            assert!(refusal.ends_with("is started with --shared-cache."), "{refusal}");
        }
        // 另外四个目录照旧一人一份
        let mut crowding = sharing("f", &shared);
        crowding.temp_dir.clone_from(&third.temp_dir);
        let refusal = occupy_directories(&crowding).unwrap_err();
        assert!(refusal.ends_with("each other's files."), "{refusal}");
        // 共用的缓存目录同别的目录是同一个时，它就是独占的
        let mut twin = sharing("g", &dir.path().join("twin"));
        twin.temp_dir.clone_from(&twin.cache_dir);
        fs::create_dir(&twin.cache_dir).unwrap();
        let _twin = occupy_directories(&twin).unwrap();
        assert!(occupy_directories(&sharing("h", &twin.cache_dir)).is_err());
    }

    #[tokio::test]
    async fn the_cache_is_counted_and_only_our_leftovers_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(&dir.path().join("bg"));
        let settings = stocked(&options, 30);
        let kept = [options.data_dir.join("client_login"), options.temp_dir.join("other")];
        let leftovers = [
            options.data_dir.join("pcache_info"),
            options.temp_dir.join(format!("{TEMP_FILE_PREFIX}123")),
        ];
        for path in kept.iter().chain(&leftovers) {
            fs::write(path, "x").unwrap();
        }
        // 在后台清点：开始服务时手上至少有一个
        let (cache, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        assert!(kept.iter().all(|p| p.exists()) && !leftovers.iter().any(|p| p.exists()));
        assert!(cache.count() >= 1);
        scanning.await.unwrap();
        assert_eq!(cache.count(), 30);
        // --verify-cache：清点完才开始
        let options = options_in(&dir.path().join("fg"));
        let settings = stocked(&options, 20);
        settings.write().apply("verify_cache", "true").unwrap();
        assert_eq!(open_cache(&options, &settings, ID).await.unwrap().0.count(), 20);

        // 上回存下的清单照信；--rescan-cache 才一个个看过，坏了的删掉
        let mut options = options_in(&dir.path().join("rescan"));
        let settings = stocked(&options, 11);
        let (cache, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        scanning.await.unwrap();
        cache.save(&cache_state_file(&options)).unwrap();
        let cut_short = stocked_file(10).0.local_path(&options.cache_dir);
        fs::write(&cut_short, "1").unwrap();
        let (cache, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        scanning.await.unwrap();
        assert_eq!(cache.count(), 11);
        options.rescan_cache = true;
        let (cache, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        scanning.await.unwrap();
        assert_eq!(cache.count(), 10);
        assert!(!cut_short.exists());

        // 分了 static range 却什么也没有：不启动
        let mut options = options_in(&dir.path().join("empty"));
        let settings = stocked(&options, 21);
        fs::remove_dir_all(&options.cache_dir).unwrap();
        fs::create_dir(&options.cache_dir).unwrap();
        options.temp_dir = dir.path().join("missing");
        let error = open_cache(&options, &settings, ID).await.err().unwrap().to_string();
        assert!(error.contains("the cache is empty"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn unexpected_directories_get_a_grace_period_and_a_full_disk_stops_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(&dir.path().join("grace"));
        fs::create_dir_all(options.cache_dir.join("0a")).unwrap();
        let settings = Arc::new(RwLock::new(Settings::default()));
        let started = tokio::time::Instant::now();
        let (cache, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        assert!(started.elapsed() >= UNEXPECTED_CACHE_GRACE);
        settings.write().apply("skip_free_space_check", "true").unwrap();
        let watching = watch_scan(scanning, &options.cache_dir, &cache, &settings, ID);
        assert!(tokio::time::timeout(Duration::from_secs(10), watching).await.is_err());

        let options = options_in(&dir.path().join("cap"));
        let settings = stocked(&options, 2);
        let (cache, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        let watching = watch_scan(scanning, &options.cache_dir, &cache, &settings, ID);
        assert!(tokio::time::timeout(Duration::from_secs(3600), watching).await.is_err());
        let (_, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        settings.write().apply("disklimit_bytes", &(u64::MAX / 2).to_string()).unwrap();
        let reason = watch_scan(scanning, &options.cache_dir, &cache, &settings, ID).await;
        assert!(reason.contains("does not have enough space"), "{reason}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_shared_cache_directory_takes_only_clients_that_share() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options_in(dir.path());
        let settings = stocked(&options, 2);
        let (foreign, content) = stocked_file(9);
        let foreign = foreign.local_path(&options.cache_dir);
        fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        fs::write(&foreign, content).unwrap();
        let refused = async |options: &Options, said: &str| {
            let refusal = open_cache(options, &settings, ID).await.err().unwrap().to_string();
            assert!(refusal.contains(said), "{refusal}");
        };
        // 名册里有别的客户端：没带 --shared-cache 的不启动
        let entry = |id: u32| options.cache_dir.join(ROSTER_DIR).join(id.to_string());
        Roster::join(&options.cache_dir, ID + 1, [0x0a00]).unwrap();
        Roster::join(&options.cache_dir, ID, [0x0d00]).unwrap();
        refused(&options, "without --shared-cache").await;
        // 带了的登记上，别的客户端的文件不动，也不用等那 30 秒
        options.shared_cache = true;
        let started = tokio::time::Instant::now();
        let (cache, scanning) = open_cache(&options, &settings, ID).await.unwrap();
        scanning.await.unwrap();
        assert!(started.elapsed() < UNEXPECTED_CACHE_GRACE && cache.is_shared());
        assert!(cache.count() == 2 && foreign.exists());
        assert!(fs::read_to_string(entry(ID)).unwrap().ends_with("leaving=\n"));
        // 名册读不了、登记不上都不启动
        fs::write(entry(ID + 1), "ranges=zz").unwrap();
        refused(&options, "Could not look up which clients share").await;
        options.shared_cache = false;
        refused(&options, "Could not look up which clients share").await;
        options.shared_cache = true;
        fs::write(entry(ID), "ranges=zz").unwrap();
        refused(&options, "Could not register in the shared cache directory").await;
    }
}

//! 磁盘上的东西：程序用到的目录、上次运行的残留、缓存的清点，以及放不放得下的检查。

use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hath_cache::Cache;
use hath_http::TEMP_FILE_PREFIX;
use hath_protocol::settings::Settings;
use parking_lot::RwLock;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::cli::Options;

/// 官方客户端退出时留在数据目录里的缓存清单。
const PERSISTENT_CACHE_FILES: [&str; 3] = ["pcache_info", "pcache_ages", "pcache_lru"];

/// 本程序自己的缓存清单，也在数据目录里。
const CACHE_STATE_FILE: &str = "hath-rs_cache_state";

/// 缓存目录里的东西比分配到的 static range 还多时，留这么久给用户反悔。
const UNEXPECTED_CACHE_GRACE: Duration = Duration::from_secs(30);

/// 磁盘的剩余空间不到这么多，就算快满了，与 hath-rust 一致。
const LOW_DISK: u64 = 100 * 1024 * 1024;

const GIB: u64 = 1 << 30;

/// 清点完才开始服务的时候，同时清点这么多个目录，与 hath-rust 一致。
const FOREGROUND_SCAN_WORKERS: usize = 16;

/// 一边服务一边清点的时候，同时清点这么多个目录，与 hath-rust 一致：磁盘要让着来要文件的人。
const BACKGROUND_SCAN_WORKERS: usize = 4;

/// 缓存在后台进行的那部分清点。
pub(super) type Scan = JoinHandle<io::Result<()>>;

/// 程序用的五个目录。
fn directories(options: &Options) -> [&PathBuf; 5] {
    [
        &options.data_dir,
        &options.cache_dir,
        &options.temp_dir,
        &options.download_dir,
        &options.log_dir,
    ]
}

/// 建好程序要用的几个目录。
pub(super) fn create_directories(options: &Options) -> Result<(), Box<dyn Error>> {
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

/// 占住程序用的五个目录，直到返回的东西被丢弃。哪一个正被另一个运行着的客户端占着，或者
/// 占不住，就不该启动：两个客户端共用数据、缓存或者临时文件的目录，清点和收拾的时候删掉的是
/// 对方的文件；共用下载或者日志的目录，写的是同一批文件。锁加在目录本身上，目录里不多出东西；
/// 进程一没，锁也就没了。
///
/// 只管同一个目录，不管一个套在另一个里面的：别人的目录落在自己的目录里时，清点和收拾都不
/// 碰它。
#[cfg(unix)]
pub(super) fn occupy_directories(options: &Options) -> Result<Vec<fs::File>, String> {
    use std::fs::TryLockError;
    use std::os::unix::fs::MetadataExt;

    let mut occupied = Vec::new();
    let mut identities = Vec::new();
    for dir in directories(options) {
        let opened = fs::File::open(dir).and_then(|handle| {
            let metadata = handle.metadata()?;
            Ok((handle, (metadata.dev(), metadata.ino())))
        });
        let locked = opened.map_err(TryLockError::Error).and_then(|(handle, identity)| {
            // 一个目录身兼两职时只占一次：再占一次，挡住的是自己
            if !identities.contains(&identity) {
                handle.try_lock()?;
                identities.push(identity);
                occupied.push(handle);
            }
            Ok(())
        });
        match locked {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "The directory {} is in use by another running client; refusing to start, because clients that share a directory delete or overwrite each other's files.",
                    dir.display()
                ));
            }
            Err(TryLockError::Error(error)) => {
                return Err(format!(
                    "Could not lock the directory {} ({error}); refusing to start, because nothing would keep a second client out of it.",
                    dir.display()
                ));
            }
        }
    }
    Ok(occupied)
}

/// 缓存的清单存在哪里。
pub(super) fn cache_state_file(options: &Options) -> PathBuf {
    options.data_dir.join(CACHE_STATE_FILE)
}

/// 打开缓存，开始清点。只能在登录之后调用：清点时要用服务器下发的 static range。
///
/// 清点到见着第一个文件就返回，这时缓存已经能用；余下的在后台接着做，交给 watch_scan 去等。
/// 要核对文件内容时则与官方客户端一样全部核对完才返回，除非用户说了放到后台；磁盘快满时
/// 也清点完才返回。
pub(super) async fn open_cache(
    options: &Options,
    settings: &Arc<RwLock<Settings>>,
    client_id: u32,
) -> Result<(Arc<Cache>, Scan), Box<dyn Error>> {
    clear_leftovers(options);

    let snapshot = settings.read().clone();
    let entries = fs::read_dir(&options.cache_dir)?.count();
    if u64::try_from(entries).unwrap_or(u64::MAX) > u64::from(snapshot.static_range_count) {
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
    // 淘汰旧文件要等清点完；磁盘快满的时候，不能一边接着往里收文件一边慢慢清点
    let low_disk = fs4::free_space(&options.cache_dir).is_ok_and(|free| free < LOW_DISK);
    if low_disk {
        warn!("Less than 100 MiB of disk space is left; loading the whole cache before serving.");
    }
    // 要核对内容的话，坏了的文件不能发出去
    let foreground = low_disk || (snapshot.verify_cache && !options.force_background_scan);
    // 缓存是不是空的，向服务器报到之前就得知道：带着一堆 static range 却拿不出文件，
    // 会让服务器不再信任这个客户端
    let (cache, snapshot) = tokio::task::spawn_blocking(move || {
        let cache = match &state_file {
            Some(state_file) => Cache::resume(&dir, &snapshot, state_file)?,
            None => Cache::new(&dir, &snapshot)?,
        };
        if foreground {
            cache.scan(&snapshot, FOREGROUND_SCAN_WORKERS)?;
        } else {
            while cache.count() < 1 && cache.scan_next(&snapshot)? {}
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
    let scanning = {
        let (cache, settings) = (cache.clone(), settings.clone());
        tokio::task::spawn_blocking(move || {
            // 上面已经清点完了的话，没有剩下的事
            if foreground {
                return Ok(());
            }
            // 余下的要做很久，服务器中途会改设置：每个目录照清点到它时的设置来。抄一份出来用，
            // 不占着锁清点
            cache.scan_following(|| settings.read().clone(), BACKGROUND_SCAN_WORKERS)
        })
    };
    Ok((cache, scanning))
}

/// 等后台的清点做完，再确认磁盘放得下缓存。一切正常就一直等下去；返回值是没法继续运行的原因。
pub(super) async fn watch_scan(
    scanning: Scan,
    cache_dir: &Path,
    cache: &Cache,
    settings: &RwLock<Settings>,
    client_id: u32,
) -> String {
    match scanning.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return format!("Could not finish loading the cache: {error}"),
        Err(error) => return format!("Loading the cache failed: {error}"),
    }
    let fits = {
        let settings = settings.read();
        if settings.skip_free_space_check {
            Ok(())
        } else {
            check_capacity(cache_dir, cache, &settings, client_id)
        }
    };
    match fits {
        Ok(()) => std::future::pending().await,
        Err(reason) => reason,
    }
}

/// 清掉上次运行留下的、已经没有用的文件。
fn clear_leftovers(options: &Options) {
    // 从上游下载到一半的文件。别的文件不是本程序放的，不碰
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
    // 官方客户端的缓存清单：缓存接下来会变，清单就不准了，留着会让官方客户端下次启动时
    // 信以为真
    for name in PERSISTENT_CACHE_FILES {
        remove(&options.data_dir.join(name));
    }
}

/// 删掉一个文件；它本来就不在不算错。
fn remove(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => debug!("Deleted the leftover file {}", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => warn!("Could not delete the leftover file {}: {error}", path.display()),
    }
}

/// 缓存长到上限时，磁盘还放得下吗？要等清点完、知道缓存现在有多大才答得出来。
fn check_capacity(
    cache_dir: &Path,
    cache: &Cache,
    settings: &Settings,
    client_id: u32,
) -> Result<(), String> {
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
mod tests {
    use std::collections::BTreeSet;

    use hath_protocol::hvfile::HvFile;
    use hath_protocol::sign::sha1_hex;

    use super::*;

    /// 把缓存放在 dir 里的选项。
    fn options_in(dir: &Path) -> Options {
        let mut options = Options::default();
        options.data_dir = dir.join("data");
        options.cache_dir = dir.join("cache");
        options.temp_dir = dir.join("tmp");
        options.download_dir = dir.join("download");
        options.log_dir = dir.join("log");
        create_directories(&options).unwrap();
        options
    }

    /// 缓存里的第 serial 个文件，连同它的内容：就是这个序号写成的数字。
    fn stocked_file(serial: u16) -> (HvFile, String) {
        let content = serial.to_string();
        let fileid = format!("{}-{}-jpg", sha1_hex(&content), content.len());
        (HvFile::parse(&fileid).unwrap(), content)
    }

    /// 在缓存里放 count 个内容各不相同的文件；返回分配了它们所在的 static range 的设置。
    fn stocked(options: &Options, count: u16) -> Arc<RwLock<Settings>> {
        let mut ranges = BTreeSet::new();
        for serial in 0..count {
            let (file, content) = stocked_file(serial);
            let path = file.local_path(&options.cache_dir);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
            ranges.insert(format!("{:04x}", file.static_range()));
        }
        let ranges: Vec<String> = ranges.into_iter().collect();
        let mut settings = Settings::default();
        settings.apply("static_ranges", &ranges.join(";")).unwrap();
        Arc::new(RwLock::new(settings))
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_a_running_client_occupies_is_not_shared() {
        let dir = tempfile::tempdir().unwrap();
        let first = options_in(&dir.path().join("first"));
        let occupied = occupy_directories(&first).unwrap();
        assert_eq!(occupied.len(), 5);

        // 第二个客户端的目录有一个与第一个的重了：哪一个重了都不行
        for shared in 0..5 {
            let mut second = options_in(&dir.path().join("second"));
            let (theirs, ours) = [
                (&first.data_dir, &mut second.data_dir),
                (&first.cache_dir, &mut second.cache_dir),
                (&first.temp_dir, &mut second.temp_dir),
                (&first.download_dir, &mut second.download_dir),
                (&first.log_dir, &mut second.log_dir),
            ]
            .into_iter()
            .nth(shared)
            .unwrap();
            ours.clone_from(theirs);
            let refusal = occupy_directories(&second).unwrap_err();
            assert!(refusal.contains(&theirs.display().to_string()), "{refusal}");
            assert!(refusal.contains("in use by another running client"), "{refusal}");
        }
        // 各用各的就没事；被挡回去的那几回，没有把别的目录占着不放
        let second = options_in(&dir.path().join("second"));
        assert_eq!(occupy_directories(&second).unwrap().len(), 5);

        // 第一个客户端退出之后，它的目录别人可以用
        drop(occupied);
        assert_eq!(occupy_directories(&first).unwrap().len(), 5);
    }

    #[cfg(unix)]
    #[test]
    fn one_directory_in_two_roles_is_occupied_once_and_does_not_shut_its_own_client_out() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options_in(dir.path());
        options.temp_dir.clone_from(&options.data_dir);
        let occupied = occupy_directories(&options).unwrap();
        assert_eq!(occupied.len(), 4);

        // 别人照样进不来
        assert!(occupy_directories(&options).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_locked_keeps_the_client_from_starting() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options_in(dir.path());
        options.temp_dir = dir.path().join("missing");
        let refusal = occupy_directories(&options).unwrap_err();
        assert!(refusal.starts_with("Could not lock the directory"), "{refusal}");
        assert!(refusal.contains(&options.temp_dir.display().to_string()), "{refusal}");

        // 别的目录没有被它占着不放
        options.temp_dir = dir.path().join("tmp");
        assert_eq!(occupy_directories(&options).unwrap().len(), 5);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_inside_that_of_another_client_is_not_one_shared_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let outer = options_in(dir.path());
        let _occupied = occupy_directories(&outer).unwrap();

        // 套在别人的缓存目录、临时目录里面，不算共用
        for around in [&outer.cache_dir, &outer.temp_dir] {
            let inner = options_in(&around.join("inner"));
            assert_eq!(occupy_directories(&inner).unwrap().len(), 5);
        }
    }

    #[tokio::test]
    async fn the_cache_is_handed_over_before_everything_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(dir.path());
        let settings = stocked(&options, 300);

        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        assert!(cache.count() >= 1);

        scanning.await.unwrap().unwrap();
        assert_eq!(cache.count(), 300);
    }

    #[tokio::test]
    async fn verification_is_finished_before_the_cache_is_handed_over() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(dir.path());
        let settings = stocked(&options, 300);
        settings.write().apply("verify_cache", "true").unwrap();

        let (cache, _scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        assert_eq!(cache.count(), 300);
    }

    #[tokio::test]
    async fn the_state_saved_by_the_last_run_is_used_unless_a_rescan_is_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options_in(dir.path());
        let settings = stocked(&options, 11);
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        scanning.await.unwrap().unwrap();
        assert!(cache.save(&cache_state_file(&options)).unwrap());
        // 截短了的文件只有逐个去看才会发现
        let cut_short = stocked_file(10).0.local_path(&options.cache_dir);
        fs::write(&cut_short, "1").unwrap();

        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        scanning.await.unwrap().unwrap();
        assert_eq!(cache.count(), 11);

        options.rescan_cache = true;
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        scanning.await.unwrap().unwrap();
        assert_eq!(cache.count(), 10);
        assert!(!cut_short.exists());
    }

    #[tokio::test]
    async fn an_empty_cache_with_many_static_ranges_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(dir.path());
        let settings = stocked(&options, 21);
        fs::remove_dir_all(&options.cache_dir).unwrap();
        fs::create_dir(&options.cache_dir).unwrap();

        let refusal = open_cache(&options, &settings, 12345).await.err().unwrap();
        assert!(refusal.to_string().contains("the cache is empty"), "{refusal}");
    }

    #[tokio::test]
    async fn a_disk_too_small_for_the_cache_limit_stops_the_client_after_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(dir.path());
        let settings = stocked(&options, 2);
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        // 没有哪块磁盘放得下这么大的缓存
        settings.write().apply("disklimit_bytes", &(u64::MAX / 2).to_string()).unwrap();

        let reason = watch_scan(scanning, &options.cache_dir, &cache, &settings, 12345).await;
        assert!(reason.contains("does not have enough space"), "{reason}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_disk_with_room_lets_the_client_carry_on() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(dir.path());
        let settings = stocked(&options, 2);
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();

        let watching = watch_scan(scanning, &options.cache_dir, &cache, &settings, 12345);
        let hour = Duration::from_secs(3600);
        assert!(tokio::time::timeout(hour, watching).await.is_err());
        assert_eq!(cache.count(), 2);
    }

    #[test]
    fn only_our_own_leftovers_are_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = Options::default();
        options.data_dir = dir.path().join("data");
        options.temp_dir = dir.path().join("tmp");
        fs::create_dir_all(&options.data_dir).unwrap();
        fs::create_dir_all(&options.temp_dir).unwrap();
        let kept = [options.data_dir.join("client_login"), options.temp_dir.join("something_else")];
        let cleared =
            [options.data_dir.join("pcache_info"), options.temp_dir.join("proxyfile_123")];
        for path in kept.iter().chain(&cleared) {
            fs::write(path, "x").unwrap();
        }

        clear_leftovers(&options);

        assert!(kept.iter().all(|path| path.exists()));
        assert!(!cleared.iter().any(|path| path.exists()));
    }
}

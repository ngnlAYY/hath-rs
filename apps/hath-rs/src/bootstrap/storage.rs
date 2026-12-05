//! Directory setup/locking, leftover cleanup, cache loading/scanning, and capacity verification.

use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::cache::Cache;
use crate::http::TEMP_FILE_PREFIX;
use hath_protocol::settings::Settings;
use parking_lot::RwLock;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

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

pub(super) fn cache_state_file(options: &Options) -> PathBuf {
    options.data_dir.join(CACHE_STATE_FILE)
}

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
    let low_disk = fs4::free_space(&options.cache_dir).is_ok_and(|free| free < LOW_DISK);
    if low_disk {
        warn!("Less than 100 MiB of disk space is left; loading the whole cache before serving.");
    }
    let foreground = low_disk || (snapshot.verify_cache && !options.force_background_scan);
    let (cache, snapshot) = tokio::task::spawn_blocking(move || {
        let cache = match &state_file {
            Some(state_file) => Cache::resume(&dir, &snapshot, state_file)?,
            None => Cache::new(&dir, &snapshot)?,
        };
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
    let scanning = {
        let (cache, settings) = (cache.clone(), settings.clone());
        tokio::task::spawn_blocking(move || {
            if foreground {
                return;
            }
            cache.scan_following(|| settings.read().clone(), BACKGROUND_SCAN_WORKERS);
        })
    };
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
    fn directory_locking_isolates_clients() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, "x").unwrap();
        let mut bad = options_in(&dir.path().join("bad"));
        bad.log_dir = blocker;
        assert!(create_directories(&bad).is_err());

        let first = options_in(&dir.path().join("first"));
        let occupied = occupy_directories(&first).unwrap();
        assert_eq!(occupied.len(), 5);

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
            let err = occupy_directories(&second).unwrap_err();
            assert!(err.contains("in use by another running client"));
        }
        drop(occupied);
        // 并行测试恰好在 fork 与 exec 之间时会短暂继承 FD_CLOEXEC 的 flock 句柄，稍等重试即可。
        let mut reopened = occupy_directories(&first);
        for _ in 0..50 {
            if reopened.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
            reopened = occupy_directories(&first);
        }
        assert_eq!(reopened.unwrap().len(), 5);

        let mut dup = options_in(&dir.path().join("dup"));
        dup.temp_dir.clone_from(&dup.data_dir);
        let occ = occupy_directories(&dup).unwrap();
        assert_eq!(occ.len(), 4);
        assert!(occupy_directories(&dup).is_err());

        let mut missing = options_in(&dir.path().join("missing"));
        missing.temp_dir = dir.path().join("missing_dir");
        assert!(
            occupy_directories(&missing).unwrap_err().starts_with("Could not lock the directory")
        );

        let outer = options_in(&dir.path().join("outer"));
        let _occ = occupy_directories(&outer).unwrap();
        for around in [&outer.cache_dir, &outer.temp_dir] {
            assert_eq!(occupy_directories(&options_in(&around.join("inner"))).unwrap().len(), 5);
        }
    }

    #[tokio::test]
    async fn cache_scan_resume_and_verification() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(&dir.path().join("bg"));
        let settings = stocked(&options, 300);
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        assert!(cache.count() >= 1);
        scanning.await.unwrap();
        assert_eq!(cache.count(), 300);

        let options = options_in(&dir.path().join("fg"));
        let settings = stocked(&options, 20);
        settings.write().apply("verify_cache", "true").unwrap();
        let (cache, _scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        assert_eq!(cache.count(), 20);

        let mut options = options_in(&dir.path().join("rescan"));
        let settings = stocked(&options, 11);
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        scanning.await.unwrap();
        cache.save(&cache_state_file(&options)).unwrap();
        let cut_short = stocked_file(10).0.local_path(&options.cache_dir);
        fs::write(&cut_short, "1").unwrap();

        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        scanning.await.unwrap();
        assert_eq!(cache.count(), 11);

        options.rescan_cache = true;
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        scanning.await.unwrap();
        assert_eq!(cache.count(), 10);
        assert!(!cut_short.exists());

        let options = options_in(&dir.path().join("empty"));
        let settings = stocked(&options, 21);
        fs::remove_dir_all(&options.cache_dir).unwrap();
        fs::create_dir(&options.cache_dir).unwrap();
        let err = open_cache(&options, &settings, 12345).await.err().unwrap().to_string();
        assert!(err.contains("the cache is empty"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn unexpected_cache_grace_and_watch_scan() {
        let dir = tempfile::tempdir().unwrap();
        let options = options_in(&dir.path().join("grace"));
        fs::create_dir_all(options.cache_dir.join("0a")).unwrap();
        let settings = Arc::new(RwLock::new(Settings::default()));
        let started = tokio::time::Instant::now();
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        assert!(started.elapsed() >= UNEXPECTED_CACHE_GRACE);

        settings.write().apply("skip_free_space_check", "true").unwrap();
        let watching = watch_scan(scanning, &options.cache_dir, &cache, &settings, 12345);
        assert!(tokio::time::timeout(Duration::from_secs(10), watching).await.is_err());

        let options = options_in(&dir.path().join("cap"));
        let settings = stocked(&options, 2);
        let (cache, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        let watching = watch_scan(scanning, &options.cache_dir, &cache, &settings, 12345);
        assert!(tokio::time::timeout(Duration::from_secs(3600), watching).await.is_err());

        let (_, scanning) = open_cache(&options, &settings, 12345).await.unwrap();
        settings.write().apply("disklimit_bytes", &(u64::MAX / 2).to_string()).unwrap();
        let reason = watch_scan(scanning, &options.cache_dir, &cache, &settings, 12345).await;
        assert!(reason.contains("does not have enough space"), "{reason}");
    }

    #[test]
    fn leftovers_cleanup_ignores_unrelated_and_missing_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = Options::default();
        options.data_dir = dir.path().join("data");
        options.temp_dir = dir.path().join("tmp");
        fs::create_dir_all(&options.data_dir).unwrap();
        fs::create_dir_all(&options.temp_dir).unwrap();
        let kept = [options.data_dir.join("client_login"), options.temp_dir.join("other")];
        let cleared =
            [options.data_dir.join("pcache_info"), options.temp_dir.join("proxyfile_123")];
        for path in kept.iter().chain(&cleared) {
            fs::write(path, "x").unwrap();
        }
        clear_leftovers(&options);
        assert!(kept.iter().all(|p| p.exists()) && !cleared.iter().any(|p| p.exists()));

        options.temp_dir = dir.path().join("missing_tmp");
        clear_leftovers(&options);
    }
}

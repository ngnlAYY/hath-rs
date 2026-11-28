//! 磁盘上的东西：程序用到的目录、上次运行的残留、缓存的清点，以及放不放得下的检查。

use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hath_cache::Cache;
use hath_http::TEMP_FILE_PREFIX;
use hath_protocol::settings::Settings;
use parking_lot::RwLock;
use tracing::{debug, info, warn};

use super::cli::Options;

/// 官方客户端退出时留在数据目录里的缓存清单。
const PERSISTENT_CACHE_FILES: [&str; 3] = ["pcache_info", "pcache_ages", "pcache_lru"];

/// 缓存目录里的东西比分配到的 static range 还多时，留这么久给用户反悔。
const UNEXPECTED_CACHE_GRACE: Duration = Duration::from_secs(30);

const GIB: u64 = 1 << 30;

/// 建好程序要用的几个目录。
pub fn create_directories(options: &Options) -> Result<(), String> {
    let dirs = [
        &options.data_dir,
        &options.cache_dir,
        &options.temp_dir,
        &options.download_dir,
    ];
    for dir in dirs {
        fs::create_dir_all(dir).map_err(|error| {
            format!(
                "Could not create the directory {}: {error}. Check file access permissions and free disk space.",
                dir.display()
            )
        })?;
    }
    Ok(())
}

/// 清点缓存，并确认磁盘放得下它。只能在登录之后调用：清点时要用服务器下发的 static range。
pub async fn open_cache(
    options: &Options,
    settings: &Arc<RwLock<Settings>>,
    client_id: u32,
) -> Result<Arc<Cache>, Box<dyn Error>> {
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
    let cache = tokio::task::spawn_blocking(move || Cache::open(&dir, &snapshot)).await??;

    let settings = settings.read();
    if !settings.skip_free_space_check {
        check_capacity(&options.cache_dir, &cache, &settings, client_id)?;
    }
    if cache.count() < 1 && settings.static_range_count > 20 {
        return Err(format!(
            "This client has static ranges assigned to it, but the cache is empty. Check file permissions and file system integrity.\n\
             If the cache has been deleted or is otherwise lost, you have to manually reset your static ranges from the H@H settings page.\n\
             https://e-hentai.org/hentaiathome.php?cid={client_id}"
        )
        .into());
    }
    Ok(Arc::new(cache))
}

/// 清掉上次运行留下的、已经没有用的文件。
fn clear_leftovers(options: &Options) {
    // 从上游下载到一半的文件。别的文件不是本程序放的，不碰
    match fs::read_dir(&options.temp_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(TEMP_FILE_PREFIX)
                {
                    remove(&entry.path());
                }
            }
        }
        Err(error) => warn!(
            "Could not list the directory {}: {error}",
            options.temp_dir.display()
        ),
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
        Err(error) => warn!(
            "Could not delete the leftover file {}: {error}",
            path.display()
        ),
    }
}

/// 缓存长到上限时，磁盘还放得下吗？
fn check_capacity(
    cache_dir: &Path,
    cache: &Cache,
    settings: &Settings,
    client_id: u32,
) -> Result<(), Box<dyn Error>> {
    let free = fs4::free_space(cache_dir)?;
    let used = cache.size_with_overhead();
    if free < settings.disk_limit_bytes.saturating_sub(used) {
        return Err(format!(
            "The storage device does not have enough space available for the set maximum cache size.\n\
             The maximum cache size is set to {} GiB, and the total disk space currently available for the cache is {} GiB.\n\
             Free up space for H@H, or reduce the cache size from the H@H settings page:\n\
             https://e-hentai.org/hentaiathome.php?cid={client_id}",
            settings.disk_limit_bytes.div_ceil(GIB),
            free.saturating_add(used) / GIB
        )
        .into());
    }
    if free < fs4::total_space(cache_dir)? / 10 {
        info!(
            "WARNING: The storage device used for the cache has less than 10% free space. This is fine for SSDs, but if this is a HDD, 10-15% free space is necessary to avoid file fragmentation issues."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_leftovers_are_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = Options::default();
        options.data_dir = dir.path().join("data");
        options.temp_dir = dir.path().join("tmp");
        fs::create_dir_all(&options.data_dir).unwrap();
        fs::create_dir_all(&options.temp_dir).unwrap();
        let kept = [
            options.data_dir.join("client_login"),
            options.temp_dir.join("something_else"),
        ];
        let cleared = [
            options.data_dir.join("pcache_info"),
            options.temp_dir.join("proxyfile_123"),
        ];
        for path in kept.iter().chain(&cleared) {
            fs::write(path, "x").unwrap();
        }

        clear_leftovers(&options);

        assert!(kept.iter().all(|path| path.exists()));
        assert!(!cleared.iter().any(|path| path.exists()));
    }
}

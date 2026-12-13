//! 清点：扫描缓存目录里的文件、算大小，并删掉残缺或不再归本客户端负责的文件。

use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, DirEntry, File};
use std::io::{self, Read};
use std::path::Path;
use std::thread;
use std::time::SystemTime;

use aws_lc_rs::digest::{Context, Digest, SHA1_FOR_LEGACY_USE_ONLY};
use hath_protocol::hvfile::HvFile;
use hath_protocol::settings::Settings;
use parking_lot::Mutex;
use tracing::{debug, info, warn};

use super::{Cache, LRU_WINDOW, Tally, file_in, metadata_of, read_dir};

const SCAN_PROGRESS_INTERVAL: u64 = 10_000;

impl Cache {
    /// 把还没有清点的目录都清点完，同时做 workers 个目录。
    pub(crate) fn scan(&self, settings: &Settings, workers: usize) {
        self.scan_following(|| settings, workers);
    }

    /// 每清点一个目录前调用 current 获取最新设置。
    pub(crate) fn scan_following<S: Borrow<Settings>>(
        &self,
        current: impl Fn() -> S + Sync,
        workers: usize,
    ) {
        let queue: VecDeque<u16> = self.state.lock().unscanned.iter().copied().collect();
        let queue = Mutex::new(queue);
        let work = || {
            loop {
                let Some(range) = queue.lock().pop_front() else {
                    return;
                };
                self.scan_range(range, current().borrow());
            }
        };
        thread::scope(|scope| {
            for _ in 1..workers {
                scope.spawn(work);
            }
            work();
        });
        let mut state = self.state.lock();
        state.remembered = HashMap::new();
        info!(
            "Cache: finished loading ({} files, {} bytes, {} static ranges with files)",
            state.count,
            state.size,
            state.ranges.len()
        );
    }

    /// 清点下一个尚未清点的 static range 目录；已全部清点时返回 false。
    pub(crate) fn scan_next(&self, settings: &Settings) -> bool {
        let Some(range) = self.state.lock().unscanned.first().copied() else {
            return false;
        };
        self.scan_range(range, settings);
        true
    }

    pub(super) fn scan_range(&self, range: u16, settings: &Settings) {
        let _exclusive = self.lock_dir(range);
        let remembered = {
            let mut state = self.state.lock();
            if !state.unscanned.contains(&range) {
                return;
            }
            state.remembered.remove(&range)
        };
        let dir = self.range_dir(range);
        let mut entries: Vec<_> = match read_dir(&dir) {
            Ok(entries) => entries.collect(),
            Err(error) => {
                warn!("Cache: skipped static range {range:04x}: {error}");
                self.state.lock().unscanned.remove(&range);
                return;
            }
        };
        let trusted = remembered.filter(|tally| {
            tally.count > 0
                && settings.has_static_range(range)
                && u64::try_from(entries.len()) == Ok(tally.count)
        });
        if let Some(tally) = trusted {
            let mut state = self.state.lock();
            state.absorb(range, tally);
            state.unscanned.remove(&range);
            return;
        }

        // 按 inode 排序以尽量顺序读取机械盘元数据
        #[cfg(unix)]
        entries.sort_by_key(|entry| entry.as_ref().map_or(0, std::os::unix::fs::DirEntryExt::ino));
        let recent = SystemTime::now() - LRU_WINDOW;
        let mut found: Option<Tally> = None;
        for entry in entries {
            let (file, modified) = match examine(entry, range, settings) {
                Ok(Some(found)) => found,
                Ok(None) => continue,
                Err(error) => {
                    warn!("Cache: skipped an entry of {}: {error}", dir.display());
                    continue;
                }
            };
            let tally = found.get_or_insert(Tally { count: 0, size: 0, oldest: modified });
            tally.count += 1;
            tally.size += u64::from(file.size());
            tally.oldest = tally.oldest.min(modified);
            if modified > recent {
                self.mark_lru(&file);
            }
        }
        if found.is_none()
            && let Err(error) = fs::remove_dir(&dir)
        {
            debug!("Cache: kept {}: {error}", dir.display());
        }
        let mut state = self.state.lock();
        if let Some(tally) = found {
            let before = state.count;
            state.absorb(range, tally);
            // 每个目录合并一次，所以在合并后越过整万时报进度
            let reported = state.count / SCAN_PROGRESS_INTERVAL;
            if reported > before / SCAN_PROGRESS_INTERVAL {
                info!("Cache: loaded {} files so far...", reported * SCAN_PROGRESS_INTERVAL);
            }
        }
        state.unscanned.remove(&range);
    }
}

/// 检查目录里的一项：合格的文件返回它和修改时间；不是文件的不动；是文件却不合格的删掉。
fn examine(
    entry: io::Result<DirEntry>,
    range: u16,
    settings: &Settings,
) -> io::Result<Option<(HvFile, SystemTime)>> {
    let entry = entry?;
    let metadata = metadata_of(&entry)?;
    if !metadata.is_file() {
        return Ok(None);
    }
    if let Some(file) = file_in(range, &entry.file_name())
        && u64::from(file.size()) == metadata.len()
        && settings.is_static_range(&file)
        && (!settings.verify_cache || sha1_file(&entry.path())?.as_ref() == file.hash())
    {
        return Ok(Some((file, metadata.modified()?)));
    }
    let path = entry.path();
    debug!("Cache: removing {}", path.display());
    fs::remove_file(&path)?;
    Ok(None)
}

fn sha1_file(path: &Path) -> io::Result<Digest> {
    let mut file = File::open(path)?;
    let mut hasher = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hasher.finish());
        }
        hasher.update(&buffer[..read]);
    }
}

//! 清点：扫描缓存目录里的文件、算大小，并删掉残缺或不再归本客户端负责的文件。
//! 缓存目录与别的客户端共用时，不归本客户端负责的目录照名册决定动不动，大家都负责的隔一阵重新数。

use std::borrow::Borrow;
use std::collections::HashMap;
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
        let queue = Mutex::new(self.state.lock().unscanned.clone().into_iter());
        let next = || queue.lock().next();
        let work = || {
            while let Some(range) = next() {
                self.scan_range(range, current().borrow());
            }
        };
        thread::scope(|scope| {
            for _ in 1..workers {
                scope.spawn(work);
            }
            work();
        });
        if let Some(roster) = &self.roster
            && let Err(error) = roster.settle()
        {
            warn!("Cache: could not update this client's entry in the shared cache: {error}");
        }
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
        // 共用的缓存目录里，不归本客户端负责的目录多半是别的客户端的：只清自己退掉又没人接手的
        let spared = !settings.has_static_range(range)
            && self.roster.as_ref().is_some_and(|roster| !roster.may_wipe(range));
        let remembered = {
            let mut state = self.state.lock();
            if spared {
                state.unscanned.remove(&range);
            }
            if !state.unscanned.contains(&range) {
                return;
            }
            state.remembered.remove(&range)
        };
        let dir = self.range_dir(range);
        let entries = match read_dir(&dir) {
            Ok(entries) => entries,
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
            found.get_or_insert_with(|| Tally::new(modified)).add(u64::from(file.size()), modified);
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

    /// 缓存目录与别的客户端共用时隔一阵调用一次，每次把一个它们也负责的 static range 重新数一遍：
    /// 它们也在往里放、往外删，本客户端记的数日子久了会走样。
    pub(crate) fn recount_next(&self, settings: &Settings) {
        let Some(roster) = &self.roster else {
            return;
        };
        match roster.next_shared(settings) {
            Ok(Some(range)) => self.recount(range, settings),
            Ok(None) => {}
            Err(error) => {
                warn!("Cache: could not look up the clients that share the cache: {error}");
            }
        }
    }

    /// 照目录里实有的文件改一个 range 的数。只看名字（大小就写在名字里），不读各个文件的元数据；
    /// 还没数过的目录是头一回见，照清点的办法来。
    fn recount(&self, range: u16, settings: &Settings) {
        let dir = self.range_dir(range);
        let counted = {
            let state = self.state.lock();
            if state.unscanned.contains(&range) {
                return;
            }
            state.ranges.contains_key(&range)
        };
        if !counted {
            if dir.is_dir() {
                self.state.lock().unscanned.insert(range);
                self.scan_range(range, settings);
            }
            return;
        }
        let _exclusive = self.lock_dir(range);
        // 目录没了就是一个文件也没有；读到一半出错的不改，免得记成一个偏小的数
        match tally_names(&dir, range) {
            Ok((count, size)) => self.state.lock().recount(range, count, size),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.state.lock().recount(range, 0, 0);
            }
            Err(error) => {
                warn!("Cache: could not count static range {range:04x} again: {error}");
            }
        }
    }

    /// 缓存目录与别的客户端共用时，把 ranges 里归本客户端负责的重新数一遍：
    /// 里面有文件被别的客户端删掉了，本客户端记的数要改过来。
    pub(crate) fn recount_ranges(
        &self,
        ranges: impl IntoIterator<Item = u16>,
        settings: &Settings,
    ) {
        if self.roster.is_some() {
            for range in ranges.into_iter().filter(|&range| settings.has_static_range(range)) {
                self.recount(range, settings);
            }
        }
    }
}

/// 目录里名字合格的文件有几个、共多少字节。
fn tally_names(dir: &Path, range: u16) -> io::Result<(u64, u64)> {
    let (mut count, mut size) = (0, 0);
    for entry in fs::read_dir(dir)? {
        if let Some(file) = file_in(range, &entry?.file_name()) {
            count += 1;
            size += u64::from(file.size());
        }
    }
    Ok((count, size))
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

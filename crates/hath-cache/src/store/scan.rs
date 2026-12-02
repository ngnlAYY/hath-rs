//! 清点：数缓存目录里的文件、算大小，删掉不该留的。一个 static range 目录一个目录地做，几个
//! 目录可以同时做。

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

use super::{Cache, LRU_WINDOW, metadata_of, read_dir};

/// 清点时每处理这么多个文件报告一次进度。
const SCAN_PROGRESS_INTERVAL: u64 = 10_000;

impl Cache {
    /// 把还没有清点的目录都清点完，同时做 workers 个目录。
    pub fn scan(&self, settings: &Settings, workers: usize) {
        self.scan_following(|| settings, workers);
    }

    /// 同 scan，只是设置不是定死的一份：每清点一个目录之前，问 current 要一次现在的。一边服务
    /// 一边清点时用它：那要做很久，服务器中途新分配下来的 static range，目录里的文件不该照着
    /// 开始时的设置当成不归本客户端负责的删掉。
    pub fn scan_following<S: Borrow<Settings>>(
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
            // 调用的这个线程自己也算一个
            for _ in 1..workers {
                scope.spawn(work);
            }
            work();
        });
        let mut state = self.state.lock();
        // 清单上还剩下的，是目录已经不在了的 static range
        state.remembered = HashMap::new();
        info!(
            "Cache: finished loading ({} files, {} bytes, {} static ranges with files)",
            state.count,
            state.size,
            state.ranges.len()
        );
    }

    /// 清点下一个还没有清点的 static range 目录；已经没有剩下的了就返回 false。
    ///
    /// 残缺的、放错位置的、以及不在已分配 static range 里的文件会被删除，所以只能在登录
    /// 成功、settings 里已经有服务器下发的 static range 之后调用。
    pub fn scan_next(&self, settings: &Settings) -> bool {
        let Some(range) = self.state.lock().unscanned.first().copied() else {
            return false;
        };
        self.scan_range(range, settings);
        true
    }

    /// 清点 range 的目录；它已经清点过了的话什么也不做。
    ///
    /// 列不出目录里有什么的话，与官方客户端、hath-rust 一样告警后跳过它，里面的文件不算进缓存，
    /// 也就不会被淘汰：为一个目录让整个客户端退出的话，重启之后还会撞上它，客户端就再也起不来了。
    pub(super) fn scan_range(&self, range: u16, settings: &Settings) {
        let _exclusive = self.lock_dir(range);
        if !self.state.lock().unscanned.contains(&range) {
            return;
        }
        let dir = self.range_dir(range);
        let mut entries: Vec<_> = match read_dir(&dir) {
            Ok(entries) => entries.collect(),
            Err(error) => {
                warn!("Cache: skipped static range {range:04x}: {error}");
                let mut state = self.state.lock();
                state.remembered.remove(&range);
                state.unscanned.remove(&range);
                return;
            }
        };
        let remembered = self.state.lock().remembered.remove(&range);
        // 目录里的东西和清单上的文件一样多，又还归本客户端负责：照清单算
        let trusted = remembered.filter(|tally| {
            tally.count > 0
                && settings.has_static_range(range)
                && u64::try_from(entries.len()) == Ok(tally.count)
        });
        if let Some(tally) = trusted {
            let mut state = self.state.lock();
            state.count += tally.count;
            state.size += tally.size;
            state.ranges.insert(range, tally);
            state.unscanned.remove(&range);
            return;
        }

        // 按 inode 号的顺序一个一个看：列目录给的顺序与 inode 在盘上的位置无关（ext4 是按名字的
        // 哈希排的），照它挨个取元数据，机械盘上没有缓存的 inode 一个一个都是随机读。照 inode
        // 号来，在 ext4、XFS 上就是照盘上的位置顺着读过去；btrfs、ZFS 的元数据也按它排着
        #[cfg(unix)]
        entries.sort_by_key(|entry| entry.as_ref().map_or(0, std::os::unix::fs::DirEntryExt::ino));
        let recent = SystemTime::now() - LRU_WINDOW;
        let mut empty = true;
        for entry in entries {
            let (file, modified) = match self.examine(entry, settings) {
                Ok(Some(found)) => found,
                Ok(None) => continue,
                Err(error) => {
                    warn!("Cache: skipped an entry of {}: {error}", dir.display());
                    continue;
                }
            };
            empty = false;
            let mut state = self.state.lock();
            state.add(&file, modified);
            if modified > recent {
                state.mark(&file);
            }
            if state.count.is_multiple_of(SCAN_PROGRESS_INTERVAL) {
                info!("Cache: loaded {} files so far...", state.count);
            }
        }
        if empty {
            // 目录里还有不属于缓存的东西时删不掉，那就留着
            if let Err(error) = fs::remove_dir(&dir) {
                debug!("Cache: kept {}: {error}", dir.display());
            }
        }
        self.state.lock().unscanned.remove(&range);
    }

    /// 检查 static range 目录里的一项。完好的缓存文件返回它的身份和 mtime；
    /// 残缺的或不再归本客户端负责的文件会被删掉。
    fn examine(
        &self,
        entry: io::Result<DirEntry>,
        settings: &Settings,
    ) -> io::Result<Option<(HvFile, SystemTime)>> {
        let entry = entry?;
        let metadata = metadata_of(&entry)?;
        if !metadata.is_file() {
            return Ok(None);
        }
        let path = entry.path();
        match self.intact(&path, metadata.len(), settings)? {
            Some(file) => Ok(Some((file, metadata.modified()?))),
            None => {
                debug!("Cache: removing {}", path.display());
                fs::remove_file(&path)?;
                Ok(None)
            }
        }
    }

    /// path 上长度为 len 的文件如果是完好的、仍归本客户端负责的缓存文件，返回它的身份。
    fn intact(&self, path: &Path, len: u64, settings: &Settings) -> io::Result<Option<HvFile>> {
        let Some(file) = self.file_at(path) else {
            return Ok(None);
        };
        let intact = u64::from(file.size()) == len
            && settings.is_static_range(&file)
            && (!settings.verify_cache || sha1_file(path)?.as_ref() == file.hash());
        Ok(intact.then_some(file))
    }
}

/// 文件内容的 SHA-1。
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

//! 磁盘上的文件缓存，对应官方客户端的 CacheHandler。
//!
//! 布局是 {cache}/{aa}/{bb}/{fileid}，aabb 是文件所属的 static range。文件的 mtime 充当
//! “最近访问时间”，淘汰时据此找出最久没有人要的文件。
//!
//! 缓存一打开就能用，清点（数文件、算大小、删掉不该留的）可以一个目录一个目录地在后台做。

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs::{self, DirEntry, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use hath_protocol::hvfile::{HvFile, is_lower_hex};
use hath_protocol::settings::Settings;
use parking_lot::Mutex;
use sha1::{Digest, Sha1};
use tracing::{debug, info, warn};

/// 最近访问表的格数：哈希的第 5 到第 9 位十六进制数共有 2^20 种取值。
const LRU_SLOTS: usize = 1 << 20;

/// 每次清空的格数。每十秒清一次，整张表大约一周轮完一遍。
const LRU_SLOTS_PER_CYCLE: usize = 17;

/// 最近访问标记的有效期，也是 mtime 允许落后于实际访问的最长时间。
const LRU_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);

/// 清点时每处理这么多个文件报告一次进度。
const SCAN_PROGRESS_INTERVAL: u64 = 10_000;

/// 缓存离上限不足这么多字节时开始淘汰。
const PRUNE_HEADROOM: u64 = 100 * 1024 * 1024;

const DAY: Duration = Duration::from_secs(24 * 3600);

pub struct Cache {
    dir: PathBuf,
    /// 估算磁盘占用时假定的文件系统块大小。
    block_size: u64,
    /// 清点一个目录、收进一个文件、删掉一个文件，同一时刻只做一样：不然清点到一半时动过的
    /// 文件算没算进去就说不清了。要同时拿 state 的话，先拿这一把。
    dir_lock: Mutex<()>,
    state: Mutex<State>,
}

struct State {
    /// 缓存里的文件数。
    count: u64,
    /// 这些文件的字节数之和。
    size: u64,
    /// 最近访问表：每个文件对应某一格里的一位，置位表示它在最近一周内被访问过。
    lru: Box<[u16]>,
    /// 下一次要清空的格子。
    lru_cursor: usize,
    /// 每个有文件的 static range 里最旧的 mtime。
    oldest: HashMap<u16, SystemTime>,
    /// 还没有清点的 static range 目录。里面的文件还不算在 count 和 size 里，清点到时一起算。
    unscanned: BTreeSet<u16>,
}

impl State {
    fn add(&mut self, file: &HvFile) {
        self.count += 1;
        self.size += u64::from(file.size());
    }

    /// 标记文件最近被访问过；它之前没有标记时返回 true。
    fn mark(&mut self, file: &HvFile) -> bool {
        let (slot, bit) = lru_slot(file);
        let unmarked = self.lru[slot] & bit == 0;
        self.lru[slot] |= bit;
        unmarked
    }
}

/// 文件在最近访问表里的位置。哈希的前 4 位十六进制数是 static range，同一个 range 里的
/// 文件都一样，所以跳过；接下来的 5 位选格子，再下一位选格子里的位。
fn lru_slot(file: &HvFile) -> (usize, u16) {
    let hash = file.hash();
    let slot = usize::from(hash[2]) << 12 | usize::from(hash[3]) << 4 | usize::from(hash[4] >> 4);
    (slot, 1 << (hash[4] & 0x0f))
}

impl Cache {
    /// 打开缓存目录，记下里面有哪些 static range 目录等着清点。这时缓存已经能用，只是
    /// 文件数和大小要等清点过才齐。
    pub fn new(dir: &Path, settings: &Settings) -> io::Result<Self> {
        if settings.verify_cache {
            info!(
                "Cache: loading with full file verification. Depending on the size of your cache, this can take a long time."
            );
        } else {
            info!("Cache: loading...");
        }
        let mut unscanned = BTreeSet::new();
        for (high, l1) in range_dirs(dir)? {
            for (low, _) in range_dirs(&l1)? {
                unscanned.insert(u16::from_be_bytes([high, low]));
            }
        }
        Ok(Self {
            dir: dir.to_owned(),
            block_size: settings.filesystem_blocksize,
            dir_lock: Mutex::new(()),
            state: Mutex::new(State {
                count: 0,
                size: 0,
                lru: vec![0; LRU_SLOTS].into_boxed_slice(),
                lru_cursor: 0,
                oldest: HashMap::new(),
                unscanned,
            }),
        })
    }

    /// 打开缓存目录，把其中的文件清点完才返回。
    pub fn open(dir: &Path, settings: &Settings) -> io::Result<Self> {
        let cache = Self::new(dir, settings)?;
        cache.scan(settings)?;
        Ok(cache)
    }

    /// 把还没有清点的目录都清点完。
    pub fn scan(&self, settings: &Settings) -> io::Result<()> {
        while self.scan_next(settings)? {}
        let state = self.state.lock();
        info!(
            "Cache: finished loading ({} files, {} bytes, {} static ranges with files)",
            state.count,
            state.size,
            state.oldest.len()
        );
        Ok(())
    }

    /// 清点下一个还没有清点的 static range 目录；已经没有剩下的了就返回 false。
    ///
    /// 残缺的、放错位置的、以及不在已分配 static range 里的文件会被删除，所以只能在登录
    /// 成功、settings 里已经有服务器下发的 static range 之后调用。
    pub fn scan_next(&self, settings: &Settings) -> io::Result<bool> {
        let _exclusive = self.dir_lock.lock();
        let Some(range) = self.state.lock().unscanned.first().copied() else {
            return Ok(false);
        };
        let dir = self.range_dir(range);
        let recent = SystemTime::now() - LRU_WINDOW;
        let mut oldest = None;
        for entry in read_dir(&dir)? {
            let (file, modified) = match self.examine(entry, settings) {
                Ok(Some(found)) => found,
                Ok(None) => continue,
                Err(error) => {
                    warn!("Cache: skipped an entry of {}: {error}", dir.display());
                    continue;
                }
            };
            oldest = Some(oldest.map_or(modified, |oldest: SystemTime| oldest.min(modified)));
            let mut state = self.state.lock();
            state.add(&file);
            if modified > recent {
                state.mark(&file);
            }
            if state.count.is_multiple_of(SCAN_PROGRESS_INTERVAL) {
                info!("Cache: loaded {} files so far...", state.count);
            }
        }
        if oldest.is_none() {
            // 目录里还有不属于缓存的东西时删不掉，那就留着
            if let Err(error) = fs::remove_dir(&dir) {
                debug!("Cache: kept {}: {error}", dir.display());
            }
        }

        let mut state = self.state.lock();
        if let Some(oldest) = oldest {
            state.oldest.insert(range, oldest);
        }
        state.unscanned.remove(&range);
        Ok(true)
    }

    /// 检查 static range 目录里的一项。完好的缓存文件返回它的身份和 mtime；
    /// 残缺的或不再归本客户端负责的文件会被删掉。
    fn examine(
        &self,
        entry: io::Result<DirEntry>,
        settings: &Settings,
    ) -> io::Result<Option<(HvFile, SystemTime)>> {
        let path = entry?.path();
        let metadata = fs::metadata(&path)?;
        if !metadata.is_file() {
            return Ok(None);
        }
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
            && (!settings.verify_cache || sha1_file(path)? == *file.hash());
        Ok(intact.then_some(file))
    }

    /// 按名字和位置看，path 应当是哪个缓存文件。
    /// 名字不规范或放错目录的不算：按 fileid 找不到它们，而按名字删除会删到别的文件。
    fn file_at(&self, path: &Path) -> Option<HvFile> {
        let name = path.file_name().and_then(OsStr::to_str)?;
        HvFile::parse(name).filter(|file| file.local_path(&self.dir) == path)
    }

    fn range_dir(&self, range: u16) -> PathBuf {
        let [l1, l2] = range.to_be_bytes();
        self.dir.join(format!("{l1:02x}")).join(format!("{l2:02x}"))
    }

    /// 缓存里的文件数。
    pub fn count(&self) -> u64 {
        self.state.lock().count
    }

    /// 估计的磁盘占用：平均每个文件在文件系统里多占半个块。
    pub fn size_with_overhead(&self) -> u64 {
        let state = self.state.lock();
        state.size + state.count * self.block_size / 2
    }

    /// 把一个校验过的临时文件收进缓存。
    pub fn import(&self, temp: &Path, file: &HvFile) -> io::Result<()> {
        let path = file.local_path(&self.dir);
        let _exclusive = self.dir_lock.lock();
        let existed = path.exists();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        move_file(temp, &path)?;

        let mut state = self.state.lock();
        // 所在的目录还没有清点的话，清点到时会把它算进去
        if !existed && !state.unscanned.contains(&file.static_range()) {
            state.add(file);
        }
        state.mark(file);
        state.oldest.entry(file.static_range()).or_insert_with(SystemTime::now);
        Ok(())
    }

    /// 从缓存里删掉一个文件，返回是不是真的删了：它本来就不在时什么也不做。
    pub fn delete(&self, file: &HvFile) -> io::Result<bool> {
        let _exclusive = self.dir_lock.lock();
        match fs::remove_file(file.local_path(&self.dir)) {
            Ok(()) => {
                let mut state = self.state.lock();
                // 所在的目录还没有清点的话，它本来就没有被算进去
                if !state.unscanned.contains(&file.static_range()) {
                    state.count = state.count.saturating_sub(1);
                    state.size = state.size.saturating_sub(u64::from(file.size()));
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// 打开缓存里的一个文件准备发送；它不在、或者大小不对时是 None。
    /// 同时记下这次访问，第二项就是 mark_recently_accessed 的结果。
    pub fn open_file(&self, file: &HvFile) -> io::Result<Option<(File, bool)>> {
        let handle = match File::open(file.local_path(&self.dir)) {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if handle.metadata()?.len() != u64::from(file.size()) {
            return Ok(None);
        }
        Ok(Some((handle, self.mark_recently_accessed(file))))
    }

    /// 记下文件刚刚被访问，返回这是不是一次新的标记。
    ///
    /// 每个文件大约每周只有头一次访问会去碰磁盘：那时如果它的 mtime 已经落后一周以上，
    /// 就更新为现在。
    pub fn mark_recently_accessed(&self, file: &HvFile) -> bool {
        if !self.state.lock().mark(file) {
            return false;
        }
        let path = file.local_path(&self.dir);
        if let Err(error) = touch_if_stale(&path) {
            warn!("Cache: could not update the access time of {}: {error}", path.display());
        }
        true
    }

    /// 清空最近访问表里接下来的一小段；每十秒调用一次。
    pub fn cycle_lru(&self) {
        let mut state = self.state.lock();
        let start = state.lru_cursor;
        let end = (start + LRU_SLOTS_PER_CYCLE).min(LRU_SLOTS);
        state.lru[start..end].fill(0);
        state.lru_cursor = end % LRU_SLOTS;
    }

    /// 缓存逼近或超过 limit 时，从最久没有人访问的 static range 里删掉最旧的一批文件。
    ///
    /// limit 必须是登录后服务器下发的缓存上限：传 0 等于要求把缓存清空。
    /// 每删一个文件就调用一次 pause 让出磁盘；它返回 false 表示应当立刻停手，比如正在关闭。
    /// 返回值是过多久应当再来检查一次。
    pub fn prune(&self, limit: u64, mut pause: impl FnMut(Duration) -> bool) -> Duration {
        // 清点完之前，既不知道缓存有多大，也不知道哪里的文件最旧
        if !self.state.lock().unscanned.is_empty() {
            return Duration::from_secs(60);
        }
        let size = self.size_with_overhead();
        let headroom = limit.saturating_sub(size);
        if headroom > 10 * PRUNE_HEADROOM {
            return Duration::from_secs(600);
        }
        if headroom > PRUNE_HEADROOM {
            return Duration::from_secs(60);
        }
        let oldest_range = {
            let state = self.state.lock();
            let oldest = state.oldest.iter().min_by_key(|&(_, &modified)| modified);
            oldest.map(|(&range, &modified)| (range, modified))
        };
        let Some((range, oldest)) = oldest_range.filter(|_| headroom < PRUNE_HEADROOM) else {
            return Duration::from_secs(10);
        };

        let again = Duration::from_secs(1);
        // 已经超出上限时删得急一些
        let delay = if size > limit { Duration::from_millis(100) } else { Duration::from_secs(1) };
        let now = SystemTime::now();
        let cutoff = oldest + prune_window(now.duration_since(oldest).unwrap_or_default());
        let dir = self.range_dir(range);
        debug!("Cache: pruning static range {range:04x}");

        let entries = match read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                // 不把它摘掉的话，下一轮还会选中它
                warn!("Cache: no longer tracking static range {range:04x}: {error}");
                self.state.lock().oldest.remove(&range);
                return again;
            }
        };
        let mut remaining_oldest: Option<SystemTime> = None;
        for entry in entries {
            // 列目录之后才消失的文件读不到 mtime，跳过即可
            let found = entry.ok().and_then(|entry| {
                let path = entry.path();
                let modified = fs::metadata(&path).and_then(|metadata| metadata.modified());
                Some((self.file_at(&path)?, modified.ok()?))
            });
            let Some((file, mut modified)) = found else {
                continue;
            };
            if modified < cutoff {
                match self.delete(&file) {
                    Ok(_) => {
                        debug!("Cache: pruned {file}");
                        if !pause(delay) {
                            return again;
                        }
                        continue;
                    }
                    Err(error) => {
                        warn!("Cache: could not prune {file}: {error}");
                        // 算作刚访问过，免得下一轮又卡在这个删不掉的文件上
                        modified = now;
                    }
                }
            }
            remaining_oldest =
                Some(remaining_oldest.map_or(modified, |oldest| oldest.min(modified)));
        }

        let mut state = self.state.lock();
        match remaining_oldest {
            Some(oldest) => {
                state.oldest.insert(range, oldest);
            }
            None => match fs::remove_dir(&dir) {
                Ok(()) => {
                    state.oldest.remove(&range);
                }
                // 目录里还有东西，比如刚刚导入的文件；留着下次再看
                Err(error) => {
                    debug!("Cache: kept {}: {error}", dir.display());
                    state.oldest.insert(range, now);
                }
            },
        }
        again
    }
}

/// 一轮淘汰删到多新的文件为止：static range 里最旧的文件越旧，一次清掉的时间跨度越大。
fn prune_window(age: Duration) -> Duration {
    if age > 180 * DAY {
        30 * DAY
    } else if age > 90 * DAY {
        7 * DAY
    } else if age > 30 * DAY {
        3 * DAY
    } else {
        DAY
    }
}

/// 列目录；失败时在错误里带上是哪个目录。
fn read_dir(dir: &Path) -> io::Result<fs::ReadDir> {
    fs::read_dir(dir)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", dir.display())))
}

/// dir 下名字是两位十六进制数的子目录，连同名字表示的那个字节。
/// 其余的东西不属于缓存，原样留着。
fn range_dirs(dir: &Path) -> io::Result<Vec<(u8, PathBuf)>> {
    let mut dirs = Vec::new();
    for entry in read_dir(dir)? {
        let path = entry?.path();
        let byte = path
            .file_name()
            .and_then(OsStr::to_str)
            .filter(|name| name.len() == 2 && is_lower_hex(name))
            .and_then(|name| u8::from_str_radix(name, 16).ok());
        match byte {
            Some(byte) if path.is_dir() => dirs.push((byte, path)),
            _ => warn!("Cache: leaving {} alone, it is not part of the cache", path.display()),
        }
    }
    Ok(dirs)
}

/// 文件内容的 SHA-1。
fn sha1_file(path: &Path) -> io::Result<[u8; 20]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha1::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hasher.finalize().into());
        }
        hasher.update(&buffer[..read]);
    }
}

/// mtime 落后一周以上时把它更新为现在。
fn touch_if_stale(path: &Path) -> io::Result<()> {
    let now = SystemTime::now();
    // 只读打开就够了：改时间戳看的是文件属主，不是写权限
    let file = File::open(path)?;
    if file.metadata()?.modified()? < now - LRU_WINDOW {
        file.set_modified(now)?;
    }
    Ok(())
}

/// 把文件移到 to。跨文件系统时没法改名，就先复制到目标旁边再改名，保证 to 一出现就是完整的。
fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
            let partial = to.with_extension("part");
            fs::copy(from, &partial)?;
            fs::rename(&partial, to)?;
            fs::remove_file(from)
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 在指定的 static range 里放一个 10 字节的文件，mtime 设为 age 之前。
    /// 哈希是编出来的，所以只能用在不校验内容的测试里。
    fn store_in(dir: &Path, range: u16, serial: u8, age: Duration) -> HvFile {
        let file = HvFile::parse(&format!("{range:04x}{serial:036x}-10-jpg")).unwrap();
        let path = file.local_path(dir);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, [serial; 10]).unwrap();
        set_age(&path, age);
        file
    }

    /// 在缓存目录里按规范的位置写一个内容为 content 的文件，mtime 设为 age 之前。
    fn store(dir: &Path, content: &[u8], age: Duration) -> HvFile {
        let hash = hex::encode(Sha1::digest(content));
        let file = HvFile::parse(&format!("{hash}-{}-jpg", content.len())).unwrap();
        let path = file.local_path(dir);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        set_age(&path, age);
        file
    }

    fn set_age(path: &Path, age: Duration) {
        let file = File::open(path).unwrap();
        file.set_modified(SystemTime::now() - age).unwrap();
    }

    fn age(path: &Path) -> Duration {
        let modified = fs::metadata(path).unwrap().modified().unwrap();
        SystemTime::now().duration_since(modified).unwrap()
    }

    /// 把这些文件所在的 static range 都分配给本客户端的设置。
    fn settings_for(files: &[HvFile]) -> Settings {
        let ranges: Vec<String> =
            files.iter().map(|file| format!("{:04x}", file.static_range())).collect();
        let mut settings = Settings::default();
        settings.apply("static_ranges", &ranges.join(";")).unwrap();
        settings
    }

    #[test]
    fn lru_slot_follows_the_official_layout() {
        let fileid = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567-1-jpg";
        let file = HvFile::parse(fileid).unwrap();
        assert_eq!(lru_slot(&file), (0x2c3d4, 1 << 0xe));
    }

    #[test]
    fn open_counts_intact_files() {
        let dir = tempfile::tempdir().unwrap();
        let a = store(dir.path(), &[1; 1000], DAY);
        let b = store(dir.path(), &[2; 50], DAY);

        let cache = Cache::open(dir.path(), &settings_for(&[a, b])).unwrap();
        assert_eq!(cache.count(), 2);
        assert_eq!(cache.size_with_overhead(), 1050 + 2 * 4096 / 2);
    }

    #[test]
    fn scanning_goes_one_static_range_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let a = store_in(dir.path(), 0x0a1b, 1, DAY);
        let b1 = store_in(dir.path(), 0xffff, 1, DAY);
        let b2 = store_in(dir.path(), 0xffff, 2, DAY);
        let settings = settings_for(&[a, b1, b2]);
        let cache = Cache::new(dir.path(), &settings).unwrap();
        assert_eq!(cache.count(), 0);

        assert!(cache.scan_next(&settings).unwrap());
        assert_eq!(cache.count(), 1);
        assert!(cache.scan_next(&settings).unwrap());
        assert_eq!(cache.count(), 3);
        assert!(!cache.scan_next(&settings).unwrap());
    }

    /// 一个编出来的 10 字节文件的身份，在指定的 static range 里。
    fn made_up(range: u16, serial: u8) -> HvFile {
        HvFile::parse(&format!("{range:04x}{serial:036x}-10-jpg")).unwrap()
    }

    /// 像刚从上游下载完那样，把一个 10 字节的文件收进缓存。
    fn import_new(cache: &Cache, temp_dir: &Path, file: &HvFile) {
        let temp = temp_dir.join(file.to_string());
        fs::write(&temp, [0; 10]).unwrap();
        cache.import(&temp, file).unwrap();
    }

    #[test]
    fn changes_ahead_of_the_scan_are_counted_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let kept = store_in(dir.path(), 0x0a1b, 1, DAY);
        let deleted = store_in(dir.path(), 0x0a1b, 2, DAY);
        // 一个收进还没清点的目录，一个收进打开缓存时还不存在的目录
        let (joining, elsewhere) = (made_up(0x0a1b, 3), made_up(0xffff, 1));
        let settings = settings_for(&[kept, elsewhere]);
        let cache = Cache::new(dir.path(), &settings).unwrap();

        import_new(&cache, temp_dir.path(), &joining);
        import_new(&cache, temp_dir.path(), &elsewhere);
        assert!(cache.delete(&deleted).unwrap());
        // 0a1b 里的变动留给清点去算；ffff 不在等着清点的目录里，当场就算
        assert_eq!(cache.count(), 1);

        cache.scan(&settings).unwrap();
        assert_eq!(cache.count(), 3);
        assert_eq!(cache.size_with_overhead(), 30 + 3 * 4096 / 2);
    }

    #[test]
    fn the_count_stays_exact_while_files_come_and_go_during_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let ranges: Vec<u16> = (0x0a00..0x0a28).collect();
        let mut stored = Vec::new();
        for &range in &ranges {
            stored.extend((0..20).map(|serial| store_in(dir.path(), range, serial, DAY)));
        }
        let settings = settings_for(&stored);
        let cache = Cache::new(dir.path(), &settings).unwrap();

        std::thread::scope(|scope| {
            scope.spawn(|| cache.scan(&settings).unwrap());
            scope.spawn(|| {
                // 每个目录里收进两个新文件，删掉一个原有的
                for &range in &ranges {
                    import_new(&cache, temp_dir.path(), &made_up(range, 100));
                    import_new(&cache, temp_dir.path(), &made_up(range, 101));
                    assert!(cache.delete(&made_up(range, 0)).unwrap());
                }
            });
        });

        assert_eq!(cache.count(), 40 * 21);
    }

    #[test]
    fn nothing_is_pruned_before_the_scan_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let file = store_in(dir.path(), 0x0a1b, 1, 200 * DAY);
        let settings = settings_for(&[file]);
        let cache = Cache::new(dir.path(), &settings).unwrap();

        let never = |_| panic!("nothing should be pruned");
        assert_eq!(cache.prune(0, never), Duration::from_secs(60));
        cache.scan(&settings).unwrap();
        assert_eq!(cache.prune(0, |_| true), Duration::from_secs(1));
        assert_eq!(cache.count(), 0);
    }

    #[test]
    fn open_removes_what_the_cache_cannot_serve() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let good = store(root, b"good", DAY);
        let truncated = store(root, b"truncated", DAY);
        fs::write(truncated.local_path(root), b"trunc").unwrap();
        let unassigned = store(root, b"unassigned", DAY);

        let good_dir = good.local_path(root).parent().unwrap().to_owned();
        // 内容和长度都对，但放在别的 static range 的目录里
        let misplaced = good_dir.join(truncated.to_string());
        fs::write(&misplaced, b"truncated").unwrap();
        // 同一个文件的另一种写法，按 fileid 找不到它
        let unusual = good_dir.join(format!("{}-4-0-0-jpg", hex::encode(good.hash())));
        fs::write(&unusual, b"good").unwrap();

        // 不属于缓存的东西
        let foreign = [
            root.join("README.txt"),
            root.join("ab").join("stray.txt"),
            good_dir.join("subdir").join("file"),
        ];
        for path in &foreign {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"keep me").unwrap();
        }

        let cache = Cache::open(root, &settings_for(&[good, truncated])).unwrap();

        assert_eq!(cache.count(), 1);
        assert!(good.local_path(root).exists());
        assert!(!truncated.local_path(root).exists());
        assert!(!misplaced.exists());
        assert!(!unusual.exists());
        // 清空了的 static range 目录也一并删掉
        assert!(!unassigned.local_path(root).parent().unwrap().exists());
        for path in &foreign {
            assert!(path.exists(), "{}", path.display());
        }
    }

    #[test]
    fn verification_catches_corrupt_content() {
        let dir = tempfile::tempdir().unwrap();
        let file = store(dir.path(), b"original", DAY);
        fs::write(file.local_path(dir.path()), b"0riginal").unwrap();
        let mut settings = settings_for(&[file]);

        assert_eq!(Cache::open(dir.path(), &settings).unwrap().count(), 1);

        settings.apply("verify_cache", "true").unwrap();
        assert_eq!(Cache::open(dir.path(), &settings).unwrap().count(), 0);
        assert!(!file.local_path(dir.path()).exists());
    }

    #[test]
    fn first_access_in_a_week_refreshes_a_stale_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let stale = store(dir.path(), b"stale", 30 * DAY);
        let fresh = store(dir.path(), b"fresh", DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[stale, fresh])).unwrap();

        assert!(cache.mark_recently_accessed(&stale));
        assert!(age(&stale.local_path(dir.path())) < DAY);
        assert!(!cache.mark_recently_accessed(&stale));

        // 清点时已经按 mtime 标记过了
        assert!(!cache.mark_recently_accessed(&fresh));

        // 整张表轮完一遍后标记失效；但 mtime 还不到一周，不用更新
        for _ in 0..LRU_SLOTS.div_ceil(LRU_SLOTS_PER_CYCLE) {
            cache.cycle_lru();
        }
        assert!(cache.mark_recently_accessed(&fresh));
        assert!(age(&fresh.local_path(dir.path())) > DAY / 2);
    }

    #[test]
    fn open_file_reports_the_first_access() {
        let dir = tempfile::tempdir().unwrap();
        let file = store(dir.path(), b"0123456789", 8 * DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();

        let (mut handle, first_access) = cache.open_file(&file).unwrap().unwrap();
        let mut content = Vec::new();
        handle.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"0123456789");
        assert!(first_access);
        assert!(!cache.open_file(&file).unwrap().unwrap().1);
    }

    #[test]
    fn open_file_misses_truncated_and_absent_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = store(dir.path(), b"0123456789", DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();

        fs::write(file.local_path(dir.path()), b"01234").unwrap();
        assert!(cache.open_file(&file).unwrap().is_none());
        fs::remove_file(file.local_path(dir.path())).unwrap();
        assert!(cache.open_file(&file).unwrap().is_none());
    }

    #[test]
    fn import_moves_the_file_in_and_counts_it_once() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let content = b"downloaded";
        let hash = hex::encode(Sha1::digest(content));
        let file = HvFile::parse(&format!("{hash}-{}-png", content.len())).unwrap();
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();

        for _ in 0..2 {
            let temp = temp_dir.path().join("download");
            fs::write(&temp, content).unwrap();
            cache.import(&temp, &file).unwrap();
            assert!(!temp.exists());
        }

        assert_eq!(fs::read(file.local_path(dir.path())).unwrap(), content);
        assert_eq!(cache.count(), 1);
        // 刚收进来的文件算作最近访问过
        assert!(!cache.mark_recently_accessed(&file));
    }

    #[test]
    fn delete_forgets_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = store(dir.path(), &[7; 300], DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();

        cache.delete(&file).unwrap();
        assert_eq!((cache.count(), cache.size_with_overhead()), (0, 0));
        assert!(!file.local_path(dir.path()).exists());

        // 已经不在了也不算错
        cache.delete(&file).unwrap();
        assert_eq!(cache.count(), 0);
    }

    #[test]
    fn prune_window_grows_with_age() {
        assert_eq!(prune_window(Duration::ZERO), DAY);
        assert_eq!(prune_window(30 * DAY), DAY);
        assert_eq!(prune_window(31 * DAY), 3 * DAY);
        assert_eq!(prune_window(91 * DAY), 7 * DAY);
        assert_eq!(prune_window(180 * DAY), 7 * DAY);
        assert_eq!(prune_window(181 * DAY), 30 * DAY);
    }

    #[test]
    fn prune_waits_while_there_is_headroom() {
        let dir = tempfile::tempdir().unwrap();
        let file = store_in(dir.path(), 0x0a1b, 1, 200 * DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();
        let size = cache.size_with_overhead();
        let never = |_| panic!("nothing should be pruned");

        assert_eq!(cache.prune(size + 10 * PRUNE_HEADROOM + 1, never), Duration::from_secs(600));
        assert_eq!(cache.prune(size + PRUNE_HEADROOM + 1, never), Duration::from_secs(60));
        assert_eq!(cache.prune(size + PRUNE_HEADROOM, never), Duration::from_secs(10));
        assert_eq!(cache.count(), 1);
    }

    #[test]
    fn prune_takes_the_oldest_files_of_the_oldest_range() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a1 = store_in(root, 0x0a1b, 1, 200 * DAY);
        let a2 = store_in(root, 0x0a1b, 2, 190 * DAY);
        let a3 = store_in(root, 0x0a1b, 3, 100 * DAY);
        let b1 = store_in(root, 0xffff, 1, 150 * DAY);
        let cache = Cache::open(root, &settings_for(&[a1, b1])).unwrap();
        let exists = |file: &HvFile| file.local_path(root).exists();
        let mut pauses = Vec::new();
        let mut pause = |delay| {
            pauses.push(delay);
            true
        };

        // 最旧的文件有 200 天，于是删掉比它新不超过 30 天的那些
        assert_eq!(cache.prune(0, &mut pause), Duration::from_secs(1));
        assert_eq!([&a1, &a2, &a3, &b1].map(exists), [false, false, true, true]);
        assert_eq!(cache.count(), 2);

        // 现在最旧的是另一个 range 里 150 天的文件；删完后那个目录也不留
        cache.prune(0, &mut pause);
        assert_eq!([&a3, &b1].map(exists), [true, false]);
        assert!(!b1.local_path(root).parent().unwrap().exists());

        cache.prune(0, &mut pause);
        assert_eq!(cache.count(), 0);
        // 没有可删的了
        assert_eq!(cache.prune(0, &mut pause), Duration::from_secs(10));
        // 超出上限时每删一个文件只歇 100 毫秒
        assert_eq!(pauses, [Duration::from_millis(100); 4]);
    }

    #[test]
    fn prune_is_gentle_below_the_limit_and_stops_when_told() {
        let dir = tempfile::tempdir().unwrap();
        let a1 = store_in(dir.path(), 0x0a1b, 1, 10 * DAY);
        let a2 = store_in(dir.path(), 0x0a1b, 2, 10 * DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[a1, a2])).unwrap();
        let limit = cache.size_with_overhead();
        let mut pauses = Vec::new();

        cache.prune(limit, |delay| {
            pauses.push(delay);
            false
        });

        assert_eq!(pauses, [Duration::from_secs(1)]);
        assert_eq!(cache.count(), 1);
    }

    #[test]
    fn prune_forgets_a_range_whose_directory_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let file = store_in(dir.path(), 0x0a1b, 1, 10 * DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();
        fs::remove_dir_all(dir.path().join("0a")).unwrap();

        assert_eq!(cache.prune(0, |_| true), Duration::from_secs(1));
        assert!(cache.state.lock().oldest.is_empty());
        assert_eq!(cache.prune(0, |_| true), Duration::from_secs(10));
    }
}

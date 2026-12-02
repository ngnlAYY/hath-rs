//! 磁盘上的文件缓存，对应官方客户端的 CacheHandler。
//!
//! 布局是 {cache}/{aa}/{bb}/{fileid}，aabb 是文件所属的 static range。文件的 mtime 充当
//! “最近访问时间”，淘汰时据此找出最久没有人要的文件。
//!
//! 缓存一打开就能用，清点（数文件、算大小、删掉不该留的）可以一个目录一个目录地在后台做。

mod prune;
mod rounds;
mod scan;
mod snapshot;

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use hath_protocol::hvfile::{HvFile, is_lower_hex};
use hath_protocol::settings::Settings;
use parking_lot::{Mutex, MutexGuard};
use tracing::{debug, info, warn};

use self::rounds::{ROUND_INTERVAL, Rounds};
use self::snapshot::Snapshot;

/// 最近访问表的格数：哈希的第 5 到第 9 位十六进制数共有 2^20 种取值。
const LRU_SLOTS: usize = 1 << 20;

/// 每次清空的格数。每十秒清一次，整张表大约一周轮完一遍。
const LRU_SLOTS_PER_CYCLE: usize = 17;

/// 最近访问标记的有效期，也是 mtime 允许落后于实际访问的最长时间。
const LRU_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);

/// 管着各个目录的锁有这么多把。
const DIR_LOCKS: usize = 64;

/// 磁盘上的文件缓存。文件在 dir 下面；有哪些文件、占了多少、谁最久没人要，记在内存里。
pub struct Cache {
    dir: PathBuf,
    /// 估算磁盘占用时假定的文件系统块大小。
    block_size: u64,
    /// 一个目录里，清点、收进一个文件、删掉一个文件，同一时刻只做一样：不然清点到一半时动过的
    /// 文件算没算进去就说不清了。不相干的目录可以同时动，所以锁有好几把，一个 static range
    /// 固定归其中一把管，用 lock_dir 去拿。要同时拿 state 的话，先拿这一把。
    dir_locks: [Mutex<()>; DIR_LOCKS],
    state: Mutex<State>,
    /// 收进来的文件一轮一轮地落盘。
    rounds: Rounds,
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
    /// 清点过的、有文件的各个 static range。
    ranges: HashMap<u16, Tally>,
    /// 还没有清点的 static range 目录。里面的文件还不算在 count 和 size 里，清点到时一起算。
    unscanned: BTreeSet<u16>,
    /// 上次运行留下的清单里各个 static range 的情况，清点到时拿来对。
    remembered: HashMap<u16, Tally>,
}

/// 一个 static range 里的文件：有几个，一共多少字节，最旧的 mtime 是什么时候。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tally {
    count: u64,
    size: u64,
    oldest: SystemTime,
}

impl State {
    /// 把一个文件算进去；modified 是它的 mtime。
    fn add(&mut self, file: &HvFile, modified: SystemTime) {
        let size = u64::from(file.size());
        self.count += 1;
        self.size += size;
        let fresh = Tally { count: 0, size: 0, oldest: modified };
        let tally = self.ranges.entry(file.static_range()).or_insert(fresh);
        tally.count += 1;
        tally.size += size;
        tally.oldest = tally.oldest.min(modified);
    }

    /// 一个文件没有了，不再算它。
    fn remove(&mut self, file: &HvFile) {
        let size = u64::from(file.size());
        self.count = self.count.saturating_sub(1);
        self.size = self.size.saturating_sub(size);
        if let Some(tally) = self.ranges.get_mut(&file.static_range()) {
            tally.count = tally.count.saturating_sub(1);
            tally.size = tally.size.saturating_sub(size);
        }
    }

    /// 一个 static range 里最旧的文件现在是这个时候的。
    fn set_oldest(&mut self, range: u16, oldest: SystemTime) {
        if let Some(tally) = self.ranges.get_mut(&range) {
            tally.oldest = oldest;
        }
    }

    /// 整个 static range 都没有了，不再算它。
    fn forget(&mut self, range: u16) {
        if let Some(tally) = self.ranges.remove(&range) {
            self.count = self.count.saturating_sub(tally.count);
            self.size = self.size.saturating_sub(tally.size);
        }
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
            dir_locks: std::array::from_fn(|_| Mutex::new(())),
            state: Mutex::new(State {
                count: 0,
                size: 0,
                lru: vec![0; LRU_SLOTS].into_boxed_slice(),
                lru_cursor: 0,
                ranges: HashMap::new(),
                unscanned,
                remembered: HashMap::new(),
            }),
            rounds: Rounds::new(ROUND_INTERVAL),
        })
    }

    /// 与 new 一样，另外读回上次运行存在 state_file 里的清单：清点到哪个 static range，它
    /// 里面的东西个数还对得上，就照清单算，不再一个一个地看。相当于官方客户端的 pcache_*
    /// 和 hath-rust 的 cache_state.dat。
    pub fn resume(dir: &Path, settings: &Settings, state_file: &Path) -> io::Result<Self> {
        let cache = Self::new(dir, settings)?;
        // 要逐个核对内容的话，清单帮不上忙
        if settings.verify_cache {
            return Ok(cache);
        }
        match Snapshot::read(state_file) {
            Ok(Some(snapshot)) => {
                info!("Cache: found the state saved by the last run");
                let mut state = cache.state.lock();
                state.lru = snapshot.lru;
                state.lru_cursor = snapshot.lru_cursor;
                state.remembered = snapshot.ranges;
            }
            Ok(None) => debug!("Cache: there is no saved state"),
            Err(error) => warn!("Cache: the saved state cannot be used: {error}"),
        }
        Ok(cache)
    }

    /// 把清单存进 state_file。清点完之前也存：还没清点到的 static range 照读回来的上次那一份
    /// 记，下次启动照样拿来对，清点到一半就重启的话，清点过的不必再看；正在清点、只算了一部分
    /// 的不记，下次重新看。
    pub fn save(&self, state_file: &Path) -> io::Result<()> {
        let snapshot = {
            let state = self.state.lock();
            let scanned = state.ranges.iter().filter(|(range, _)| !state.unscanned.contains(range));
            let unscanned =
                state.remembered.iter().filter(|(range, _)| state.unscanned.contains(range));
            Snapshot {
                lru: state.lru.clone(),
                lru_cursor: state.lru_cursor,
                ranges: scanned.chain(unscanned).map(|(&range, &tally)| (range, tally)).collect(),
            }
        };
        snapshot.write(state_file)
    }

    /// 打开缓存目录，把其中的文件清点完才返回。
    pub fn open(dir: &Path, settings: &Settings) -> io::Result<Self> {
        let cache = Self::new(dir, settings)?;
        cache.scan(settings, 1);
        Ok(cache)
    }

    /// 按名字和位置看，path 应当是哪个缓存文件。
    /// 名字不规范或放错目录的不算：按 fileid 找不到它们，而按名字删除会删到别的文件。
    fn file_at(&self, path: &Path) -> Option<HvFile> {
        let name = path.file_name().and_then(OsStr::to_str)?;
        HvFile::parse(name).filter(|file| file.local_path(&self.dir) == path)
    }

    /// 拿管着 range 那个目录的锁。
    fn lock_dir(&self, range: u16) -> MutexGuard<'_, ()> {
        self.dir_locks[usize::from(range) % DIR_LOCKS].lock()
    }

    fn range_dir(&self, range: u16) -> PathBuf {
        let [l1, l2] = range.to_be_bytes();
        self.dir.join(format!("{l1:02x}")).join(format!("{l2:02x}"))
    }

    /// 缓存里的文件数。
    pub fn count(&self) -> u64 {
        self.state.lock().count
    }

    /// 清点过的、有文件的 static range 有几个。
    pub fn range_count(&self) -> usize {
        self.state.lock().ranges.len()
    }

    /// 估计的磁盘占用：平均每个文件在文件系统里多占半个块。
    pub fn size_with_overhead(&self) -> u64 {
        let state = self.state.lock();
        state.size + state.count * self.block_size / 2
    }

    /// 把一个校验过的临时文件收进缓存。
    pub fn import(&self, temp: &Path, file: &HvFile) -> io::Result<()> {
        let path = file.local_path(&self.dir);
        // 内容先落盘再改名：不然断电之后，缓存里会留下一个长度对、内容却没写全的文件。落盘要等
        // 磁盘，还要等它那一轮，所以放在拿锁之前：临时文件只有这里在动，用不着锁，别的人也就不必
        // 陪着等
        self.rounds.sync(&File::open(temp)?)?;
        let _exclusive = self.lock_dir(file.static_range());
        let existed = path.exists();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        move_file(temp, &path)?;

        let mut state = self.state.lock();
        // 所在的目录还没有清点的话，清点到时会把它算进去
        if !existed && !state.unscanned.contains(&file.static_range()) {
            state.add(file, SystemTime::now());
        }
        state.mark(file);
        Ok(())
    }

    /// 从缓存里删掉一个文件，返回是不是真的删了：它本来就不在时什么也不做。
    pub fn delete(&self, file: &HvFile) -> io::Result<bool> {
        let _exclusive = self.lock_dir(file.static_range());
        match fs::remove_file(file.local_path(&self.dir)) {
            Ok(()) => {
                let mut state = self.state.lock();
                // 所在的目录还没有清点的话，它本来就没有被算进去
                if !state.unscanned.contains(&file.static_range()) {
                    state.remove(file);
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// 缓存里有没有这个文件，大小也对。只是看一眼，不算一次访问。
    pub fn holds(&self, file: &HvFile) -> bool {
        fs::metadata(file.local_path(&self.dir))
            .is_ok_and(|found| found.len() == u64::from(file.size()))
    }

    /// 打开缓存里的一个文件准备发送；它不在、或者大小不对时是 None。
    /// 同时记下这次访问，第二项就是 mark_recently_accessed 的结果。
    pub fn open_file(&self, file: &HvFile) -> io::Result<Option<(File, bool)>> {
        let handle = match File::open(file.local_path(&self.dir)) {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let found = handle.metadata()?;
        if found.len() != u64::from(file.size()) {
            return Ok(None);
        }
        // 要更新 mtime 的话，就用已经打开着的这个句柄，不必照路径再打开一次
        let first_access = self.state.lock().mark(file);
        if first_access {
            self.report_untouched(file, touch_if_stale(&handle, &found));
        }
        Ok(Some((handle, first_access)))
    }

    /// 记下文件刚刚被访问，返回这是不是一次新的标记。
    ///
    /// 每个文件大约每周只有头一次访问会去碰磁盘：那时如果它的 mtime 已经落后一周以上，
    /// 就更新为现在。
    pub fn mark_recently_accessed(&self, file: &HvFile) -> bool {
        if !self.state.lock().mark(file) {
            return false;
        }
        let touched = File::open(file.local_path(&self.dir))
            .and_then(|handle| touch_if_stale(&handle, &handle.metadata()?));
        self.report_untouched(file, touched);
        true
    }

    /// 更新 file 的 mtime 没有成功的话说一声。
    fn report_untouched(&self, file: &HvFile, touched: io::Result<()>) {
        if let Err(error) = touched {
            let path = file.local_path(&self.dir);
            warn!("Cache: could not update the access time of {}: {error}", path.display());
        }
    }

    /// 清空最近访问表里接下来的一小段；每十秒调用一次。
    pub fn cycle_lru(&self) {
        let mut state = self.state.lock();
        let start = state.lru_cursor;
        let end = (start + LRU_SLOTS_PER_CYCLE).min(LRU_SLOTS);
        state.lru[start..end].fill(0);
        state.lru_cursor = end % LRU_SLOTS;
    }
}

/// 列目录；失败时在错误里带上是哪个目录。
fn read_dir(dir: &Path) -> io::Result<fs::ReadDir> {
    fs::read_dir(dir)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", dir.display())))
}

/// 目录项的元数据：照目录项取，不必再从缓存目录起把路径走一遍。目录项是符号链接的话跟过去：
/// 访问时刷新的是它指向的那个文件的 mtime，也只有指向的是文件时它才算缓存里的文件。
fn metadata_of(entry: &fs::DirEntry) -> io::Result<fs::Metadata> {
    let metadata = entry.metadata()?;
    if metadata.is_symlink() { fs::metadata(entry.path()) } else { Ok(metadata) }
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

/// handle 的 mtime（found 是它的元数据）落后一周以上时把它更新为现在。只读打开的句柄就够了：
/// 改时间戳看的是文件属主，不是写权限。
fn touch_if_stale(handle: &File, found: &fs::Metadata) -> io::Result<()> {
    let now = SystemTime::now();
    if found.modified()? < now - LRU_WINDOW {
        handle.set_modified(now)?;
    }
    Ok(())
}

/// 把文件移到 to。跨文件系统时没法改名，就先复制到目标旁边、等它落盘了再改名，保证 to 一出现
/// 就是完整的，断电之后也是。
fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
            let partial = to.with_extension("part");
            fs::copy(from, &partial)?;
            File::open(&partial)?.sync_all()?;
            fs::rename(&partial, to)?;
            fs::remove_file(from)
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

    use super::prune::{DAY, GENTLE_PAUSE, PRUNE_HEADROOM, prune_window};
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
        let hash = hex::encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, content));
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

        assert!(cache.scan_next(&settings));
        assert_eq!(cache.count(), 1);
        assert!(cache.scan_next(&settings));
        assert_eq!(cache.count(), 3);
        assert!(!cache.scan_next(&settings));
    }

    #[test]
    fn directories_are_scanned_side_by_side_and_a_busy_one_holds_up_only_itself() {
        let dir = tempfile::tempdir().unwrap();
        let busy = store_in(dir.path(), 0x0a00, 1, DAY);
        let free = store_in(dir.path(), 0x0a01, 1, DAY);
        let settings = settings_for(&[busy, free]);
        let cache = Cache::new(dir.path(), &settings).unwrap();
        let unscanned = || cache.state.lock().unscanned.iter().copied().collect::<Vec<_>>();

        std::thread::scope(|scope| {
            // 头一个目录正有人在动
            let held = cache.lock_dir(0x0a00);
            scope.spawn(|| cache.scan(&settings, 2));

            // 清点的两个人里一个等着它，另一个照样把别的目录清点了
            for _ in 0..500 {
                if unscanned() == [0x0a00] {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(unscanned(), [0x0a00]);
            assert_eq!(cache.count(), 1);
            drop(held);
        });

        assert_eq!(cache.count(), 2);
    }

    #[test]
    fn a_range_assigned_while_scanning_keeps_its_files() {
        let dir = tempfile::tempdir().unwrap();
        let ours = store_in(dir.path(), 0x0a00, 1, DAY);
        let late = store_in(dir.path(), 0x0a01, 1, DAY);
        let (before, after) = (settings_for(&[ours]), settings_for(&[ours, late]));
        let cache = Cache::new(dir.path(), &before).unwrap();
        let asked = std::sync::atomic::AtomicUsize::new(0);

        // 清点到第二个目录的时候，服务器已经把它那个 range 分配下来了
        let current = || match asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
            0 => &before,
            _ => &after,
        };
        cache.scan_following(current, 1);

        assert_eq!(cache.count(), 2);
        assert!(late.local_path(dir.path()).exists());

        // 照开始时的那一份设置清点到底的话，它是要被删掉的
        let cache = Cache::new(dir.path(), &before).unwrap();
        cache.scan(&before, 1);
        assert_eq!(cache.count(), 1);
        assert!(!late.local_path(dir.path()).exists());
    }

    #[test]
    fn a_directory_that_has_been_scanned_is_not_counted_again() {
        let dir = tempfile::tempdir().unwrap();
        let file = store_in(dir.path(), 0x0a1b, 1, DAY);
        let settings = settings_for(&[file]);
        let cache = Cache::new(dir.path(), &settings).unwrap();

        // 两个人都看中了这个目录，一前一后地去清点
        cache.scan_range(0x0a1b, &settings);
        cache.scan_range(0x0a1b, &settings);

        assert_eq!(cache.count(), 1);
    }

    #[test]
    fn a_directory_that_cannot_be_listed_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let gone = store_in(dir.path(), 0x0a00, 1, DAY);
        let after = store_in(dir.path(), 0x0a01, 1, DAY);
        let settings = settings_for(&[gone, after]);
        let cache = Cache::new(dir.path(), &settings).unwrap();
        fs::remove_dir_all(dir.path().join("0a").join("00")).unwrap();

        cache.scan(&settings, 1);

        // 排在它后面的目录照样清点；它自己不算进来，也不再等着清点：不然淘汰会一直等下去
        assert_eq!((cache.count(), cache.range_count()), (1, 1));
        assert!(cache.state.lock().unscanned.is_empty());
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

        cache.scan(&settings, 1);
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
        let mut cache = Cache::new(dir.path(), &settings).unwrap();
        // 一个接一个地收进 80 个文件：不让它们一轮一轮地等
        cache.rounds = Rounds::new(Duration::ZERO);

        std::thread::scope(|scope| {
            scope.spawn(|| cache.scan(&settings, 4));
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
        cache.scan(&settings, 1);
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

    /// 像下一次启动那样，照着存下的清单把缓存打开并清点完。
    fn reopened(dir: &Path, settings: &Settings, state_file: &Path) -> Cache {
        let cache = Cache::resume(dir, settings, state_file).unwrap();
        cache.scan(settings, 1);
        cache
    }

    #[test]
    fn a_range_holding_as_many_files_as_before_is_taken_from_the_saved_state() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let state_file = data.path().join("state");
        let same = store_in(dir.path(), 0x0a1b, 1, DAY);
        let grown = store_in(dir.path(), 0xffff, 1, DAY);
        let settings = settings_for(&[same, grown]);
        Cache::open(dir.path(), &settings).unwrap().save(&state_file).unwrap();

        // 截短了的文件只有逐个去看才会发现；多出一个文件的目录则非重新看不可
        fs::write(same.local_path(dir.path()), [0; 3]).unwrap();
        fs::write(grown.local_path(dir.path()), [0; 3]).unwrap();
        store_in(dir.path(), 0xffff, 2, DAY);
        let cache = reopened(dir.path(), &settings, &state_file);

        assert!(same.local_path(dir.path()).exists());
        assert!(!grown.local_path(dir.path()).exists());
        assert_eq!(cache.count(), 2);
        assert_eq!(cache.size_with_overhead(), 20 + 2 * 4096 / 2);
    }

    #[test]
    fn files_that_came_and_went_after_the_scan_are_in_the_saved_state() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let state_file = temp_dir.path().join("state");
        let kept = store_in(dir.path(), 0x0a1b, 1, DAY);
        let deleted = store_in(dir.path(), 0xffff, 1, DAY);
        let settings = settings_for(&[kept, deleted]);
        let cache = Cache::open(dir.path(), &settings).unwrap();
        import_new(&cache, temp_dir.path(), &made_up(0x0a1b, 2));
        assert!(cache.delete(&deleted).unwrap());
        cache.save(&state_file).unwrap();

        // 这回逐个去看的话，会少算一个
        fs::write(made_up(0x0a1b, 2).local_path(dir.path()), [0; 3]).unwrap();
        let cache = reopened(dir.path(), &settings, &state_file);

        assert_eq!(cache.count(), 2);
        // 空了的目录和没有清单时一样被收走
        assert!(!dir.path().join("ff").join("ff").exists());
        assert_eq!(cache.state.lock().ranges.len(), 1);
    }

    #[test]
    fn a_state_saved_before_the_scan_is_complete_keeps_the_last_one_for_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let state_file = data.path().join("state");
        let a = store_in(dir.path(), 0x0a1b, 1, DAY);
        let b = store_in(dir.path(), 0xffff, 1, DAY);
        let settings = settings_for(&[a, b]);
        Cache::open(dir.path(), &settings).unwrap().save(&state_file).unwrap();
        // 截短了的文件只有逐个去看才会发现；多出一个文件的目录则非重新看不可
        fs::write(b.local_path(dir.path()), [0; 3]).unwrap();
        let added = store_in(dir.path(), 0x0a1b, 2, DAY);

        // 清点了一半时存下的清单里，清点过的照这回的记，还没清点的照上次的记
        let cache = Cache::resume(dir.path(), &settings, &state_file).unwrap();
        assert!(cache.scan_next(&settings));
        cache.save(&state_file).unwrap();
        fs::write(added.local_path(dir.path()), [0; 3]).unwrap();
        assert_eq!(reopened(dir.path(), &settings, &state_file).count(), 3);
        assert!(b.local_path(dir.path()).exists());
        assert!(added.local_path(dir.path()).exists());

        // 正在清点、只算了一部分的不记，下次重新看
        let cache = Cache::new(dir.path(), &settings).unwrap();
        cache.state.lock().add(&b, SystemTime::now());
        cache.save(&state_file).unwrap();
        assert!(Snapshot::read(&state_file).unwrap().unwrap().ranges.is_empty());
    }

    #[test]
    fn a_damaged_saved_state_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let state_file = data.path().join("state");
        let file = store_in(dir.path(), 0x0a1b, 1, DAY);
        let settings = settings_for(&[file]);
        Cache::open(dir.path(), &settings).unwrap().save(&state_file).unwrap();
        let mut saved = fs::read(&state_file).unwrap();
        saved.truncate(saved.len() / 2);
        fs::write(&state_file, saved).unwrap();

        fs::write(file.local_path(dir.path()), [0; 3]).unwrap();
        let cache = reopened(dir.path(), &settings, &state_file);

        assert_eq!(cache.count(), 0);
        assert!(!file.local_path(dir.path()).exists());
    }

    #[test]
    fn verification_does_not_rely_on_the_saved_state() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let state_file = data.path().join("state");
        let file = store(dir.path(), b"original", DAY);
        let mut settings = settings_for(&[file]);
        Cache::open(dir.path(), &settings).unwrap().save(&state_file).unwrap();

        fs::write(file.local_path(dir.path()), b"0riginal").unwrap();
        assert_eq!(reopened(dir.path(), &settings, &state_file).count(), 1);

        settings.apply("verify_cache", "true").unwrap();
        assert_eq!(reopened(dir.path(), &settings, &state_file).count(), 0);
        assert!(!file.local_path(dir.path()).exists());
    }

    #[test]
    fn a_range_that_was_taken_away_is_not_taken_from_the_saved_state() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let state_file = data.path().join("state");
        let ours = store_in(dir.path(), 0x0a1b, 1, DAY);
        let theirs = store_in(dir.path(), 0xffff, 1, DAY);
        let settings = settings_for(&[ours, theirs]);
        Cache::open(dir.path(), &settings).unwrap().save(&state_file).unwrap();

        let cache = reopened(dir.path(), &settings_for(&[ours]), &state_file);

        assert_eq!(cache.count(), 1);
        assert!(!theirs.local_path(dir.path()).exists());
    }

    #[test]
    fn the_marks_of_recent_access_come_back_with_the_saved_state() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let state_file = data.path().join("state");
        let file = store_in(dir.path(), 0x0a1b, 1, 30 * DAY);
        let settings = settings_for(&[file]);
        let cache = Cache::open(dir.path(), &settings).unwrap();
        assert!(cache.mark_recently_accessed(&file));
        cache.save(&state_file).unwrap();
        // 光看 mtime 的话，它又成了很久没有人要的文件
        set_age(&file.local_path(dir.path()), 30 * DAY);

        let cache = reopened(dir.path(), &settings, &state_file);
        assert!(!cache.mark_recently_accessed(&file));
        assert!(Cache::open(dir.path(), &settings).unwrap().mark_recently_accessed(&file));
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
        // 文件放了一周多，头一次访问时 mtime 更新为现在
        assert!(age(&file.local_path(dir.path())) < DAY);
        assert!(!cache.open_file(&file).unwrap().unwrap().1);
    }

    #[test]
    fn holds_tells_whether_a_file_is_there_without_counting_as_an_access() {
        let dir = tempfile::tempdir().unwrap();
        let file = store(dir.path(), b"0123456789", 8 * DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();

        assert!(cache.holds(&file));
        // 头一次访问还留着，没有被这一眼用掉
        assert!(cache.open_file(&file).unwrap().unwrap().1);

        fs::write(file.local_path(dir.path()), b"01234").unwrap();
        assert!(!cache.holds(&file));
        fs::remove_file(file.local_path(dir.path())).unwrap();
        assert!(!cache.holds(&file));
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
        let hash = hex::encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, content));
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
    fn the_temporary_file_is_seen_to_before_the_directory_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let file = made_up(0x0a00, 1);
        let cache = Cache::new(dir.path(), &settings_for(&[file])).unwrap();
        let missing = temp_dir.path().join("missing");
        let (done, finished) = std::sync::mpsc::channel();

        std::thread::scope(|scope| {
            // 这个目录正有人在动
            let held = cache.lock_dir(0x0a00);
            scope.spawn(|| done.send(cache.import(&missing, &file)));

            // 临时文件的事（这里是它根本不在）不等目录就办了
            let outcome = finished.recv_timeout(Duration::from_secs(5));
            drop(held);
            assert_eq!(outcome.unwrap().unwrap_err().kind(), io::ErrorKind::NotFound);
        });
    }

    #[test]
    fn files_that_come_in_together_all_get_in() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let files: Vec<_> = (0..8).map(|serial| made_up(0x0a1b, serial)).collect();
        let cache = Cache::open(dir.path(), &settings_for(&files)).unwrap();

        // 头一个当场落盘，余下的并成下一轮
        std::thread::scope(|scope| {
            for file in &files {
                scope.spawn(|| import_new(&cache, temp_dir.path(), file));
            }
        });

        assert_eq!(cache.count(), 8);
        assert!(files.iter().all(|file| cache.holds(file)));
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
        // 超出上限时，每删一个文件只歇删它花的那么一点工夫；删掉最后一个，缓存回到了上限以内
        assert_eq!(pauses.len(), 4);
        assert!(pauses[..3].iter().all(|&pause| pause < GENTLE_PAUSE), "{pauses:?}");
        assert_eq!(pauses[3], GENTLE_PAUSE);
    }

    #[test]
    fn prune_slows_down_as_soon_as_the_cache_is_back_under_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let files: Vec<HvFile> =
            (1..=3).map(|serial| store_in(dir.path(), 0x0a1b, serial, 10 * DAY)).collect();
        let cache = Cache::open(dir.path(), &settings_for(&files)).unwrap();
        // 比两个文件少一个字节：删掉头一个文件之后还超出，删掉第二个就回到上限以内了
        let limit = cache.size_with_overhead() / 3 * 2 - 1;
        let mut pauses = Vec::new();

        cache.prune(limit, |pause| {
            pauses.push(pause);
            true
        });

        assert_eq!(cache.count(), 0);
        assert!(pauses[0] < GENTLE_PAUSE, "{pauses:?}");
        assert_eq!(pauses[1..], [GENTLE_PAUSE; 2]);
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

        assert_eq!(pauses, [GENTLE_PAUSE]);
        assert_eq!(cache.count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_file_that_is_a_link_goes_by_the_file_it_points_to() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a1 = store_in(root, 0x0a1b, 1, 200 * DAY);
        // 链接是刚建的，它指向的文件有 195 天没有人要了
        let a2 = store_in(elsewhere.path(), 0x0a1b, 2, 195 * DAY);
        std::os::unix::fs::symlink(a2.local_path(elsewhere.path()), a2.local_path(root)).unwrap();
        let cache = Cache::open(root, &settings_for(&[a1])).unwrap();
        assert_eq!(cache.count(), 2);

        // 最旧的文件有 200 天，比它新不超过 30 天的都删：链接指向的文件也在其中
        cache.prune(0, |_| true);
        assert_eq!(cache.count(), 0);
        assert!(fs::symlink_metadata(a2.local_path(root)).is_err());
    }

    #[test]
    fn prune_forgets_a_range_whose_directory_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let file = store_in(dir.path(), 0x0a1b, 1, 10 * DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[file])).unwrap();
        fs::remove_dir_all(dir.path().join("0a")).unwrap();

        assert_eq!(cache.prune(0, |_| true), Duration::from_secs(1));
        assert!(cache.state.lock().ranges.is_empty());
        assert_eq!(cache.count(), 0);
        assert_eq!(cache.prune(0, |_| true), Duration::from_secs(10));
    }
}

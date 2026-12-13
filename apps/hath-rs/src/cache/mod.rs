//! 磁盘上的文件缓存，对应官方客户端的 CacheHandler，布局为 `{cache}/{aa}/{bb}/{fileid}`。

mod prune;
mod rounds;
mod scan;
mod snapshot;

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime};

use hath_protocol::hvfile::{HvFile, is_lower_hex};
use hath_protocol::settings::Settings;
use parking_lot::{Mutex, MutexGuard};
use tracing::{debug, info, warn};

use self::rounds::{ROUND_INTERVAL, Rounds};
use self::snapshot::Snapshot;

const LRU_SLOTS: usize = 1 << 20;
const LRU_SLOTS_PER_CYCLE: usize = 17;
const LRU_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
const DIR_LOCKS: usize = 64;

/// 磁盘上的文件缓存。lru 使用无锁原子位图，读取命中不竞争 state 锁。
pub(crate) struct Cache {
    dir: PathBuf,
    block_size: u64,
    dir_locks: [Mutex<()>; DIR_LOCKS],
    lru: Box<[AtomicU16]>,
    state: Mutex<State>,
    rounds: Rounds,
}

struct State {
    count: u64,
    size: u64,
    lru_cursor: usize,
    ranges: HashMap<u16, Tally>,
    unscanned: BTreeSet<u16>,
    remembered: HashMap<u16, Tally>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tally {
    count: u64,
    size: u64,
    oldest: SystemTime,
}

impl State {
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

    fn remove(&mut self, file: &HvFile) {
        let size = u64::from(file.size());
        self.count = self.count.saturating_sub(1);
        self.size = self.size.saturating_sub(size);
        if let Some(tally) = self.ranges.get_mut(&file.static_range()) {
            tally.count = tally.count.saturating_sub(1);
            tally.size = tally.size.saturating_sub(size);
        }
    }

    /// 并入一个目录清点出的统计。
    fn absorb(&mut self, range: u16, tally: Tally) {
        self.count += tally.count;
        self.size += tally.size;
        self.ranges.insert(range, tally);
    }

    fn set_oldest(&mut self, range: u16, oldest: SystemTime) {
        if let Some(tally) = self.ranges.get_mut(&range) {
            tally.oldest = oldest;
        }
    }

    fn forget(&mut self, range: u16) {
        if let Some(tally) = self.ranges.remove(&range) {
            self.count = self.count.saturating_sub(tally.count);
            self.size = self.size.saturating_sub(tally.size);
        }
    }
}

fn lru_slot(file: &HvFile) -> (usize, u16) {
    let hash = file.hash();
    let slot = usize::from(hash[2]) << 12 | usize::from(hash[3]) << 4 | usize::from(hash[4] >> 4);
    (slot, 1 << (hash[4] & 0x0f))
}

impl Cache {
    /// 打开缓存目录并记下待清点的 static range 目录；清点可在后台分目录推进。
    pub(crate) fn new(dir: &Path, settings: &Settings) -> io::Result<Self> {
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
            lru: std::iter::repeat_with(|| AtomicU16::new(0)).take(LRU_SLOTS).collect(),
            state: Mutex::new(State {
                count: 0,
                size: 0,
                lru_cursor: 0,
                ranges: HashMap::new(),
                unscanned,
                remembered: HashMap::new(),
            }),
            rounds: Rounds::new(ROUND_INTERVAL),
        })
    }

    /// 打开缓存并读回上次保存的清单；verify_cache 开启时忽略清单。
    pub(crate) fn resume(dir: &Path, settings: &Settings, state_file: &Path) -> io::Result<Self> {
        let cache = Self::new(dir, settings)?;
        if settings.verify_cache {
            return Ok(cache);
        }
        match Snapshot::read(state_file) {
            Ok(Some(snapshot)) => {
                info!("Cache: found the state saved by the last run");
                for (dst, src) in cache.lru.iter().zip(snapshot.lru.iter()) {
                    dst.store(*src, Ordering::Relaxed);
                }
                let mut state = cache.state.lock();
                state.lru_cursor = snapshot.lru_cursor;
                state.remembered = snapshot.ranges;
            }
            Ok(None) => debug!("Cache: there is no saved state"),
            Err(error) => warn!("Cache: the saved state cannot be used: {error}"),
        }
        Ok(cache)
    }

    /// 把当前缓存清单及未清点目录的旧清单存进 state_file。
    pub(crate) fn save(&self, state_file: &Path) -> io::Result<()> {
        let (lru_cursor, ranges) = {
            let state = self.state.lock();
            let scanned = state.ranges.iter().filter(|(r, _)| !state.unscanned.contains(r));
            let unscanned = state.remembered.iter().filter(|(r, _)| state.unscanned.contains(r));
            let ranges = scanned.chain(unscanned).map(|(&r, &t)| (r, t)).collect();
            (state.lru_cursor, ranges)
        };
        snapshot::write(state_file, &self.lru, lru_cursor, &ranges)
    }

    #[cfg(test)]
    pub(crate) fn open(dir: &Path, settings: &Settings) -> io::Result<Self> {
        let cache = Self::new(dir, settings)?;
        cache.scan(settings, 1);
        Ok(cache)
    }

    fn lock_dir(&self, range: u16) -> MutexGuard<'_, ()> {
        self.dir_locks[usize::from(range) % DIR_LOCKS].lock()
    }

    fn range_dir(&self, range: u16) -> PathBuf {
        let [l1, l2] = range.to_be_bytes();
        self.dir.join(format!("{l1:02x}")).join(format!("{l2:02x}"))
    }

    fn mark_lru(&self, file: &HvFile) -> bool {
        let (slot, bit) = lru_slot(file);
        self.lru[slot].fetch_or(bit, Ordering::Relaxed) & bit == 0
    }

    pub(crate) fn count(&self) -> u64 {
        self.state.lock().count
    }

    pub(crate) fn range_count(&self) -> usize {
        self.state.lock().ranges.len()
    }

    pub(crate) fn size_with_overhead(&self) -> u64 {
        let state = self.state.lock();
        state.size + state.count * self.block_size / 2
    }

    /// 把一个校验过的临时文件落盘并移入缓存。
    pub(crate) fn import(&self, temp: &Path, file: &HvFile) -> io::Result<()> {
        let path = file.local_path(&self.dir);
        self.rounds.sync(&File::open(temp)?)?;
        let _exclusive = self.lock_dir(file.static_range());
        let existed = path.exists();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        move_file(temp, &path)?;
        {
            let mut state = self.state.lock();
            if !existed && !state.unscanned.contains(&file.static_range()) {
                state.add(file, SystemTime::now());
            }
        }
        self.mark_lru(file);
        Ok(())
    }

    /// 从缓存里删掉一个文件；本来不在时返回 false。
    pub(crate) fn delete(&self, file: &HvFile) -> io::Result<bool> {
        let _exclusive = self.lock_dir(file.static_range());
        match fs::remove_file(file.local_path(&self.dir)) {
            Ok(()) => {
                let mut state = self.state.lock();
                if !state.unscanned.contains(&file.static_range()) {
                    state.remove(file);
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// 缓存里是否存在该文件且大小相符；不算作一次访问。
    pub(crate) fn holds(&self, file: &HvFile) -> bool {
        fs::metadata(file.local_path(&self.dir))
            .is_ok_and(|found| found.len() == u64::from(file.size()))
    }

    /// 打开缓存文件准备发送，并无锁标记最近访问；仅一周内首次访问会刷新过旧的 mtime。
    pub(crate) fn open_file(&self, file: &HvFile) -> io::Result<Option<(File, bool)>> {
        let handle = match File::open(file.local_path(&self.dir)) {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let found = handle.metadata()?;
        if found.len() != u64::from(file.size()) {
            return Ok(None);
        }
        let first_access = self.mark_lru(file);
        if first_access {
            self.report_untouched(file, touch_if_stale(&handle, &found));
        }
        Ok(Some((handle, first_access)))
    }

    fn report_untouched(&self, file: &HvFile, touched: io::Result<()>) {
        if let Err(error) = touched {
            let path = file.local_path(&self.dir);
            warn!("Cache: could not update the access time of {}: {error}", path.display());
        }
    }

    /// 清空最近访问表里接下来的一小段；每十秒调用一次。
    pub(crate) fn cycle_lru(&self) {
        let (start, end) = {
            let mut state = self.state.lock();
            let start = state.lru_cursor;
            let end = (start + LRU_SLOTS_PER_CYCLE).min(LRU_SLOTS);
            state.lru_cursor = end % LRU_SLOTS;
            (start, end)
        };
        for slot in &self.lru[start..end] {
            slot.swap(0, Ordering::Relaxed);
        }
    }
}

/// range 目录里一个文件名对应的 fileid；名字不是规范的 fileid、或不属于这个目录时是 None。
fn file_in(range: u16, name: &OsStr) -> Option<HvFile> {
    let name = name.to_str()?;
    HvFile::parse(name).filter(|file| file.static_range() == range && file.to_string() == name)
}

fn read_dir(dir: &Path) -> io::Result<fs::ReadDir> {
    fs::read_dir(dir)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", dir.display())))
}

fn metadata_of(entry: &fs::DirEntry) -> io::Result<fs::Metadata> {
    let metadata = entry.metadata()?;
    if metadata.is_symlink() { fs::metadata(entry.path()) } else { Ok(metadata) }
}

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

fn touch_if_stale(handle: &File, found: &fs::Metadata) -> io::Result<()> {
    let now = SystemTime::now();
    if found.modified()? < now - LRU_WINDOW {
        handle.set_modified(now)?;
    }
    Ok(())
}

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

    fn made_up(range: u16, serial: u8) -> HvFile {
        HvFile::parse(&format!("{range:04x}{serial:02x}{:034}-10-jpg", 0)).unwrap()
    }

    fn write_file(path: &Path, content: &[u8], age: Duration) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
        File::open(path).unwrap().set_modified(SystemTime::now() - age).unwrap();
    }

    fn store_in(dir: &Path, range: u16, serial: u8, age: Duration) -> HvFile {
        let file = made_up(range, serial);
        write_file(&file.local_path(dir), &[serial; 10], age);
        file
    }

    fn store(dir: &Path, content: &[u8], age: Duration) -> HvFile {
        let hash = hex::encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, content));
        let file = HvFile::parse(&format!("{hash}-{}-jpg", content.len())).unwrap();
        write_file(&file.local_path(dir), content, age);
        file
    }

    fn age(path: &Path) -> Duration {
        SystemTime::now().duration_since(fs::metadata(path).unwrap().modified().unwrap()).unwrap()
    }

    fn settings_for(files: &[HvFile]) -> Settings {
        let ranges: Vec<String> =
            files.iter().map(|f| format!("{:04x}", f.static_range())).collect();
        let mut s = Settings::default();
        s.apply("static_ranges", &ranges.join(";")).unwrap();
        s
    }

    fn import_new(cache: &Cache, temp_dir: &Path, file: &HvFile) {
        let temp = temp_dir.join(file.to_string());
        fs::write(&temp, [0; 10]).unwrap();
        cache.import(&temp, file).unwrap();
    }

    /// 淘汰一轮，记下每次暂停的时长；keep_going 为 false 时第一次暂停就叫它停。
    fn pruned(cache: &Cache, limit: u64, keep_going: bool) -> (Duration, Vec<Duration>) {
        let mut pauses = Vec::new();
        let next = cache.prune(limit, &mut |pause| {
            pauses.push(pause);
            keep_going
        });
        (next, pauses)
    }

    fn reopened(dir: &Path, settings: &Settings, state_file: &Path) -> Cache {
        let cache = Cache::resume(dir, settings, state_file).unwrap();
        cache.scan(settings, 1);
        cache
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn files_move_between_filesystems() {
        // /dev/shm 一般和临时目录不在同一个文件系统上，rename 会报 CrossesDevices；碰巧在同一个，就只走普通的 rename
        let Ok(from) = tempfile::tempdir_in("/dev/shm") else {
            return;
        };
        let to = tempfile::tempdir().unwrap();
        let (src, dst) = (from.path().join("file"), to.path().join("file"));
        fs::write(&src, b"payload").unwrap();
        move_file(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"payload");
        assert!(!src.exists());
        assert_eq!(fs::read_dir(to.path()).unwrap().count(), 1);
    }

    #[test]
    fn lru_slot_and_open_counting() {
        let f = HvFile::parse("0a1b2c3d4e5f60718293a4b5c6d7e8f901234567-1-jpg").unwrap();
        assert_eq!(lru_slot(&f), (0x2c3d4, 1 << 0xe));

        let dir = tempfile::tempdir().unwrap();
        let a = store(dir.path(), &[1; 1000], DAY);
        let b = store(dir.path(), &[2; 50], DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[a, b])).unwrap();
        assert_eq!(cache.count(), 2);
        assert_eq!(cache.size_with_overhead(), 1050 + 2 * 4096 / 2);
    }

    #[test]
    fn scan_next_parallel_and_dynamic_settings() {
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
        // 已清点过的不再重复计数
        cache.scan_range(0x0a1b, &settings);
        assert_eq!(cache.count(), 3);

        // 并发清点：一个被锁住的目录只阻塞它自己
        let dir2 = tempfile::tempdir().unwrap();
        let busy = store_in(dir2.path(), 0x0a00, 1, DAY);
        let free = store_in(dir2.path(), 0x0a01, 1, DAY);
        let s2 = settings_for(&[busy, free]);
        let c2 = Cache::new(dir2.path(), &s2).unwrap();
        std::thread::scope(|scope| {
            let held = c2.lock_dir(0x0a00);
            scope.spawn(|| c2.scan(&s2, 2));
            while c2.state.lock().unscanned.iter().copied().collect::<Vec<_>>() != [0x0a00]
                || c2.count() != 1
            {
                std::thread::yield_now();
            }
            drop(held);
        });
        assert_eq!(c2.count(), 2);

        // 清点途中新增的 static range 会保留其文件，而固定设置下会删掉
        let dir3 = tempfile::tempdir().unwrap();
        let ours = store_in(dir3.path(), 0x0a00, 1, DAY);
        let late = store_in(dir3.path(), 0x0a01, 1, DAY);
        let (before, after) = (settings_for(&[ours]), settings_for(&[ours, late]));
        let c3 = Cache::new(dir3.path(), &before).unwrap();
        let asked = std::sync::atomic::AtomicUsize::new(0);
        c3.scan_following(
            || if asked.fetch_add(1, Ordering::Relaxed) == 0 { &before } else { &after },
            1,
        );
        assert_eq!(c3.count(), 2);
        assert!(late.local_path(dir3.path()).exists());
        let c4 = Cache::new(dir3.path(), &before).unwrap();
        c4.scan(&before, 1);
        assert_eq!(c4.count(), 1);
        assert!(!late.local_path(dir3.path()).exists());
    }

    #[test]
    fn scan_skips_unreadable_dirs_and_cleans_invalid_files() {
        let dir = tempfile::tempdir().unwrap();
        let gone = store_in(dir.path(), 0x0a00, 1, DAY);
        let after = store_in(dir.path(), 0x0a01, 1, DAY);
        let settings = settings_for(&[gone, after]);
        let cache = Cache::new(dir.path(), &settings).unwrap();
        fs::remove_dir_all(dir.path().join("0a").join("00")).unwrap();
        cache.scan(&settings, 1);
        assert_eq!((cache.count(), cache.range_count()), (1, 1));
        assert!(cache.state.lock().unscanned.is_empty());

        let dir2 = tempfile::tempdir().unwrap();
        let root = dir2.path();
        let good = store(root, b"good", DAY);
        let truncated = store(root, b"truncated", DAY);
        fs::write(truncated.local_path(root), b"trunc").unwrap();
        let unassigned = store(root, b"unassigned", DAY);
        let empty_kept = made_up(0x0b00, 1);
        let kept_dir = empty_kept.local_path(root).parent().unwrap().to_owned();
        let kept_sub = kept_dir.join("subdir").join("keep");
        fs::create_dir_all(kept_sub.parent().unwrap()).unwrap();
        fs::write(&kept_sub, b"keep").unwrap();

        let good_dir = good.local_path(root).parent().unwrap().to_owned();
        let misplaced = good_dir.join(truncated.to_string());
        fs::write(&misplaced, b"truncated").unwrap();
        let unusual = good_dir.join(format!("{}-4-0-0-jpg", hex::encode(good.hash())));
        fs::write(&unusual, b"good").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("nonexistent"), good_dir.join("dangling")).unwrap();

        let foreign = [
            root.join("README.txt"),
            root.join("ab").join("stray.txt"),
            good_dir.join("subdir").join("file"),
            kept_sub,
        ];
        for path in &foreign {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"keep me").unwrap();
        }
        let cache = Cache::open(root, &settings_for(&[good, truncated])).unwrap();
        assert_eq!(cache.count(), 1);
        assert!(good.local_path(root).exists());
        assert!(!truncated.local_path(root).exists() && !misplaced.exists() && !unusual.exists());
        assert!(!unassigned.local_path(root).parent().unwrap().exists());
        for path in &foreign {
            assert!(path.exists(), "{}", path.display());
        }

        // verify_cache 捕获内容损坏
        let dir3 = tempfile::tempdir().unwrap();
        let file = store(dir3.path(), b"original", DAY);
        fs::write(file.local_path(dir3.path()), b"0riginal").unwrap();
        let mut s = settings_for(&[file]);
        assert_eq!(Cache::open(dir3.path(), &s).unwrap().count(), 1);
        s.apply("verify_cache", "true").unwrap();
        assert_eq!(Cache::open(dir3.path(), &s).unwrap().count(), 0);
        assert!(!file.local_path(dir3.path()).exists());
    }

    #[test]
    fn concurrent_mutations_and_import_delete() {
        let dir = tempfile::tempdir().unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let kept = store_in(dir.path(), 0x0a1b, 1, DAY);
        let deleted = store_in(dir.path(), 0x0a1b, 2, DAY);
        let (joining, elsewhere) = (made_up(0x0a1b, 3), made_up(0xffff, 1));
        let settings = settings_for(&[kept, elsewhere]);
        let cache = Cache::new(dir.path(), &settings).unwrap();
        import_new(&cache, temp_dir.path(), &joining);
        import_new(&cache, temp_dir.path(), &elsewhere);
        assert!(cache.delete(&deleted).unwrap());
        assert_eq!(cache.count(), 1);
        cache.scan(&settings, 1);
        assert_eq!(cache.count(), 3);
        assert_eq!(cache.size_with_overhead(), 30 + 3 * 4096 / 2);

        // 边清点边收进与删除
        let dir2 = tempfile::tempdir().unwrap();
        let temp2 = tempfile::tempdir().unwrap();
        let ranges: Vec<u16> = (0x0a00..0x0a28).collect();
        let dir2_path = dir2.path();
        let stored: Vec<_> = ranges
            .iter()
            .flat_map(|&r| (0..20).map(move |i| store_in(dir2_path, r, i, DAY)))
            .collect();
        let s2 = settings_for(&stored);
        let mut c2 = Cache::new(dir2.path(), &s2).unwrap();
        c2.rounds = Rounds::new(Duration::ZERO);
        std::thread::scope(|scope| {
            scope.spawn(|| c2.scan(&s2, 4));
            scope.spawn(|| {
                for &r in &ranges {
                    import_new(&c2, temp2.path(), &made_up(r, 100));
                    import_new(&c2, temp2.path(), &made_up(r, 101));
                    assert!(c2.delete(&made_up(r, 0)).unwrap());
                }
            });
        });
        assert_eq!(c2.count(), 40 * 21);

        // 并发入库、幂等重复入库、删除及缺失临时文件不等待目录锁
        let dir3 = tempfile::tempdir().unwrap();
        let temp3 = tempfile::tempdir().unwrap();
        let files: Vec<_> = (0..8).map(|s| made_up(0x0a1b, s)).collect();
        let mut c3 = Cache::open(dir3.path(), &settings_for(&files)).unwrap();
        c3.rounds = Rounds::new(Duration::from_millis(10));
        std::thread::scope(|scope| {
            for f in &files {
                scope.spawn(|| import_new(&c3, temp3.path(), f));
            }
        });
        assert_eq!(c3.count(), 8);
        assert!(files.iter().all(|f| c3.holds(f)));
        import_new(&c3, temp3.path(), &files[0]);
        assert_eq!(c3.count(), 8);
        assert!(!c3.mark_lru(&files[0]));
        assert!(c3.delete(&files[0]).unwrap());
        assert!(!c3.delete(&files[0]).unwrap());

        let missing = temp3.path().join("missing");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let held = c3.lock_dir(0x0a00);
            scope.spawn(|| tx.send(c3.import(&missing, &made_up(0x0a00, 1))));
            let err = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap_err();
            drop(held);
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        });
    }

    #[test]
    fn saved_state_resume_partial_corrupt_verify_and_lru() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let state_file = data.path().join("state");
        let same = store_in(dir.path(), 0x0a1b, 1, 30 * DAY);
        let grown = store_in(dir.path(), 0xffff, 2, DAY);
        let settings = settings_for(&[same, grown]);
        let cache = Cache::open(dir.path(), &settings).unwrap();
        assert!(cache.mark_lru(&same));
        cache.save(&state_file).unwrap();

        // 同数目目录信任清单，增多的重新清点，且 LRU 标记保留
        fs::write(same.local_path(dir.path()), [0; 3]).unwrap();
        fs::write(grown.local_path(dir.path()), [0; 3]).unwrap();
        store_in(dir.path(), 0xffff, 3, DAY);
        File::open(same.local_path(dir.path()))
            .unwrap()
            .set_modified(SystemTime::now() - 30 * DAY)
            .unwrap();
        let cache = reopened(dir.path(), &settings, &state_file);
        assert!(same.local_path(dir.path()).exists() && !grown.local_path(dir.path()).exists());
        assert_eq!(cache.count(), 2);
        assert!(!cache.mark_lru(&same));
        // 被收回的 range 不走清单
        assert_eq!(reopened(dir.path(), &settings_for(&[same]), &state_file).count(), 1);
        assert!(!dir.path().join("ff").join("ff").exists());

        // 清点中途保存：已清点用新版，未清点用旧版；只算一部分的不记
        let dir2 = tempfile::tempdir().unwrap();
        let state2 = data.path().join("state2");
        let a = store_in(dir2.path(), 0x0a1b, 1, DAY);
        let b = store_in(dir2.path(), 0xffff, 1, DAY);
        let s2 = settings_for(&[a, b]);
        Cache::open(dir2.path(), &s2).unwrap().save(&state2).unwrap();
        fs::write(b.local_path(dir2.path()), [0; 3]).unwrap();
        let added = store_in(dir2.path(), 0x0a1b, 2, DAY);
        let half = Cache::resume(dir2.path(), &s2, &state2).unwrap();
        assert!(half.scan_next(&s2));
        half.save(&state2).unwrap();
        fs::write(added.local_path(dir2.path()), [0; 3]).unwrap();
        assert_eq!(reopened(dir2.path(), &s2, &state2).count(), 3);
        let partial = Cache::new(dir2.path(), &s2).unwrap();
        partial.state.lock().add(&b, SystemTime::now());
        partial.save(&state2).unwrap();
        assert!(Snapshot::read(&state2).unwrap().unwrap().ranges.is_empty());

        // 损坏的清单与 verify_cache
        let mut saved = fs::read(&state_file).unwrap();
        saved.truncate(saved.len() / 2);
        fs::write(&state_file, saved).unwrap();
        assert_eq!(reopened(dir.path(), &settings_for(&[same]), &state_file).count(), 0);

        let dir3 = tempfile::tempdir().unwrap();
        let state3 = data.path().join("state3");
        let f = store(dir3.path(), b"original", DAY);
        let mut s3 = settings_for(&[f]);
        Cache::open(dir3.path(), &s3).unwrap().save(&state3).unwrap();
        fs::write(f.local_path(dir3.path()), b"0riginal").unwrap();
        assert_eq!(reopened(dir3.path(), &s3, &state3).count(), 1);
        s3.apply("verify_cache", "true").unwrap();
        assert_eq!(reopened(dir3.path(), &s3, &state3).count(), 0);
    }

    #[test]
    fn open_file_holds_and_lru_cycling() {
        let dir = tempfile::tempdir().unwrap();
        let stale = store(dir.path(), b"0123456789", 8 * DAY);
        let fresh = store(dir.path(), b"fresh", DAY);
        let cache = Cache::open(dir.path(), &settings_for(&[stale, fresh])).unwrap();

        assert!(cache.holds(&stale));
        let (mut handle, first) = cache.open_file(&stale).unwrap().unwrap();
        let mut buf = Vec::new();
        handle.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"0123456789");
        assert!(first);
        assert!(age(&stale.local_path(dir.path())) < DAY);
        assert!(!cache.open_file(&stale).unwrap().unwrap().1);
        assert!(!cache.mark_lru(&fresh));

        for _ in 0..LRU_SLOTS.div_ceil(LRU_SLOTS_PER_CYCLE) {
            cache.cycle_lru();
        }
        assert!(cache.open_file(&fresh).unwrap().unwrap().1);
        assert!(age(&fresh.local_path(dir.path())) > DAY / 2);

        fs::write(stale.local_path(dir.path()), b"01234").unwrap();
        assert!(!cache.holds(&stale) && cache.open_file(&stale).unwrap().is_none());
        fs::remove_file(stale.local_path(dir.path())).unwrap();
        assert!(!cache.holds(&stale) && cache.open_file(&stale).unwrap().is_none());
        cache.report_untouched(&stale, Err(io::Error::other("refused")));

        // 触发 open_file / delete 非 NotFound 错误路径（父级是普通文件而非目录）
        let bad = made_up(0x1234, 1);
        fs::write(dir.path().join("12"), b"not a dir").unwrap();
        assert!(cache.open_file(&bad).is_err());
        assert!(cache.delete(&bad).is_err());
    }

    #[test]
    fn prune_windows_headroom_pacing_links_and_errors() {
        for (a, w) in [
            (Duration::ZERO, DAY),
            (30 * DAY, DAY),
            (31 * DAY, 3 * DAY),
            (91 * DAY, 7 * DAY),
            (180 * DAY, 7 * DAY),
            (181 * DAY, 30 * DAY),
        ] {
            assert_eq!(prune_window(a), w);
        }

        // 清点完之前不淘汰；有富余空间不淘汰
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a1 = store_in(root, 0x0a1b, 1, 200 * DAY);
        let cache = Cache::new(root, &settings_for(&[a1])).unwrap();
        let never = &mut |_| -> bool { panic!("nothing should be pruned") };
        assert_eq!(cache.prune(0, never), Duration::from_secs(60));
        cache.scan(&settings_for(&[a1]), 1);
        let size = cache.size_with_overhead();
        assert_eq!(cache.prune(size + 10 * PRUNE_HEADROOM + 1, never), Duration::from_secs(600));
        assert_eq!(cache.prune(size + PRUNE_HEADROOM + 1, never), Duration::from_secs(60));
        assert_eq!(cache.prune(size + PRUNE_HEADROOM, never), Duration::from_secs(10));

        // 按最旧 range 与时间窗口淘汰
        let a2 = store_in(root, 0x0a1b, 2, 190 * DAY);
        let a3 = store_in(root, 0x0a1b, 3, 100 * DAY);
        let b1 = store_in(root, 0xffff, 1, 150 * DAY);
        let cache = Cache::open(root, &settings_for(&[a1, b1])).unwrap();
        let (again, mut pauses) = pruned(&cache, 0, true);
        assert_eq!(again, Duration::from_secs(1));
        assert_eq!(
            [&a1, &a2, &a3, &b1].map(|f| f.local_path(root).exists()),
            [false, false, true, true]
        );
        pauses.extend(pruned(&cache, 0, true).1);
        assert!(!b1.local_path(root).parent().unwrap().exists());
        pauses.extend(pruned(&cache, 0, true).1);
        assert_eq!(pruned(&cache, 0, true), (Duration::from_secs(10), vec![]));
        assert!(pauses[..3].iter().all(|&p| p < GENTLE_PAUSE) && pauses[3] == GENTLE_PAUSE);

        // 低于上限时温和暂停，pause 返回 false 时立即停止
        let dir2 = tempfile::tempdir().unwrap();
        let files: Vec<_> = (1..=3).map(|s| store_in(dir2.path(), 0x0a1b, s, 10 * DAY)).collect();
        let c2 = Cache::open(dir2.path(), &settings_for(&files)).unwrap();
        let limit = c2.size_with_overhead() / 3 * 2 - 1;
        let p2 = pruned(&c2, limit, true).1;
        assert!(p2[0] < GENTLE_PAUSE && p2[1..] == [GENTLE_PAUSE; 2]);

        let dir3 = tempfile::tempdir().unwrap();
        let x1 = store_in(dir3.path(), 0x0a1b, 1, 10 * DAY);
        let x2 = store_in(dir3.path(), 0x0a1b, 2, 10 * DAY);
        let c3 = Cache::open(dir3.path(), &settings_for(&[x1, x2])).unwrap();
        let limit3 = c3.size_with_overhead();
        assert_eq!(pruned(&c3, limit3, false).1, [GENTLE_PAUSE]);
        assert_eq!(c3.count(), 1);

        // 符号链接按目标文件 mtime 淘汰
        #[cfg(unix)]
        {
            let elsewhere = tempfile::tempdir().unwrap();
            let d4 = tempfile::tempdir().unwrap();
            let s1 = store_in(d4.path(), 0x0a1b, 1, 200 * DAY);
            let s2 = store_in(elsewhere.path(), 0x0a1b, 2, 195 * DAY);
            std::os::unix::fs::symlink(s2.local_path(elsewhere.path()), s2.local_path(d4.path()))
                .unwrap();
            let c4 = Cache::open(d4.path(), &settings_for(&[s1])).unwrap();
            pruned(&c4, 0, true);
            assert_eq!(c4.count(), 0);
            assert!(fs::symlink_metadata(s2.local_path(d4.path())).is_err());
        }

        // prune 遇到非缓存文件、删不掉的目录型占位与目录被外部删掉的错误分支
        let d5 = tempfile::tempdir().unwrap();
        let p_file = store_in(d5.path(), 0x0a1b, 1, 200 * DAY);
        let c5 = Cache::open(d5.path(), &settings_for(&[p_file])).unwrap();
        let rdir = p_file.local_path(d5.path()).parent().unwrap().to_owned();
        fs::write(rdir.join("stray"), b"x").unwrap();
        let unremovable = made_up(0x0a1b, 9);
        fs::create_dir_all(unremovable.local_path(d5.path())).unwrap();
        File::open(unremovable.local_path(d5.path()))
            .unwrap()
            .set_modified(SystemTime::now() - 200 * DAY)
            .unwrap();
        assert_eq!(pruned(&c5, 0, true).0, Duration::from_secs(1));
        assert_eq!(c5.count(), 0);
        fs::remove_dir_all(unremovable.local_path(d5.path())).unwrap();
        assert_eq!(pruned(&c5, 0, true).0, Duration::from_secs(1));
        assert!(rdir.exists());

        fs::remove_dir_all(d5.path().join("0a")).unwrap();
        assert_eq!(pruned(&c5, 0, true).0, Duration::from_secs(1));
        assert!(c5.state.lock().ranges.is_empty());
        assert_eq!(pruned(&c5, 0, true).0, Duration::from_secs(10));
    }
}

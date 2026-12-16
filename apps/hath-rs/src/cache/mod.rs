//! 磁盘上的文件缓存，对应官方客户端的 CacheHandler，布局为 `{cache}/{aa}/{bb}/{fileid}`。
//! 几个客户端共用一个缓存目录时各管各的 static range，规矩见 [`roster`]。

mod prune;
pub(crate) mod roster;
mod scan;
mod snapshot;

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs::{self, DirEntry, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirEntryExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use hath_protocol::hvfile::{HvFile, is_lower_hex};
use hath_protocol::settings::Settings;
use parking_lot::{Mutex, MutexGuard};
use tracing::{debug, info, warn};

use self::roster::{ROSTER_DIR, Roster};

const LRU_SLOTS: usize = 1 << 20;
const LRU_SLOTS_PER_CYCLE: usize = 17;
const LRU_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
/// static range 是文件哈希的头四个十六进制位，一共这么多个。
const RANGES: usize = 1 << 16;
const ROUND_INTERVAL: Duration = Duration::from_secs(1);

/// 磁盘上的文件缓存。lru 使用无锁原子位图，读取命中不竞争 state 锁。
pub(crate) struct Cache {
    dir: PathBuf,
    block_size: u64,
    /// 每个 static range 的目录一把锁：清点一个目录要很久，不该挡着别的目录收文件。
    dir_locks: Box<[Mutex<()>]>,
    lru: Box<[AtomicU16]>,
    state: Mutex<State>,
    rounds: Rounds,
    /// 清单上回存到了哪个文件、存的是什么内容（的散列）；存盘一次也只让一个来。
    saved: Mutex<Option<(PathBuf, Vec<u8>)>>,
    /// 缓存目录与别的客户端共用时，本客户端在名册里的那一份。
    roster: Option<Roster>,
}

#[derive(Default)]
struct State {
    count: u64,
    size: u64,
    lru_cursor: usize,
    ranges: HashMap<u16, Tally>,
    unscanned: BTreeSet<u16>,
    remembered: HashMap<u16, Tally>,
}

#[derive(Clone, Copy)]
struct Tally {
    count: u64,
    size: u64,
    oldest: SystemTime,
}

impl Tally {
    const fn new(oldest: SystemTime) -> Self {
        Self { count: 0, size: 0, oldest }
    }

    fn add(&mut self, size: u64, modified: SystemTime) {
        self.count += 1;
        self.size += size;
        self.oldest = self.oldest.min(modified);
    }
}

impl State {
    /// 记上收进来的文件；所在目录还没清点时不记，清点时自会算上。
    fn add(&mut self, file: &HvFile) {
        let (range, size) = (file.static_range(), u64::from(file.size()));
        if !self.unscanned.contains(&range) {
            let now = SystemTime::now();
            self.count += 1;
            self.size += size;
            self.ranges.entry(range).or_insert_with(|| Tally::new(now)).add(size, now);
        }
    }

    /// 记下删掉的文件；所在目录还没清点时不记。没数着的目录（共用的缓存目录里别的客户端的）
    /// 里的文件本来就没算进总数，也不记。
    fn remove(&mut self, file: &HvFile) {
        let (range, size) = (file.static_range(), u64::from(file.size()));
        if self.unscanned.contains(&range) {
            return;
        }
        if let Some(tally) = self.ranges.get_mut(&range) {
            tally.count = tally.count.saturating_sub(1);
            tally.size = tally.size.saturating_sub(size);
            self.count = self.count.saturating_sub(1);
            self.size = self.size.saturating_sub(size);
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

    /// 一个数过的目录里如今实有 count 个文件、共 size 字节：照这个改；一个也没有就不再记它。
    fn recount(&mut self, range: u16, count: u64, size: u64) {
        if let Some(oldest) = self.ranges.get(&range).map(|tally| tally.oldest) {
            self.forget(range);
            if count > 0 {
                self.absorb(range, Tally { count, size, oldest });
            }
        }
    }
}

/// 按轮次合并落盘：同一轮里的文件一起 fsync，减少小文件逐个落盘对机械盘磁头的竞争。
struct Rounds {
    interval: Duration,
    /// 最近一轮的开始时间。
    latest: Mutex<Instant>,
}

impl Rounds {
    fn new(interval: Duration) -> Self {
        let before = Instant::now().checked_sub(interval).unwrap_or_else(Instant::now);
        Self { interval, latest: Mutex::new(before) }
    }

    /// 先发起异步写回，等到所在那一轮开始时再落盘。
    fn sync(&self, file: &File) -> io::Result<()> {
        // SAFETY: 仅对已打开的文件描述符触发异步写回，不涉及内存访问。
        let failed =
            unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE) };
        if failed != 0 {
            debug!("Cache: could not start writing back a file: {}", io::Error::last_os_error());
        }
        thread::sleep(self.join().saturating_duration_since(Instant::now()));
        file.sync_all()
    }

    /// 加入还没开始的那一轮，没有就开新的一轮，离上一轮至少 interval；返回这一轮的开始时间。
    fn join(&self) -> Instant {
        let now = Instant::now();
        let mut latest = self.latest.lock();
        if *latest <= now {
            *latest = (*latest + self.interval).max(now);
        }
        *latest
    }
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
            dir_locks: std::iter::repeat_with(|| Mutex::new(())).take(RANGES).collect(),
            lru: std::iter::repeat_with(|| AtomicU16::new(0)).take(LRU_SLOTS).collect(),
            state: Mutex::new(State { unscanned, ..State::default() }),
            rounds: Rounds::new(ROUND_INTERVAL),
            saved: Mutex::new(None),
            roster: None,
        })
    }

    /// 这个缓存目录是与别的客户端共用的，此后照名册行事；清点开始之前调用。
    pub(crate) fn share(&mut self, roster: Roster) {
        self.roster = Some(roster);
    }

    pub(crate) fn is_shared(&self) -> bool {
        self.roster.is_some()
    }

    #[cfg(test)]
    pub(crate) fn open(dir: &Path, settings: &Settings) -> io::Result<Self> {
        let cache = Self::new(dir, settings)?;
        cache.scan(settings, 1);
        Ok(cache)
    }

    fn lock_dir(&self, range: u16) -> MutexGuard<'_, ()> {
        self.dir_locks[usize::from(range)].lock()
    }

    fn range_dir(&self, range: u16) -> PathBuf {
        let [l1, l2] = range.to_be_bytes();
        self.dir.join(format!("{l1:02x}")).join(format!("{l2:02x}"))
    }

    /// 这个文件在最近访问表里的位置：槽取哈希的第 5-9 个十六进制位，位取第 10 个。
    fn lru_bit(&self, file: &HvFile) -> (&AtomicU16, u16) {
        let hash = file.hash();
        let slot =
            usize::from(hash[2]) << 12 | usize::from(hash[3]) << 4 | usize::from(hash[4] >> 4);
        (&self.lru[slot], 1 << (hash[4] & 0x0f))
    }

    /// 在最近访问表里标上这个文件；之前没标过时返回 true。
    fn mark_lru(&self, file: &HvFile) -> bool {
        let (slot, bit) = self.lru_bit(file);
        slot.fetch_or(bit, Ordering::Relaxed) & bit == 0
    }

    /// 擦掉 `open_file` 标上的首次访问，下一回访问又算首次。
    pub(crate) fn unmark_lru(&self, file: &HvFile) {
        let (slot, bit) = self.lru_bit(file);
        slot.fetch_and(!bit, Ordering::Relaxed);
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
        self.rounds.sync(&File::open(temp)?)?;
        let path = file.local_path(&self.dir);
        let _exclusive = self.lock_dir(file.static_range());
        let existed = path.exists();
        move_into(temp, &self.range_dir(file.static_range()), &path)?;
        if !existed {
            self.state.lock().add(file);
        }
        self.mark_lru(file);
        Ok(())
    }

    /// 从缓存里删掉一个文件；本来不在时返回 false。
    pub(crate) fn delete(&self, file: &HvFile) -> io::Result<bool> {
        let _exclusive = self.lock_dir(file.static_range());
        match fs::remove_file(file.local_path(&self.dir)) {
            Ok(()) => {
                self.state.lock().remove(file);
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
        let now = SystemTime::now();
        if first_access && found.modified().is_ok_and(|modified| modified < now - LRU_WINDOW) {
            self.report_untouched(file, handle.set_modified(now));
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
        let mut state = self.state.lock();
        let start = state.lru_cursor;
        let end = (start + LRU_SLOTS_PER_CYCLE).min(LRU_SLOTS);
        state.lru_cursor = end % LRU_SLOTS;
        for slot in &self.lru[start..end] {
            slot.store(0, Ordering::Relaxed);
        }
    }
}

/// range 目录里一个文件名对应的 fileid；名字不是规范的 fileid、或不属于这个目录时是 None。
fn file_in(range: u16, name: &OsStr) -> Option<HvFile> {
    let name = name.to_str()?;
    HvFile::parse(name).filter(|file| file.static_range() == range && file.to_string() == name)
}

/// 列出目录里的各项，按 inode 排序以尽量顺序读取机械盘上的元数据。
fn read_dir(dir: &Path) -> io::Result<Vec<io::Result<DirEntry>>> {
    let entries = fs::read_dir(dir)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", dir.display())))?;
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by_key(|entry| entry.as_ref().map_or(0, DirEntryExt::ino));
    Ok(entries)
}

fn metadata_of(entry: &DirEntry) -> io::Result<fs::Metadata> {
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
            _ if path.ends_with(ROSTER_DIR) => {}
            _ => warn!("Cache: leaving {} alone, it is not part of the cache", path.display()),
        }
    }
    Ok(dirs)
}

/// 把 from 移进目录 dir 成为 to，目录没有就建。目录刚建好又没了的再建一回：共用的缓存目录里，
/// 别的客户端清点、淘汰时会把空目录收走。
fn move_into(from: &Path, dir: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    match move_file(from, to) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            move_file(from, to)
        }
        moved => moved,
    }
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
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::AtomicUsize;

    use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
    use hath_protocol::sign::sha1_hex;

    use super::prune::{DAY, GENTLE_PAUSE, PRUNE_HEADROOM, prune_window};
    use super::*;

    fn made_up(range: u16, serial: u8) -> HvFile {
        HvFile::parse(&format!("{range:04x}{serial:02x}{:034}-10-jpg", 0)).unwrap()
    }

    /// 把 file 放进 dir，内容是 content，修改时间在 age 之前。
    fn put(dir: &Path, file: HvFile, content: &[u8], age: Duration) -> HvFile {
        let path = file.local_path(dir);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        File::open(path).unwrap().set_modified(SystemTime::now() - age).unwrap();
        file
    }

    fn store(dir: &Path, range: u16, serial: u8, age: Duration) -> HvFile {
        put(dir, made_up(range, serial), &[serial; 10], age)
    }

    /// 名字里的哈希与内容相符的文件。
    fn genuine(dir: &Path, content: &str) -> HvFile {
        let file = HvFile::parse(&format!("{}-{}-jpg", sha1_hex(content), content.len())).unwrap();
        put(dir, file, content.as_bytes(), DAY)
    }

    fn settings_for(files: &[HvFile]) -> Settings {
        let ranges: Vec<String> =
            files.iter().map(|f| format!("{:04x}", f.static_range())).collect();
        let mut s = Settings::default();
        s.apply("static_ranges", &ranges.join(";")).unwrap();
        s
    }

    fn import_new(cache: &Cache, file: &HvFile) -> io::Result<()> {
        let temp = tempfile::NamedTempFile::new()?;
        fs::write(temp.path(), [0; 10])?;
        cache.import(temp.path(), file)
    }

    fn reopened(dir: &Path, settings: &Settings, state_file: &Path) -> Cache {
        let cache = Cache::resume(dir, settings, state_file).unwrap();
        cache.scan(settings, 1);
        cache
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

    /// 在本线程里把 debug 级的日志也格式化一遍（写进黑洞），走到日志参数里的代码。
    fn verbose<T>(f: impl FnOnce() -> T) -> T {
        let sink = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(io::sink)
            .finish();
        tracing::subscriber::with_default(sink, f)
    }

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
    fn scanning_counts_good_files_and_removes_only_broken_ones() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let good = genuine(root, "good");
        let corrupt = genuine(root, "original");
        fs::write(corrupt.local_path(root), b"0riginal").unwrap();
        let truncated = genuine(root, "truncated");
        fs::write(truncated.local_path(root), b"trunc").unwrap();
        let unassigned = genuine(root, "unassigned");
        let gone = store(root, 0x0a00, 1, DAY);
        let good_dir = good.local_path(root).parent().unwrap().to_owned();
        let broken = [
            good_dir.join(truncated.to_string()),
            good_dir.join(format!("{}-4-0-0-jpg", hex::encode(good.hash()))),
            good_dir.join(OsStr::from_bytes(b"\xff")),
        ];
        let foreign = [
            root.join("README.txt"),
            root.join("ab").join("stray.txt"),
            good_dir.join("subdir").join("file"),
            made_up(0x0b00, 1).local_path(root).with_file_name("subdir").join("keep"),
        ];
        for path in broken.iter().chain(&foreign) {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"good").unwrap();
        }
        std::os::unix::fs::symlink(root.join("nowhere"), good_dir.join("dangling")).unwrap();
        let mut settings = settings_for(&[good, corrupt, truncated, gone, made_up(0x0b00, 1)]);
        assert!(Cache::new(&root.join("missing"), &settings).is_err());

        // 清点前已不在的目录跳过；从 9999 数起，越过一万时报一次进度
        let cache = verbose(|| Cache::new(root, &settings)).unwrap();
        fs::remove_dir_all(gone.local_path(root).parent().unwrap()).unwrap();
        cache.state.lock().count = 9_999;
        verbose(|| cache.scan(&settings, 1));
        assert_eq!((cache.count(), cache.range_count()), (10_001, 2));
        assert!(good.local_path(root).exists() && corrupt.local_path(root).exists());
        assert!(broken.iter().chain([&truncated.local_path(root)]).all(|path| !path.exists()));
        assert!(!unassigned.local_path(root).parent().unwrap().exists());
        assert!(foreign.iter().all(|path| path.exists()));
        // 已清点过的目录不再数
        cache.scan_range(good.static_range(), &settings);
        assert_eq!(cache.count(), 10_001);

        // verify_cache 查出内容不符的文件
        settings.apply("verify_cache", "true").unwrap();
        assert_eq!(Cache::open(root, &settings).unwrap().count(), 1);
        assert!(good.local_path(root).exists() && !corrupt.local_path(root).exists());
    }

    #[test]
    fn scanning_follows_settings_assigned_on_the_way() {
        let dir = tempfile::tempdir().unwrap();
        let ours = store(dir.path(), 0x0a00, 1, DAY);
        let late = store(dir.path(), 0x0a01, 1, DAY);
        let (before, after) = (settings_for(&[ours]), settings_for(&[ours, late]));
        // 每清点一个目录前都看一眼最新的设置：途中才分来的 static range 保留其文件
        let cache = Cache::new(dir.path(), &before).unwrap();
        let asked = AtomicUsize::new(0);
        cache.scan_following(
            || if asked.fetch_add(1, Ordering::Relaxed) == 0 { &before } else { &after },
            1,
        );
        assert_eq!(cache.count(), 2);
        // 照固定的旧设置清点就会删掉
        assert_eq!(Cache::open(dir.path(), &before).unwrap().count(), 1);
        assert!(!late.local_path(dir.path()).exists());
    }

    #[test]
    fn a_shared_directory_keeps_what_other_clients_hold() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ours = store(root, 0x0a00, 1, DAY);
        let both = store(root, 0x0a01, 1, DAY);
        let theirs = store(root, 0x0b00, 1, DAY);
        let given_up = store(root, 0x0c00, 1, DAY);
        let taken_over = store(root, 0x0c01, 1, DAY);
        let nobodys = store(root, 0x0d00, 1, DAY);
        let empty = made_up(0x0e00, 1);
        // 上一回本客户端负责 ours、both、given_up、taken_over；另一个客户端负责 both、theirs、
        // taken_over，还有一个里面没有文件的
        let ranges = |files: &[HvFile]| files.iter().map(HvFile::static_range).collect::<Vec<_>>();
        Roster::join(root, 1, ranges(&[ours, both, given_up, taken_over])).unwrap();
        Roster::join(root, 2, ranges(&[both, theirs, taken_over, empty])).unwrap();
        let mut settings = settings_for(&[ours, both]);
        let mut cache = Cache::new(root, &settings).unwrap();
        cache.share(Roster::join(root, 1, settings.static_ranges()).unwrap());
        // 还没清点的目录留给清点去数
        cache.recount_next(&settings);
        assert!(cache.is_shared() && cache.count() == 0);
        // 只数自己负责的；别人的、谁都没登记过的不动，自己退掉又没人接手的清掉
        cache.scan(&settings, 1);
        assert_eq!((cache.count(), cache.range_count()), (2, 2));
        let files = [&ours, &both, &theirs, &given_up, &taken_over, &nobodys];
        let left = files.map(|file| file.local_path(root).exists());
        assert_eq!(left, [true, true, true, false, true, true]);
        assert_eq!(cache.roster.as_ref().unwrap().leaving(), 0);
        // 别人目录里的文件本来就没数着：删掉它（黑名单上的）不动本客户端的数
        assert!(cache.delete(&nobodys).unwrap());
        assert_eq!(cache.count(), 2);

        // 另一个客户端在大家都负责的目录里放了两个、删了一个：轮到它时照实有的改
        store(root, 0x0a01, 2, DAY);
        store(root, 0x0a01, 3, DAY);
        fs::remove_file(both.local_path(root)).unwrap();
        cache.recount_next(&settings);
        assert_eq!((cache.count(), cache.size_with_overhead()), (3, 30 + 3 * 4096 / 2));
        // 新分来的 range 登记上；里面别的客户端已经放了文件的，头一回见，照清点的办法数
        settings = settings_for(&[ours, both, theirs, taken_over, empty]);
        (0..4).for_each(|_| cache.recount_next(&settings));
        assert_eq!((cache.count(), cache.range_count()), (5, 4));
        assert!(roster::others(root, 2).unwrap()[0].contains(&theirs.static_range()));
        // 目录被别的客户端收走了就不再记它；读不了的照旧记着
        fs::remove_dir_all(theirs.local_path(root).parent().unwrap()).unwrap();
        let blocked = taken_over.local_path(root).parent().unwrap().to_owned();
        fs::remove_dir_all(&blocked).unwrap();
        fs::write(&blocked, b"").unwrap();
        verbose(|| (0..4).for_each(|_| cache.recount_next(&settings)));
        assert_eq!((cache.count(), cache.range_count()), (4, 3));
        // 名册读不了时不数；没共用的缓存不照名册行事
        fs::write(root.join(ROSTER_DIR).join("2"), "ranges=zz").unwrap();
        verbose(|| cache.recount_next(&settings));
        assert_eq!(cache.count(), 4);
        let alone = Cache::open(tempfile::tempdir().unwrap().path(), &settings).unwrap();
        alone.recount_next(&settings);
        assert!(!alone.is_shared());
        // 自己负责的目录里有文件被别的客户端删了：点到名的照实有的改，不归自己的不数
        fs::remove_file(ours.local_path(root)).unwrap();
        let named = [ours.static_range(), nobodys.static_range()];
        alone.recount_ranges(named, &settings);
        cache.recount_ranges(named, &settings);
        assert_eq!((cache.count(), cache.range_count(), alone.count()), (3, 2, 0));
    }

    #[test]
    fn imports_and_deletes_keep_the_count() {
        let dir = tempfile::tempdir().unwrap();
        let kept = store(dir.path(), 0x0a1b, 1, DAY);
        let deleted = store(dir.path(), 0x0a1b, 2, DAY);
        let (joining, elsewhere) = (made_up(0x0a1b, 3), made_up(0xffff, 1));
        let settings = settings_for(&[kept, elsewhere]);
        let mut cache = Cache::new(dir.path(), &settings).unwrap();
        cache.rounds = Rounds::new(Duration::ZERO);
        // 还没清点的目录里收进、删掉的文件留给清点去数
        import_new(&cache, &joining).unwrap();
        import_new(&cache, &elsewhere).unwrap();
        assert!(cache.delete(&deleted).unwrap());
        assert_eq!(cache.count(), 1);
        assert!(cache.scan_next(&settings) && !cache.scan_next(&settings));
        assert_eq!(cache.count(), 3);
        assert_eq!(cache.size_with_overhead(), 30 + 3 * 4096 / 2);

        // 重复收进不重复数；临时文件不见了、落不了盘或目标被目录占着都报错
        import_new(&cache, &kept).unwrap();
        assert_eq!(cache.count(), 3);
        assert!(cache.delete(&kept).unwrap() && !cache.delete(&kept).unwrap());
        let error = cache.import(&dir.path().join("missing"), &kept).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(verbose(|| cache.import(Path::new("/dev/null"), &kept)).is_err());
        fs::create_dir(kept.local_path(dir.path())).unwrap();
        assert!(import_new(&cache, &kept).is_err());
        assert_eq!(cache.count(), 2);
        // 移不进去时把目录再建一回重试；毛病出在源文件上的照样报错
        let parent = dir.path().join("ab").join("cd");
        let moved = move_into(&dir.path().join("missing"), &parent, &parent.join("file"));
        assert!(moved.unwrap_err().kind() == io::ErrorKind::NotFound && parent.is_dir());

        // 还没开始的那一轮大家一起等；之后的每一轮至少隔一个 interval
        let rounds = Rounds::new(Duration::from_secs(3600));
        let first = rounds.join();
        assert!(first <= Instant::now());
        let second = rounds.join();
        assert_eq!((second, rounds.join()), (first + Duration::from_secs(3600), second));
    }

    #[test]
    fn open_file_marks_access_and_refreshes_stale_files() {
        let dir = tempfile::tempdir().unwrap();
        let stale = store(dir.path(), 0x0a1b, 1, 8 * DAY);
        let fresh = store(dir.path(), 0x0a1b, 2, DAY);
        let settings = settings_for(&[stale, fresh]);
        let cache = Cache::new(dir.path(), &settings).unwrap();
        cache.scan(&settings, 2);
        // 和官方客户端一样：槽取哈希的第 5-9 个十六进制位，位取第 10 个
        let known = HvFile::parse("0a1b2c3d4e5f60718293a4b5c6d7e8f901234567-1-jpg").unwrap();
        assert!(cache.mark_lru(&known) && cache.lru[0x2c3d4].load(Ordering::Relaxed) == 1 << 0xe);
        let modified =
            |file: &HvFile| fs::metadata(file.local_path(dir.path())).unwrap().modified().unwrap();
        assert!(cache.holds(&stale));
        let (mut handle, first) = cache.open_file(&stale).unwrap().unwrap();
        let mut content = Vec::new();
        handle.read_to_end(&mut content).unwrap();
        assert_eq!((content, first), (vec![1; 10], true));
        assert!(modified(&stale) > SystemTime::now() - DAY);
        assert!(!cache.open_file(&stale).unwrap().unwrap().1);
        cache.unmark_lru(&stale);
        assert!(cache.open_file(&stale).unwrap().unwrap().1 && !cache.mark_lru(&stale));
        // 清点时一周内改过的文件已经标上；表轮转一圈后又算首次访问，但不改不旧的 mtime
        assert!(!cache.mark_lru(&fresh));
        for _ in 0..LRU_SLOTS.div_ceil(LRU_SLOTS_PER_CYCLE) {
            cache.cycle_lru();
        }
        assert!(cache.open_file(&fresh).unwrap().unwrap().1);
        assert!(modified(&fresh) < SystemTime::now() - DAY / 2);

        fs::write(stale.local_path(dir.path()), b"01234").unwrap();
        assert!(!cache.holds(&stale) && cache.open_file(&stale).unwrap().is_none());
        fs::remove_file(stale.local_path(dir.path())).unwrap();
        assert!(!cache.holds(&stale) && cache.open_file(&stale).unwrap().is_none());
        verbose(|| cache.report_untouched(&stale, Err(io::Error::other("refused"))));
        // 父级是个普通文件时的其他错误
        fs::write(dir.path().join("12"), b"").unwrap();
        assert!(cache.open_file(&made_up(0x1234, 1)).is_err());
        assert!(cache.delete(&made_up(0x1234, 1)).is_err());
    }

    #[test]
    fn saved_state_is_trusted_only_where_it_still_fits() {
        let dir = tempfile::tempdir().unwrap();
        let (cache_dir, state) = (dir.path().join("cache"), dir.path().join("state"));
        let same = store(&cache_dir, 0x0a1b, 1, 30 * DAY);
        let grown = store(&cache_dir, 0xffff, 2, DAY);
        let settings = settings_for(&[same, grown]);
        let cache = Cache::open(&cache_dir, &settings).unwrap();
        assert!(cache.mark_lru(&same));
        assert!(cache.save(&state).unwrap());
        // 内容没变就不再写，游标走了不算变；最近访问表变了、换了个文件存、存下的文件没了才写
        cache.cycle_lru();
        assert!(!cache.save(&state).unwrap());
        cache.unmark_lru(&grown);
        assert!(cache.save(&state).unwrap() && cache.save(&dir.path().join("other")).unwrap());
        assert!(cache.save(&state).unwrap());
        fs::remove_file(&state).unwrap();
        assert!(cache.save(&state).unwrap() && !cache.save(&state).unwrap());
        // 读回后还没清点就再存：没清点的目录沿用旧清单
        Cache::resume(&cache_dir, &settings, &state).unwrap().save(&state).unwrap();

        // 文件数没变的目录照清单算，残缺的文件也不去查；变了的重新清点；最近访问的标记也读回来
        put(&cache_dir, same, &[0; 3], 30 * DAY);
        put(&cache_dir, grown, &[0; 3], DAY);
        store(&cache_dir, 0xffff, 3, DAY);
        let cache = reopened(&cache_dir, &settings, &state);
        assert!(same.local_path(&cache_dir).exists() && !grown.local_path(&cache_dir).exists());
        assert_eq!(cache.count(), 2);
        assert!(!cache.mark_lru(&same));
        // 收回的 range 不照清单算
        assert_eq!(reopened(&cache_dir, &settings_for(&[same]), &state).count(), 1);
        assert!(!cache_dir.join("ff").join("ff").exists());

        // 坏了、对不上的清单不用：截断的、改了字节的、空的，以及校验和对得上可游标越界的，
        // 和第一条记录的最旧时间（第 42 个字节起）放不下的
        let intact = fs::read(&state).unwrap();
        let resigned = |change: fn(&mut [u8])| {
            let mut bytes = intact.clone();
            change(&mut bytes);
            let body = bytes.len() - 20;
            let sum = digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes[..body]);
            bytes[body..].copy_from_slice(sum.as_ref());
            bytes
        };
        let mut flipped = intact.clone();
        flipped[40] ^= 1;
        let bad_cursor = resigned(|bytes| bytes[18] |= 0x10);
        let overflowing = resigned(|bytes| bytes[42..50].fill(0xff));
        for bad in [&intact[..intact.len() / 2], &flipped, &[], &bad_cursor, &overflowing] {
            assert!(cache.restore(bad).is_none());
        }
        assert!(cache.restore(&intact).is_some());
        // 读不了、坏了或打开了 verify_cache 时重新清点
        fs::write(&state, flipped).unwrap();
        let mut verifying = settings.clone();
        verifying.apply("verify_cache", "true").unwrap();
        for (settings, state) in
            [(&settings, state.as_path()), (&settings, dir.path()), (&verifying, &state)]
        {
            let resumed = verbose(|| Cache::resume(&cache_dir, settings, state)).unwrap();
            assert!(resumed.state.lock().remembered.is_empty());
        }
    }

    #[test]
    fn pruning_takes_the_oldest_files_at_a_measured_pace() {
        let windows = [0, 30, 31, 91, 180, 181].map(|days| prune_window(days * DAY));
        assert_eq!(windows, [1, 1, 3, 7, 7, 30].map(|days| days * DAY));

        // 清点完之前不淘汰；有富余空间不淘汰
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a1 = store(root, 0x0a1b, 1, 200 * DAY);
        let cache = Cache::new(root, &settings_for(&[a1])).unwrap();
        assert_eq!(pruned(&cache, 0, true), (Duration::from_secs(60), vec![]));
        cache.scan(&settings_for(&[a1]), 1);
        let size = cache.size_with_overhead();
        for (headroom, again) in
            [(10 * PRUNE_HEADROOM + 1, 600), (PRUNE_HEADROOM + 1, 60), (PRUNE_HEADROOM, 10)]
        {
            assert_eq!(pruned(&cache, size + headroom, true), (Duration::from_secs(again), vec![]));
        }

        // 先淘汰最旧的 range 里时间窗口内的文件
        let a2 = store(root, 0x0a1b, 2, 190 * DAY);
        let a3 = store(root, 0x0a1b, 3, 100 * DAY);
        let b1 = store(root, 0xffff, 1, 150 * DAY);
        let cache = Cache::open(root, &settings_for(&[a1, b1])).unwrap();
        assert_eq!(pruned(&cache, 0, true).0, Duration::from_secs(1));
        let left = [&a1, &a2, &a3, &b1].map(|f| f.local_path(root).exists());
        assert_eq!(left, [false, false, true, true]);
        pruned(&cache, 0, true);
        assert!(!b1.local_path(root).parent().unwrap().exists());
        pruned(&cache, 0, true);
        assert_eq!(pruned(&cache, 0, true), (Duration::from_secs(10), vec![]));

        // 超过上限时歇得和干活一样久，低于上限后温和地暂停；pause 返回 false 时立即停下
        let files: Vec<_> = (1..=3).map(|s| store(root, 0x0a1b, s, 10 * DAY)).collect();
        let cache = Cache::open(root, &settings_for(&files)).unwrap();
        let limit = cache.size_with_overhead() / 3 * 2 - 1;
        let (_, first) = pruned(&cache, limit, false);
        assert!(first.len() == 1 && first[0] < GENTLE_PAUSE && cache.count() == 2);
        assert_eq!(pruned(&cache, limit, true).1, [GENTLE_PAUSE; 2]);

        // 符号链接按目标文件的 mtime 算
        store(root, 0x0a1b, 1, 200 * DAY);
        let elsewhere = tempfile::tempdir().unwrap();
        let linked = store(elsewhere.path(), 0x0a1b, 2, 195 * DAY);
        std::os::unix::fs::symlink(linked.local_path(elsewhere.path()), linked.local_path(root))
            .unwrap();
        let cache = Cache::open(root, &settings_for(&[linked])).unwrap();
        pruned(&cache, 0, true);
        assert!(cache.count() == 0 && fs::symlink_metadata(linked.local_path(root)).is_err());

        // 不是缓存文件的不动；删不掉的文件、删不掉的目录与被外部删掉的目录
        let stray = store(root, 0x0a1b, 1, 200 * DAY).local_path(root).with_file_name("stray");
        let cache = Cache::open(root, &settings_for(&[a1])).unwrap();
        fs::write(&stray, b"x").unwrap();
        let unremovable = made_up(0x0a1b, 9).local_path(root);
        fs::create_dir(&unremovable).unwrap();
        File::open(&unremovable).unwrap().set_modified(SystemTime::now() - 200 * DAY).unwrap();
        verbose(|| {
            assert_eq!(pruned(&cache, 0, true).0, Duration::from_secs(1));
            assert_eq!(cache.count(), 0);
            fs::remove_dir(&unremovable).unwrap();
            assert_eq!(pruned(&cache, 0, true).0, Duration::from_secs(1));
            assert!(stray.exists());
            fs::remove_dir_all(root.join("0a")).unwrap();
            assert_eq!(pruned(&cache, 0, true).0, Duration::from_secs(1));
        });
        assert_eq!(pruned(&cache, 0, true), (Duration::from_secs(10), vec![]));
    }
}

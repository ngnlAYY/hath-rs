//! 磁盘上的文件缓存，对应官方客户端的 CacheHandler。
//!
//! 布局是 {cache}/{aa}/{bb}/{fileid}，aabb 是文件所属的 static range。文件的 mtime 充当
//! “最近访问时间”，淘汰时据此找出最久没有人要的文件。

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, DirEntry, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use sha1::{Digest, Sha1};
use tracing::{debug, info, warn};

use crate::hvfile::{HvFile, is_lower_hex};
use crate::settings::Settings;

/// 最近访问表的格数：哈希的第 5 到第 9 位十六进制数共有 2^20 种取值。
const LRU_SLOTS: usize = 1 << 20;

/// 每次清空的格数。每十秒清一次，整张表大约一周轮完一遍。
const LRU_SLOTS_PER_CYCLE: usize = 17;

/// 最近访问标记的有效期，也是 mtime 允许落后于实际访问的最长时间。
const LRU_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);

/// 清点时每处理这么多个文件报告一次进度。
const SCAN_PROGRESS_INTERVAL: u64 = 10_000;

pub struct Cache {
    dir: PathBuf,
    /// 估算磁盘占用时假定的文件系统块大小。
    block_size: u64,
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
    /// 打开缓存目录并清点其中的文件。
    ///
    /// 残缺的、放错位置的、以及不在已分配 static range 里的文件会被删除，所以只能在登录
    /// 成功、settings 里已经有服务器下发的 static range 之后调用。
    pub fn open(dir: &Path, settings: &Settings) -> io::Result<Self> {
        let cache = Self {
            dir: dir.to_owned(),
            block_size: settings.filesystem_blocksize,
            state: Mutex::new(State {
                count: 0,
                size: 0,
                lru: vec![0; LRU_SLOTS].into_boxed_slice(),
                lru_cursor: 0,
                oldest: HashMap::new(),
            }),
        };
        cache.scan(settings)?;
        Ok(cache)
    }

    fn scan(&self, settings: &Settings) -> io::Result<()> {
        if settings.verify_cache {
            info!(
                "Cache: loading with full file verification. Depending on the size of your cache, this can take a long time."
            );
        } else {
            info!("Cache: loading...");
        }

        let mut state = self.state.lock();
        let recent = SystemTime::now() - LRU_WINDOW;
        for l1 in range_dirs(&self.dir)? {
            for l2 in range_dirs(&l1)? {
                let mut oldest = None;
                for entry in read_dir(&l2)? {
                    let (file, modified) = match self.examine(entry, settings) {
                        Ok(Some(found)) => found,
                        Ok(None) => continue,
                        Err(error) => {
                            warn!("Cache: skipped an entry of {}: {error}", l2.display());
                            continue;
                        }
                    };
                    state.add(&file);
                    if modified > recent {
                        state.mark(&file);
                    }
                    oldest =
                        Some(oldest.map_or(modified, |oldest: SystemTime| oldest.min(modified)));
                    if state.count % SCAN_PROGRESS_INTERVAL == 0 {
                        info!("Cache: loaded {} files so far...", state.count);
                    }
                }

                match oldest {
                    Some(oldest) => {
                        state.oldest.insert(static_range(&l1, &l2), oldest);
                    }
                    // 目录里还有不属于缓存的东西时删不掉，那就留着
                    None => {
                        if let Err(error) = fs::remove_dir(&l2) {
                            debug!("Cache: kept {}: {error}", l2.display());
                        }
                    }
                }
            }
        }

        info!(
            "Cache: finished loading ({} files, {} bytes, {} static ranges with files)",
            state.count,
            state.size,
            state.oldest.len()
        );
        Ok(())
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
        let name = path.file_name().and_then(OsStr::to_str);
        let Some(file) = name.and_then(HvFile::parse) else {
            return Ok(None);
        };
        // 名字不规范或放错目录的文件按 fileid 是找不到的，留着只会占地方
        let intact = file.local_path(&self.dir) == path
            && u64::from(file.size()) == len
            && settings.is_static_range(&file)
            && (!settings.verify_cache || sha1_file(path)? == *file.hash());
        Ok(intact.then_some(file))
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
        let existed = path.exists();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        move_file(temp, &path)?;

        let mut state = self.state.lock();
        if !existed {
            state.add(file);
        }
        state.mark(file);
        state
            .oldest
            .entry(file.static_range())
            .or_insert_with(SystemTime::now);
        Ok(())
    }

    /// 从缓存里删掉一个文件；它本来就不在时什么也不做。
    pub fn delete(&self, file: &HvFile) -> io::Result<()> {
        match fs::remove_file(file.local_path(&self.dir)) {
            Ok(()) => {
                let mut state = self.state.lock();
                state.count = state.count.saturating_sub(1);
                state.size = state.size.saturating_sub(u64::from(file.size()));
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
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
            warn!(
                "Cache: could not update the access time of {}: {error}",
                path.display()
            );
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
}

/// 列目录；失败时在错误里带上是哪个目录。
fn read_dir(dir: &Path) -> io::Result<fs::ReadDir> {
    fs::read_dir(dir)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", dir.display())))
}

/// dir 下名字是两位十六进制数的子目录。其余的东西不属于缓存，原样留着。
fn range_dirs(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    for entry in read_dir(dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(OsStr::to_str);
        if name.is_some_and(|name| name.len() == 2 && is_lower_hex(name)) && path.is_dir() {
            dirs.push(path);
        } else {
            warn!(
                "Cache: leaving {} alone, it is not part of the cache",
                path.display()
            );
        }
    }
    Ok(dirs)
}

/// 由两级目录名还原 static range；目录名已经由 range_dirs 确认是两位十六进制数。
fn static_range(l1: &Path, l2: &Path) -> u16 {
    let byte = |dir: &Path| {
        let name = dir.file_name().and_then(OsStr::to_str).unwrap_or_default();
        u8::from_str_radix(name, 16).unwrap_or_default()
    };
    u16::from_be_bytes([byte(l1), byte(l2)])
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

    const DAY: Duration = Duration::from_secs(24 * 3600);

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
        let ranges: Vec<String> = files
            .iter()
            .map(|file| format!("{:04x}", file.static_range()))
            .collect();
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
}

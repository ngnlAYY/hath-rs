//! 几个客户端共用一个缓存目录（`--shared-cache`）时的名册：各自在 `{cache}/hath-rs_clients/{id}` 里登记
//! 负责的 static range。每个客户端只清点、计数、淘汰自己负责的目录；别人登记着的不动，自己登记过、
//! 如今不再负责、又没有别人登记的才清掉。从没登记过的目录谁也不动（停用一个客户端后，它独有的目录要手工删）。

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use hath_protocol::hvfile::is_lower_hex;
use hath_protocol::settings::Settings;
use parking_lot::Mutex;
use tracing::warn;

/// 名册在缓存目录里的名字。
pub(crate) const ROSTER_DIR: &str = "hath-rs_clients";

/// 一个客户端登记的内容，存成两行：`ranges=0a1b;0c2d` 和 `leaving=...`。
#[derive(Default)]
struct Entry {
    /// 负责着的 static range。运行中只添不减：收回的等下次启动才算，那时才分得清哪些该清理。
    ranges: BTreeSet<u16>,
    /// 启动时发现不再负责的，等清点到时清理。清点完就清空；没清点完就退出的，下次启动接着来。
    leaving: BTreeSet<u16>,
}

impl Entry {
    fn parse(text: &str) -> io::Result<Self> {
        let mut entry = Self::default();
        for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
            let ranges = value.split(';').filter(|range| !range.is_empty()).map(|range| {
                let parsed = u16::from_str_radix(range, 16).ok();
                parsed.filter(|_| range.len() == 4 && is_lower_hex(range)).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "not a list of static ranges")
                })
            });
            match key {
                "ranges" => entry.ranges = ranges.collect::<io::Result<_>>()?,
                "leaving" => entry.leaving = ranges.collect::<io::Result<_>>()?,
                _ => {}
            }
        }
        Ok(entry)
    }

    /// 先写临时文件再改名：别的客户端读到的总是完整的一份。
    fn save(&self, path: &Path) -> io::Result<()> {
        let line = |ranges: &BTreeSet<u16>| {
            ranges.iter().map(|range| format!("{range:04x}")).collect::<Vec<_>>().join(";")
        };
        let text = format!("ranges={}\nleaving={}\n", line(&self.ranges), line(&self.leaving));
        let partial = path.with_extension("part");
        let mut file = File::create(&partial)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(partial, path)
    }
}

/// 名册里别的客户端各自登记着的 static range；还没有名册时一个也没有。
pub(crate) fn others(cache_dir: &Path, id: u32) -> io::Result<Vec<BTreeSet<u16>>> {
    let entries = match fs::read_dir(cache_dir.join(ROSTER_DIR)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut others = Vec::new();
    for entry in entries {
        let entry = entry?;
        let owner = entry.file_name().to_str().and_then(|name| name.parse::<u32>().ok());
        if owner.is_some_and(|owner| owner != id) {
            others.push(Entry::parse(&fs::read_to_string(entry.path())?)?.ranges);
        }
    }
    Ok(others)
}

/// 本客户端在名册里的那一份。
pub(crate) struct Roster {
    cache_dir: PathBuf,
    id: u32,
    entry: Mutex<Entry>,
    /// 这一圈里还没重新数过的 static range，见 [`Roster::next_shared`]。
    round: Mutex<Vec<u16>>,
}

impl Roster {
    /// 登记本客户端负责 current；上回登记着、如今不在其中的记作待清理。
    pub(crate) fn join(
        cache_dir: &Path,
        id: u32,
        current: impl IntoIterator<Item = u16>,
    ) -> io::Result<Self> {
        let roster = Self {
            cache_dir: cache_dir.to_owned(),
            id,
            entry: Mutex::default(),
            round: Mutex::default(),
        };
        let path = roster.path();
        fs::create_dir_all(cache_dir.join(ROSTER_DIR))?;
        let last = match fs::read_to_string(&path) {
            Ok(text) => Entry::parse(&text)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Entry::default(),
            Err(error) => return Err(error),
        };
        let ranges: BTreeSet<u16> = current.into_iter().collect();
        let left = last.ranges.union(&last.leaving).filter(|range| !ranges.contains(range));
        let entry = Entry { leaving: left.copied().collect(), ranges };
        entry.save(&path)?;
        *roster.entry.lock() = entry;
        Ok(roster)
    }

    fn path(&self) -> PathBuf {
        self.cache_dir.join(ROSTER_DIR).join(self.id.to_string())
    }

    /// 别的客户端各自登记着的 static range。
    pub(crate) fn others(&self) -> io::Result<Vec<BTreeSet<u16>>> {
        others(&self.cache_dir, self.id)
    }

    /// 待清理的 static range 有几个。
    pub(crate) fn leaving(&self) -> usize {
        self.entry.lock().leaving.len()
    }

    /// 不归本客户端管的这个目录可不可以清掉：是自己待清理的，眼下又没有别的客户端登记着。
    pub(crate) fn may_wipe(&self, range: u16) -> bool {
        if !self.entry.lock().leaving.contains(&range) {
            return false;
        }
        match self.others() {
            Ok(others) => !others.iter().any(|theirs| theirs.contains(&range)),
            Err(error) => {
                warn!(
                    "Cache: keeping static range {range:04x}: could not look up whether another client has it ({error})"
                );
                false
            }
        }
    }

    /// 清点完了，待清理的都处理过了：不再记着它们。
    pub(crate) fn settle(&self) -> io::Result<()> {
        let mut entry = self.entry.lock();
        if entry.leaving.is_empty() {
            return Ok(());
        }
        entry.leaving.clear();
        entry.save(&self.path())
    }

    /// 把 current 里还没登记的添上；已登记的不收回。存不了盘就当没添，下回再试。
    fn claim(&self, current: impl Iterator<Item = u16>) -> io::Result<()> {
        let mut entry = self.entry.lock();
        let mut ranges = entry.ranges.clone();
        ranges.extend(current);
        if ranges.len() > entry.ranges.len() {
            let grown = Entry { ranges, leaving: entry.leaving.clone() };
            grown.save(&self.path())?;
            *entry = grown;
        }
        Ok(())
    }

    /// 下一个该重新数的 static range：自己和别的客户端都登记着的那些，一圈一圈轮着来。
    /// 每圈开头先把新分来的登记上，再看别人登记了哪些。
    pub(crate) fn next_shared(&self, settings: &Settings) -> io::Result<Option<u16>> {
        let mut round = self.round.lock();
        if round.is_empty() {
            self.claim(settings.static_ranges())?;
            let theirs = self.others()?.into_iter().flatten();
            let shared: BTreeSet<u16> =
                theirs.filter(|&range| settings.has_static_range(range)).collect();
            round.extend(shared);
        }
        Ok(round.pop())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_register_their_ranges_and_wipe_only_what_they_left_unclaimed() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path();
        // 还没有名册：谁也没登记
        assert!(others(cache, 1).unwrap().is_empty());
        let first = Roster::join(cache, 1, [0x0a00, 0x0a01, 0x0a02]).unwrap();
        assert_eq!((first.leaving(), first.others().unwrap().len()), (0, 0));
        // 再登记时少了两个：都待清理，其中别人登记着的那个不能清；没登记过的也不能
        Roster::join(cache, 2, [0x0a01, 0x0b00]).unwrap();
        let first = Roster::join(cache, 1, [0x0a00]).unwrap();
        assert_eq!(first.leaving(), 2);
        let wiped = [0x0a00, 0x0a01, 0x0a02, 0x0b00, 0x0c00].map(|range| first.may_wipe(range));
        assert_eq!(wiped, [false, false, true, false, false]);
        assert_eq!(first.others().unwrap(), [BTreeSet::from([0x0a01, 0x0b00])]);
        assert_eq!(others(cache, 3).unwrap().len(), 2);
        // 没清点完就退出的，下次启动还记着；清点完就不记了
        let first = Roster::join(cache, 1, [0x0a00]).unwrap();
        assert_eq!(first.leaving(), 2);
        first.settle().unwrap();
        first.settle().unwrap();
        assert!(!first.may_wipe(0x0a02));
        let first = Roster::join(cache, 1, [0x0a00]).unwrap();
        assert_eq!(first.leaving(), 0);

        // 大家都登记着的一圈一圈轮着数；新分来的在每圈开头登记上，已登记的不收回
        let mut settings = Settings::default();
        settings.apply("static_ranges", "0a01;0b00;0c00").unwrap();
        let rounds: Vec<_> = (0..3).map(|_| first.next_shared(&settings).unwrap()).collect();
        assert_eq!(rounds, [Some(0x0b00), Some(0x0a01), Some(0x0b00)]);
        assert_eq!(others(cache, 2).unwrap(), [BTreeSet::from([0x0a00, 0x0a01, 0x0b00, 0x0c00])]);
        // 没有大家都登记着的：这一圈是空的
        let alone = Roster::join(cache, 3, [0x0d00]).unwrap();
        assert_eq!(alone.next_shared(&Settings::default()).unwrap(), None);
    }

    #[test]
    fn entries_that_cannot_be_read_keep_everything_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path();
        Roster::join(cache, 1, [0x0a00, 0x0a01]).unwrap();
        let first = Roster::join(cache, 1, [0x0a00]).unwrap();
        // 不是客户端 ID 的名字不看
        let roster_dir = cache.join(ROSTER_DIR);
        fs::write(roster_dir.join("2.part"), "ranges=zz").unwrap();
        fs::write(roster_dir.join("notes"), "ranges=zz").unwrap();
        assert!(first.may_wipe(0x0a01));
        // 别人的那一份读不懂、读不了：一个目录也不清，要数的也定不下来
        for unreadable in ["ranges=0a1", "ranges=0A1B", "leaving=0a1b;12345"] {
            fs::write(roster_dir.join("2"), unreadable).unwrap();
            let error = first.others().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{unreadable}");
        }
        assert!(!first.may_wipe(0x0a01) && first.next_shared(&Settings::default()).is_err());
        fs::remove_file(roster_dir.join("2")).unwrap();
        fs::create_dir(roster_dir.join("2")).unwrap();
        assert!(first.others().is_err());
        // 不认识的行跳过
        fs::remove_dir(roster_dir.join("2")).unwrap();
        fs::write(roster_dir.join("2"), "since=today\n\nranges=0b00;\n").unwrap();
        assert_eq!(first.others().unwrap(), [BTreeSet::from([0x0b00])]);

        // 自己的那一份读不懂、读不了，或者名册的位置被别的东西占着：登记不上
        assert!(Roster::join(cache, 2, []).is_ok());
        fs::write(roster_dir.join("1"), "ranges=zz").unwrap();
        assert!(Roster::join(cache, 1, []).is_err());
        fs::remove_file(roster_dir.join("1")).unwrap();
        fs::create_dir(roster_dir.join("1")).unwrap();
        assert!(Roster::join(cache, 1, []).is_err());
        fs::remove_dir_all(&roster_dir).unwrap();
        fs::write(&roster_dir, "").unwrap();
        assert!(Roster::join(cache, 1, []).is_err() && others(cache, 1).is_err());
    }
}

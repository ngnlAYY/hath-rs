//! 缓存清单的持久化：各个 static range 的统计与最近访问表，末尾附 SHA-1 校验。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use hath_protocol::settings::Settings;
use tracing::{debug, info, warn};

use super::{Cache, LRU_SLOTS, Tally};

const MAGIC: &[u8; 16] = b"hath-rs cache 1\n";
const DIGEST_LENGTH: usize = 20;
/// 开头的标记之后是最近访问表轮转到的游标，四个字节；再往后才是清单和最近访问表。
const CURSOR_END: usize = MAGIC.len() + 4;
/// 每个 static range 一条：range、文件数、字节数、最旧修改时间的秒数和纳秒数。
const RECORD_LENGTH: usize = 2 + 8 + 8 + 8 + 4;

impl Cache {
    /// 打开缓存并读回上次保存的清单；verify_cache 开启时忽略清单。
    pub(crate) fn resume(dir: &Path, settings: &Settings, state_file: &Path) -> io::Result<Self> {
        let cache = Self::new(dir, settings)?;
        if settings.verify_cache {
            return Ok(cache);
        }
        match fs::read(state_file) {
            Ok(bytes) => match cache.restore(&bytes) {
                Some(()) => info!("Cache: found the state saved by the last run"),
                None => warn!("Cache: the saved state cannot be used: the file is damaged"),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                debug!("Cache: there is no saved state");
            }
            Err(error) => warn!("Cache: the saved state cannot be used: {error}"),
        }
        Ok(cache)
    }

    /// 把当前缓存清单及未清点目录的旧清单存进 state_file；先写临时文件并落盘再改名，防止中途断电损坏旧清单。
    /// 内容和上回存进这个文件的一样就不再写，返回 false。
    pub(crate) fn save(&self, state_file: &Path) -> io::Result<bool> {
        // 存盘一次只让一个来：定时的那次没写完、退出时的那次又开始，两边会互相截断同一个临时文件
        let mut saved = self.saved.lock();
        let partial = state_file.with_extension("part");
        // 没往这个文件存过，就没有可比的，这一回一定要写：先把临时文件建起来，
        // 建不了（目录没了、盘只读）就不必白白拼出下面这两兆字节
        let last = saved.as_ref().filter(|(path, _)| path == state_file).map(|(_, last)| last);
        let created = if last.is_none() { Some(File::create(&partial)?) } else { None };
        let mut bytes = MAGIC.to_vec();
        {
            let state = self.state.lock();
            let unscanned = state.remembered.iter().filter(|(r, _)| state.unscanned.contains(r));
            let ranges: Vec<_> = state.ranges.iter().chain(unscanned).collect();
            // 游标小于 LRU_SLOTS，range 至多 65536 个，都放得进 u32
            bytes.extend(u32::try_from(state.lru_cursor).unwrap_or(u32::MAX).to_le_bytes());
            bytes.extend(u32::try_from(ranges.len()).unwrap_or(u32::MAX).to_le_bytes());
            for (range, tally) in ranges {
                let oldest = tally.oldest.duration_since(UNIX_EPOCH).unwrap_or_default();
                bytes.extend(range.to_le_bytes());
                bytes.extend(tally.count.to_le_bytes());
                bytes.extend(tally.size.to_le_bytes());
                bytes.extend(oldest.as_secs().to_le_bytes());
                bytes.extend(oldest.subsec_nanos().to_le_bytes());
            }
        }
        let lru = bytes.len();
        bytes.resize(lru + 2 * LRU_SLOTS, 0);
        for (slot, le) in self.lru.iter().zip(bytes[lru..].as_chunks_mut().0) {
            *le = slot.load(Ordering::Relaxed).to_le_bytes();
        }
        // 游标每十秒都在走，只有它变了不值得再写一遍这两兆字节：比对时不算它
        let content = digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes[CURSOR_END..]).as_ref().to_vec();
        if last.is_some_and(|last| *last == content) && state_file.exists() {
            return Ok(false);
        }
        bytes.extend_from_slice(digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes).as_ref());
        let mut file = match created {
            Some(file) => file,
            None => File::create(&partial)?,
        };
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(partial, state_file)?;
        *saved = Some((state_file.to_owned(), content));
        Ok(true)
    }

    /// 核对并读回存下的清单；残缺或格式不对时返回 None，什么都不改。
    pub(super) fn restore(&self, bytes: &[u8]) -> Option<()> {
        let (body, sum) = bytes.split_at(bytes.len().checked_sub(DIGEST_LENGTH)?);
        let mut rest = body
            .strip_prefix(MAGIC)
            .filter(|_| digest(&SHA1_FOR_LEGACY_USE_ONLY, body).as_ref() == sum)?;
        let cursor = usize::try_from(u32::from_le_bytes(take(&mut rest))).unwrap_or(usize::MAX);
        let records = usize::try_from(u32::from_le_bytes(take(&mut rest))).unwrap_or(usize::MAX);
        let expected =
            records.checked_mul(RECORD_LENGTH).and_then(|n| n.checked_add(2 * LRU_SLOTS));
        if cursor >= LRU_SLOTS || expected != Some(rest.len()) {
            return None;
        }
        let mut ranges = HashMap::new();
        for _ in 0..records {
            let range = u16::from_le_bytes(take(&mut rest));
            let count = u64::from_le_bytes(take(&mut rest));
            let size = u64::from_le_bytes(take(&mut rest));
            let seconds = Duration::from_secs(u64::from_le_bytes(take(&mut rest)));
            let nanos = Duration::from_nanos(u32::from_le_bytes(take(&mut rest)).into());
            let oldest =
                seconds.checked_add(nanos).and_then(|since| UNIX_EPOCH.checked_add(since))?;
            ranges.insert(range, Tally { count, size, oldest });
        }
        for (slot, bytes) in self.lru.iter().zip(rest.as_chunks().0) {
            slot.store(u16::from_le_bytes(*bytes), Ordering::Relaxed);
        }
        let mut state = self.state.lock();
        state.lru_cursor = cursor;
        state.remembered = ranges;
        Some(())
    }
}

/// 取下开头的 N 个字节；总长度事先核对过，不够长时补的零用不上。
fn take<const N: usize>(rest: &mut &[u8]) -> [u8; N] {
    let head = rest.first_chunk().copied().unwrap_or([0; N]);
    *rest = rest.get(N..).unwrap_or_default();
    head
}

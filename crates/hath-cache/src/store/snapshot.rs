//! 缓存的清单：各个 static range 里有多少文件、多大、最旧的是什么时候的，加上最近访问表。
//! 文件是自己的格式，末尾带着前面所有内容的 SHA-1。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

use super::{LRU_SLOTS, Tally};

const MAGIC: &[u8; 16] = b"hath-rs cache 1\n";

const DIGEST_LENGTH: usize = 20;

pub(super) struct Snapshot {
    pub(super) lru: Box<[u16]>,
    pub(super) lru_cursor: usize,
    pub(super) ranges: HashMap<u16, Tally>,
}

impl Snapshot {
    pub(super) fn write(&self, path: &Path) -> io::Result<()> {
        let too_many = |_| io::Error::other("the cache state does not fit its file format");
        let mut bytes = MAGIC.to_vec();
        bytes.extend(u32::try_from(self.lru_cursor).map_err(too_many)?.to_le_bytes());
        bytes.extend(u32::try_from(self.ranges.len()).map_err(too_many)?.to_le_bytes());
        for (range, tally) in &self.ranges {
            let oldest = tally.oldest.duration_since(UNIX_EPOCH).unwrap_or_default();
            bytes.extend(range.to_le_bytes());
            bytes.extend(tally.count.to_le_bytes());
            bytes.extend(tally.size.to_le_bytes());
            bytes.extend(oldest.as_secs().to_le_bytes());
            bytes.extend(oldest.subsec_nanos().to_le_bytes());
        }
        for slot in &self.lru {
            bytes.extend(slot.to_le_bytes());
        }
        let digest = digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes);
        bytes.extend_from_slice(digest.as_ref());
        // 先写在旁边、落了盘再改名：写到一半断了电的话，原来那一份还在
        let partial = path.with_extension("part");
        let mut file = File::create(&partial)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(partial, path)
    }

    /// 读回存下的清单。文件不在是 None；残缺的、被改过的、不是这个格式的都是错误。
    pub(super) fn read(path: &Path) -> io::Result<Option<Self>> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let damaged = || io::Error::new(io::ErrorKind::InvalidData, "the file is damaged");
        Self::parse(&bytes).map(Some).ok_or_else(damaged)
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let (body, expected) = bytes.split_at_checked(bytes.len().checked_sub(DIGEST_LENGTH)?)?;
        if digest(&SHA1_FOR_LEGACY_USE_ONLY, body).as_ref() != expected {
            return None;
        }
        let mut rest = body.strip_prefix(MAGIC)?;
        let lru_cursor = usize::try_from(u32::from_le_bytes(take(&mut rest)?)).ok()?;
        let mut ranges = HashMap::new();
        for _ in 0..u32::from_le_bytes(take(&mut rest)?) {
            let range = u16::from_le_bytes(take(&mut rest)?);
            let count = u64::from_le_bytes(take(&mut rest)?);
            let size = u64::from_le_bytes(take(&mut rest)?);
            let seconds = Duration::from_secs(u64::from_le_bytes(take(&mut rest)?));
            let nanos = Duration::from_nanos(u64::from(u32::from_le_bytes(take(&mut rest)?)));
            let oldest = UNIX_EPOCH.checked_add(seconds.checked_add(nanos)?)?;
            ranges.insert(range, Tally { count, size, oldest });
        }
        if rest.len() != LRU_SLOTS * 2 || lru_cursor >= LRU_SLOTS {
            return None;
        }
        let lru = rest.as_chunks().0.iter().map(|&slot| u16::from_le_bytes(slot)).collect();
        Some(Self { lru, lru_cursor, ranges })
    }
}

/// 从 rest 的开头取下 N 个字节。
fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> Snapshot {
        let mut lru = vec![0; LRU_SLOTS].into_boxed_slice();
        lru[0x2c3d4] = 0x4001;
        let oldest = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
        let ranges = HashMap::from([
            (0x0a1b, Tally { count: 3, size: 4096, oldest }),
            (0xffff, Tally { count: 1, size: u64::from(u32::MAX) + 7, oldest: UNIX_EPOCH }),
        ]);
        Snapshot { lru, lru_cursor: 34, ranges }
    }

    #[test]
    fn what_was_written_is_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        assert!(Snapshot::read(&path).unwrap().is_none());

        snapshot().write(&path).unwrap();
        let read = Snapshot::read(&path).unwrap().unwrap();

        let written = snapshot();
        assert_eq!(read.lru, written.lru);
        assert_eq!(read.lru_cursor, written.lru_cursor);
        assert_eq!(read.ranges, written.ranges);
        // 写的时候用过的临时文件没有留下
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_file_that_was_cut_short_or_changed_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        snapshot().write(&path).unwrap();
        let intact = fs::read(&path).unwrap();

        let mut changed = intact.clone();
        changed[MAGIC.len() + 20] ^= 1;
        for damaged in [&intact[..intact.len() - 1], &changed, &intact[..10], b"" as &[u8]] {
            fs::write(&path, damaged).unwrap();
            let error = Snapshot::read(&path).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }
}

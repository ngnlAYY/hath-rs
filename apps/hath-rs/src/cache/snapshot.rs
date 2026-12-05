//! 缓存清单的持久化：各个 static range 的统计与最近访问表，末尾附 SHA-1 校验。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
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

pub(super) fn write(
    path: &Path,
    lru: &[AtomicU16],
    lru_cursor: usize,
    ranges: &HashMap<u16, Tally>,
) -> io::Result<()> {
    let too_many = |_| io::Error::other("the cache state does not fit its file format");
    let cap = MAGIC.len() + 8 + ranges.len() * 30 + lru.len() * 2 + DIGEST_LENGTH;
    let mut bytes = Vec::with_capacity(cap);
    bytes.extend_from_slice(MAGIC);
    bytes.extend(u32::try_from(lru_cursor).map_err(too_many)?.to_le_bytes());
    bytes.extend(u32::try_from(ranges.len()).map_err(too_many)?.to_le_bytes());
    for (range, tally) in ranges {
        let oldest = tally.oldest.duration_since(UNIX_EPOCH).unwrap_or_default();
        bytes.extend(range.to_le_bytes());
        bytes.extend(tally.count.to_le_bytes());
        bytes.extend(tally.size.to_le_bytes());
        bytes.extend(oldest.as_secs().to_le_bytes());
        bytes.extend(oldest.subsec_nanos().to_le_bytes());
    }
    for slot in lru {
        bytes.extend(slot.load(Ordering::Relaxed).to_le_bytes());
    }
    let digest = digest(&SHA1_FOR_LEGACY_USE_ONLY, &bytes);
    bytes.extend_from_slice(digest.as_ref());
    // 先写临时文件并落盘再改名，防止中途断电损坏旧清单
    let partial = path.with_extension("part");
    let mut file = File::create(&partial)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(partial, path)
}

impl Snapshot {
    /// 读回存下的清单；文件不存在返回 None，残缺或格式错误返回 InvalidData。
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

fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Box<[AtomicU16]>, usize, HashMap<u16, Tally>) {
        let lru: Box<[AtomicU16]> = (0..LRU_SLOTS).map(|_| AtomicU16::new(0)).collect();
        lru[0x2c3d4].store(0x4001, Ordering::Relaxed);
        let oldest = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
        let ranges = HashMap::from([
            (0x0a1b, Tally { count: 3, size: 4096, oldest }),
            (0xffff, Tally { count: 1, size: u64::from(u32::MAX) + 7, oldest: UNIX_EPOCH }),
        ]);
        (lru, 34, ranges)
    }

    #[test]
    fn round_trip_and_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        assert!(Snapshot::read(&path).unwrap().is_none());

        let (lru, cursor, ranges) = sample();
        write(&path, &lru, cursor, &ranges).unwrap();
        let read = Snapshot::read(&path).unwrap().unwrap();
        let expected_lru: Vec<u16> = lru.iter().map(|s| s.load(Ordering::Relaxed)).collect();
        assert_eq!(&*read.lru, &*expected_lru);
        assert_eq!(read.lru_cursor, cursor);
        assert_eq!(read.ranges, ranges);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn damaged_or_invalid_snapshots_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let (lru, cursor, ranges) = sample();
        write(&path, &lru, cursor, &ranges).unwrap();
        let intact = fs::read(&path).unwrap();

        let mut flipped = intact.clone();
        flipped[MAGIC.len() + 20] ^= 1;
        // 合法签名但字段超界的损坏快照（lru_cursor == LRU_SLOTS）
        let bad_cursor_path = dir.path().join("bad_cursor");
        write(&bad_cursor_path, &lru, LRU_SLOTS, &ranges).unwrap();
        let bad_cursor = fs::read(&bad_cursor_path).unwrap();

        for bad in [&intact[..intact.len() - 1], &flipped, &intact[..10], b"" as &[u8], &bad_cursor]
        {
            fs::write(&path, bad).unwrap();
            assert_eq!(Snapshot::read(&path).err().unwrap().kind(), io::ErrorKind::InvalidData);
        }
        // 读取目录而非文件时返回底层 I/O 错误
        assert!(Snapshot::read(dir.path()).is_err());
    }
}

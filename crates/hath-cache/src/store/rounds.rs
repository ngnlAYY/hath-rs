//! 收进缓存的文件要先落盘再改名，不然断电之后缓存里会留下长度对、内容却没写全的文件。每个文件
//! 各自落盘的话，每一个都要文件系统提交一回日志、叫磁盘清一回写缓存：机械盘上一回几十毫秒，同
//! 前台的读抢磁头。所以落盘一轮一轮地来：同一轮的几个文件同时落盘，ext4 和 XFS 的日志、btrfs
//! 的 log tree、ZFS 的 ZIL 都会把同时来的几个并进同一回提交。

use std::fs::File;
use std::io;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tracing::debug;

/// 两轮之间至少隔这么久。空闲时来一个落一个，不用等；忙的时候，这么久之内来的并成一轮。
pub(super) const ROUND_INTERVAL: Duration = Duration::from_secs(1);

/// 落盘的轮次。
pub(super) struct Rounds {
    /// 两轮之间至少隔多久。
    interval: Duration,
    /// 最近排下的那一轮什么时候开始；可能还没到。
    latest: Mutex<Option<Instant>>,
}

impl Rounds {
    pub(super) fn new(interval: Duration) -> Self {
        Self { interval, latest: Mutex::new(None) }
    }

    /// 等 file 的内容和元数据都落了盘。先请内核开始写，等着轮到的时候数据就在往盘上去；轮到了
    /// 再落盘，那时多半只剩提交日志。
    pub(super) fn sync(&self, file: &File) -> io::Result<()> {
        start_writeback(file);
        thread::sleep(self.join().saturating_duration_since(Instant::now()));
        file.sync_all()
    }

    /// 排进一轮，返回它什么时候开始：还没开始的那一轮赶得上就赶上，不然排一轮新的，离上一轮
    /// 至少 interval。
    fn join(&self) -> Instant {
        let now = Instant::now();
        let mut latest = self.latest.lock();
        let start = match *latest {
            Some(start) if start > now => start,
            Some(start) => (start + self.interval).max(now),
            None => now,
        };
        *latest = Some(start);
        start
    }
}

/// 请内核开始把 file 的脏页写到盘上，不等写完（sync_file_range 的 SYNC_FILE_RANGE_WRITE）。
/// 只是提前开个头，落没落盘以 sync_all 为准，所以不成也不要紧。
#[cfg(target_os = "linux")]
fn start_writeback(file: &File) {
    use std::os::fd::AsRawFd;

    // SAFETY: 只是对一个打开着的描述符发起写回，不经手内存。
    let failed =
        unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE) };
    if failed != 0 {
        debug!("Cache: could not start writing back a file: {}", io::Error::last_os_error());
    }
}

/// 别的系统上没有这一步，都等 sync_all。
#[cfg(not(target_os = "linux"))]
fn start_writeback(_file: &File) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_round_takes_whoever_comes_before_it_starts_and_the_next_one_waits_its_turn() {
        let interval = Duration::from_secs(3600);
        let rounds = Rounds::new(interval);

        // 空闲时不用等
        let first = rounds.join();
        assert!(first <= Instant::now());
        // 刚落过一轮：排到一个间隔之后，那之前来的都并进这一轮
        let second = rounds.join();
        assert_eq!(second, first + interval);
        assert_eq!(rounds.join(), second);
    }

    #[test]
    fn a_file_is_synced_when_its_round_comes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, "0123456789").unwrap();
        let rounds = Rounds::new(Duration::ZERO);

        rounds.sync(&File::open(&path).unwrap()).unwrap();
        rounds.sync(&File::open(&path).unwrap()).unwrap();
    }
}

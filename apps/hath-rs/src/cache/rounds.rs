//! 按轮次合并缓存落盘，减少小文件逐个 fsync 对机械盘磁头的竞争。

use std::fs::File;
use std::io;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tracing::debug;

pub(super) const ROUND_INTERVAL: Duration = Duration::from_secs(1);

pub(super) struct Rounds {
    interval: Duration,
    latest: Mutex<Option<Instant>>,
}

impl Rounds {
    pub(super) fn new(interval: Duration) -> Self {
        Self { interval, latest: Mutex::new(None) }
    }

    pub(super) fn sync(&self, file: &File) -> io::Result<()> {
        start_writeback(file);
        thread::sleep(self.join().saturating_duration_since(Instant::now()));
        file.sync_all()
    }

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

#[cfg(target_os = "linux")]
fn start_writeback(file: &File) {
    use std::os::fd::AsRawFd;

    // SAFETY: 仅对已打开的文件描述符触发异步写回，不涉及内存访问。
    let failed =
        unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE) };
    if failed != 0 {
        debug!("Cache: could not start writing back a file: {}", io::Error::last_os_error());
    }
}

#[cfg(not(target_os = "linux"))]
fn start_writeback(_file: &File) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_batch_and_sync() {
        let interval = Duration::from_secs(3600);
        let rounds = Rounds::new(interval);
        let first = rounds.join();
        assert!(first <= Instant::now());
        let second = rounds.join();
        assert_eq!(second, first + interval);
        assert_eq!(rounds.join(), second);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, "0123456789").unwrap();
        let rounds = Rounds::new(Duration::ZERO);
        rounds.sync(&File::open(&path).unwrap()).unwrap();
        rounds.sync(&File::open(&path).unwrap()).unwrap();
    }
}

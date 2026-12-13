//! 淘汰：缓存逼近上限时，从最旧的 static range 删掉最久未访问的文件，对应 CachePruner。

use std::fs;
use std::time::{Duration, Instant, SystemTime};

use tracing::{debug, warn};

use super::{Cache, file_in, metadata_of, read_dir};

pub(super) const PRUNE_HEADROOM: u64 = 100 * 1024 * 1024;
pub(super) const DAY: Duration = Duration::from_secs(24 * 3600);
pub(super) const GENTLE_PAUSE: Duration = Duration::from_secs(1);

impl Cache {
    /// 缓存逼近或超过 limit 时淘汰最旧的文件；pause 返回 false 表示立刻停止。
    pub(crate) fn prune(&self, limit: u64, pause: &mut dyn FnMut(Duration) -> bool) -> Duration {
        if !self.state.lock().unscanned.is_empty() {
            return Duration::from_secs(60);
        }
        let headroom = limit.saturating_sub(self.size_with_overhead());
        if headroom > 10 * PRUNE_HEADROOM {
            return Duration::from_secs(600);
        }
        if headroom > PRUNE_HEADROOM {
            return Duration::from_secs(60);
        }
        let oldest_range = {
            let state = self.state.lock();
            state.ranges.iter().min_by_key(|(_, tally)| tally.oldest).map(|(&r, t)| (r, t.oldest))
        };
        let Some((range, oldest)) = oldest_range.filter(|_| headroom < PRUNE_HEADROOM) else {
            return Duration::from_secs(10);
        };

        let again = Duration::from_secs(1);
        let now = SystemTime::now();
        let cutoff = oldest + prune_window(now.duration_since(oldest).unwrap_or_default());
        let dir = self.range_dir(range);
        debug!("Cache: pruning static range {range:04x}");

        let mut entries: Vec<_> = match read_dir(&dir) {
            Ok(entries) => entries.collect(),
            Err(error) => {
                warn!("Cache: no longer tracking static range {range:04x}: {error}");
                self.state.lock().forget(range);
                return again;
            }
        };
        #[cfg(unix)]
        entries.sort_by_key(|entry| entry.as_ref().map_or(0, std::os::unix::fs::DirEntryExt::ino));

        let mut remaining_oldest: Option<SystemTime> = None;
        let mut working = Instant::now();
        for entry in entries {
            let found = entry.ok().and_then(|entry| {
                let file = file_in(range, &entry.file_name())?;
                Some((file, metadata_of(&entry).and_then(|m| m.modified()).ok()?))
            });
            let Some((file, mut modified)) = found else {
                continue;
            };
            if modified < cutoff {
                match self.delete(&file) {
                    Ok(_) => {
                        debug!("Cache: pruned {file}");
                        if !pause(self.pace(limit, working.elapsed())) {
                            return again;
                        }
                        working = Instant::now();
                        continue;
                    }
                    Err(error) => {
                        warn!("Cache: could not prune {file}: {error}");
                        modified = now;
                    }
                }
            }
            remaining_oldest =
                Some(remaining_oldest.map_or(modified, |oldest| oldest.min(modified)));
        }

        let mut state = self.state.lock();
        match remaining_oldest {
            Some(oldest) => state.set_oldest(range, oldest),
            None => match fs::remove_dir(&dir) {
                Ok(()) => state.forget(range),
                Err(error) => {
                    debug!("Cache: kept {}: {error}", dir.display());
                    state.set_oldest(range, now);
                }
            },
        }
        again
    }

    fn pace(&self, limit: u64, worked: Duration) -> Duration {
        if self.size_with_overhead() > limit { worked } else { GENTLE_PAUSE }
    }
}

pub(super) fn prune_window(age: Duration) -> Duration {
    if age > 180 * DAY {
        30 * DAY
    } else if age > 90 * DAY {
        7 * DAY
    } else if age > 30 * DAY {
        3 * DAY
    } else {
        DAY
    }
}

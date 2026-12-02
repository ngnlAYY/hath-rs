//! 淘汰：缓存逼近上限时，删掉最久没有人要的那些文件。对应官方客户端的 CachePruner。

use std::fs;
use std::time::{Duration, Instant, SystemTime};

use tracing::{debug, warn};

use super::{Cache, metadata_of, read_dir};

/// 缓存离上限不足这么多字节时开始淘汰。
pub(super) const PRUNE_HEADROOM: u64 = 100 * 1024 * 1024;

pub(super) const DAY: Duration = Duration::from_secs(24 * 3600);

/// 还在上限以内时，每删一个文件歇这么久，与官方客户端一致。
pub(super) const GENTLE_PAUSE: Duration = Duration::from_secs(1);

impl Cache {
    /// 缓存逼近或超过 limit 时，从最久没有人访问的 static range 里删掉最旧的一批文件。
    ///
    /// limit 必须是登录后服务器下发的缓存上限：传 0 等于要求把缓存清空。
    /// 每删一个文件就调用一次 pause 让出磁盘，要歇多久见 pace；它返回 false 表示应当立刻停手，
    /// 比如正在关闭。返回值是过多久应当再来检查一次。
    pub fn prune(&self, limit: u64, mut pause: impl FnMut(Duration) -> bool) -> Duration {
        // 清点完之前，既不知道缓存有多大，也不知道哪里的文件最旧
        if !self.state.lock().unscanned.is_empty() {
            return Duration::from_secs(60);
        }
        let size = self.size_with_overhead();
        let headroom = limit.saturating_sub(size);
        if headroom > 10 * PRUNE_HEADROOM {
            return Duration::from_secs(600);
        }
        if headroom > PRUNE_HEADROOM {
            return Duration::from_secs(60);
        }
        let oldest_range = {
            let state = self.state.lock();
            let oldest = state.ranges.iter().min_by_key(|(_, tally)| tally.oldest);
            oldest.map(|(&range, tally)| (range, tally.oldest))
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
                // 不把它摘掉的话，下一轮还会选中它
                warn!("Cache: no longer tracking static range {range:04x}: {error}");
                self.state.lock().forget(range);
                return again;
            }
        };
        // 与清点一样按 inode 号的顺序看：机械盘上取元数据就是顺着盘上的位置读过去，不是一个一个
        // 随机读。元数据照目录项取，不必再从缓存目录起把路径走一遍
        #[cfg(unix)]
        entries.sort_by_key(|entry| entry.as_ref().map_or(0, std::os::unix::fs::DirEntryExt::ino));
        let mut remaining_oldest: Option<SystemTime> = None;
        // 上一回歇完到现在：看文件、删文件花了多久
        let mut working = Instant::now();
        for entry in entries {
            // 列目录之后才消失的文件读不到 mtime，跳过即可
            let found = entry.ok().and_then(|entry| {
                let modified = metadata_of(&entry).and_then(|metadata| metadata.modified());
                Some((self.file_at(&entry.path())?, modified.ok()?))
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
                        // 算作刚访问过，免得下一轮又卡在这个删不掉的文件上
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
                // 目录里还有东西，比如刚刚导入的文件；留着下次再看
                Err(error) => {
                    debug!("Cache: kept {}: {error}", dir.display());
                    state.set_oldest(range, now);
                }
            },
        }
        again
    }
}

impl Cache {
    /// 删完一个文件歇多久：每删一个都重新看，缓存这时还超不超出上限。还在上限以内的话不急，
    /// 歇 GENTLE_PAUSE。已经超出的话，看文件、删文件花了多久就歇多久：淘汰最多占一半的时间，
    /// 删得快的文件系统上删得快，要等磁盘的也不至于把磁盘全占了。原先与官方客户端一样固定歇
    /// 100 毫秒，于是每秒最多删 10 个文件，跟文件多大无关：文件小而多的缓存，收进来的一快，
    /// 就追不上了。
    fn pace(&self, limit: u64, worked: Duration) -> Duration {
        if self.size_with_overhead() > limit { worked } else { GENTLE_PAUSE }
    }
}

/// 一轮淘汰删到多新的文件为止：static range 里最旧的文件越旧，一次清掉的时间跨度越大。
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

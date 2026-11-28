//! 淘汰：缓存逼近上限时，删掉最久没有人要的那些文件。对应官方客户端的 CachePruner。

use std::fs;
use std::time::{Duration, SystemTime};

use tracing::{debug, warn};

use super::{Cache, read_dir};

/// 缓存离上限不足这么多字节时开始淘汰。
pub(super) const PRUNE_HEADROOM: u64 = 100 * 1024 * 1024;

pub(super) const DAY: Duration = Duration::from_secs(24 * 3600);

impl Cache {
    /// 缓存逼近或超过 limit 时，从最久没有人访问的 static range 里删掉最旧的一批文件。
    ///
    /// limit 必须是登录后服务器下发的缓存上限：传 0 等于要求把缓存清空。
    /// 每删一个文件就调用一次 pause 让出磁盘；它返回 false 表示应当立刻停手，比如正在关闭。
    /// 返回值是过多久应当再来检查一次。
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
            let oldest = state.oldest.iter().min_by_key(|&(_, &modified)| modified);
            oldest.map(|(&range, &modified)| (range, modified))
        };
        let Some((range, oldest)) = oldest_range.filter(|_| headroom < PRUNE_HEADROOM) else {
            return Duration::from_secs(10);
        };

        let again = Duration::from_secs(1);
        // 已经超出上限时删得急一些
        let delay = if size > limit { Duration::from_millis(100) } else { Duration::from_secs(1) };
        let now = SystemTime::now();
        let cutoff = oldest + prune_window(now.duration_since(oldest).unwrap_or_default());
        let dir = self.range_dir(range);
        debug!("Cache: pruning static range {range:04x}");

        let entries = match read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                // 不把它摘掉的话，下一轮还会选中它
                warn!("Cache: no longer tracking static range {range:04x}: {error}");
                self.state.lock().oldest.remove(&range);
                return again;
            }
        };
        let mut remaining_oldest: Option<SystemTime> = None;
        for entry in entries {
            // 列目录之后才消失的文件读不到 mtime，跳过即可
            let found = entry.ok().and_then(|entry| {
                let path = entry.path();
                let modified = fs::metadata(&path).and_then(|metadata| metadata.modified());
                Some((self.file_at(&path)?, modified.ok()?))
            });
            let Some((file, mut modified)) = found else {
                continue;
            };
            if modified < cutoff {
                match self.delete(&file) {
                    Ok(_) => {
                        debug!("Cache: pruned {file}");
                        if !pause(delay) {
                            return again;
                        }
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
            Some(oldest) => {
                state.oldest.insert(range, oldest);
            }
            None => match fs::remove_dir(&dir) {
                Ok(()) => {
                    state.oldest.remove(&range);
                }
                // 目录里还有东西，比如刚刚导入的文件；留着下次再看
                Err(error) => {
                    debug!("Cache: kept {}: {error}", dir.display());
                    state.oldest.insert(range, now);
                }
            },
        }
        again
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

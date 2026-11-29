//! 能同时打开多少个描述符。每条连接占两个，套接字和正在发的文件；向上游取的文件占得更多。
//! 系统（systemd、docker）给的软上限常常只有 1024，连接数还没到上限就不够用了：新的连接接不
//! 进来，缓存里的文件打不开。

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tracing::{debug, warn};

/// 把软上限提到硬上限；官方客户端所在的 JVM 启动时也这么做。提不了也照常启动。
pub(super) fn raise_limit() {
    let limit = getrlimit(Resource::Nofile);
    if limit.current == limit.maximum {
        return;
    }
    match setrlimit(Resource::Nofile, Rlimit { current: limit.maximum, ..limit }) {
        Ok(()) => debug!("Raised the limit on open files to the most that is allowed."),
        Err(error) => warn!("Could not raise the limit on open files: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_soft_limit_ends_up_at_the_hard_one() {
        let before = getrlimit(Resource::Nofile);
        // 先把软上限压低，才看得出它被提了上去。别的测试同时在跑，所以不压得太低
        let lowered = before.maximum.map_or(512, |maximum| maximum.min(512));
        setrlimit(Resource::Nofile, Rlimit { current: Some(lowered), ..before }).unwrap();

        raise_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);
        // 已经到顶了，再来一次还是那样
        raise_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);
    }
}

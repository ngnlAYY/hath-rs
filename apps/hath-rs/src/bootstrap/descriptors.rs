//! 能同时打开多少个描述符。每条连接占两个，套接字和正在发的文件；向上游取的文件占得更多。
//! 系统（systemd、docker）给的软上限常常只有 1024，连接数还没到上限就不够用了：新的连接接不
//! 进来，缓存里的文件打不开。

use std::sync::OnceLock;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tokio::process::Command;
use tracing::{debug, warn};

/// 启动时的上限，提上去之前的那个；没有提过就是空的。
static AT_START: OnceLock<Rlimit> = OnceLock::new();

/// 把软上限提到硬上限；官方客户端所在的 JVM 启动时也这么做。提不了也照常启动。
pub(super) fn raise_limit() {
    let limit = getrlimit(Resource::Nofile);
    if limit.current == limit.maximum {
        return;
    }
    match setrlimit(Resource::Nofile, Rlimit { current: limit.maximum, ..limit }) {
        Ok(()) => {
            AT_START.get_or_init(|| limit);
            debug!("Raised the limit on open files to the most that is allowed.");
        }
        Err(error) => warn!("Could not raise the limit on open files: {error}"),
    }
}

/// 让 command 启动的程序用回启动时的上限。提上去的那个是给本客户端的连接用的：别的程序
/// 拿到它，有的按上限挨个关描述符，有的用 select、描述符的号一大就出错。
pub(super) fn restore_for(command: &mut Command) {
    let Some(&limit) = AT_START.get() else {
        return;
    };
    // SAFETY: 这个闭包在 fork 之后、exec 之前的子进程里跑。它只做一次系统调用：不分配
    // 内存，不拿锁，不碰父进程的东西。
    unsafe {
        command.pre_exec(move || Ok(setrlimit(Resource::Nofile, limit)?));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 上限是整个进程的，所以提上去和还回去放在一个测试里看：分成两个的话会互相踩
    #[tokio::test]
    async fn the_soft_limit_ends_up_at_the_hard_one_and_programs_we_start_get_the_old_one() {
        let before = getrlimit(Resource::Nofile);
        // 先把软上限压低，才看得出它被提了上去。别的测试同时在跑，所以不压得太低
        let lowered = before.maximum.map_or(512, |maximum| maximum.min(512));
        setrlimit(Resource::Nofile, Rlimit { current: Some(lowered), ..before }).unwrap();

        raise_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);
        // 已经到顶了，再来一次还是那样
        raise_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);

        let mut shell = Command::new("sh");
        shell.args(["-c", "ulimit -Sn"]);
        restore_for(&mut shell);
        let output = shell.output().await.unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), lowered.to_string());
        // 我们自己的没有跟着降回去
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);
    }
}

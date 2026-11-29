//! 进程收到的信号里，哪些是要它退出，哪一个是用户说“可以接着往下走了”。

#[cfg(unix)]
use std::future;
#[cfg(unix)]
use std::sync::OnceLock;

#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
#[cfg(unix)]
use tracing::warn;

/// SIGHUP 在 /proc/self/status 的信号掩码里是第几位：信号从 1 数起，SIGHUP 是 1 号。
#[cfg(unix)]
const HANGUP_BIT: u32 = 0;

/// 启动时 SIGHUP 是不是已经被设成了不理会。
#[cfg(unix)]
static HANGUP_IGNORED: OnceLock<bool> = OnceLock::new();

/// 等到有人要求退出：Ctrl+C，容器停止时发来的 SIGTERM，或者终端没了时发来的 SIGHUP。
///
/// 启动时 SIGHUP 已经被设成不理会的话（nohup 就是这么让程序在终端关掉之后接着跑的），
/// 照旧不理会它。
pub(super) async fn exit_requested() {
    #[cfg(unix)]
    // 头一次问是在接手 SIGHUP 之前：接手之后就看不出它原先是不是被忽略着了
    asked_to_exit(!*HANGUP_IGNORED.get_or_init(hangup_ignored)).await;
    #[cfg(not(unix))]
    if tokio::signal::ctrl_c().await.is_err() {
        // 收不到信号时不能当成有人要求退出
        std::future::pending::<()>().await;
    }
}

/// 等用户发来 SIGUSR1，表示网站上的端口已经改好了。
pub(super) async fn continue_requested() {
    #[cfg(unix)]
    received(SignalKind::user_defined1()).await;
    #[cfg(not(unix))]
    std::future::pending::<()>().await;
}

/// 从现在起，SIGUSR1 在没有人等它的时候来了就白来。系统默认的处置是要进程的命，而这个
/// 信号是客户端自己叫用户发的：发早了、发晚了、多发了一次，都不该把客户端杀掉。须在
/// runtime 里调用。
pub(super) fn spare_continue_requests() {
    #[cfg(unix)]
    // 接手一次就够了：处理程序装上之后，进程活多久它就在多久
    if let Err(error) = signal(SignalKind::user_defined1()) {
        warn!(
            "Could not take over SIGUSR1 ({error}): sent while the client is not waiting for it, it ends the client."
        );
    }
}

/// 等到有人要求退出；on_hangup 说 SIGHUP 算不算。
#[cfg(unix)]
async fn asked_to_exit(on_hangup: bool) {
    tokio::select! {
        () = received(SignalKind::interrupt()) => {}
        () = received(SignalKind::terminate()) => {}
        () = received(SignalKind::hangup()), if on_hangup => {}
    }
}

/// 等到进程收到一个 kind 信号。
#[cfg(unix)]
async fn received(kind: SignalKind) {
    match signal(kind) {
        Ok(mut signals) => {
            signals.recv().await;
        }
        // 收不到信号时不能当成它来了
        Err(_) => future::pending().await,
    }
}

/// 本进程现在是不是不理会 SIGHUP。看不出来就当不是。
#[cfg(unix)]
fn hangup_ignored() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|status| ignored_in(&status, HANGUP_BIT))
}

/// /proc/self/status 的内容 status 里，被忽略的信号的掩码 SigIgn 有没有第 bit 位。
#[cfg(unix)]
fn ignored_in(status: &str, bit: u32) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask >> bit & 1 == 1)
}

#[cfg(all(test, unix))]
mod tests {
    use std::pin::pin;
    use std::time::Duration;

    use rustix::process::{Signal, getpid, kill_process};
    use tokio::time::timeout;

    use super::*;

    /// 够一个已经发出的信号走到等它的人手里。
    const SOON: Duration = Duration::from_secs(5);

    #[test]
    fn the_mask_of_ignored_signals_tells_whether_hangups_are_ignored() {
        let status = |mask| {
            format!(
                "Name:\thath-rs\nSigBlk:\t0000000000000001\nSigIgn:\t{mask}\nSigCgt:\t0000000000000001\n"
            )
        };
        // nohup 之后：SIGHUP 被忽略
        assert!(ignored_in(&status("0000000000000001"), HANGUP_BIT));
        // Rust 程序平常的样子：只忽略 SIGPIPE（13 号）
        assert!(!ignored_in(&status("0000000000001000"), HANGUP_BIT));
        assert!(ignored_in(&status("0000000000001001"), HANGUP_BIT));
        // 看不出来就当不是
        assert!(!ignored_in("Name:\thath-rs\n", HANGUP_BIT));
        assert!(!ignored_in(&status("not a mask"), HANGUP_BIT));
    }

    #[tokio::test]
    async fn a_hangup_asks_for_the_exit_when_hangups_count() {
        let mut asked = pin!(asked_to_exit(true));
        // 先让它把信号接手过来：不然下面这一下要的是整个测试进程的命
        assert!(timeout(Duration::ZERO, &mut asked).await.is_err());

        kill_process(getpid(), Signal::HUP).unwrap();

        timeout(SOON, asked).await.unwrap();
    }

    #[tokio::test]
    async fn a_request_to_continue_that_nobody_waits_for_does_no_harm() {
        spare_continue_requests();
        // 没有接手的话，这一下整个测试进程就没了
        kill_process(getpid(), Signal::USR1).unwrap();

        // 有人等的时候来的，照样收得到
        let waiting = tokio::spawn(continue_requested());
        tokio::task::yield_now().await;
        kill_process(getpid(), Signal::USR1).unwrap();
        timeout(SOON, waiting).await.unwrap().unwrap();
    }
}

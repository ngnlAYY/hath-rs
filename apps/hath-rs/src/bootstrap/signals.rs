//! Process signal handling for graceful shutdown and SIGUSR1 resume.

use std::future;
use std::sync::OnceLock;

use tokio::signal::unix::{SignalKind, signal};
use tracing::warn;

static HANGUP_IGNORED: OnceLock<bool> = OnceLock::new();

pub(super) async fn exit_requested() {
    let ignored = HANGUP_IGNORED.get_or_init(|| {
        std::fs::read_to_string("/proc/self/status").is_ok_and(|status| hangup_ignored(&status))
    });
    asked_to_exit(!ignored).await;
}

pub(super) async fn continue_requested() {
    received(SignalKind::user_defined1()).await;
}

pub(super) fn spare_continue_requests() {
    if let Err(error) = signal(SignalKind::user_defined1()) {
        warn!(
            "Could not take over SIGUSR1 ({error}): sent while the client is not waiting for it, it ends the client."
        );
    }
}

async fn asked_to_exit(on_hangup: bool) {
    tokio::select! {
        () = received(SignalKind::interrupt()) => {}
        () = received(SignalKind::terminate()) => {}
        () = received(SignalKind::hangup()), if on_hangup => {}
    }
}

async fn received(kind: SignalKind) {
    let Ok(mut signals) = signal(kind) else { return future::pending().await };
    signals.recv().await;
}

/// /proc/self/status 里 SigIgn 的掩码说进程忽略着 SIGHUP（比如由 nohup 启动）。
fn hangup_ignored(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & 1 == 1)
}

/// 测试共用：信号发给整个进程，碰信号的测试要轮流来；信号只有已经在等的才收得到，所以要反复发。
#[cfg(test)]
pub(super) mod testing {
    use std::time::Duration;

    use rustix::process::{Signal, getpid, kill_process};
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::sync::Mutex;

    pub(crate) static TURN: Mutex<()> = Mutex::const_new(());

    /// 反复给本进程发 `sent`，直到 `work` 做完。
    pub(crate) async fn keep_sending<T>(sent: Signal, work: impl Future<Output = T>) -> T {
        // 先装上处理函数：信号来得比 work 里的接收者早时，默认动作会杀掉测试进程。
        drop(signal(SignalKind::from_raw(sent.as_raw())));
        let mut work = std::pin::pin!(work);
        let output = loop {
            kill_process(getpid(), sent).unwrap();
            tokio::select! {
                output = &mut work => break output,
                () = tokio::task::yield_now() => {}
            }
        };
        // 最后几个可能还在路上：等它们到了、被收掉，免得落到下一个拿到 TURN 的测试头上。
        std::thread::sleep(Duration::from_millis(10));
        tokio::task::yield_now().await;
        output
    }
}

#[cfg(test)]
mod tests {
    use rustix::process::{Signal, getpid, kill_process};

    use super::testing::{TURN, keep_sending};
    use super::*;

    #[test]
    fn a_hangup_counts_as_ignored_only_when_the_mask_says_so() {
        for (mask, ignored) in [("1", true), ("1000", false), ("1001", true), ("mask", false)] {
            assert_eq!(hangup_ignored(&format!("Name:\thath-rs\nSigIgn:\t{mask}\n")), ignored);
        }
        assert!(!hangup_ignored("Name:\thath-rs\n"));
    }

    #[tokio::test]
    async fn the_signals_end_the_waits() {
        let _turn = TURN.lock().await;
        keep_sending(Signal::HUP, asked_to_exit(true)).await;
        // 没在等的时候来的 SIGUSR1 不会结束进程
        spare_continue_requests();
        kill_process(getpid(), Signal::USR1).unwrap();
        keep_sending(Signal::USR1, continue_requested()).await;
    }
}

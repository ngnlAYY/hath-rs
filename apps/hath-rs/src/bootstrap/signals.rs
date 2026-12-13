//! Process signal handling for graceful shutdown and SIGUSR1 resume.

#[cfg(unix)]
use std::future;
#[cfg(unix)]
use std::sync::OnceLock;

#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
#[cfg(unix)]
use tracing::warn;

#[cfg(unix)]
const HANGUP_BIT: u32 = 0;

#[cfg(unix)]
static HANGUP_IGNORED: OnceLock<bool> = OnceLock::new();

pub(super) async fn exit_requested() {
    #[cfg(unix)]
    asked_to_exit(!*HANGUP_IGNORED.get_or_init(hangup_ignored)).await;
    #[cfg(not(unix))]
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

pub(super) async fn continue_requested() {
    #[cfg(unix)]
    received(SignalKind::user_defined1()).await;
    #[cfg(not(unix))]
    std::future::pending::<()>().await;
}

pub(super) fn spare_continue_requests() {
    #[cfg(unix)]
    if let Err(error) = signal(SignalKind::user_defined1()) {
        warn!(
            "Could not take over SIGUSR1 ({error}): sent while the client is not waiting for it, it ends the client."
        );
    }
}

#[cfg(unix)]
async fn asked_to_exit(on_hangup: bool) {
    tokio::select! {
        () = received(SignalKind::interrupt()) => {}
        () = received(SignalKind::terminate()) => {}
        () = received(SignalKind::hangup()), if on_hangup => {}
    }
}

#[cfg(unix)]
async fn received(kind: SignalKind) {
    match signal(kind) {
        Ok(mut signals) => {
            signals.recv().await;
        }
        Err(_) => future::pending().await,
    }
}

#[cfg(unix)]
fn hangup_ignored() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|s| ignored_in(&s, HANGUP_BIT))
}

#[cfg(unix)]
fn ignored_in(status: &str, bit: u32) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask >> bit & 1 == 1)
}

/// 测试共用：信号发给整个进程，碰信号的测试要轮流来；信号只有已经在等的才收得到，所以要反复发。
#[cfg(all(test, unix))]
pub(super) mod testing {
    use rustix::process::{Signal, getpid, kill_process};

    use super::{SignalKind, signal};

    pub(in crate::bootstrap) static TURN: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    /// 反复给本进程发 `signal`，直到 `work` 做完。
    pub(in crate::bootstrap) async fn keep_sending<T>(
        (kind, signal): (SignalKind, Signal),
        work: impl Future<Output = T>,
    ) -> T {
        // 先装上处理函数：信号来得比 work 里的接收者早时，默认动作会杀掉测试进程。
        drop(self::signal(kind));
        let nagging = async {
            loop {
                kill_process(getpid(), signal).unwrap();
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            output = work => output,
            () = nagging => unreachable!(),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::pin::pin;
    use std::time::Duration;

    use rustix::process::{Signal, getpid, kill_process};
    use tokio::time::timeout;

    use super::*;

    const SOON: Duration = Duration::from_secs(5);

    #[test]
    fn ignored_in_detects_hangup_bit() {
        let status = |m| format!("Name:\thath-rs\nSigIgn:\t{m}\n");
        assert!(ignored_in(&status("0000000000000001"), HANGUP_BIT));
        assert!(!ignored_in(&status("0000000000001000"), HANGUP_BIT));
        assert!(ignored_in(&status("0000000000001001"), HANGUP_BIT));
        assert!(!ignored_in("Name:\thath-rs\n", HANGUP_BIT));
        assert!(!ignored_in(&status("not a mask"), HANGUP_BIT));
    }

    #[tokio::test]
    async fn signals_exit_and_continue_work() {
        let _turn = testing::TURN.lock().await;
        let mut asked = pin!(asked_to_exit(true));
        assert!(timeout(Duration::ZERO, &mut asked).await.is_err());
        kill_process(getpid(), Signal::HUP).unwrap();
        timeout(SOON, asked).await.unwrap();

        spare_continue_requests();
        kill_process(getpid(), Signal::USR1).unwrap();
        let waiting = tokio::spawn(continue_requested());
        tokio::task::yield_now().await;
        kill_process(getpid(), Signal::USR1).unwrap();
        timeout(SOON, waiting).await.unwrap().unwrap();
    }
}

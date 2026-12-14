//! Raise and restore the RLIMIT_NOFILE soft limit for child processes.

use std::sync::OnceLock;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tokio::process::Command;
use tracing::{debug, warn};

static AT_START: OnceLock<Rlimit> = OnceLock::new();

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

pub(super) fn restore_for(command: &mut Command) {
    let Some(&limit) = AT_START.get() else { return };
    // SAFETY: runs between fork and exec; only invokes async-signal-safe setrlimit.
    unsafe {
        command.pre_exec(move || Ok(setrlimit(Resource::Nofile, limit)?));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::tests::heard;
    use crate::rpc::mock::STARTING;

    #[tokio::test]
    async fn the_soft_limit_is_raised_and_programs_we_start_get_the_one_from_before() {
        let (_heard, before) = (heard(), getrlimit(Resource::Nofile));
        let lowered = Rlimit { current: before.maximum.map(|max| max - 1), ..before };
        setrlimit(Resource::Nofile, lowered).unwrap();
        raise_limit();
        raise_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);

        let _starting = STARTING.lock().await;
        let mut shell = Command::new("sh");
        shell.args(["-c", "ulimit -Sn"]);
        restore_for(&mut shell);
        let shown = String::from_utf8(shell.output().await.unwrap().stdout).unwrap();
        // 别的测试先抬过的话，记下的是那时的上限
        assert_eq!(shown.trim(), AT_START.get().unwrap().current.unwrap().to_string());
    }
}

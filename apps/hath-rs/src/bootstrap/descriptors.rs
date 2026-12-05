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
    let Some(&limit) = AT_START.get() else {
        return;
    };
    // SAFETY: runs between fork and exec; only invokes async-signal-safe setrlimit.
    unsafe {
        command.pre_exec(move || Ok(setrlimit(Resource::Nofile, limit)?));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_soft_limit_ends_up_at_the_hard_one_and_programs_we_start_get_the_old_one() {
        let before = getrlimit(Resource::Nofile);
        let lowered = before.maximum.map_or(512, |max| max.min(512));
        setrlimit(Resource::Nofile, Rlimit { current: Some(lowered), ..before }).unwrap();

        raise_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);
        raise_limit();
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);

        let mut shell = Command::new("sh");
        shell.args(["-c", "ulimit -Sn"]);
        restore_for(&mut shell);
        let output = shell.output().await.unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), lowered.to_string());
        assert_eq!(getrlimit(Resource::Nofile).current, before.maximum);
    }
}

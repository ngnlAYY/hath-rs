//! Hentai@Home client rewritten in Rust: binary entrypoint.
//!
//! Protocol behavior follows official Java client 1.6.6 (Build 181); derived from its source
//! (Copyright 2008-2026 E-Hentai.org), licensed under GPL-3.0-or-later.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(not(test), warn(dead_code_pub_in_binary))]

mod bootstrap;
mod cache;
mod fetch;
mod gallery;
mod http;
mod logging;
mod metrics;
mod nat;
mod resolve;
mod rpc;
mod site;
mod throttle;
mod upkeep;

use std::io;
use std::num::NonZeroU16;
use std::process::ExitCode;

use hath_protocol::{CLIENT_BUILD, CLIENT_VERSION};
use tokio::runtime::{Builder, Runtime};
use tracing::error;

fn early_exit(args: &[String]) -> Option<ExitCode> {
    let given = |long: &str, short: &str| args.iter().any(|arg| arg == long || arg == short);
    if given("--help", "-h") {
        print!("{}", bootstrap::help::HELP);
    } else if given("--version", "-V") {
        println!(
            "hath-rs {} (Hentai@Home {CLIENT_VERSION} Build {CLIENT_BUILD})",
            env!("CARGO_PKG_VERSION")
        );
    } else {
        return None;
    }
    Some(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = early_exit(&args) {
        return code;
    }

    let logs = logging::init();
    let parsed = bootstrap::cli::parse(args);
    let worker_threads = parsed.as_ref().ok().and_then(|(options, _)| options.worker_threads);
    let runtime = match runtime(worker_threads) {
        Ok(runtime) => runtime,
        Err(error) => {
            error!("Could not start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(bootstrap::run(parsed, &logs));
    runtime.shutdown_background();
    code
}

fn runtime(worker_threads: Option<NonZeroU16>) -> io::Result<Runtime> {
    let mut builder = Builder::new_multi_thread();
    builder.enable_all();
    if let Some(threads) = worker_threads {
        builder.worker_threads(threads.get().into());
    }
    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_and_early_exit_flags() {
        for asked in [1, 2] {
            let rt = runtime(NonZeroU16::new(asked)).unwrap();
            assert_eq!(rt.metrics().num_workers(), usize::from(asked));
        }
        assert!(runtime(None).is_ok());

        for flag in ["--help", "-h", "--version", "-V"] {
            assert_eq!(early_exit(&[flag.to_owned()]), Some(ExitCode::SUCCESS));
        }
        assert_eq!(early_exit(&["--port=4443".to_owned()]), None);
    }
}

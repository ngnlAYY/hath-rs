//! Hentai@Home client rewritten in Rust: binary entrypoint.
//!
//! Protocol behavior follows official Java client 1.6.6 (Build 181); derived from its source
//! (Copyright 2008-2026 E-Hentai.org), licensed under GPL-3.0-or-later.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(not(test), warn(dead_code_pub_in_binary))]

#[cfg(not(target_os = "linux"))]
compile_error!("hath-rs supports Linux only");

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
use std::process::ExitCode;

use crate::bootstrap::cli::Options;
use hath_protocol::settings::Settings;
use hath_protocol::{CLIENT_BUILD, CLIENT_VERSION};
use tokio::runtime::{Builder, Runtime};
use tracing::error;

/// 命令行上有 --help 或 --version 时打印出来，说该退出了。
fn early_exit(args: &[String]) -> bool {
    let given = |long: &str, short: &str| args.iter().any(|arg| arg == long || arg == short);
    if given("--help", "-h") {
        print!("{}", bootstrap::help::HELP);
    } else if given("--version", "-V") {
        println!(
            "hath-rs {} (Hentai@Home {CLIENT_VERSION} Build {CLIENT_BUILD})",
            env!("CARGO_PKG_VERSION")
        );
    } else {
        return false;
    }
    true
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if early_exit(&args) {
        return ExitCode::SUCCESS;
    }

    let logs = logging::init();
    let parsed = bootstrap::cli::parse(args);
    let runtime = match runtime(&parsed) {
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

/// 照 --worker-threads 造运行时；选项有错时用缺省的线程数，错由 `bootstrap::run` 去报。
fn runtime(parsed: &Result<(Options, Settings), String>) -> io::Result<Runtime> {
    let mut builder = Builder::new_multi_thread();
    builder.enable_all();
    if let Some(threads) = parsed.as_ref().ok().and_then(|(options, _)| options.worker_threads) {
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
            let parsed = bootstrap::cli::parse([format!("--worker-threads={asked}")]);
            assert_eq!(runtime(&parsed).unwrap().metrics().num_workers(), asked);
        }
        assert!(runtime(&Err(String::new())).is_ok());
        for flag in ["--help", "-h", "--version", "-V"] {
            assert!(early_exit(&[flag.to_owned()]));
        }
        assert!(!early_exit(&["--port=4443".to_owned()]));
    }
}

//! Hentai@Home 客户端的 Rust 重写：进程入口。
//!
//! 协议行为以官方 Java 客户端 1.6.6 (Build 181) 为准；本项目由其源码衍生
//! (Copyright 2008-2026 E-Hentai.org)，同样以 GPL-3.0-or-later 发布。

mod bootstrap;
mod logging;
mod upkeep;

use std::process::ExitCode;

use hath_protocol::{CLIENT_BUILD, CLIENT_VERSION};
use tokio::runtime::Runtime;
use tracing::error;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help") {
        print!("{}", bootstrap::cli::HELP);
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!(
            "hath-rs {} (Hentai@Home {CLIENT_VERSION} Build {CLIENT_BUILD})",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }

    let logs = logging::init();

    let runtime = match Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            error!("Could not start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = runtime.block_on(bootstrap::run(args, &logs));
    // 阻塞线程里可能还在清点或者淘汰缓存，退出时不等它们
    runtime.shutdown_background();
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
}

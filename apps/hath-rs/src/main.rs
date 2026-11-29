//! Hentai@Home 客户端的 Rust 重写：进程入口。
//!
//! 协议行为以官方 Java 客户端 1.6.6 (Build 181) 为准；本项目由其源码衍生
//! (Copyright 2008-2026 E-Hentai.org)，同样以 GPL-3.0-or-later 发布。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
// 二进制 crate 里从没用过的 pub 条目不在默认的 dead_code 检查之内。测试构建的入口是测试框架，
// 只从生产入口够得着的条目会被误报，所以只在非测试构建里打开。
#![cfg_attr(not(test), warn(dead_code_pub_in_binary))]

mod bootstrap;
mod logging;
mod upkeep;

use std::io;
use std::num::NonZeroU16;
use std::process::ExitCode;

use hath_protocol::{CLIENT_BUILD, CLIENT_VERSION};
use tokio::runtime::{Builder, Runtime};
use tracing::error;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{}", bootstrap::help::HELP);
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

    // 起几个工作线程是选项说了算，所以先读选项；读不成的话，缘故到里面再说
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
    // 阻塞线程里可能还在清点或者淘汰缓存，也可能还在终端上等人输入，退出时不等它们
    runtime.shutdown_background();
    code
}

/// 起 runtime。没有说要几个工作线程的话由它自己定：每个 CPU 核一个。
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
    fn the_runtime_gets_as_many_worker_threads_as_asked_for() {
        // 两个数里总有一个不是这台机器的核数
        for asked in [1, 2] {
            let runtime = runtime(NonZeroU16::new(asked)).unwrap();
            assert_eq!(runtime.metrics().num_workers(), usize::from(asked));
        }
    }
}

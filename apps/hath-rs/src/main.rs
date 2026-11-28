//! Hentai@Home 客户端的 Rust 重写：进程入口。
//!
//! 协议行为以官方 Java 客户端 1.6.6 (Build 181) 为准；本项目由其源码衍生
//! (Copyright 2008-2026 E-Hentai.org)，同样以 GPL-3.0-or-later 发布。

mod bootstrap;

use std::io::IsTerminal;
use std::process::ExitCode;

use tracing::error;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help") {
        print!("{}", bootstrap::cli::HELP);
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .init();

    match bootstrap::run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
}

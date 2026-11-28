use std::error::Error;
use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::Arc;

use parking_lot::RwLock;
use tracing::{error, info, warn};

use hath_rs::rpc::RpcClient;
use hath_rs::{CLIENT_BUILD, CLIENT_VERSION, cli, login};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help") {
        print!("{}", cli::HELP);
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .init();

    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    info!(
        "Hentai@Home {CLIENT_VERSION} (Build {CLIENT_BUILD}) [hath-rs {}] starting up",
        env!("CARGO_PKG_VERSION")
    );
    info!("Based on Hentai@Home, Copyright (c) 2008-2026, E-Hentai.org.");
    info!(
        "This software comes with ABSOLUTELY NO WARRANTY. This is free software, and you are welcome to modify and redistribute it under the GPL v3 license."
    );

    let (options, settings) = cli::parse(args);
    std::fs::create_dir_all(&options.data_dir)
        .map_err(|error| format!("Could not create {}: {error}", options.data_dir.display()))?;
    let credentials = login::load(&options.data_dir)?;

    let settings = Arc::new(RwLock::new(settings));
    let rpc = RpcClient::new(credentials, settings.clone())?;

    info!("Getting initial stats from server...");
    rpc.server_stat()
        .await
        .map_err(|error| format!("Failed to get initial stats from server: {error}"))?;

    let (min_build, cur_build, time_delta) = {
        let settings = settings.read();
        (
            settings.min_client_build,
            settings.cur_client_build,
            settings.server_time_delta,
        )
    };
    if min_build > CLIENT_BUILD {
        return Err(format!(
            "The server requires build {min_build} or newer, but hath-rs is compatible with build {CLIENT_BUILD}."
        )
        .into());
    }
    if cur_build > CLIENT_BUILD {
        warn!(
            "The official client is at build {cur_build}; hath-rs is compatible with build {CLIENT_BUILD}."
        );
    }
    info!("Server contact OK; the server clock is {time_delta} s ahead of the local clock.");

    // 登录会让服务器重置本客户端的会话，所以要等 HTTPS 服务能跑完整个启动流程后再接上
    warn!("Nothing beyond the initial server contact is implemented yet; exiting.");
    Ok(())
}

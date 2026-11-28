//! 启动流程：读命令行和凭据、登录、清点缓存、开始监听、向服务器报到；之后转入正常运行，
//! 直到被要求退出，或者出了没法继续的错。对应官方客户端的 HentaiAtHomeClient。

pub mod cli;
mod login;
mod nat;
mod storage;

use std::convert::Infallible;
use std::error::Error;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use hath_cache::Cache;
use hath_fetch::Fetcher;
use hath_gallery::Downloader;
use hath_http::{Context, Server};
use hath_nat::Forward;
use hath_protocol::rpc::RpcError;
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use hath_protocol::{CLIENT_BUILD, CLIENT_VERSION};
use hath_rpc::RpcClient;
use parking_lot::RwLock;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::{error, info, warn};

use self::cli::Options;
use self::nat::Mapping;
use self::storage::Scan;
use crate::upkeep::{self, Upkeep};

/// 启动完成后回看这么久的黑名单，与官方客户端一致。
const STARTUP_BLACKLIST_WINDOW: u64 = 259_200;

/// 告诉服务器要下线之后，它还会有一小会儿把请求派过来：这段时间里继续接受连接。
const LINGER: Duration = Duration::from_secs(5);

/// 停止接受连接之后，最多再等这么多秒，让已经在处理的请求做完。
const DRAIN_SECONDS: u64 = 25;

const FAREWELLS: [&str; 5] = [
    "I don't hate you",
    "Whyyyyyyyy...",
    "No hard feelings",
    "Your business is appreciated",
    "Good-night",
];

pub async fn run(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    info!(
        "Hentai@Home {CLIENT_VERSION} (Build {CLIENT_BUILD}) [hath-rs {}] starting up",
        env!("CARGO_PKG_VERSION")
    );
    info!("Based on Hentai@Home, Copyright (c) 2008-2026, E-Hentai.org.");
    info!(
        "This software comes with ABSOLUTELY NO WARRANTY. This is free software, and you are welcome to modify and redistribute it under the GPL v3 license."
    );

    // 启动阶段被打断就直接退出：还没有登记到网络里，没有什么要收尾的
    let (client, scanning) = tokio::select! {
        started = Client::start(args) => started?,
        () = exit_requested() => {
            info!("Interrupted during startup; exiting.");
            return Ok(());
        }
    };
    client.serve(scanning).await
}

/// 等到有人要求退出：Ctrl+C，或者容器停止时发来的 SIGTERM。
async fn exit_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    if tokio::signal::ctrl_c().await.is_err() {
        // 收不到信号时不能当成有人要求退出
        std::future::pending::<()>().await;
    }
}

/// 把一段说明醒目地打出来。
fn notice(lines: &[&str]) {
    let rule = "*".repeat(100);
    info!("{rule}");
    for line in lines {
        info!("{line}");
    }
    info!("{rule}");
}

/// 向服务器同步时钟，并确认它还接受这个版本。
async fn contact(rpc: &RpcClient, settings: &RwLock<Settings>) -> Result<(), Box<dyn Error>> {
    info!("Getting initial stats from server...");
    rpc.server_stat()
        .await
        .map_err(|error| format!("Failed to get initial stats from server: {error}"))?;

    let (min_build, cur_build, time_delta) = {
        let settings = settings.read();
        (settings.min_client_build, settings.cur_client_build, settings.server_time_delta)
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
    Ok(())
}

/// 登录，取得服务器下发的设置。
async fn log_in(rpc: &RpcClient) -> Result<(), Box<dyn Error>> {
    info!("Reading Hentai@Home client settings from server...");
    let code = match rpc.login().await {
        Ok(()) => {
            info!("Finished applying settings");
            return Ok(());
        }
        Err(RpcError::Rejected(code)) => code,
        Err(error) => return Err(format!("Failed to log in to the server: {error}").into()),
    };
    if code.starts_with("FAIL_STARTUP_LOOP") {
        notice(&[
            "The server detected that the client is stuck in a startup loop, and has blocked it for 15 minutes.",
            "Fix whatever is preventing the client from starting, and try again in a bit.",
        ]);
        return Err(
            "The client has failed too many recent startup attempts; wait 15 minutes and try again."
                .into(),
        );
    }
    if code.starts_with("FAIL_UNSUPPORTED_LOCATION") {
        notice(&[
            "The server detected that the client is located in a country that H@H does not support.",
            &code,
        ]);
        return Err(
            "The client appears to be located in a country that H@H does not support.".into()
        );
    }
    Err(format!("Authentication failed; check your Client ID and Key (Code: {code})").into())
}

/// 在服务器登记的端口上开始监听。
async fn listen(port: u16) -> Result<TcpListener, Box<dyn Error>> {
    if port == 0 {
        return Err("The server did not tell us which port to listen on.".into());
    }
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .map_err(|error| {
            notice(&[
                "Could not start the internal HTTP server.",
                &format!(
                    "This is most likely caused by something else running on port {port}, which H@H is trying to use."
                ),
                "In order to fix this, either shut down whatever else is using the port, or assign a different port to H@H.",
                "Ports below 1024 may also need elevated privileges.",
            ]);
            format!("Could not listen on port {port}: {error}").into()
        })
}

/// 告诉服务器启动完成了。它会回连测试，通过后把本客户端登记到网络里。
/// 返回 false 表示测试没有通过，但客户端应当留着不退，方便排查。
async fn register(rpc: &RpcClient, settings: &RwLock<Settings>) -> Result<bool, Box<dyn Error>> {
    info!("Notifying the server that we have finished starting up the client...");
    let code = match rpc.start().await {
        Ok(()) => {
            info!(
                "Start notification successful. There may be a short wait before the server registers this client on the network."
            );
            return Ok(true);
        }
        Err(RpcError::Rejected(code)) => code,
        Err(error) => return Err(format!("Startup notification failed: {error}").into()),
    };
    warn!("Startup Failure: {code}");
    if code.starts_with("FAIL_CONNECT_TEST") {
        let (port, host) = {
            let settings = settings.read();
            (settings.port, settings.host.replace("::ffff:", ""))
        };
        notice(&[
            "The client has failed the external connectivity test.",
            "The server could not connect to the client, which usually means it is not publicly reachable from the internet.",
            &format!(
                "If you are behind a NAT and/or firewall, check that port {port} is open and forwarded to this computer."
            ),
            &format!("You may also want to check that {host} matches your public IPv4 address."),
            "Your outgoing and incoming IP address must be the same; the address above is your current outgoing IP as seen by the server.",
            "If your setup is using a non-transparent proxy, you may be able to fix this by starting the client with --disable-ip-origin-check",
            "This is mostly applicable if you are seeing 'Rejecting connection request during startup' errors referencing a local network IP.",
            "The client will remain running so you can diagnose firewall and port forwarding issues.",
            "Hit Ctrl+C to exit the program.",
        ]);
        return Ok(false);
    }
    if code.starts_with("FAIL_OTHER_CLIENT_CONNECTED") {
        notice(&[
            "The server detected that another client was already connected from this computer or local network.",
            "You can only have one client running per public IPv4 address.",
        ]);
    } else if code.starts_with("FAIL_CID_IN_USE") {
        notice(&[
            "The server detected that another client is already using this Client ID.",
            "If the client was not shut down properly and your IP changed, you may have to wait up to 24 hours for the old session to time out.",
            "If you want to run more than one client, you have to apply for additional Client IDs.",
        ]);
    }
    Err(format!("Startup Failure: {code}").into())
}

/// 启动完成的客户端。
struct Client {
    options: Options,
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    rpc: Arc<RpcClient>,
    cache: Arc<Cache>,
    fetcher: Arc<Fetcher>,
    server: Server,
    /// 打洞得到的穿过 NAT 的映射；没有要求打洞时是 None。
    mapping: Option<Mapping>,
    /// 路由器替本机转发着监听的端口；没有要求转发时是 None。
    forward: Option<Forward>,
    /// 服务器要求下载画廊时，HTTPS 服务在这上面通知。
    start_downloader: Arc<Notify>,
    /// 服务器已经把本客户端登记到网络里：可以正常服务，退出时要告诉它。
    registered: bool,
}

impl Client {
    /// 走完启动流程。返回的第二项是缓存还在后台进行的清点。
    async fn start(args: Vec<String>) -> Result<(Self, Scan), Box<dyn Error>> {
        let (options, settings) = cli::parse(args);
        storage::create_directories(&options)?;
        let credentials = login::load(&options.data_dir)?;

        let settings = Arc::new(RwLock::new(settings));
        let rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone())?);
        info!(
            "Connecting to the Hentai@Home Server to register client with ID {}...",
            credentials.id()
        );
        contact(&rpc, &settings).await?;
        let (punched, mapping) = match options.nat() {
            Some(config) => {
                Some(Mapping::open(config, options.nat_notify_command.as_deref()).await?)
            }
            None => None,
        }
        .unzip();
        log_in(&rpc).await?;
        if let Some(mapping) = &mapping {
            mapping.settle(&rpc, &settings).await?;
        }

        let (cache, scanning) = storage::open_cache(&options, &settings, credentials.id()).await?;
        let fetcher = Arc::new(Fetcher::new(options.image_proxy().as_deref())?);

        info!("Requesting certificate from server...");
        let p12 = rpc
            .certificate()
            .await
            .map_err(|error| format!("Could not retrieve the certificate: {error}"))?;
        let port = settings.read().port;
        let listener = match punched {
            Some(listener) => listener,
            None => listen(port).await?,
        };
        let start_downloader = Arc::new(Notify::new());
        let context = Context {
            credentials: credentials.clone(),
            settings: settings.clone(),
            cache: cache.clone(),
            rpc: rpc.clone(),
            fetcher: fetcher.clone(),
            temp_dir: options.temp_dir.clone(),
            start_downloader: start_downloader.clone(),
        };
        let server = Server::start(listener, &p12, context)
            .map_err(|error| format!("Could not start the internal HTTP server: {error}"))?;
        if upkeep::certificate_expiring(&server) {
            return Err("The retrieved certificate is expired, or the system time is off by more than a day. Correct the system time and try again.".into());
        }
        info!(
            "Internal HTTP Server was successfully started, and is listening on port {}",
            server.local_addr().port()
        );

        if let Some(mapping) = &mapping {
            mapping.check()?;
        }
        // 有人在听了才请路由器放行；服务器的回连测试紧跟在后面
        let forward = if options.nat_forward {
            Some(nat::forward(server.local_addr().port()).await?)
        } else {
            None
        };
        let mut client = Self {
            options,
            credentials,
            settings,
            rpc,
            cache,
            fetcher,
            server,
            mapping,
            forward,
            start_downloader,
            registered: false,
        };
        client.registered = match register(&client.rpc, &client.settings).await {
            Ok(registered) => registered,
            Err(error) => {
                client.withdraw_forward().await;
                return Err(error);
            }
        };
        if !client.registered && client.mapping.is_some() {
            warn!(
                "With --nat-punch, a failed connectivity test usually means that the NAT is not full cone, or that a firewall on the way drops incoming connections."
            );
        } else if !client.registered && client.forward.is_some() {
            warn!(
                "With --nat-forward, a failed connectivity test usually means that the router is itself behind another NAT, such as a carrier's; in that case add --nat-punch."
            );
        }
        Ok((client, scanning))
    }

    /// 运行到被要求退出，或者出了没法继续的错为止，然后收尾。
    async fn serve(mut self, scanning: Scan) -> Result<(), Box<dyn Error>> {
        if !self.registered {
            // 留着不退：服务器的测试连接仍然进得来，用户可以边改转发边看日志
            exit_requested().await;
            self.withdraw_forward().await;
            return Ok(());
        }
        let fatal = tokio::select! {
            reason = self.operate(scanning) => Some(reason),
            () = exit_requested() => None,
        };
        if let Some(reason) = &fatal {
            error!("Critical Error: {reason}");
        }

        info!("Shutting down...");
        tokio::select! {
            () = self.shut_down() => {}
            () = exit_requested() => warn!("Interrupted again; exiting without waiting."),
        }
        info!("{}", FAREWELLS[fastrand::usize(..FAREWELLS.len())]);
        match fatal {
            Some(reason) => Err(format!("Exited because of a critical error: {reason}").into()),
            None => Ok(()),
        }
    }

    /// 正常运行；只有出了没法继续的错才返回，返回值是原因。
    async fn operate(&self, scanning: Scan) -> String {
        self.server.allow_normal_connections();
        if self.cache.count() < 1 {
            info!(
                "IMPORTANT: Your cache does not yet contain any files. You will not see any traffic for some time."
            );
            info!(
                "For a brand new client, it can take several days to a few weeks before your client has any notable traffic."
            );
        }
        info!("Refreshing Hentai@Home client settings from server...");
        if let Err(error) = self.rpc.refresh_settings().await {
            warn!("Could not refresh the settings from the server: {error}");
        }

        let upkeep = Upkeep {
            client_id: self.credentials.id(),
            settings: &self.settings,
            rpc: &self.rpc,
            cache: &self.cache,
            server: &self.server,
            cache_dir: &self.options.cache_dir,
        };
        upkeep.process_blacklist(STARTUP_BLACKLIST_WINDOW).await;
        info!("Startup completed successfully. Starting normal operation");
        let scanned = storage::watch_scan(
            scanning,
            &self.options.cache_dir,
            &self.cache,
            &self.settings,
            self.credentials.id(),
        );
        tokio::select! {
            reason = upkeep.run() => reason,
            reason = self.mapping_lost() => reason,
            reason = scanned => reason,
            never = self.download_galleries() => match never {},
        }
    }

    /// 打洞得到的映射变了，就没有人连得进来了：等到那时，返回原因。没有打洞时一直等下去。
    async fn mapping_lost(&self) -> String {
        match &self.mapping {
            Some(mapping) => mapping.lost().await,
            None => std::future::pending().await,
        }
    }

    /// 服务器每叫一次，就把排着队的画廊下载完。
    async fn download_galleries(&self) -> Infallible {
        let downloader = Downloader {
            credentials: self.credentials.clone(),
            settings: self.settings.clone(),
            rpc: self.rpc.clone(),
            fetcher: self.fetcher.clone(),
            download_dir: self.options.download_dir.clone(),
        };
        loop {
            self.start_downloader.notified().await;
            downloader.run().await;
        }
    }

    /// 请路由器撤掉转发。
    async fn withdraw_forward(&mut self) {
        if let Some(forward) = self.forward.take() {
            info!("Withdrawing the port forwarding from the router...");
            forward.close().await;
        }
    }

    /// 告诉服务器要下线了，再给已经在路上的请求一点时间。
    async fn shut_down(&mut self) {
        if let Err(error) = self.rpc.stop().await {
            warn!("Could not notify the server of the shutdown: {error}");
        }
        info!("Shutdown in progress - please wait up to 30 seconds");
        tokio::time::sleep(LINGER).await;
        self.server.stop_listening();
        for waited in 1..DRAIN_SECONDS {
            let open = self.server.open_connections();
            if open == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            if waited.is_multiple_of(5) {
                info!(
                    "Waiting for {open} request(s) to finish; will wait for another {} seconds",
                    DRAIN_SECONDS - waited
                );
            }
        }
        self.withdraw_forward().await;
    }
}

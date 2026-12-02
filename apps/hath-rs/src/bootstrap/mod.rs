//! 启动流程：读命令行和凭据、登录、清点缓存、开始监听、向服务器报到；之后转入正常运行，
//! 直到被要求退出，或者出了没法继续的错。对应官方客户端的 HentaiAtHomeClient。

pub(crate) mod cli;
mod config;
#[cfg(unix)]
mod descriptors;
mod handshake;
pub(crate) mod help;
mod listener;
mod login;
mod nat;
mod signals;
mod site;
mod storage;
mod survive;

use std::convert::Infallible;
use std::error::Error;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use hath_cache::Cache;
use hath_fetch::Fetcher;
use hath_gallery::Downloader;
use hath_http::{Context, Server};
use hath_metrics::Metrics;
use hath_nat::Forward;
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use hath_protocol::{CLIENT_BUILD, CLIENT_VERSION};
use hath_rpc::RpcClient;
use parking_lot::RwLock;
use tokio::sync::Notify;
use tracing::{error, info, warn};

use self::cli::Options;
use self::nat::Mapping;
use self::signals::exit_requested;
use self::site::Site;
use self::storage::Scan;
use self::survive::surviving;
use crate::logging::Logs;
use crate::upkeep::{self, Upkeep};

/// 启动完成后回看这么久的黑名单，与官方客户端一致。
const STARTUP_BLACKLIST_WINDOW: Duration = Duration::from_secs(3 * 24 * 3600);

/// 告诉服务器要下线之后，它还会有一小会儿把请求派过来：这段时间里继续接受连接。
const LINGER: Duration = Duration::from_secs(5);

/// 向服务器道别最多等这么久。它迟迟不答的话，收尾也得接着往下走：还有连接要等、路由器上的
/// 转发要撤，而守着本程序的东西（docker、systemd）不会一直等下去。
const FAREWELL_WAIT: Duration = Duration::from_secs(10);

/// 没法继续的时候，说完缘故歇这么久才退，与 hath-rust 一样。守着本程序的东西（docker、
/// systemd）多半立刻把它再拉起来，而接连启动几次，服务器就把这个客户端关在门外。
const FAILURE_PAUSE: Duration = Duration::from_secs(5);

/// 停止接受连接之后，最多再等这么多秒，让已经在处理的请求做完。
const DRAIN_SECONDS: u64 = 25;

/// 主流程自己出了岔子（panic）时，说给用户的缘故。
const PANICKED: &str = "An internal error (a panic) stopped the client; the log says where.";

const FAREWELLS: [&str; 5] = [
    "I don't hate you",
    "Whyyyyyyyy...",
    "No hard feelings",
    "Your business is appreciated",
    "Good-night",
];

/// 官方客户端百回里有一回不道别，画这个。
const SKULL: &str = r"
                             .,---.
                           ,/XM#MMMX;,
                         -%##########M%,
                        -@######%  $###@=
         .,--,         -H#######$   $###M:
      ,;$M###MMX;     .;##########$;HM###X=
    ,/@##########H=      ;################+
   -+#############M/,      %##############+
   %M###############=      /##############:
   H################      .M#############;.
   @###############M      ,@###########M:.
   X################,      -$=X#######@:
   /@##################%-     +######$-
   .;##################X     .X#####+,
    .;H################/     -X####+.
      ,;X##############,       .MM/
         ,:+$H@M#######M#$-    .$$=
              .,-=;+$@###X:    ;/=.
                     .,/X$;   .::,
                         .,    ..
";

/// 把客户端从头跑到尾；返回的是进程的退出码。
pub(crate) async fn run(parsed: Result<(Options, Settings), String>, logs: &Logs) -> ExitCode {
    signals::spare_continue_requests();
    let Err(failure) = run_client(parsed, logs).await else {
        return ExitCode::SUCCESS;
    };
    error!("{failure}");
    tokio::select! {
        () = tokio::time::sleep(FAILURE_PAUSE) => {}
        () = exit_requested() => {}
    }
    ExitCode::FAILURE
}

async fn run_client(
    parsed: Result<(Options, Settings), String>,
    logs: &Logs,
) -> Result<(), Box<dyn Error>> {
    // 日志往哪里写、控制台上打多少都看选项；这之前的话只上得了控制台
    let (options, settings) = parsed?;
    logs.quiet(options.quiet);
    if let Some(interface) = options.interface
        && let Err(error) = listener::try_interface(interface)
    {
        return Err(format!("--interface={interface} cannot be used: {error}").into());
    }
    if options.nat_probe {
        return nat::probe(&options).await;
    }
    storage::create_directories(&options)?;
    // 占着这几个目录，直到退出
    #[cfg(unix)]
    let _occupied = storage::occupy_directories(&options)?;
    logs.write_out(!settings.disable_logging);
    if let Err(error) = logs.open(&options.log_dir) {
        warn!(
            "Could not start the log files in {}, so there will be none: {error}",
            options.log_dir.display()
        );
    }
    info!(
        "Hentai@Home {CLIENT_VERSION} (Build {CLIENT_BUILD}) [hath-rs {}] starting up",
        env!("CARGO_PKG_VERSION")
    );
    info!("Based on Hentai@Home, Copyright (c) 2008-2026, E-Hentai.org.");
    info!(
        "This software comes with ABSOLUTELY NO WARRANTY. This is free software, and you are welcome to modify and redistribute it under the GPL v3 license."
    );

    #[cfg(unix)]
    descriptors::raise_limit();

    // 启动阶段被打断就直接退出：还没有登记到网络里，没有什么要收尾的
    let (mut client, scanning) = tokio::select! {
        started = Client::start(options, settings) => started?,
        () = exit_requested() => {
            info!("Interrupted during startup; exiting.");
            return Ok(());
        }
    };
    // 这时路由器上可能已经有转发了：报到没有做成的话，不管是出了错、出了岔子还是被打断，
    // 都先把它撤掉再走
    tokio::select! {
        registered = surviving(client.register()) => {
            if let Err(error) = registered.unwrap_or_else(|| Err(PANICKED.into())) {
                client.withdraw_forward().await;
                return Err(error);
            }
        }
        () = exit_requested() => {
            info!("Interrupted during startup; exiting.");
            client.withdraw_forward().await;
            return Ok(());
        }
    }
    client.serve(scanning, logs).await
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

/// 启动完成的客户端。
struct Client {
    options: Options,
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    rpc: Arc<RpcClient>,
    cache: Arc<Cache>,
    fetcher: Arc<Fetcher>,
    server: Server,
    /// HTTPS 服务和画廊下载器做了什么都记在这里面。
    metrics: Arc<Metrics>,
    /// 打洞得到的穿过 NAT 的映射；没有要求打洞时是 None。
    mapping: Option<Mapping>,
    /// 请路由器转发监听的端口的那些差事，一个端口一份；没有要求转发时是空的。
    forwards: Vec<Forward>,
    /// 路由器这一回答应了转发 TCP 的那个端口。
    forwarded: bool,
    /// 服务器要求下载画廊时，HTTPS 服务在这上面通知。
    start_downloader: Arc<Notify>,
    /// 服务器已经把本客户端登记到网络里：可以正常服务，退出时要告诉它。
    registered: bool,
}

impl Client {
    /// 走完启动流程里向服务器报到之前的那些步骤。返回的第二项是缓存还在后台进行的清点。
    async fn start(options: Options, settings: Settings) -> Result<(Self, Scan), Box<dyn Error>> {
        let mut credentials = login::load(&options.data_dir).await?;

        let settings = Arc::new(RwLock::new(settings));
        let fetcher = Arc::new(Fetcher::new(options.image_proxy().as_deref(), options.local())?);
        let mut rpc =
            Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));
        let site = Site::from_env(options.nat().is_some(), &fetcher, &rpc, credentials.id())?;
        info!(
            "Connecting to the Hentai@Home Server to register client with ID {}...",
            credentials.id()
        );
        handshake::contact(&rpc, &settings).await?;
        let (punched, mapping) = match options.nat() {
            Some(config) => {
                let notify = options.nat_notify_command.as_deref();
                Some(Mapping::open(config, notify, &site).await?)
            }
            None => None,
        }
        .unzip();
        // 服务器不认这份凭据时，与官方客户端一样到终端上另问一份再试
        while !handshake::log_in(&rpc).await? {
            let Some(entered) = login::renew(&options.data_dir).await? else {
                return Err("Authentication failed; check your Client ID and Key.".into());
            };
            credentials = entered;
            rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));
        }
        if let Some(mapping) = &mapping {
            mapping.settle(&rpc, &settings).await?;
        }

        let (cache, scanning) = storage::open_cache(&options, &settings, credentials.id()).await?;

        info!("Requesting certificate from server...");
        let p12 = rpc
            .certificate()
            .await
            .map_err(|error| format!("Could not retrieve the certificate: {error}"))?;
        let port = settings.read().port;
        let listener = match punched {
            Some(listener) => listener,
            None => listener::listen(options.local(), port)?,
        };
        let quic = match (options.enable_h3, &mapping) {
            (false, _) => None,
            (true, None) => listener::listen_http3(&listener, options.local()),
            (true, Some(_)) => {
                warn!(
                    "--enable-h3 does nothing with --nat-punch: the hole through the NAT lets in TCP only."
                );
                None
            }
        };
        let http3 = quic.is_some();
        let start_downloader = Arc::new(Notify::new());
        let metrics = Arc::new(Metrics::new());
        let context = Context {
            credentials: credentials.clone(),
            settings: settings.clone(),
            cache: cache.clone(),
            rpc: rpc.clone(),
            fetcher: fetcher.clone(),
            temp_dir: options.temp_dir.clone(),
            start_downloader: start_downloader.clone(),
            server_header: !options.disable_server_header,
            sni_strict: options.sni_strict,
            metrics: metrics.clone(),
            metrics_access: options.metrics_access(),
            limits: options.limits,
            quic,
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
        if options.enable_metrics {
            let readers = match options.metrics_token {
                Some(_) => "requests that carry the token",
                None => "this machine and private addresses",
            };
            info!("Metrics endpoint enabled at '/metrics' for {readers}");
        }
        let limits = options.limits_set();
        if !limits.is_empty() {
            let limits: Vec<_> =
                limits.iter().map(|(name, limit)| format!("{name}={limit}")).collect();
            info!("Limits of this machine's own, besides the server's: {}", limits.join(", "));
        }

        if let Some(mapping) = &mapping {
            mapping.check()?;
        }
        // 有人在听了才请路由器放行；服务器的回连测试紧跟在后面
        let (forwards, forwarded) = if options.nat_forward {
            Some(nat::forward(&options, server.local_addr().port(), http3).await)
        } else {
            None
        }
        .unzip();
        let client = Self {
            options,
            credentials,
            settings,
            rpc,
            cache,
            fetcher,
            server,
            metrics,
            mapping,
            forwards: forwards.unwrap_or_default(),
            forwarded: forwarded == Some(true),
            start_downloader,
            registered: false,
        };
        Ok((client, scanning))
    }

    /// 向服务器报到：它回连测试通过了，才把本客户端登记到网络里。
    async fn register(&mut self) -> Result<(), Box<dyn Error>> {
        self.registered = handshake::register(&self.rpc, &self.settings).await?;
        if !self.registered && self.mapping.is_some() {
            warn!(
                "With --nat-punch, a failed connectivity test usually means that the NAT is not full cone, or that a firewall on the way drops incoming connections."
            );
        } else if !self.registered && self.forwarded {
            warn!(
                "With --nat-forward, a failed connectivity test usually means that the router is itself behind another NAT, such as a carrier's; in that case add --nat-punch."
            );
        }
        Ok(())
    }

    /// 运行到被要求退出，或者出了没法继续的错为止，然后收尾。
    async fn serve(mut self, scanning: Scan, logs: &Logs) -> Result<(), Box<dyn Error>> {
        if !self.registered {
            // 留着不退：服务器的测试连接仍然进得来，用户可以边改转发边看日志
            exit_requested().await;
            self.withdraw_forward().await;
            return Ok(());
        }
        let fatal = tokio::select! {
            reason = surviving(self.operate(scanning, logs)) => Some(reason.unwrap_or_else(|| PANICKED.to_owned())),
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
        if fastrand::u8(..100) == 0 {
            info!("{SKULL}");
        } else {
            info!("{}", FAREWELLS[fastrand::usize(..FAREWELLS.len())]);
        }
        match fatal {
            Some(reason) => Err(format!("Exited because of a critical error: {reason}").into()),
            None => Ok(()),
        }
    }

    /// 正常运行；只有出了没法继续的错才返回，返回值是原因。
    async fn operate(&self, scanning: Scan, logs: &Logs) -> String {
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

        let cache_state = storage::cache_state_file(&self.options);
        let upkeep = Upkeep {
            client_id: self.credentials.id(),
            settings: &self.settings,
            rpc: &self.rpc,
            cache: &self.cache,
            server: &self.server,
            cache_dir: &self.options.cache_dir,
            cache_state: &cache_state,
            logs,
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
            reason = self.listening_lost() => reason,
            never = self.download_galleries() => match never {},
        }
    }

    /// 打洞得到的映射变了，或者没有人守着它了，就没有人连得进来了：等到那时，返回原因。没有
    /// 打洞时一直等下去。
    async fn mapping_lost(&self) -> String {
        match &self.mapping {
            Some(mapping) => mapping.lost().await,
            None => std::future::pending().await,
        }
    }

    /// 接受连接的任务半路没了，就没有人连得进来了：等到那时，返回原因。
    async fn listening_lost(&self) -> String {
        self.server.stopped_listening().await;
        "The task that accepts incoming connections has stopped; nobody can connect to this client any more.".to_owned()
    }

    /// 服务器每叫一次，就把排着队的画廊下载完。
    async fn download_galleries(&self) -> Infallible {
        let downloader = Downloader {
            credentials: self.credentials.clone(),
            settings: self.settings.clone(),
            rpc: self.rpc.clone(),
            fetcher: self.fetcher.clone(),
            download_dir: self.options.download_dir.clone(),
            metrics: self.metrics.clone(),
        };
        loop {
            self.start_downloader.notified().await;
            downloader.run().await;
        }
    }

    /// 请路由器撤掉转发。
    async fn withdraw_forward(&mut self) {
        for forward in self.forwards.drain(..) {
            forward.close().await;
        }
    }

    /// 告诉服务器要下线了，再给已经在路上的请求一点时间。
    async fn shut_down(&mut self) {
        // 先存清单：等不到下面这些做完就被杀掉的话，至少它已经落盘了
        let cache_state = storage::cache_state_file(&self.options);
        upkeep::save_cache_state(&self.cache, &cache_state).await;
        match tokio::time::timeout(FAREWELL_WAIT, self.rpc.stop()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => warn!("Could not notify the server of the shutdown: {error}"),
            Err(_) => warn!(
                "The server did not acknowledge the shutdown within {} seconds; going on without it.",
                FAREWELL_WAIT.as_secs()
            ),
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
        // 上面那几十秒里还在收文件、删文件：再存一次，下次启动时这些 static range 才对得上数，
        // 不必重新清点
        upkeep::save_cache_state(&self.cache, &cache_state).await;
        self.withdraw_forward().await;
    }
}

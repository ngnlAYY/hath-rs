//! Client startup lifecycle: credentials, cache scan, listener, registration, operation, and shutdown.

pub(crate) mod cli;
mod config;
mod descriptors;
mod handshake;
pub(crate) mod help;
mod limits;
mod listener;
mod login;
mod nat;
mod signals;
mod site;
mod storage;
mod survive;

use std::convert::{self, Infallible};
use std::error::Error;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use crate::cache::Cache;
use crate::fetch::Fetcher;
use crate::gallery::Downloader;
use crate::http::{Context, Server};
use crate::logging::Logs;
use crate::metrics::Metrics;
use crate::nat::Forward;
use crate::rpc::RpcClient;
use crate::upkeep::{self, Upkeep};
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use hath_protocol::{CLIENT_BUILD, CLIENT_VERSION};
use parking_lot::RwLock;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::{error, info, warn};

use self::cli::Options;
use self::limits::Follower;
use self::nat::Mapping;
use self::signals::exit_requested;
use self::site::Site;
use self::storage::Scan;
use self::survive::surviving;

/// 启动和运行途中的结果：失败时带着给人看的缘故。
type Fallible<T = ()> = Result<T, Box<dyn Error>>;

const STARTUP_BLACKLIST_WINDOW: Duration = Duration::from_secs(3 * 24 * 3600);
const LINGER: Duration = Duration::from_secs(5);
const FAREWELL_WAIT: Duration = Duration::from_secs(10);
const FAILURE_PAUSE: Duration = Duration::from_secs(5);
/// 退出时等路由器撤掉端口转发，最多这么久；收尾被再次打断之后，只再等后面那一小会儿。
const WITHDRAW_WAIT: Duration = Duration::from_secs(10);
const HURRIED_WITHDRAW_WAIT: Duration = Duration::from_secs(2);
const DRAIN_SECONDS: u64 = 25;
const FAREWELLS: [&str; 5] = [
    "I don't hate you",
    "Whyyyyyyyy...",
    "No hard feelings",
    "Your business is appreciated",
    "Good-night",
];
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

async fn run_client(parsed: Result<(Options, Settings), String>, logs: &Logs) -> Fallible {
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

    descriptors::raise_limit();

    let (mut client, scanning) = tokio::select! {
        // 启动途中 panic 的也落到 Err 上：照样走失败后的那几秒停顿，不让守护程序紧跟着重启
        started = surviving(Box::pin(Client::start(options, settings))) => {
            started.map_err(Into::into).and_then(convert::identity)?
        }
        () = exit_requested() => {
            info!("Interrupted during startup; exiting.");
            return Ok(());
        }
    };
    tokio::select! {
        registered = surviving(client.register()) => {
            if let Err(error) = registered.map_err(Into::into).and_then(convert::identity) {
                client.withdraw_forward(WITHDRAW_WAIT).await;
                return Err(error);
            }
        }
        () = exit_requested() => {
            info!("Interrupted during startup; exiting.");
            client.withdraw_forward(WITHDRAW_WAIT).await;
            return Ok(());
        }
    }
    Box::pin(client.serve(scanning, logs)).await
}

fn notice(lines: &[&str]) {
    let rule = "*".repeat(100);
    info!("{rule}");
    for line in lines {
        info!("{line}");
    }
    info!("{rule}");
}

/// 登上服务器之后手上有的：往后各处都要用的凭据、设置和通道，以及打洞打出来的监听套接字。
struct Login {
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    fetcher: Arc<Fetcher>,
    rpc: Arc<RpcClient>,
    punched: Option<TcpListener>,
    mapping: Option<Mapping>,
}

/// 读凭据、联系服务器、（要打洞的）打洞并登记端口，再登录；凭据不对时在终端上重新问。
async fn sign_in(options: &Options, settings: Settings) -> Fallible<Login> {
    let mut credentials = login::load(&options.data_dir).await?;
    let settings = Arc::new(RwLock::new(settings));
    let fetcher = Arc::new(Fetcher::new(options.image_proxy().as_deref(), options.local())?);
    let mut rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));
    let site = Site::from_env(options.nat().is_some(), &fetcher, &rpc, credentials.id())?;
    info!(
        "Connecting to the Hentai@Home Server to register client with ID {}...",
        credentials.id()
    );
    handshake::contact(&rpc, &settings).await?;
    let (punched, mapping) = match options.nat() {
        Some(config) => {
            Some(Mapping::open(config, options.nat_notify_command.as_deref(), &site).await?)
        }
        None => None,
    }
    .unzip();
    while !handshake::log_in(&rpc).await? {
        let Some(entered) = login::enter(&options.data_dir).await? else {
            return Err("Authentication failed; check your Client ID and Key.".into());
        };
        credentials = entered;
        rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));
    }
    if let Some(mapping) = &mapping {
        mapping.settle(&rpc, &settings).await?;
    }
    Ok(Login { credentials, settings, fetcher, rpc, punched, mapping })
}

/// 服务起来之后向用户交代：在哪个端口上听、指标给谁看、本机另加了哪些限额。
fn announce(options: &Options, server: &Server) {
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
    let limited = options.limits_set();
    if !limited.is_empty() {
        info!("Limits of this machine's own, besides the server's: {}", limits::listed(&limited));
    }
    if let Some(written) = &options.config {
        info!(
            "The --limit options in {} are followed while the client runs: change them there and they apply within seconds, without a restart.",
            written.path
        );
    }
}

struct Client {
    options: Options,
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    rpc: Arc<RpcClient>,
    cache: Arc<Cache>,
    server: Server,
    mapping: Option<Mapping>,
    forwards: Vec<Forward>,
    forwarded: bool,
    start_downloader: Arc<Notify>,
    downloader: Downloader,
    registered: bool,
}

impl Client {
    async fn start(options: Options, settings: Settings) -> Fallible<(Self, Scan)> {
        let Login { credentials, settings, fetcher, rpc, punched, mapping } =
            sign_in(&options, settings).await?;
        let (cache, scanning) = storage::open_cache(&options, &settings, credentials.id()).await?;

        info!("Requesting certificate from server...");
        let p12 = rpc
            .certificate()
            .await
            .map_err(|error| format!("Could not retrieve the certificate: {error}"))?;
        let port = settings.read().port;
        if punched.is_none() && port == 0 {
            return Err("The server did not tell us which port to listen on.".into());
        }
        let listener = punched.map_or_else(|| listener::listen(options.local(), port), Ok)?;
        if options.enable_h3 && mapping.is_some() {
            warn!(
                "--enable-h3 does nothing with --nat-punch: the hole through the NAT lets in TCP only."
            );
        }
        let h3 = options.enable_h3 && mapping.is_none();
        let quic = h3.then(|| listener::listen_http3(&listener, options.local())).flatten();
        let http3 = quic.is_some();
        let start_downloader = Arc::new(Notify::new());
        let metrics = Arc::new(Metrics::new());
        let downloader = Downloader {
            credentials: credentials.clone(),
            settings: settings.clone(),
            rpc: rpc.clone(),
            fetcher: fetcher.clone(),
            download_dir: options.download_dir.clone(),
            metrics: metrics.clone(),
        };
        let context = Context {
            credentials: credentials.clone(),
            settings: settings.clone(),
            cache: cache.clone(),
            rpc: rpc.clone(),
            fetcher,
            temp_dir: options.temp_dir.clone(),
            start_downloader: start_downloader.clone(),
            server_header: !options.disable_server_header,
            sni_strict: options.sni_strict,
            metrics,
            metrics_access: options.metrics_access(),
            limits: options.limits,
            quic,
        };
        let server = Server::start(listener, &p12, context)
            .map_err(|error| format!("Could not start the internal HTTP server: {error}"))?;
        if upkeep::certificate_expiring(&server) {
            return Err("The retrieved certificate is expired, or the system time is off by more than a day. Correct the system time and try again.".into());
        }
        announce(&options, &server);
        if let Some(mapping) = &mapping {
            mapping.check()?;
        }
        let (forwards, forwarded) = if options.nat_forward {
            nat::forward(&options, server.local_addr().port(), http3).await
        } else {
            (Vec::new(), false)
        };
        let client = Self {
            options,
            credentials,
            settings,
            rpc,
            cache,
            server,
            mapping,
            forwards,
            forwarded,
            start_downloader,
            downloader,
            registered: false,
        };
        Ok((client, scanning))
    }

    async fn register(&mut self) -> Fallible {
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

    async fn serve(mut self, scanning: Scan, logs: &Logs) -> Fallible {
        if !self.registered {
            exit_requested().await;
            self.withdraw_forward(WITHDRAW_WAIT).await;
            return Ok(());
        }
        let fatal = tokio::select! {
            reason = surviving(Box::pin(self.operate(scanning, logs))) => Some(reason.unwrap_or_else(str::to_owned)),
            () = exit_requested() => None,
        };
        if let Some(reason) = &fatal {
            error!("Critical Error: {reason}");
        }
        info!("Shutting down...");
        let interrupted = tokio::select! {
            () = self.shut_down() => false,
            () = exit_requested() => true,
        };
        if interrupted {
            warn!("Interrupted again; exiting without waiting.");
            // 路由器上的转发还是要撤的，不然外面的连接还会被引到这台已经不听的机器上：只多等一小会儿
            self.withdraw_forward(HURRIED_WITHDRAW_WAIT).await;
        }
        let farewell = fastrand::choice(FAREWELLS).filter(|_| fastrand::u8(..100) > 0);
        info!("{}", farewell.unwrap_or(SKULL));
        match fatal {
            Some(reason) => Err(format!("Exited because of a critical error: {reason}").into()),
            None => Ok(()),
        }
    }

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
        // 一个分支的 Some 模式对不上（没在打洞、没有配置文件）时，select! 只是不再等它。
        tokio::select! {
            reason = Box::pin(upkeep.run()) => reason,
            Some(reason) = async { Some(self.mapping.as_ref()?.lost().await) } => reason,
            reason = scanned => reason,
            () = self.server.stopped_listening() => {
                "The task that accepts incoming connections has stopped; nobody can connect to this client any more.".to_owned()
            }
            never = Box::pin(self.download_galleries()) => match never {},
            Some(never) = self.follow_limits() => match never {},
        }
    }

    /// 照配置文件跟着改本机的限额；没有配置文件时是 `None`。
    async fn follow_limits(&self) -> Option<Infallible> {
        let follower = Follower::new(self.options.config.clone()?, self.options.limits);
        match follower.run(|limits| self.server.limit(limits)).await {}
    }

    async fn download_galleries(&self) -> Infallible {
        loop {
            self.start_downloader.notified().await;
            self.downloader.run().await;
        }
    }

    /// 请路由器撤掉端口转发，最多等 wait：它迟迟不答话的，映射留给它自己到期。
    /// 等到一半被丢下的可以再调用，接着等还没撤完的。
    async fn withdraw_forward(&mut self, wait: Duration) {
        // 先都叫停，各自同时去撤，再挨个等
        self.forwards.iter_mut().for_each(Forward::release);
        let closing = async {
            for forward in &mut self.forwards {
                forward.close().await;
            }
        };
        if tokio::time::timeout(wait, closing).await.is_err() {
            warn!(
                "The router took more than {} seconds to withdraw the port forwarding; not waiting for it any longer.",
                wait.as_secs()
            );
        }
    }

    async fn shut_down(&mut self) {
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
        upkeep::save_cache_state(&self.cache, &cache_state).await;
        self.withdraw_forward(WITHDRAW_WAIT).await;
    }
}

#[cfg(test)]
mod tests {
    use std::io::IsTerminal;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::Path;
    use std::sync::OnceLock;

    use rustix::process::Signal;
    use socket2::{Domain, Socket, Type};
    use tokio::net::TcpStream;

    use crate::logging;
    use crate::rpc::mock::{
        ID, KEY, Requests, http_reply, issue_p12, param, serve_http, signed_ok,
    };

    use super::signals::testing::{TURN, keep_sending};
    use super::*;

    /// 目录齐全、client_login 写好、只在本机上听的选项。
    fn options_with_login(dir: &Path) -> Options {
        let mut opts = storage::tests::options_in(dir);
        opts.host = Some(Ipv4Addr::LOCALHOST);
        std::fs::write(opts.data_dir.join(login::CLIENT_LOGIN_FILENAME), format!("{ID}-{KEY}"))
            .unwrap();
        opts
    }

    /// 把日志都接住（什么也不写出去），日志参数里的代码才会跑；只管当前线程，守卫丢掉就收回。
    pub(super) fn heard() -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(tracing_subscriber::registry())
    }

    /// 空着的端口，挑在系统分配临时端口的范围（32768 起）以下，并行的测试绑 0 端口时拿不走它。
    /// 试的时候只绑不听、带 SO_REUSEADDR：这个套接字被别的测试起的子进程多拿一会儿，也不挡客户端来绑。
    fn free_port() -> u16 {
        let free = |port| {
            let probe = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            probe.set_reuse_address(true).unwrap();
            probe.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into()).is_ok()
        };
        std::iter::repeat_with(|| fastrand::u16(10_000..32_768)).find(|&port| free(port)).unwrap()
    }

    /// 一切顺利的服务器：`other` 先看一眼 act，要换掉的整个 HTTP 回复由它给出。
    async fn server(
        other: impl Fn(&str) -> Option<Vec<u8>> + Send + 'static,
    ) -> (Settings, Requests) {
        // 造证书在调试构建里要一百多毫秒，同一个进程里只造一回
        static P12: OnceLock<Vec<u8>> = OnceLock::new();
        let p12 = P12.get_or_init(|| issue_p12(KEY)).clone();
        let (rpc, requests) = serve_http(move |head, _| {
            let act = param(head, "act");
            other(act).unwrap_or_else(|| {
                http_reply(
                    200,
                    match act {
                        "client_login" => signed_ok(&[&format!("port={}", free_port())]),
                        "get_cert" => p12.clone(),
                        _ => signed_ok(&[]),
                    },
                )
            })
        })
        .await;
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", &rpc.ip().to_string()).unwrap();
        settings.apply("rpc_server_port", &rpc.port().to_string()).unwrap();
        settings.apply("skip_free_space_check", "true").unwrap();
        (settings, requests)
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_starts_runs_and_shuts_down_after_a_critical_error() {
        let (_turn, _heard) = (TURN.lock().await, heard());
        let logs = logging::test_logs();
        assert_eq!(run(Err("bad option".to_owned()), &logs).await, ExitCode::FAILURE);
        let mut opts = Options::default();
        opts.interface = Some("no-such-nic0");
        assert_eq!(run(Ok((opts, Settings::default())), &logs).await, ExitCode::FAILURE);

        let dir = tempfile::tempdir().unwrap();
        let mut opts = options_with_login(dir.path());
        (opts.enable_h3, opts.enable_metrics) = (true, true);
        opts.metrics_token = Some("0123456789abcdef".to_owned());
        // 启动时读到的配置文件，之后改了：转入正常运行时跟上
        let config = dir.path().join("hath-rs.toml");
        std::fs::write(&config, "limit-connections = 10\n").unwrap();
        let written = cli::parse([format!("--config={}", config.display())]).unwrap().0;
        (opts.config, opts.limits) = (written.config, written.limits);
        std::fs::write(&config, "limit-connections = 20\nlimit-upload = 1000000\n").unwrap();
        let (settings, requests) = server(|act| match act {
            "still_alive" => Some(http_reply(200, "TERM_BAD_NETWORK")),
            "client_settings" => Some(http_reply(200, "FAIL_TEST")),
            _ => None,
        })
        .await;
        assert_eq!(run(Ok((opts, settings)), &logs).await, ExitCode::FAILURE);
        // 同官方客户端一样的顺序
        let acts: Vec<String> =
            requests.lock().iter().map(|h| param(h, "act").to_owned()).collect();
        assert_eq!(
            acts.join(" "),
            "server_stat client_login get_cert client_start client_settings get_blacklist still_alive client_stop"
        );
    }

    #[tokio::test]
    async fn startup_stops_at_a_refused_login_a_bad_certificate_or_a_refused_start() {
        let _turn = TURN.lock().await;
        let dir = tempfile::tempdir().unwrap();
        for (asked, refusal, said) in [
            ("client_login", http_reply(200, "FAIL_CLIENT_KEY_INVALID"), "Authentication failed"),
            ("get_cert", http_reply(500, "no"), "Could not retrieve the certificate"),
            ("get_cert", http_reply(200, "no"), "Could not start the internal HTTP server"),
            ("client_start", http_reply(200, "FAIL_OTHER_CLIENT_CONNECTED"), "FAIL_OTHER_CLIENT"),
            ("client_login", http_reply(200, signed_ok(&[])), "which port to listen on"),
        ] {
            // 有终端时会问人要新的 ID 和密钥
            if said == "Authentication failed" && std::io::stdin().is_terminal() {
                continue;
            }
            let (settings, _) = server(move |act| (act == asked).then(|| refusal.clone())).await;
            let opts = options_with_login(&dir.path().join(said));
            let error = run_client(Ok((opts, settings)), &logging::test_logs()).await.unwrap_err();
            assert!(error.to_string().contains(said), "{error}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_interrupt_ends_the_startup_and_the_wait_after_a_failed_connectivity_test() {
        let _turn = TURN.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options_with_login(dir.path());
        opts.nat_forward = true;
        let (settings, requests) =
            server(|act| (act == "client_start").then(|| http_reply(200, "FAIL_CONNECT_TEST")))
                .await;
        let logs = logging::test_logs();
        let started = run_client(Ok((opts.clone(), settings.clone())), &logs);
        assert!(keep_sending(Signal::TERM, started).await.is_ok());

        let (mut client, scanning) = Client::start(opts, settings).await.unwrap();
        assert_eq!(client.forwards.len(), 1);
        client.register().await.unwrap();
        assert!(!client.registered);
        assert!(keep_sending(Signal::TERM, client.serve(scanning, &logs)).await.is_ok());
        assert!(requests.lock().iter().all(|head| param(head, "act") != "client_stop"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_interrupt_cuts_the_shutdown_short_but_still_lets_go_of_the_router() {
        let (_turn, _heard) = (TURN.lock().await, heard());
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options_with_login(dir.path());
        opts.nat_forward = true;
        let (settings, _) = server(|_| None).await;
        let (mut client, scanning) = Client::start(opts, settings).await.unwrap();
        client.register().await.unwrap();
        assert!(client.registered && client.forwards.len() == 1);
        // 头一个信号叫它收尾，收尾里有几十秒的等待（这里时钟停着，永远等不完）；再来一个就不等了
        let logs = logging::test_logs();
        assert!(keep_sending(Signal::TERM, client.serve(scanning, &logs)).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn operation_ends_when_nobody_can_connect_and_the_shutdown_drains() {
        let (dir, _heard) = (tempfile::tempdir().unwrap(), heard());
        let (settings, _) =
            server(|act| (act == "client_stop").then(|| http_reply(200, "FAIL_TEST"))).await;
        let (mut client, scanning) =
            Client::start(options_with_login(dir.path()), settings).await.unwrap();
        let port = client.server.local_addr().port();
        let _open = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.server.stop_listening();
        let reason = client.operate(scanning, &logging::test_logs()).await;
        assert!(reason.contains("nobody can connect to this client any more"), "{reason}");
        client.shut_down().await;
    }
}

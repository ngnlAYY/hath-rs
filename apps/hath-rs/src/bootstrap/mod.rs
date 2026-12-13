//! Client startup lifecycle: credentials, cache scan, listener, registration, operation, and shutdown.

pub(crate) mod cli;
mod config;
#[cfg(unix)]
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

use std::convert::Infallible;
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
use tokio::sync::Notify;
use tracing::{error, info, warn};

use self::cli::Options;
use self::limits::Follower;
use self::nat::Mapping;
use self::signals::exit_requested;
use self::site::Site;
use self::storage::Scan;
use self::survive::surviving;

const STARTUP_BLACKLIST_WINDOW: Duration = Duration::from_secs(3 * 24 * 3600);
const LINGER: Duration = Duration::from_secs(5);
const FAREWELL_WAIT: Duration = Duration::from_secs(10);
const FAILURE_PAUSE: Duration = Duration::from_secs(5);
const DRAIN_SECONDS: u64 = 25;
const PANICKED: &str = "An internal error (a panic) stopped the client; the log says where.";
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

async fn run_client(
    parsed: Result<(Options, Settings), String>,
    logs: &Logs,
) -> Result<(), Box<dyn Error>> {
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

    let (mut client, scanning) = tokio::select! {
        started = Box::pin(Client::start(options, settings)) => started?,
        () = exit_requested() => {
            info!("Interrupted during startup; exiting.");
            return Ok(());
        }
    };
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

struct Client {
    options: Options,
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    rpc: Arc<RpcClient>,
    cache: Arc<Cache>,
    fetcher: Arc<Fetcher>,
    server: Server,
    metrics: Arc<Metrics>,
    mapping: Option<Mapping>,
    forwards: Vec<Forward>,
    forwarded: bool,
    start_downloader: Arc<Notify>,
    registered: bool,
}

impl Client {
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
                Some(Mapping::open(config, options.nat_notify_command.as_deref(), &site).await?)
            }
            None => None,
        }
        .unzip();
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
        let limited = options.limits_set();
        if !limited.is_empty() {
            info!(
                "Limits of this machine's own, besides the server's: {}",
                limits::listed(&limited)
            );
        }
        if let Some(written) = &options.config {
            info!(
                "The --limit options in {} are followed while the client runs: change them there and they apply within seconds, without a restart.",
                written.path()
            );
        }
        if let Some(mapping) = &mapping {
            mapping.check()?;
        }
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

    async fn serve(mut self, scanning: Scan, logs: &Logs) -> Result<(), Box<dyn Error>> {
        if !self.registered {
            exit_requested().await;
            self.withdraw_forward().await;
            return Ok(());
        }
        let fatal = tokio::select! {
            reason = surviving(Box::pin(self.operate(scanning, logs))) => Some(reason.unwrap_or_else(|| PANICKED.to_owned())),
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
            reason = Box::pin(upkeep.run()) => reason,
            reason = self.mapping_lost() => reason,
            reason = scanned => reason,
            reason = self.listening_lost() => reason,
            never = Box::pin(self.download_galleries()) => match never {},
            never = self.follow_limits() => match never {},
        }
    }

    async fn follow_limits(&self) -> Infallible {
        match &self.options.config {
            Some(written) => {
                let follower = Follower::new(written.clone(), self.options.limits);
                follower.run(|limits| self.server.limit(limits)).await
            }
            None => std::future::pending().await,
        }
    }

    async fn mapping_lost(&self) -> String {
        match &self.mapping {
            Some(mapping) => mapping.lost().await,
            None => std::future::pending().await,
        }
    }

    async fn listening_lost(&self) -> String {
        self.server.stopped_listening().await;
        "The task that accepts incoming connections has stopped; nobody can connect to this client any more.".to_owned()
    }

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

    async fn withdraw_forward(&mut self) {
        for forward in self.forwards.drain(..) {
            forward.close().await;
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
        self.withdraw_forward().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::net::TcpStream;

    use crate::logging;
    use crate::rpc::mock::{
        ID, KEY, Requests, http_reply, issue_p12, param, serve_http, signed_ok,
    };

    use super::*;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// 目录齐全、client_login 写好、只在本机上听的选项。
    fn options_with_login(dir: &std::path::Path) -> Options {
        let mut opts = storage::tests::options_in(dir);
        opts.host = Some(Ipv4Addr::LOCALHOST);
        std::fs::write(opts.data_dir.join(login::CLIENT_LOGIN_FILENAME), format!("{ID}-{KEY}"))
            .unwrap();
        opts
    }

    fn settings_for(rpc: SocketAddr) -> Settings {
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", &rpc.ip().to_string()).unwrap();
        settings.apply("rpc_server_port", &rpc.port().to_string()).unwrap();
        settings.apply("skip_free_space_check", "true").unwrap();
        settings
    }

    /// 一切顺利的服务器：`other` 先看一眼 act，要换掉的整个 HTTP 回复由它给出。
    async fn server(
        other: impl Fn(&str) -> Option<Vec<u8>> + Send + 'static,
    ) -> (Settings, u16, Requests) {
        let listen_port = free_port();
        let p12 = issue_p12(KEY);
        let (rpc, requests) = serve_http(move |head, _| {
            let act = param(head, "act");
            other(act).unwrap_or_else(|| {
                http_reply(
                    200,
                    match act {
                        "server_stat" => signed_ok(&[
                            &format!("min_client_build={CLIENT_BUILD}"),
                            &format!("cur_client_build={CLIENT_BUILD}"),
                        ]),
                        "client_login" => signed_ok(&[&format!("port={listen_port}")]),
                        "get_cert" => p12.clone(),
                        _ => signed_ok(&[]),
                    },
                )
            })
        })
        .await;
        (settings_for(rpc), listen_port, requests)
    }

    fn reply(body: &str) -> Option<Vec<u8>> {
        Some(http_reply(200, body))
    }

    #[tokio::test(start_paused = true)]
    async fn run_handles_early_parse_and_interface_failures() {
        let logs = logging::test_logs();
        assert_eq!(run(Err("bad option".to_owned()), &logs).await, ExitCode::FAILURE);

        let mut opts = Options::default();
        opts.interface = Some("no-such-nic0");
        assert_eq!(run(Ok((opts, Settings::default())), &logs).await, ExitCode::FAILURE);
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn client_lifecycle_starts_operates_and_shuts_down() {
        let _turn = signals::testing::TURN.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options_with_login(dir.path());
        opts.enable_h3 = true;
        opts.enable_metrics = true;
        opts.metrics_token = Some("0123456789abcdef".to_owned());
        // 启动时读到的配置文件，之后改了：转入正常运行时跟上
        let config = dir.path().join("hath-rs.toml");
        std::fs::write(&config, "limit-connections = 10\n").unwrap();
        let written = cli::parse([format!("--config={}", config.display())]).unwrap().0;
        (opts.config, opts.limits) = (written.config, written.limits);
        std::fs::write(&config, "limit-connections = 20\nlimit-upload = 1000000\n").unwrap();

        let (settings, _, requests) = server(|act| match act {
            "still_alive" => reply("TERM_BAD_NETWORK"),
            "client_settings" => reply("FAIL_TEST"),
            _ => None,
        })
        .await;
        let logs = logging::test_logs();
        assert_eq!(run(Ok((opts, settings)), &logs).await, ExitCode::FAILURE);

        let acts: Vec<String> =
            requests.lock().iter().map(|h| param(h, "act").to_owned()).collect();
        for expected in [
            "server_stat",
            "client_login",
            "get_cert",
            "client_start",
            "client_settings",
            "get_blacklist",
            "still_alive",
            "client_stop",
        ] {
            assert!(acts.iter().any(|a| a == expected), "missing {expected} in {acts:?}");
        }
    }

    #[tokio::test]
    async fn client_start_stops_on_bad_login_and_bad_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options_with_login(dir.path());
        let (settings, _, _) = server(|act| match act {
            "server_stat" => None,
            _ => reply("FAIL_CLIENT_KEY_INVALID"),
        })
        .await;
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            let err = Client::start(opts, settings).await.err().unwrap().to_string();
            assert!(err.contains("Authentication failed"), "{err}");
        }

        for (reply, said) in [
            (http_reply(500, "no"), "Could not retrieve the certificate"),
            (http_reply(200, "not a certificate"), "Could not start the internal HTTP server"),
        ] {
            let opts = options_with_login(&dir.path().join(said));
            let (settings, _, _) =
                server(move |act| (act == "get_cert").then(|| reply.clone())).await;
            let err = Client::start(opts, settings).await.err().unwrap().to_string();
            assert!(err.contains(said), "{err}");
        }

        let (settings, _, _) = server(|act| {
            (act == "client_start").then(|| http_reply(200, "FAIL_OTHER_CLIENT_CONNECTED"))
        })
        .await;
        let opts = options_with_login(&dir.path().join("registration"));
        let err = run_client(Ok((opts, settings)), &logging::test_logs()).await.unwrap_err();
        assert!(err.to_string().contains("FAIL_OTHER_CLIENT_CONNECTED"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_interrupt_during_startup_ends_the_run_without_failure() {
        use rustix::process::Signal;
        use tokio::signal::unix::SignalKind;

        let _turn = signals::testing::TURN.lock().await;
        // 服务器收了连接却不回话：启动卡在头一步，只有中断能结束它
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let opts = options_with_login(dir.path());
        let settings = settings_for(silent.local_addr().unwrap());
        let interrupted = signals::testing::keep_sending(
            (SignalKind::terminate(), Signal::TERM),
            run_client(Ok((opts, settings)), &logging::test_logs()),
        )
        .await;
        assert!(interrupted.is_ok());
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_client_that_failed_the_connectivity_test_waits_for_the_interrupt() {
        use rustix::process::Signal;
        use tokio::signal::unix::SignalKind;

        let _turn = signals::testing::TURN.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options_with_login(dir.path());
        opts.nat_forward = true;
        let (settings, _, requests) =
            server(|act| (act == "client_start").then(|| http_reply(200, "FAIL_CONNECT_TEST")))
                .await;
        let (mut client, scanning) = Client::start(opts, settings).await.unwrap();
        assert_eq!(client.forwards.len(), 1);
        client.register().await.unwrap();
        assert!(!client.registered);

        let logs = logging::test_logs();
        let served = signals::testing::keep_sending(
            (SignalKind::terminate(), Signal::TERM),
            client.serve(scanning, &logs),
        )
        .await;
        assert!(served.is_ok());
        assert!(requests.lock().iter().all(|head| param(head, "act") != "client_stop"));
    }

    #[tokio::test(start_paused = true)]
    async fn operate_reports_that_nobody_can_connect_any_more_and_shut_down_drains() {
        let dir = tempfile::tempdir().unwrap();
        let (settings, _, _) =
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

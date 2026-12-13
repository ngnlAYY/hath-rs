//! RPC client for H@H control servers: server selection, signed requests, and reply verification.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fetch::{Fetcher, Limits};
use hath_protocol::rpc::{RpcError, parse_response};
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use parking_lot::{Mutex, RwLock};
use tracing::warn;

const DEFAULT_RPC_HOST: &str = "rpc.hentaiathome.net";
const FETCH_ATTEMPTS: u32 = 3;
const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const LIMITS: Limits = Limits { stall: Duration::from_secs(600), total: Duration::from_secs(600) };
const SHORT_LIMITS: Limits =
    Limits { stall: Duration::from_secs(30), total: Duration::from_secs(30) };

#[derive(Default)]
struct ServerPick {
    current: Option<Ipv4Addr>,
    last_failed: Option<Ipv4Addr>,
}

impl ServerPick {
    fn pick(&mut self, servers: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        if !self.current.is_some_and(|ip| servers.contains(&ip)) {
            let healthy: Vec<Ipv4Addr> =
                servers.iter().copied().filter(|&ip| Some(ip) != self.last_failed).collect();
            let pool = if healthy.is_empty() { servers } else { &healthy };
            self.current = fastrand::choice(pool.iter().copied());
        }
        self.current
    }

    /// 记下出错的服务器（`None` 是没列服务器、用的默认主机，不记）；正用着它就换一台。
    fn mark_failed(&mut self, server: Option<Ipv4Addr>) {
        self.last_failed = server.or(self.last_failed);
        self.current = self.current.filter(|&ip| Some(ip) != server);
    }

    fn forgive(&mut self) {
        if self.last_failed.take().is_some() {
            self.current = None;
        }
    }
}

pub(crate) struct RpcClient {
    fetcher: Arc<Fetcher>,
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    servers: Mutex<ServerPick>,
}

impl RpcClient {
    pub(crate) fn new(
        credentials: Credentials,
        settings: Arc<RwLock<Settings>>,
        fetcher: Arc<Fetcher>,
    ) -> Self {
        Self { fetcher, credentials, settings, servers: Mutex::default() }
    }

    pub(crate) async fn server_stat(&self) -> Result<(), RpcError> {
        let (lines, took) = self.request("server_stat", "", LIMITS).await?;
        self.apply_settings(&lines);
        if lines.iter().any(|line| line.starts_with("server_time=")) {
            let mut settings = self.settings.write();
            settings.server_time_delta =
                settings.server_time_delta.saturating_add(seconds_on_the_way(took));
        }
        Ok(())
    }

    pub(crate) async fn login(&self) -> Result<(), RpcError> {
        self.apply_settings(&self.call("client_login", "", LIMITS).await?);
        Ok(())
    }

    pub(crate) async fn certificate(&self) -> Result<Vec<u8>, RpcError> {
        Ok(self.fetch(None, "get_cert", "", LIMITS).await?.0)
    }

    pub(crate) async fn refresh_settings(&self) -> Result<(), RpcError> {
        self.apply_settings(&self.call("client_settings", "", LIMITS).await?);
        Ok(())
    }

    pub(crate) async fn notify_overload(&self) -> Result<(), RpcError> {
        self.call("overload", "", LIMITS).await.map(drop)
    }

    pub(crate) async fn start(&self) -> Result<(), RpcError> {
        self.call("client_start", "", LIMITS).await.map(drop)
    }

    pub(crate) async fn stop(&self) -> Result<(), RpcError> {
        self.call("client_stop", "", LIMITS).await.map(drop)
    }

    pub(crate) async fn still_alive(&self) -> Result<(), RpcError> {
        self.call("still_alive", "", LIMITS).await.map(drop)
    }

    pub(crate) async fn blacklist(&self, window: Duration) -> Result<Vec<String>, RpcError> {
        self.call("get_blacklist", &window.as_secs().to_string(), LIMITS).await
    }

    pub(crate) async fn static_range_fetch(
        &self,
        fileindex: &str,
        xres: &str,
        fileid: &str,
    ) -> Result<Vec<String>, RpcError> {
        let add = format!("{fileindex};{xres};{fileid}");
        let lines = self.call("srfetch", &add, SHORT_LIMITS).await?;
        Ok(lines.into_iter().filter(|line| !line.is_empty()).collect())
    }

    pub(crate) async fn downloader_fetch(
        &self,
        gid: u32,
        page: u32,
        fileindex: u32,
        xres: &str,
        attempt: u32,
    ) -> Result<Option<String>, RpcError> {
        let add = format!("{gid};{page};{fileindex};{xres};{attempt}");
        Ok(self.call("dlfetch", &add, SHORT_LIMITS).await?.into_iter().next())
    }

    pub(crate) async fn report_download_failures(
        &self,
        failures: &[String],
    ) -> Result<(), RpcError> {
        self.call("dlfails", &failures.join(";"), LIMITS).await.map(drop)
    }

    pub(crate) async fn fetch_queue(&self, finished: Option<(u32, &str)>) -> Option<String> {
        let add = finished.map_or_else(String::new, |(gid, minxres)| format!("{gid};{minxres}"));
        let (body, ..) = self.fetch(Some("16/dl?"), "fetchqueue", &add, SHORT_LIMITS).await.ok()?;
        Some(String::from_utf8_lossy(&body).into_owned())
    }

    pub(crate) fn forgive_failed_server(&self) {
        self.servers.lock().forgive();
    }

    async fn call(&self, act: &str, add: &str, limits: Limits) -> Result<Vec<String>, RpcError> {
        let result = match self.request(act, add, limits).await {
            Err(RpcError::Rejected(code)) if code == "KEY_EXPIRED" => {
                warn!(
                    "Server reported expired key; refreshing the time from the server and retrying"
                );
                self.server_stat().await?;
                self.request(act, add, limits).await
            }
            result => result,
        };
        result.map(|(lines, _)| lines)
    }

    async fn request(
        &self,
        act: &str,
        add: &str,
        limits: Limits,
    ) -> Result<(Vec<String>, Duration), RpcError> {
        let (body, server, took) = self.fetch(None, act, add, limits).await?;
        let result = parse_response(&String::from_utf8_lossy(&body), &self.credentials);
        if matches!(result, Err(RpcError::Unavailable)) {
            self.servers.lock().mark_failed(server);
        }
        result.map(|lines| (lines, took))
    }

    /// 签好名的请求地址；`path` 为 `None` 时用设置里的 RPC 路径。
    fn url_at(&self, path: Option<&str>, act: &str, add: &str) -> (Option<Ipv4Addr>, String) {
        let settings = self.settings.read();
        let server = self.servers.lock().pick(&settings.rpc_servers);
        let host = match server {
            Some(ip) => SocketAddrV4::new(ip, settings.rpc_port).to_string(),
            None => DEFAULT_RPC_HOST.to_owned(),
        };
        let path = path.unwrap_or(settings.rpc_path.as_str());
        let query = self.credentials.rpc_query(act, add, settings.server_time());
        (server, format!("http://{host}/{path}{query}"))
    }

    async fn fetch(
        &self,
        path: Option<&str>,
        act: &str,
        add: &str,
        limits: Limits,
    ) -> Result<(Vec<u8>, Option<Ipv4Addr>, Duration), RpcError> {
        for attempt in 1..=FETCH_ATTEMPTS {
            let (server, url) = self.url_at(path, act, add);
            let started = Instant::now();
            let fetched = async {
                let incoming = self.fetcher.get(&url, &[], limits, false).await?;
                incoming.read_to_end(MAX_RESPONSE_BYTES, "the response is too large").await
            };
            match fetched.await {
                Ok(body) => return Ok((body, server, started.elapsed())),
                Err(error) => {
                    warn!("RPC request failed (attempt {attempt} of {FETCH_ATTEMPTS}): {error}");
                    self.servers.lock().mark_failed(server);
                }
            }
        }
        Err(RpcError::NoResponse)
    }

    fn apply_settings(&self, lines: &[String]) {
        let rejected = self.settings.write().update(lines.iter().map(String::as_str));
        for (line, error) in rejected {
            warn!("Setting {line} was not applied: {error}");
        }
    }
}

fn seconds_on_the_way(took: Duration) -> i64 {
    i64::try_from((took / 4).as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
pub(crate) mod mock;
#[cfg(test)]
mod tests;

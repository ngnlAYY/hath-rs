//! RPC client for H@H control servers: server selection, signed requests, and reply verification.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fetch::{FetchError, Fetcher, Limits};
use hath_protocol::rpc::{RpcError, parse_response};
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use parking_lot::{Mutex, RwLock};
use tracing::warn;

const DEFAULT_RPC_HOST: &str = "rpc.hentaiathome.net";
const FETCH_ATTEMPTS: u32 = 3;
const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);
const LIMITS: Limits = Limits { stall: REQUEST_TIMEOUT, total: REQUEST_TIMEOUT };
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

    fn mark_failed(&mut self, server: Ipv4Addr) {
        self.last_failed = Some(server);
        if self.current == Some(server) {
            self.current = None;
        }
    }

    fn forgive(&mut self) {
        if self.last_failed.take().is_some() {
            self.current = None;
        }
    }
}

struct Answer {
    server: Option<Ipv4Addr>,
    body: Vec<u8>,
    took: Duration,
}

enum Failure {
    Fetch(FetchError),
    TooLarge,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(error) => write!(f, "{error}"),
            Self::TooLarge => f.write_str("the response is too large"),
        }
    }
}

impl From<FetchError> for Failure {
    fn from(error: FetchError) -> Self {
        Self::Fetch(error)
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
        let lines = self.call("client_login", "").await?;
        self.apply_settings(&lines);
        Ok(())
    }

    pub(crate) async fn certificate(&self) -> Result<Vec<u8>, RpcError> {
        let path = self.settings.read().rpc_path.clone();
        let answer = self.fetch(&path, "get_cert", "", LIMITS).await;
        Ok(answer.ok_or(RpcError::NoResponse)?.body)
    }

    pub(crate) async fn refresh_settings(&self) -> Result<(), RpcError> {
        let lines = self.call("client_settings", "").await?;
        self.apply_settings(&lines);
        Ok(())
    }

    pub(crate) async fn notify_overload(&self) -> Result<(), RpcError> {
        self.call("overload", "").await.map(drop)
    }

    pub(crate) async fn start(&self) -> Result<(), RpcError> {
        self.call("client_start", "").await.map(drop)
    }

    pub(crate) async fn stop(&self) -> Result<(), RpcError> {
        self.call("client_stop", "").await.map(drop)
    }

    #[cfg(test)]
    pub(crate) async fn suspend(&self) -> Result<(), RpcError> {
        self.call("client_suspend", "").await.map(drop)
    }

    #[cfg(test)]
    pub(crate) async fn resume(&self) -> Result<(), RpcError> {
        self.call("client_resume", "").await.map(drop)
    }

    pub(crate) async fn still_alive(&self) -> Result<(), RpcError> {
        self.call("still_alive", "").await.map(drop)
    }

    #[cfg(test)]
    pub(crate) async fn still_alive_and_resume(&self) -> Result<(), RpcError> {
        self.call("still_alive", "resume").await.map(drop)
    }

    pub(crate) async fn blacklist(&self, window: Duration) -> Result<Vec<String>, RpcError> {
        self.call("get_blacklist", &window.as_secs().to_string()).await
    }

    pub(crate) async fn static_range_fetch(
        &self,
        fileindex: &str,
        xres: &str,
        fileid: &str,
    ) -> Result<Vec<String>, RpcError> {
        let add = format!("{fileindex};{xres};{fileid}");
        let lines = self.call_within("srfetch", &add, SHORT_LIMITS).await?;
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
        Ok(self.call_within("dlfetch", &add, SHORT_LIMITS).await?.into_iter().next())
    }

    pub(crate) async fn report_download_failures(
        &self,
        failures: &[String],
    ) -> Result<(), RpcError> {
        self.call("dlfails", &failures.join(";")).await.map(drop)
    }

    pub(crate) async fn fetch_queue(&self, finished: Option<(u32, &str)>) -> Option<String> {
        let add = finished.map_or_else(String::new, |(gid, minxres)| format!("{gid};{minxres}"));
        let answer = self.fetch("16/dl?", "fetchqueue", &add, SHORT_LIMITS).await?;
        Some(String::from_utf8_lossy(&answer.body).into_owned())
    }

    pub(crate) fn forgive_failed_server(&self) {
        self.servers.lock().forgive();
    }

    async fn call(&self, act: &str, add: &str) -> Result<Vec<String>, RpcError> {
        self.call_within(act, add, LIMITS).await
    }

    async fn call_within(
        &self,
        act: &str,
        add: &str,
        limits: Limits,
    ) -> Result<Vec<String>, RpcError> {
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
        let path = self.settings.read().rpc_path.clone();
        let answer = self.fetch(&path, act, add, limits).await.ok_or(RpcError::NoResponse)?;
        let result = parse_response(&String::from_utf8_lossy(&answer.body), &self.credentials);
        if let (Err(RpcError::Unavailable), Some(server)) = (&result, answer.server) {
            self.servers.lock().mark_failed(server);
        }
        result.map(|lines| (lines, answer.took))
    }

    fn url_at(&self, path: &str, act: &str, add: &str) -> (Option<Ipv4Addr>, String) {
        let settings = self.settings.read();
        let server = self.servers.lock().pick(&settings.rpc_servers);
        let host = match server {
            Some(ip) => SocketAddrV4::new(ip, settings.rpc_port).to_string(),
            None => DEFAULT_RPC_HOST.to_owned(),
        };
        let query = self.credentials.rpc_query(act, add, settings.server_time());
        (server, format!("http://{host}/{path}{query}"))
    }

    async fn fetch(&self, path: &str, act: &str, add: &str, limits: Limits) -> Option<Answer> {
        for attempt in 1..=FETCH_ATTEMPTS {
            let (server, url) = self.url_at(path, act, add);
            let started = Instant::now();
            match self.fetch_once(&url, limits).await {
                Ok(body) => return Some(Answer { server, body, took: started.elapsed() }),
                Err(error) => {
                    warn!("RPC request failed (attempt {attempt} of {FETCH_ATTEMPTS}): {error}");
                    if let Some(server) = server {
                        self.servers.lock().mark_failed(server);
                    }
                }
            }
        }
        None
    }

    async fn fetch_once(&self, url: &str, limits: Limits) -> Result<Vec<u8>, Failure> {
        let mut incoming = self.fetcher.get(url, &[], limits, false).await?;
        let mut body = Vec::new();
        while let Some(chunk) = incoming.chunk().await? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(Failure::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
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
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<Ipv4Addr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn seconds_on_the_way_is_quarter_of_rtt() {
        assert_eq!(seconds_on_the_way(Duration::from_millis(3999)), 0);
        assert_eq!(seconds_on_the_way(Duration::from_secs(4)), 1);
        assert_eq!(seconds_on_the_way(Duration::from_secs(10)), 2);
    }

    #[test]
    fn server_pick_rotates_and_forgives() {
        assert_eq!(ServerPick::default().pick(&[]), None);

        let servers = ips(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
        let mut pick = ServerPick::default();
        let first = pick.pick(&servers).unwrap();
        for _ in 0..20 {
            assert_eq!(pick.pick(&servers), Some(first));
        }
        pick.mark_failed(first);
        for _ in 0..50 {
            pick.current = None;
            assert_ne!(pick.pick(&servers), Some(first));
        }
        pick.forgive();
        assert!(pick.last_failed.is_none() && pick.current.is_none());

        let lone = ips(&["192.0.2.1"]);
        let mut pick = ServerPick::default();
        assert_eq!(pick.pick(&lone), Some(lone[0]));
        pick.mark_failed(lone[0]);
        assert_eq!(pick.pick(&lone), Some(lone[0]));

        let new = ips(&["192.0.2.2"]);
        assert_eq!(pick.pick(&new), Some(new[0]));
        assert_eq!(pick.pick(&[]), None);
    }
}

#[cfg(test)]
mod integration_tests;
#[cfg(test)]
pub(crate) mod mock;

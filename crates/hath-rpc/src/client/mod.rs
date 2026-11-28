//! 与 H@H 服务器之间的 RPC：选择服务器、发出带签名的请求、校验带签名的响应。

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hath_protocol::CLIENT_VERSION;
use hath_protocol::rpc::{RpcError, parse_response};
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use parking_lot::{Mutex, RwLock};
use tracing::warn;

/// 服务器还没有下发 RPC 服务器列表时使用的域名。
const DEFAULT_RPC_HOST: &str = "rpc.hentaiathome.net";

/// 每次 RPC 最多发出的 HTTP 请求数，与官方客户端一致。
const FETCH_ATTEMPTS: u32 = 3;

/// 响应体的大小上限，与官方客户端一致。RPC 走明文 HTTP，不能让中间人撑爆内存。
const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// 服务器处理 client_start 时要先回连本客户端做测试，应答会很慢。
/// 官方客户端为此等待一小时，这里取 hath-rust 使用的十分钟。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

/// RPC 服务器的选择：一直用同一台，直到它失败。
#[derive(Default)]
struct ServerPick {
    current: Option<IpAddr>,
    last_failed: Option<IpAddr>,
}

impl ServerPick {
    /// 当前应当使用的服务器；列表为空时是 None。
    fn pick(&mut self, servers: &[IpAddr]) -> Option<IpAddr> {
        if !self.current.is_some_and(|ip| servers.contains(&ip)) {
            let healthy: Vec<IpAddr> = servers
                .iter()
                .copied()
                .filter(|&ip| Some(ip) != self.last_failed)
                .collect();
            // 只剩刚失败的那一台时，仍然用它
            let pool = if healthy.is_empty() {
                servers
            } else {
                &healthy
            };
            self.current = fastrand::choice(pool.iter().copied());
        }
        self.current
    }

    /// 记下这台服务器刚刚失败，下次换一台。
    fn mark_failed(&mut self, server: IpAddr) {
        self.last_failed = Some(server);
        if self.current == Some(server) {
            self.current = None;
        }
    }
}

/// 一次 HTTP 请求失败的原因，只用于日志。
enum FetchError {
    Http(reqwest::Error),
    TooLarge,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = match self {
            Self::Http(error) => error,
            Self::TooLarge => return f.write_str("the response is too large"),
        };
        // reqwest 自己只说到最外层，连不上之类的真正原因在 source 链里
        write!(f, "{error}")?;
        let mut source = error.source();
        while let Some(cause) = source {
            write!(f, ": {cause}")?;
            source = cause.source();
        }
        Ok(())
    }
}

impl From<reqwest::Error> for FetchError {
    fn from(error: reqwest::Error) -> Self {
        // reqwest 的错误带着完整的 URL，其中有 actkey，不能让它进日志
        Self::Http(error.without_url())
    }
}

pub struct RpcClient {
    http: reqwest::Client,
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    servers: Mutex<ServerPick>,
}

impl RpcClient {
    pub fn new(credentials: Credentials, settings: Arc<RwLock<Settings>>) -> reqwest::Result<Self> {
        let version = env!("CARGO_PKG_VERSION");
        let http = reqwest::Client::builder()
            .user_agent(format!("Hentai@Home {CLIENT_VERSION} (hath-rs {version})"))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            // 服务器把请求的来源地址当作本客户端的公网地址，所以 RPC 不能经过代理
            .no_proxy()
            // 与官方客户端一样，每个请求用一条新连接
            .pool_max_idle_per_host(0)
            .build()?;
        Ok(Self {
            http,
            credentials,
            settings,
            servers: Mutex::default(),
        })
    }

    /// 向服务器同步时钟，并取得它要求的最低 build 和当前的官方 build。
    pub async fn server_stat(&self) -> Result<(), RpcError> {
        let lines = self.request("server_stat", "").await?;
        self.apply_settings(&lines);
        Ok(())
    }

    /// 登录并应用服务器下发的设置。
    ///
    /// 只能在启动时调用：服务器会借此重置本客户端的会话，运行中调用会让客户端掉线。
    pub async fn login(&self) -> Result<(), RpcError> {
        let lines = self.call("client_login", "").await?;
        self.apply_settings(&lines);
        Ok(())
    }

    /// 取回服务器为本客户端签发的证书：PKCS#12，口令是客户端密钥。
    pub async fn certificate(&self) -> Result<Vec<u8>, RpcError> {
        let (_, url) = self.url("get_cert", "");
        self.fetch(&url).await.ok_or(RpcError::NoResponse)
    }

    /// 重新取一遍服务器下发的设置并应用。
    pub async fn refresh_settings(&self) -> Result<(), RpcError> {
        let lines = self.call("client_settings", "").await?;
        self.apply_settings(&lines);
        Ok(())
    }

    /// 告诉服务器入站连接数快到上限了，让它暂时少派一些请求过来。
    pub async fn notify_overload(&self) -> Result<(), RpcError> {
        self.call("overload", "").await.map(drop)
    }

    /// 发起一次 RPC。服务器说签名用的时间过期时，同步时钟后再试一次。
    async fn call(&self, act: &str, add: &str) -> Result<Vec<String>, RpcError> {
        match self.request(act, add).await {
            Err(RpcError::Rejected(code)) if code == "KEY_EXPIRED" => {
                warn!(
                    "Server reported expired key; refreshing the time from the server and retrying"
                );
                self.server_stat().await?;
                self.request(act, add).await
            }
            result => result,
        }
    }

    /// 发出请求并校验响应；服务器给不出答复时记下它，下次换一台。
    async fn request(&self, act: &str, add: &str) -> Result<Vec<String>, RpcError> {
        let (server, url) = self.url(act, add);
        let result = match self.fetch(&url).await {
            Some(body) => parse_response(&String::from_utf8_lossy(&body), &self.credentials),
            None => Err(RpcError::NoResponse),
        };
        if let (Err(RpcError::NoResponse | RpcError::Unavailable), Some(server)) = (&result, server)
        {
            self.servers.lock().mark_failed(server);
        }
        result
    }

    /// 选一台服务器，拼出带签名的请求地址。
    fn url(&self, act: &str, add: &str) -> (Option<IpAddr>, String) {
        let settings = self.settings.read();
        let server = self.servers.lock().pick(&settings.rpc_servers);
        let host = match server {
            Some(ip) => SocketAddr::new(ip, settings.rpc_port).to_string(),
            None => DEFAULT_RPC_HOST.to_owned(),
        };
        let query = self.credentials.rpc_query(act, add, settings.server_time());
        (
            server,
            format!("http://{host}/{}{query}", settings.rpc_path),
        )
    }

    /// 取回响应体。与官方客户端一样，失败后原样重试，总共最多三次。
    async fn fetch(&self, url: &str) -> Option<Vec<u8>> {
        for attempt in 1..=FETCH_ATTEMPTS {
            match self.fetch_once(url).await {
                Ok(body) => return Some(body),
                Err(error) => {
                    warn!("RPC request failed (attempt {attempt} of {FETCH_ATTEMPTS}): {error}")
                }
            }
        }
        None
    }

    async fn fetch_once(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        let mut response = self.http.get(url).send().await?.error_for_status()?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(FetchError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// 应用服务器下发的设置行，没有被应用的逐条告警。
    fn apply_settings(&self, lines: &[String]) {
        let rejected = self
            .settings
            .write()
            .update(lines.iter().map(String::as_str));
        for (line, error) in rejected {
            warn!("Setting {line} was not applied: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn no_servers_means_the_default_host() {
        assert_eq!(ServerPick::default().pick(&[]), None);
    }

    #[test]
    fn keeps_one_server_until_it_fails() {
        let servers = ips(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
        let mut pick = ServerPick::default();
        let first = pick.pick(&servers).unwrap();
        for _ in 0..20 {
            assert_eq!(pick.pick(&servers), Some(first));
        }

        pick.mark_failed(first);
        // 选择是随机的，所以多选几轮
        for _ in 0..50 {
            pick.current = None;
            assert_ne!(pick.pick(&servers), Some(first));
        }
    }

    #[test]
    fn a_lone_server_is_used_even_after_it_failed() {
        let servers = ips(&["192.0.2.1"]);
        let mut pick = ServerPick::default();
        assert_eq!(pick.pick(&servers), Some(servers[0]));
        pick.mark_failed(servers[0]);
        assert_eq!(pick.pick(&servers), Some(servers[0]));
    }

    #[test]
    fn drops_a_server_that_left_the_list() {
        let (old, new) = (ips(&["192.0.2.1"]), ips(&["192.0.2.2"]));
        let mut pick = ServerPick::default();
        assert_eq!(pick.pick(&old), Some(old[0]));
        assert_eq!(pick.pick(&new), Some(new[0]));
        assert_eq!(pick.pick(&[]), None);
    }
}

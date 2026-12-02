//! 与 H@H 服务器之间的 RPC：选择服务器、发出带签名的请求、校验带签名的响应。

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hath_fetch::{FetchError, Fetcher, Limits};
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

/// 服务器处理 client_start 时要先回连本客户端做测试，应答会很慢。
/// 官方客户端为此等待一小时，这里取 hath-rust 使用的十分钟。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

/// 等多久都算在总时限里：服务器迟迟不出声是常事。
const LIMITS: Limits = Limits { stall: REQUEST_TIMEOUT, total: REQUEST_TIMEOUT };

/// 要下一个画廊的元数据时只等这么久，与官方客户端一致。
const QUEUE_LIMITS: Limits =
    Limits { stall: Duration::from_secs(30), total: Duration::from_secs(30) };

/// 问文件在哪里（srfetch、dlfetch）时只等这么久：服务器只是查一下，向来答得快；srfetch 还有
/// 访客在等着。官方客户端一律等一小时，一台连上了却不出声的服务器能把访客拖到放弃。
const LOOKUP_LIMITS: Limits =
    Limits { stall: Duration::from_secs(30), total: Duration::from_secs(30) };

/// RPC 服务器的选择：一直用同一台，直到它失败。
#[derive(Default)]
struct ServerPick {
    current: Option<Ipv4Addr>,
    last_failed: Option<Ipv4Addr>,
}

impl ServerPick {
    /// 当前应当使用的服务器；列表为空时是 None。
    fn pick(&mut self, servers: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        if !self.current.is_some_and(|ip| servers.contains(&ip)) {
            let healthy: Vec<Ipv4Addr> =
                servers.iter().copied().filter(|&ip| Some(ip) != self.last_failed).collect();
            // 只剩刚失败的那一台时，仍然用它
            let pool = if healthy.is_empty() { servers } else { &healthy };
            self.current = fastrand::choice(pool.iter().copied());
        }
        self.current
    }

    /// 记下这台服务器刚刚失败，下次换一台。
    fn mark_failed(&mut self, server: Ipv4Addr) {
        self.last_failed = Some(server);
        if self.current == Some(server) {
            self.current = None;
        }
    }

    /// 不再记恨失败过的那台服务器，并重新选一台。
    fn forgive(&mut self) {
        if self.last_failed.take().is_some() {
            self.current = None;
        }
    }
}

/// 一台服务器给的答复。
struct Answer {
    /// 答复的那台服务器；按域名找的服务器时是 None。
    server: Option<Ipv4Addr>,
    body: Vec<u8>,
    /// 拿到答复的这一次请求用了多久。
    took: Duration,
}

/// 一次 HTTP 请求没有拿到答复的原因，只用于日志。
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

/// 向 H@H 服务器发 RPC 请求的客户端。服务器不止一台，哪台出了岔子就换一台。
pub struct RpcClient {
    fetcher: Arc<Fetcher>,
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    servers: Mutex<ServerPick>,
}

impl RpcClient {
    /// fetcher 是出门的 HTTP 客户端。服务器把请求的来源地址当作本客户端的公网地址，所以
    /// RPC 从不走它的图片代理。
    pub fn new(
        credentials: Credentials,
        settings: Arc<RwLock<Settings>>,
        fetcher: Arc<Fetcher>,
    ) -> Self {
        Self { fetcher, credentials, settings, servers: Mutex::default() }
    }

    /// 向服务器同步时钟，并取得它要求的最低 build 和当前的官方 build。
    pub async fn server_stat(&self) -> Result<(), RpcError> {
        let (lines, took) = self.request("server_stat", "", LIMITS).await?;
        self.apply_settings(&lines);
        if lines.iter().any(|line| line.starts_with("server_time=")) {
            let mut settings = self.settings.write();
            settings.server_time_delta =
                settings.server_time_delta.saturating_add(seconds_on_the_way(took));
        }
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
        let path = self.settings.read().rpc_path.clone();
        let answer = self.fetch(&path, "get_cert", "", LIMITS).await;
        Ok(answer.ok_or(RpcError::NoResponse)?.body)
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

    /// 启动完成：请服务器回连测试，通过后把本客户端登记到网络里。
    pub async fn start(&self) -> Result<(), RpcError> {
        self.call("client_start", "").await.map(drop)
    }

    /// 告诉服务器本客户端要下线了。
    pub async fn stop(&self) -> Result<(), RpcError> {
        self.call("client_stop", "").await.map(drop)
    }

    /// 请服务器暂时不要把请求派过来；客户端仍然在线。
    pub async fn suspend(&self) -> Result<(), RpcError> {
        self.call("client_suspend", "").await.map(drop)
    }

    /// 暂停之后，请服务器恢复派发。
    pub async fn resume(&self) -> Result<(), RpcError> {
        self.call("client_resume", "").await.map(drop)
    }

    /// 定期报到，服务器借此确认本客户端还在线。
    pub async fn still_alive(&self) -> Result<(), RpcError> {
        self.call("still_alive", "").await.map(drop)
    }

    /// 报到，同时请服务器恢复派发。官方客户端暂停后重启完 HTTP 服务时用的是它，不是 client_resume。
    pub async fn still_alive_and_resume(&self) -> Result<(), RpcError> {
        self.call("still_alive", "resume").await.map(drop)
    }

    /// 最近 window 这么久之内被列入黑名单的文件的 fileid。
    pub async fn blacklist(&self, window: Duration) -> Result<Vec<String>, RpcError> {
        self.call("get_blacklist", &window.as_secs().to_string()).await
    }

    /// 本地没有的文件可以从哪些地址取。
    pub async fn static_range_fetch(
        &self,
        fileindex: &str,
        xres: &str,
        fileid: &str,
    ) -> Result<Vec<String>, RpcError> {
        let add = format!("{fileindex};{xres};{fileid}");
        let lines = self.call_within("srfetch", &add, LOOKUP_LIMITS).await?;
        Ok(lines.into_iter().filter(|line| !line.is_empty()).collect())
    }

    /// 画廊里的一个文件可以从哪个地址下载。
    pub async fn downloader_fetch(
        &self,
        gid: u32,
        page: u32,
        fileindex: u32,
        xres: &str,
        attempt: u32,
    ) -> Result<Option<String>, RpcError> {
        let add = format!("{gid};{page};{fileindex};{xres};{attempt}");
        Ok(self.call_within("dlfetch", &add, LOOKUP_LIMITS).await?.into_iter().next())
    }

    /// 上报画廊下载中失败过的来源。
    pub async fn report_download_failures(&self, failures: &[String]) -> Result<(), RpcError> {
        self.call("dlfails", &failures.join(";")).await.map(drop)
    }

    /// 取下一个排队等待下载的画廊的元数据；finished 是刚处理完的那个画廊的 gid 和 minxres。
    /// 这个接口的答复没有签名，原样返回。
    pub async fn fetch_queue(&self, finished: Option<(u32, &str)>) -> Option<String> {
        let add = finished.map_or_else(String::new, |(gid, minxres)| format!("{gid};{minxres}"));
        let answer = self.fetch("16/dl?", "fetchqueue", &add, QUEUE_LIMITS).await?;
        Some(String::from_utf8_lossy(&answer.body).into_owned())
    }

    /// 给失败过的 RPC 服务器一次重新被选中的机会。
    pub fn forgive_failed_server(&self) {
        self.servers.lock().forgive();
    }

    /// 发起一次 RPC。服务器说签名用的时间过期时，同步时钟后再试一次。
    async fn call(&self, act: &str, add: &str) -> Result<Vec<String>, RpcError> {
        self.call_within(act, add, LIMITS).await
    }

    /// 同上，每个 HTTP 请求的时限是 limits。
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

    /// 发出请求并校验响应，连同拿到答复的那一次请求用了多久；服务器说它暂时不可用时记下它，
    /// 下次换一台。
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

    /// 选一台服务器，拼出请求 path 这个接口的、带签名的地址。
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

    /// 请求 path 这个接口，取回答复。与官方客户端一样，失败了再试，总共最多三次；与 hath-rust
    /// 一样，每失败一次就记下那台服务器、换一台再试：一台不出声的服务器不该把三次都占了。
    /// 每一次都重新签名，签名里的时间是发出的那一刻。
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

    /// 应用服务器下发的设置行，没有被应用的逐条告警。
    fn apply_settings(&self, lines: &[String]) {
        let rejected = self.settings.write().update(lines.iter().map(String::as_str));
        for (line, error) in rejected {
            warn!("Setting {line} was not applied: {error}");
        }
    }
}

/// 服务器报出它的时间之后，答复在路上还要走多少秒才到。一次请求用掉的 took 里，建立连接
/// 和一问一答各是一个来回，回来的这一程占四分之一。
fn seconds_on_the_way(took: Duration) -> i64 {
    i64::try_from((took / 4).as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_spends_a_quarter_of_the_request_on_its_way_back() {
        assert_eq!(seconds_on_the_way(Duration::from_millis(3999)), 0);
        assert_eq!(seconds_on_the_way(Duration::from_secs(4)), 1);
        assert_eq!(seconds_on_the_way(Duration::from_secs(10)), 2);
    }

    fn ips(list: &[&str]) -> Vec<Ipv4Addr> {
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

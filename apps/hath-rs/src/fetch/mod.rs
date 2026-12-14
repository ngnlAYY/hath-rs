//! 出站 HTTP/HTTPS 客户端（自建连接以携带 DSCP 标记、源地址与网卡绑定）。

mod dial;
mod proxy;

use std::error::Error;
use std::fmt::{self, Write as _};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use hath_protocol::CLIENT_VERSION;
use hyper::body::Body;
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, USER_AGENT};
use hyper::http::uri::PathAndQuery;
use hyper::{Method, Request, Response, Uri};
use hyper_util::rt::TokioIo;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tracing::warn;

pub(crate) use self::dial::Local;
use self::proxy::{Kind, Proxy};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REDIRECTS: usize = 20;
const MAX_PAGE: usize = 1 << 20;

static AGENT: LazyLock<String> = LazyLock::new(|| format!("Hentai@Home {CLIENT_VERSION}"));

/// 请求失败的原因（不包含可能含签名的完整 URL）。
#[derive(Debug)]
pub(crate) struct FetchError {
    reason: String,
    status: Option<u16>,
    unreached: bool,
}

impl FetchError {
    fn new(reason: impl fmt::Display) -> Self {
        Self { reason: reason.to_string(), status: None, unreached: false }
    }

    /// 对端返回的 HTTP 状态码；非 HTTP 状态拒收时为 `None`。
    pub(crate) fn status(&self) -> Option<u16> {
        self.status
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl Error for FetchError {}

impl From<hyper::Error> for FetchError {
    fn from(error: hyper::Error) -> Self {
        let mut reason = error.to_string();
        for cause in std::iter::successors(error.source(), |&cause| cause.source()) {
            let _ = write!(reason, ": {cause}");
        }
        Self::new(reason)
    }
}

/// 单次请求的两个超时限制。
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) stall: Duration,
    pub(crate) total: Duration,
}

struct Target {
    uri: Uri,
    secure: bool,
}

impl Target {
    fn parse(url: &str) -> Result<Self, FetchError> {
        let uri = url.parse().map_err(|_| FetchError::new("the address is not a valid URL"))?;
        Self::at(uri).ok_or_else(|| FetchError::new("only http and https addresses can be fetched"))
    }

    fn at(uri: Uri) -> Option<Self> {
        let secure = match (uri.scheme_str(), uri.host()) {
            (Some("http"), Some(_)) => false,
            (Some("https"), Some(_)) => true,
            _ => return None,
        };
        Some(Self { uri, secure })
    }

    /// `at` 已确认有主机名。
    fn host(&self) -> &str {
        self.uri.host().unwrap_or_default()
    }

    fn port(&self) -> u16 {
        self.uri.port_u16().unwrap_or_else(|| self.default_port())
    }

    fn default_port(&self) -> u16 {
        if self.secure { 443 } else { 80 }
    }

    fn request(
        &self,
        headers: &[(&str, &str)],
        form: Option<&str>,
        forwarder: Option<&Proxy>,
    ) -> Result<Request<String>, FetchError> {
        let host = match self.port() {
            port if port == self.default_port() => self.host().to_owned(),
            port => format!("{}:{port}", self.host()),
        };
        let mut request = Request::builder()
            .method(if form.is_some() { Method::POST } else { Method::GET })
            .header(HOST, host)
            .header(USER_AGENT, AGENT.as_str())
            .header(ACCEPT, "*/*")
            .header(CONNECTION, "close");
        request = match forwarder {
            Some(_) => request.uri(self.uri.clone()),
            None => request.uri(self.uri.path_and_query().map_or("/", PathAndQuery::as_str)),
        };
        if form.is_some() {
            request = request.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        for &(name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(auth) = forwarder.and_then(|proxy| proxy.auth.as_deref()) {
            request = request.header("Proxy-Authorization", auth);
        }
        request.body(form.unwrap_or_default().to_owned()).map_err(FetchError::new)
    }

    fn redirected<B>(&self, response: &Response<B>) -> Option<Self> {
        // 301、302、303、307、308
        if !matches!(response.status().as_u16(), 301..=303 | 307 | 308) {
            return None;
        }
        let location = response.headers().get(LOCATION)?.to_str().ok()?;
        let next = self.resolve(location)?.parse().ok()?;
        Self::at(next).filter(|next| next.secure == self.secure)
    }

    /// 照 RFC 3986 第 5.2 节把 Location 接到现在的地址上：它可以是完整的地址、`//主机/路径`、
    /// `/路径`、相对路径，或者只有 `?查询`。
    fn resolve(&self, location: &str) -> Option<String> {
        let location = location.split_once('#').map_or(location, |(location, _)| location);
        // 第一个冒号之前全是协议名里能有的字符，才是带协议的完整地址
        let named = |name: &str| {
            let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte);
            name.starts_with(|first: char| first.is_ascii_alphabetic()) && name.bytes().all(plain)
        };
        if location.split_once(':').is_some_and(|(name, _)| named(name)) {
            return Some(location.to_owned());
        }
        let (scheme, authority) = (self.uri.scheme_str()?, self.uri.authority()?);
        if location.starts_with("//") {
            return Some(format!("{scheme}:{location}"));
        }
        if location.starts_with('/') {
            return Some(format!("{scheme}://{authority}{location}"));
        }
        let (relative, query) = match location.split_once('?') {
            Some((relative, query)) => (relative, Some(query)),
            None => (location, self.uri.query().filter(|_| location.is_empty())),
        };
        // 相对路径接在现在这个路径的目录后面，再把 . 和 .. 消掉
        let base = self.uri.path();
        let merged = format!("{}{relative}", &base[..=base.rfind('/')?]);
        let mut kept = vec![""];
        for segment in merged.split('/').skip(1) {
            match segment {
                "." => {}
                ".." => kept.truncate(kept.len().max(2) - 1),
                segment => kept.push(segment),
            }
        }
        if merged.ends_with("/.") || merged.ends_with("/..") {
            kept.push("");
        }
        let path = if relative.is_empty() { base.to_owned() } else { kept.join("/") };
        let query = query.map_or_default(|query| format!("?{query}"));
        Some(format!("{scheme}://{authority}{path}{query}"))
    }
}

/// 共享 TLS、代理与本地出口配置的出站 HTTP 客户端。
pub(crate) struct Fetcher {
    tls: TlsConnector,
    proxy: Option<Proxy>,
    local: Local,
}

impl Fetcher {
    /// 构建客户端；`proxy` 可选 `socks5h://`、`socks5://` 或 `http://`。
    pub(crate) fn new(proxy: Option<&str>, local: Local) -> Result<Self, FetchError> {
        Self::trusting(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(), proxy, local)
    }

    fn trusting(
        roots: RootCertStore,
        proxy: Option<&str>,
        local: Local,
    ) -> Result<Self, FetchError> {
        // 仅通告 X25519/P-256/P-384，避免部分服务端因首包未带 ML-KEM 份额触发 HelloRetryRequest
        let provider = CryptoProvider {
            kx_groups: vec![X25519, SECP256R1, SECP384R1],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(FetchError::new)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let unknown = || FetchError::new("the proxy address is not understood");
        let proxy = proxy.map(|url| Proxy::parse(url).ok_or_else(unknown)).transpose()?;
        Ok(Self { tls: TlsConnector::from(Arc::new(tls)), proxy, local })
    }

    /// 发起 GET 并校验响应包含 `Content-Length`；跟随同协议重定向，代理不可达时回退直连。
    pub(crate) async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        limits: Limits,
        via_proxy: bool,
    ) -> Result<Incoming, FetchError> {
        let incoming = self.open(url, headers, None, limits, via_proxy, true).await?;
        if incoming.length.is_none() {
            return Err(FetchError::new("the remote host did not send Content-Length"));
        }
        Ok(incoming)
    }

    /// 请求完整网页（`form` 非 `None` 时为 POST）；不跟随重定向，上限 1 MiB。
    pub(crate) async fn page(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        form: Option<&str>,
        limits: Limits,
        via_proxy: bool,
    ) -> Result<String, FetchError> {
        let body = self.open(url, headers, form, limits, via_proxy, false).await?;
        let page = body.read_to_end(MAX_PAGE, "the page is too large").await?;
        Ok(String::from_utf8_lossy(&page).into_owned())
    }

    /// 发出请求并等到响应头；非 2xx 一律按拒收处理。
    async fn open(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        form: Option<&str>,
        limits: Limits,
        via_proxy: bool,
        follow: bool,
    ) -> Result<Incoming, FetchError> {
        let deadline = Instant::now() + limits.total;
        let mut proxy = self.proxy.as_ref().filter(|_| via_proxy);
        let mut target = Target::parse(url)?;
        let mut redirects = 0;
        loop {
            let exchange = self.exchange(&target, headers, form, proxy, limits.stall);
            let exchanged = timeout_at(deadline, exchange)
                .await
                .map_err(|_| FetchError::new("the request took too long"))?;
            let (response, driver) = match exchanged {
                Err(error) if error.unreached && proxy.take().is_some() => {
                    warn!("Could not connect through the proxy ({error}); connecting directly.");
                    continue;
                }
                exchanged => exchanged?,
            };
            if follow && let Some(next) = target.redirected(&response) {
                if redirects == MAX_REDIRECTS {
                    return Err(FetchError::new("the remote host redirected too many times"));
                }
                redirects += 1;
                target = next;
                continue;
            }
            let status = response.status();
            if !status.is_success() {
                let refused = FetchError::new(format!("the remote host answered {status}"));
                return Err(FetchError { status: Some(status.as_u16()), ..refused });
            }
            let length =
                response.headers().get(CONTENT_LENGTH).and_then(|value| value.to_str().ok());
            let length = length.and_then(|length| length.parse().ok());
            return Ok(Incoming {
                length,
                body: response.into_body(),
                deadline,
                stall: limits.stall,
                _driver: driver,
            });
        }
    }

    async fn exchange(
        &self,
        target: &Target,
        headers: &[(&str, &str)],
        form: Option<&str>,
        proxy: Option<&Proxy>,
        stall: Duration,
    ) -> Result<(Response<hyper::body::Incoming>, JoinSet<()>), FetchError> {
        let forwarder = proxy.filter(|proxy| !target.secure && proxy.kind == Kind::Http);
        let request = target.request(headers, form, forwarder)?;
        // 连接（含 TLS 握手）共用一个时限
        let by = Instant::now() + CONNECT_TIMEOUT;
        let stream = within(by, self.reach(target, proxy)).await?;
        if !target.secure {
            return converse(stream, request, stall).await;
        }
        let secured = async {
            let name = ServerName::try_from(target.host()).map_err(io::Error::other)?.to_owned();
            self.tls.connect(name, stream).await
        };
        converse(within(by, secured).await?, request, stall).await
    }

    async fn reach(&self, target: &Target, proxy: Option<&Proxy>) -> io::Result<TcpStream> {
        let (host, port) = (target.host(), target.port());
        let Some(proxy) = proxy else {
            return dial::dial(host, port, self.local).await;
        };
        let mut stream = dial::dial(&proxy.host, proxy.port, self.local).await?;
        match proxy.kind {
            Kind::Socks => proxy.socks5(&mut stream, host, port).await?,
            Kind::Http if target.secure => proxy.tunnel(&mut stream, host, port).await?,
            Kind::Http => {}
        }
        Ok(stream)
    }
}

/// 连接阶段的失败（含超时）都记为没连上，可回退直连。
async fn within<T>(
    by: Instant,
    work: impl Future<Output = io::Result<T>>,
) -> Result<T, FetchError> {
    let late = || io::Error::new(io::ErrorKind::TimedOut, "connecting took too long");
    let result = timeout_at(by, work).await.unwrap_or_else(|_| Err(late()));
    result.map_err(|error| FetchError { unreached: true, ..FetchError::new(error) })
}

async fn converse<S>(
    stream: S,
    request: Request<String>,
    stall: Duration,
) -> Result<(Response<hyper::body::Incoming>, JoinSet<()>), FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        http1::Builder::new().title_case_headers(true).handshake(TokioIo::new(stream)).await?;
    // 连接由单独的任务驱动；JoinSet 丢弃时会中止它
    let mut driver = JoinSet::new();
    driver.spawn(async move {
        let _ = connection.await;
    });
    let response = timeout(stall, sender.send_request(request))
        .await
        .map_err(|_| FetchError::new("the remote host did not answer in time"))??;
    Ok((response, driver))
}

/// 正在接收的响应体及长度。
pub(crate) struct Incoming {
    /// `page` 不要求有；`get` 在返回前已确认有。
    length: Option<u64>,
    body: hyper::body::Incoming,
    deadline: Instant,
    stall: Duration,
    _driver: JoinSet<()>,
}

impl Incoming {
    /// 响应头声明的 `Content-Length`。
    pub(crate) fn length(&self) -> u64 {
        self.length.unwrap_or_default()
    }

    /// 读取下一块数据；结束返回 `None`。
    pub(crate) async fn chunk(&mut self) -> Result<Option<Bytes>, FetchError> {
        loop {
            let patience = Instant::now() + self.stall;
            let (wait, reason) = if patience < self.deadline {
                (patience, "the remote host stopped sending")
            } else {
                (self.deadline, "the download took too long")
            };
            let frame = poll_fn(|context| Pin::new(&mut self.body).poll_frame(context));
            let frame = timeout_at(wait, frame).await.map_err(|_| FetchError::new(reason))?;
            let Some(frame) = frame else {
                return Ok(None);
            };
            if let Ok(data) = frame?.into_data() {
                return Ok(Some(data));
            }
        }
    }

    /// 读完响应体；超过 `max` 字节时以 `too_large` 为由失败。
    pub(crate) async fn read_to_end(
        mut self,
        max: usize,
        too_large: &str,
    ) -> Result<Vec<u8>, FetchError> {
        let mut body = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            if body.len() + chunk.len() > max {
                return Err(FetchError::new(too_large));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests;

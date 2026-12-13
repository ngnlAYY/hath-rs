//! 出站 HTTP/HTTPS 客户端（自建连接以携带 DSCP 标记、源地址与网卡绑定）。

mod dial;
mod proxy;

use std::borrow::Cow;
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
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::AbortHandle;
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
    fn new(reason: impl Into<String>) -> Self {
        Self { reason: reason.into(), status: None, unreached: false }
    }

    fn of(error: impl fmt::Display) -> Self {
        Self::new(error.to_string())
    }

    fn while_connecting(error: io::Error) -> Self {
        Self { unreached: true, ..Self::of(error) }
    }

    fn refused(status: StatusCode) -> Self {
        Self {
            status: Some(status.as_u16()),
            ..Self::new(format!("the remote host answered {status}"))
        }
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
        let mut source = error.source();
        while let Some(cause) = source {
            let _ = write!(reason, ": {cause}");
            source = cause.source();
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
        let secure = match uri.scheme_str()? {
            "http" => false,
            "https" => true,
            _ => return None,
        };
        uri.host()?;
        Some(Self { uri, secure })
    }

    /// `at` 已确认有主机名。
    fn host(&self) -> &str {
        self.uri.host().unwrap_or_default()
    }

    fn port(&self) -> u16 {
        self.uri.port_u16().unwrap_or_else(|| default_port(self.secure))
    }

    fn request(
        &self,
        headers: &[(&str, &str)],
        form: Option<&str>,
        forwarder: Option<&Proxy>,
    ) -> Result<Request<String>, FetchError> {
        let host = match self.uri.port_u16() {
            Some(port) if port != default_port(self.secure) => {
                Cow::Owned(format!("{}:{port}", self.host()))
            }
            _ => Cow::Borrowed(self.host()),
        };
        let target = if forwarder.is_some() {
            self.uri.clone()
        } else {
            self.uri
                .path_and_query()
                .cloned()
                .unwrap_or_else(|| PathAndQuery::from_static("/"))
                .into()
        };
        let mut request = Request::builder()
            .method(if form.is_some() { Method::POST } else { Method::GET })
            .uri(target)
            .header(HOST, host.as_ref())
            .header(USER_AGENT, AGENT.as_str())
            .header(ACCEPT, "*/*")
            .header(CONNECTION, "close");
        if form.is_some() {
            request = request.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        for &(name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(auth) = forwarder.and_then(Proxy::authorization) {
            request = request.header("Proxy-Authorization", auth);
        }
        request.body(form.map_or_else(String::new, str::to_owned)).map_err(FetchError::of)
    }

    fn redirected<B>(&self, response: &Response<B>) -> Option<Self> {
        let moved = matches!(
            response.status(),
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        );
        if !moved {
            return None;
        }
        let location = response.headers().get(LOCATION)?.to_str().ok()?;
        let next = if location.starts_with('/') {
            let mut parts = self.uri.clone().into_parts();
            parts.path_and_query = Some(location.parse().ok()?);
            Uri::from_parts(parts).ok()?
        } else {
            location.parse().ok()?
        };
        Self::at(next).filter(|next| next.secure == self.secure)
    }
}

fn default_port(secure: bool) -> u16 {
    if secure { 443 } else { 80 }
}

struct Driver(AbortHandle);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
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
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::trusting(roots, proxy, local)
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
            .map_err(FetchError::of)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let proxy = proxy
            .map(|url| {
                Proxy::parse(url)
                    .ok_or_else(|| FetchError::new("the proxy address is not understood"))
            })
            .transpose()?;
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
        let mut body = self.open(url, headers, form, limits, via_proxy, false).await?;
        let mut page = Vec::new();
        while let Some(chunk) = body.chunk().await? {
            if page.len() + chunk.len() > MAX_PAGE {
                return Err(FetchError::new("the page is too large"));
            }
            page.extend_from_slice(&chunk);
        }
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
        for _ in 0..=MAX_REDIRECTS {
            let (response, driver) =
                self.answer(&target, headers, form, &mut proxy, limits.stall, deadline).await?;
            if follow && let Some(next) = target.redirected(&response) {
                target = next;
                continue;
            }
            if !response.status().is_success() {
                return Err(FetchError::refused(response.status()));
            }
            let length = response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|length| length.to_str().ok()?.parse().ok());
            return Ok(Incoming {
                length,
                body: response.into_body(),
                deadline,
                stall: limits.stall,
                _driver: driver,
            });
        }
        Err(FetchError::new("the remote host redirected too many times"))
    }

    async fn answer(
        &self,
        target: &Target,
        headers: &[(&str, &str)],
        form: Option<&str>,
        proxy: &mut Option<&Proxy>,
        stall: Duration,
        deadline: Instant,
    ) -> Result<(Response<hyper::body::Incoming>, Driver), FetchError> {
        loop {
            let exchange = self.exchange(target, headers, form, *proxy, stall);
            let exchanged = timeout_at(deadline, exchange)
                .await
                .map_err(|_| FetchError::new("the request took too long"))?;
            match exchanged {
                Err(error) if error.unreached && proxy.take().is_some() => {
                    warn!("Could not connect through the proxy ({error}); connecting directly.");
                }
                exchanged => return exchanged,
            }
        }
    }

    async fn exchange(
        &self,
        target: &Target,
        headers: &[(&str, &str)],
        form: Option<&str>,
        proxy: Option<&Proxy>,
        stall: Duration,
    ) -> Result<(Response<hyper::body::Incoming>, Driver), FetchError> {
        let forwarder = proxy.filter(|proxy| !target.secure && proxy.kind == Kind::Http);
        let request = target.request(headers, form, forwarder)?;
        if !target.secure {
            let stream = within(CONNECT_TIMEOUT, self.reach(target, proxy)).await?;
            return converse(stream, request, stall).await;
        }
        let secured = async {
            let stream = self.reach(target, proxy).await?;
            let name = ServerName::try_from(target.host()).map_err(io::Error::other)?.to_owned();
            self.tls.connect(name, stream).await
        };
        converse(within(CONNECT_TIMEOUT, secured).await?, request, stall).await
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

async fn within<T>(
    limit: Duration,
    work: impl Future<Output = io::Result<T>>,
) -> Result<T, FetchError> {
    let late = || io::Error::new(io::ErrorKind::TimedOut, "connecting took too long");
    timeout(limit, work).await.unwrap_or_else(|_| Err(late())).map_err(FetchError::while_connecting)
}

async fn converse<S>(
    stream: S,
    request: Request<String>,
    stall: Duration,
) -> Result<(Response<hyper::body::Incoming>, Driver), FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        http1::Builder::new().title_case_headers(true).handshake(TokioIo::new(stream)).await?;
    let driver = Driver(
        tokio::spawn(async move {
            let _ = connection.await;
        })
        .abort_handle(),
    );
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
    _driver: Driver,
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
}

#[cfg(test)]
mod tests {
    use rustls::ServerConfig;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::fetch::integration_tests::{self as helper, LIMITS, Requests, body};

    fn identity() -> (RootCertStore, TlsAcceptor) {
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert = issued.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        (roots, TlsAcceptor::from(Arc::new(config)))
    }

    /// 一个 TLS 服务器；`via` 为它假扮的代理种类（`None` 即直连）。
    async fn serve_tls(acceptor: TlsAcceptor, via: Option<Kind>) -> (u16, Requests) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Requests::default();
        let seen = heads.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                match via {
                    Some(Kind::Http) => {
                        let head = helper::read_head(&mut socket).await;
                        seen.lock().unwrap().push(head);
                        socket
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await
                            .unwrap();
                    }
                    Some(Kind::Socks) => {
                        helper::socks_accept(&mut socket, 0).await;
                    }
                    None => {}
                }
                let Ok(mut secured) = acceptor.accept(socket).await else {
                    continue;
                };
                let head = helper::read_head(&mut secured).await;
                seen.lock().unwrap().push(head);
                secured
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret")
                    .await
                    .unwrap();
                secured.shutdown().await.unwrap();
            }
        });
        (port, heads)
    }

    async fn fetch(fetcher: &Fetcher, url: &str) -> Result<String, FetchError> {
        body(fetcher.get(url, &[], LIMITS, true).await?).await
    }

    #[test]
    fn host_header_and_scheme_validation() {
        for (url, host) in [
            ("http://files.example/x", "files.example"),
            ("http://files.example:80/x", "files.example"),
            ("https://files.example:443/x", "files.example"),
            ("http://files.example:443/x", "files.example:443"),
        ] {
            let req = Target::parse(url).unwrap().request(&[], None, None).unwrap();
            assert_eq!(req.headers()[HOST], host, "{url}");
        }
        for odd in ["ftp://files.example/x", "files.example/x", "/x", "http://", "http:///x"] {
            assert!(Target::parse(odd).is_err(), "{odd}");
        }
        let base = Target::parse("http://files.example/a").unwrap();
        for status in [
            StatusCode::MOVED_PERMANENTLY,
            StatusCode::SEE_OTHER,
            StatusCode::TEMPORARY_REDIRECT,
            StatusCode::PERMANENT_REDIRECT,
        ] {
            let r = Response::builder().status(status).header(LOCATION, "/b").body(()).unwrap();
            assert_eq!(base.redirected(&r).unwrap().uri.path(), "/b");
        }
        let no_loc = Response::builder().status(StatusCode::FOUND).body(()).unwrap();
        assert!(base.redirected(&no_loc).is_none());
        assert!(base.request(&[("Cookie", "a\nb")], None, None).is_err());
    }

    #[tokio::test]
    async fn https_direct_http_tunnel_socks5_and_unknown_issuer() {
        let (roots, acceptor) = identity();
        let trusting = |proxy: Option<String>| {
            Fetcher::trusting(roots.clone(), proxy.as_deref(), Local::default()).unwrap()
        };

        let (port, heads) = serve_tls(acceptor.clone(), None).await;
        let url = format!("https://localhost:{port}/x");
        assert_eq!(fetch(&trusting(None), &url).await.unwrap(), "secret");
        assert!(
            heads.lock().unwrap()[0]
                .starts_with(&format!("GET /x HTTP/1.1\r\nHost: localhost:{port}\r\n"))
        );

        let (tunnel, heads) = serve_tls(acceptor.clone(), Some(Kind::Http)).await;
        let fetcher = trusting(Some(format!("http://user:pass@127.0.0.1:{tunnel}")));
        assert_eq!(fetch(&fetcher, "https://localhost:8443/x").await.unwrap(), "secret");
        {
            let heads = heads.lock().unwrap();
            assert_eq!(
                heads[0],
                "CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost:8443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
            );
            assert!(!heads[1].contains("Proxy-Authorization"), "{}", heads[1]);
        }

        let (socks, _) = serve_tls(acceptor, Some(Kind::Socks)).await;
        let fetcher = trusting(Some(format!("socks5h://127.0.0.1:{socks}")));
        assert_eq!(fetch(&fetcher, "https://localhost:8443/x").await.unwrap(), "secret");

        let err = fetch(&Fetcher::new(None, Local::default()).unwrap(), &url).await.unwrap_err();
        assert!(err.to_string().contains("UnknownIssuer"), "{err}");
    }

    #[tokio::test]
    async fn mark_on_direct_and_proxy_and_connect_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = Local { dscp: 12, ..Local::default() };
        let fetcher = Fetcher::new(Some(&format!("http://127.0.0.1:{port}")), local).unwrap();

        let here = Target::parse(&format!("http://127.0.0.1:{port}/x")).unwrap();
        assert_eq!(dial::tos(fetcher.reach(&here, None).await.unwrap()), 48);
        let elsewhere = Target::parse("http://files.example/x").unwrap();
        assert_eq!(dial::tos(fetcher.reach(&elsewhere, fetcher.proxy.as_ref()).await.unwrap()), 48);

        tokio::time::pause();
        let err = within(Duration::from_millis(5), std::future::pending::<io::Result<()>>())
            .await
            .unwrap_err();
        assert!(err.unreached);
        assert!(err.to_string().contains("connecting took too long"));
    }
}

#[cfg(test)]
mod integration_tests;

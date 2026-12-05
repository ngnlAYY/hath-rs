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

    fn while_connecting(error: io::Error) -> Self {
        Self { unreached: true, ..Self::from(error) }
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

macro_rules! from_err {
    ($($ty:ty),+ $(,)?) => {
        $(impl From<$ty> for FetchError {
            fn from(error: $ty) -> Self {
                Self::new(error.to_string())
            }
        })+
    };
}

from_err!(io::Error, hyper::http::Error, rustls::Error);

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
    host: String,
    port: u16,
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
        let host = uri.host()?.to_owned();
        let port = uri.port_u16().unwrap_or_else(|| default_port(secure));
        Some(Self { uri, secure, host, port })
    }

    fn request(
        &self,
        headers: &[(&str, &str)],
        form: Option<&str>,
        absolute: bool,
        proxy_auth: Option<&str>,
    ) -> Result<Request<String>, FetchError> {
        let raw_host = self.uri.host().unwrap_or_default();
        let host: Cow<'_, str> = match self.uri.port_u16() {
            Some(port) if port != default_port(self.secure) => {
                Cow::Owned(format!("{raw_host}:{port}"))
            }
            _ => Cow::Borrowed(raw_host),
        };
        let target: Cow<'_, str> = if absolute {
            Cow::Owned(self.uri.to_string())
        } else {
            Cow::Borrowed(
                self.uri.path_and_query().map_or("/", hyper::http::uri::PathAndQuery::as_str),
            )
        };
        let mut request = Request::builder()
            .method(if form.is_some() { Method::POST } else { Method::GET })
            .uri(target.as_ref())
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
        if let Some(auth) = proxy_auth {
            request = request.header("Proxy-Authorization", auth);
        }
        Ok(request.body(form.map_or_else(String::new, str::to_owned))?)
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
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let proxy = match proxy {
            Some(url) => Some(
                Proxy::parse(url)
                    .ok_or_else(|| FetchError::new("the proxy address is not understood"))?,
            ),
            None => None,
        };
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
        let deadline = Instant::now() + limits.total;
        let mut proxy = self.proxy.as_ref().filter(|_| via_proxy);
        let mut target = Target::parse(url)?;
        for _ in 0..=MAX_REDIRECTS {
            let (response, driver) =
                self.answer(&target, headers, None, &mut proxy, limits.stall, deadline).await?;
            if let Some(next) = target.redirected(&response) {
                target = next;
                continue;
            }
            if !response.status().is_success() {
                return Err(FetchError::refused(response.status()));
            }
            let length = response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|length| length.to_str().ok()?.parse().ok())
                .ok_or_else(|| FetchError::new("the remote host did not send Content-Length"))?;
            return Ok(Incoming {
                length,
                body: Payload::of(response, driver, limits.stall, deadline),
            });
        }
        Err(FetchError::new("the remote host redirected too many times"))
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
        let deadline = Instant::now() + limits.total;
        let mut proxy = self.proxy.as_ref().filter(|_| via_proxy);
        let target = Target::parse(url)?;
        let (response, driver) =
            self.answer(&target, headers, form, &mut proxy, limits.stall, deadline).await?;
        if !response.status().is_success() {
            return Err(FetchError::refused(response.status()));
        }
        let mut body = Payload::of(response, driver, limits.stall, deadline);
        let mut page = Vec::new();
        while let Some(chunk) = body.chunk().await? {
            if page.len() + chunk.len() > MAX_PAGE {
                return Err(FetchError::new("the page is too large"));
            }
            page.extend_from_slice(&chunk);
        }
        Ok(String::from_utf8_lossy(&page).into_owned())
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
        let auth = forwarder.and_then(Proxy::authorization);
        let request = target.request(headers, form, forwarder.is_some(), auth)?;
        if !target.secure {
            let stream = within(CONNECT_TIMEOUT, self.reach(target, proxy)).await?;
            return converse(stream, request, stall).await;
        }
        let secured = async {
            let stream = self.reach(target, proxy).await?;
            let name = ServerName::try_from(target.host.clone()).map_err(io::Error::other)?;
            self.tls.connect(name, stream).await
        };
        converse(within(CONNECT_TIMEOUT, secured).await?, request, stall).await
    }

    async fn reach(&self, target: &Target, proxy: Option<&Proxy>) -> io::Result<TcpStream> {
        let (host, port) = (target.host.as_str(), target.port);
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
    length: u64,
    body: Payload,
}

impl Incoming {
    /// 响应头声明的 `Content-Length`。
    pub(crate) fn length(&self) -> u64 {
        self.length
    }

    /// 读取下一块数据；结束返回 `None`。
    pub(crate) async fn chunk(&mut self) -> Result<Option<Bytes>, FetchError> {
        self.body.chunk().await
    }
}

struct Payload {
    body: hyper::body::Incoming,
    deadline: Instant,
    stall: Duration,
    _driver: Driver,
}

impl Payload {
    fn of(
        response: Response<hyper::body::Incoming>,
        driver: Driver,
        stall: Duration,
        deadline: Instant,
    ) -> Self {
        Self { body: response.into_body(), deadline, stall, _driver: driver }
    }

    async fn chunk(&mut self) -> Result<Option<Bytes>, FetchError> {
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
    use std::sync::Mutex;

    use rustls::ServerConfig;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::fetch::integration_tests as helper;

    const LIMITS: Limits = Limits { stall: Duration::from_secs(5), total: Duration::from_secs(5) };

    type Heads = Arc<Mutex<Vec<String>>>;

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

    async fn serve_tls(acceptor: TlsAcceptor, tunnelled: bool, socks5: bool) -> (u16, Heads) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Heads::default();
        let seen = heads.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                if tunnelled {
                    let h = helper::read_head(&mut socket).await;
                    seen.lock().unwrap().push(h);
                    socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                } else if socks5 {
                    let mut g = [0; 3];
                    socket.read_exact(&mut g).await.unwrap();
                    socket.write_all(&[5, 0]).await.unwrap();
                    let mut h = [0; 5];
                    socket.read_exact(&mut h).await.unwrap();
                    let mut rest = vec![0; usize::from(h[4]) + 2];
                    socket.read_exact(&mut rest).await.unwrap();
                    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                }
                let Ok(mut secured) = acceptor.accept(socket).await else {
                    continue;
                };
                let h = helper::read_head(&mut secured).await;
                seen.lock().unwrap().push(h);
                secured
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret")
                    .await
                    .unwrap();
                secured.shutdown().await.unwrap();
            }
        });
        (port, heads)
    }

    async fn fetch(fetcher: &Fetcher, url: &str) -> Result<Vec<u8>, FetchError> {
        let mut incoming = fetcher.get(url, &[], LIMITS, true).await?;
        let mut body = Vec::new();
        while let Some(chunk) = incoming.chunk().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    #[test]
    fn host_header_and_scheme_validation() {
        for (url, host) in [
            ("http://files.example/x", "files.example"),
            ("http://files.example:80/x", "files.example"),
            ("https://files.example:443/x", "files.example"),
            ("http://files.example:443/x", "files.example:443"),
        ] {
            let req = Target::parse(url).unwrap().request(&[], None, false, None).unwrap();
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
    }

    #[tokio::test]
    async fn https_direct_http_tunnel_socks5_and_unknown_issuer() {
        let (roots, acceptor) = identity();
        let (port, heads) = serve_tls(acceptor.clone(), false, false).await;
        let fetcher = Fetcher::trusting(roots.clone(), None, Local::default()).unwrap();
        assert_eq!(
            fetch(&fetcher, &format!("https://localhost:{port}/x")).await.unwrap(),
            b"secret"
        );
        assert!(
            heads.lock().unwrap()[0]
                .starts_with(&format!("GET /x HTTP/1.1\r\nHost: localhost:{port}\r\n"))
        );

        let (tport, theads) = serve_tls(acceptor.clone(), true, false).await;
        let proxy = format!("http://user:pass@127.0.0.1:{tport}");
        let fetcher = Fetcher::trusting(roots.clone(), Some(&proxy), Local::default()).unwrap();
        assert_eq!(fetch(&fetcher, "https://localhost:8443/x").await.unwrap(), b"secret");
        {
            let h = theads.lock().unwrap();
            assert_eq!(
                h[0],
                "CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost:8443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
            );
            assert!(!h[1].contains("Proxy-Authorization"), "{}", h[1]);
        }

        let (sport, _) = serve_tls(acceptor, false, true).await;
        let sfetcher = Fetcher::trusting(
            roots,
            Some(&format!("socks5h://127.0.0.1:{sport}")),
            Local::default(),
        )
        .unwrap();
        assert_eq!(fetch(&sfetcher, "https://localhost:8443/x").await.unwrap(), b"secret");

        let untrusted = Fetcher::new(None, Local::default()).unwrap();
        let err = fetch(&untrusted, &format!("https://localhost:{port}/x")).await.unwrap_err();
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

//! 出站的 HTTP 客户端。连接是自己建的，所以出门的包从握手起就能带上标记；与官方客户端
//! 一样，每个请求用一条新连接。

mod dial;
mod proxy;

use std::error::Error;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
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

pub use self::dial::Local;
use self::proxy::{Kind, Proxy};

/// 与官方客户端相同的连接时限。连上、过代理、TLS 握手都算在里面。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// 对方让去别处取的话，最多跟这么多次；官方客户端用的是 Java 的默认值，也是这个数。
const MAX_REDIRECTS: usize = 20;

/// 一页网页最多读这么多字节。
const MAX_PAGE: usize = 1 << 20;

/// 一次请求没有成功的原因。地址里往往带着签名，所以这里面从不写地址。
#[derive(Debug)]
pub struct FetchError {
    reason: String,
    status: Option<u16>,
    /// 连接没有建起来，请求还没发出去。
    unreached: bool,
}

impl FetchError {
    fn new(reason: impl Into<String>) -> Self {
        Self { reason: reason.into(), status: None, unreached: false }
    }

    /// 建连接的时候出的岔子。
    fn while_connecting(error: io::Error) -> Self {
        Self { unreached: true, ..Self::from(error) }
    }

    /// 对方答复了，但不是成功。
    fn refused(status: StatusCode) -> Self {
        let reason = format!("the remote host answered {status}");
        Self { status: Some(status.as_u16()), ..Self::new(reason) }
    }

    /// 对方用来拒绝这次请求的 HTTP 状态码；因为别的缘故没成时是 None。
    pub fn status(&self) -> Option<u16> {
        self.status
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl Error for FetchError {}

impl From<io::Error> for FetchError {
    fn from(error: io::Error) -> Self {
        Self::new(error.to_string())
    }
}

impl From<hyper::Error> for FetchError {
    fn from(error: hyper::Error) -> Self {
        // hyper 自己的说明往往只有“读正文时出错”这一句，真正的原因在更里面
        let mut reason = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            reason.push_str(&format!(": {cause}"));
            source = cause.source();
        }
        Self::new(reason)
    }
}

impl From<hyper::http::Error> for FetchError {
    fn from(error: hyper::http::Error) -> Self {
        Self::new(error.to_string())
    }
}

impl From<rustls::Error> for FetchError {
    fn from(error: rustls::Error) -> Self {
        Self::new(error.to_string())
    }
}

/// 一次请求的两个时限。官方客户端的 FileDownloader 也是分开给的。
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// 对方这么久不发来任何数据就放弃。
    pub stall: Duration,
    /// 从发起请求到读完正文，总共最多这么久。
    pub total: Duration,
}

/// 一个请求要去的地方。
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

    /// 到这里去的请求：form 是 None 时是 GET，不然把它当作表单 POST 过去。absolute 表示请求行里
    /// 写完整的地址：经 HTTP 代理取明文地址时要这样。
    fn request(
        &self,
        headers: &[(&str, &str)],
        form: Option<&str>,
        absolute: bool,
    ) -> Result<Request<String>, FetchError> {
        // 端口是这种协议惯用的那个时不写，与官方客户端一样
        let host = match (self.uri.host().unwrap_or_default(), self.uri.port_u16()) {
            (host, Some(port)) if port != default_port(self.secure) => format!("{host}:{port}"),
            (host, _) => host.to_owned(),
        };
        let target = match self.uri.path_and_query() {
            _ if absolute => self.uri.to_string(),
            Some(path) => path.as_str().to_owned(),
            None => "/".to_owned(),
        };
        let mut request = Request::builder()
            .method(if form.is_some() { Method::POST } else { Method::GET })
            .uri(target)
            .header(HOST, host)
            .header(USER_AGENT, format!("Hentai@Home {CLIENT_VERSION}"))
            .header(ACCEPT, "*/*")
            .header(CONNECTION, "close");
        if form.is_some() {
            request = request.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        for &(name, value) in headers {
            request = request.header(name, value);
        }
        Ok(request.body(form.unwrap_or_default().to_owned())?)
    }

    /// 对方要是让去别处取，返回那个地方。与官方客户端一样，换了协议的不跟。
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
            // 同一台主机上的另一个路径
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

/// 驱动一条连接的后台任务。没有人等它的结果了，它也该停。
struct Driver(AbortHandle);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 向外发请求的 HTTP 客户端。各处共用一个：TLS 的配置、代理和本地地址的设定都在它身上。
pub struct Fetcher {
    tls: TlsConnector,
    /// 图片代理；没有设置时是 None。
    proxy: Option<Proxy>,
    local: Local,
}

impl Fetcher {
    /// proxy 是图片代理的地址，例如 socks5h://127.0.0.1:1080 或 http://127.0.0.1:8080；
    /// local 是各条连接在本机的那一头。
    pub fn new(proxy: Option<&str>, local: Local) -> Result<Self, FetchError> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::trusting(roots, proxy, local)
    }

    /// 同上，但 HTTPS 的对端要由 roots 里的证书签发。
    fn trusting(
        roots: RootCertStore,
        proxy: Option<&str>,
        local: Local,
    ) -> Result<Self, FetchError> {
        // 密钥交换只报这三组。aws-lc 还会后量子的 X25519MLKEM768，这里不报：报了它、头一个包里
        // 又不带它的那一份，偏好它的服务器会叫这边重新来过，握手多一个来回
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

    /// 发起一次 GET，对方的响应头回来后返回。与官方客户端一样，不声明正文长度的响应不收。
    ///
    /// via_proxy 表示有图片代理时走代理；与 hath-rust 一样，经代理连不上就直接去。
    pub async fn get(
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
            let body = Payload::of(response, driver, limits.stall, deadline);
            return Ok(Incoming { length, body });
        }
        Err(FetchError::new("the remote host redirected too many times"))
    }

    /// 取一页网页：form 不是 None 时把它当作表单 POST 过去。返回对方答复的那一页。
    ///
    /// 同 get 有三处不一样。网页多半不声明长度，这里照收，只是最多读 1 MiB。对方让去别处的话
    /// 不跟，当作拒绝：headers 里可以有登录用的 cookie，不能带到别处去。读回来的当作 UTF-8。
    pub async fn page(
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

    /// 发出请求，等对方的响应头，最晚等到 deadline。经代理连不上就直接去，proxy 也从此空着。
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

    /// 建一条连接，发出请求，等对方的响应头。
    async fn exchange(
        &self,
        target: &Target,
        headers: &[(&str, &str)],
        form: Option<&str>,
        proxy: Option<&Proxy>,
        stall: Duration,
    ) -> Result<(Response<hyper::body::Incoming>, Driver), FetchError> {
        // 明文的请求是整个交给 HTTP 代理去转发的：地址要写全，它要认证的话凭据也写在请求里
        let forwarder = proxy.filter(|proxy| !target.secure && proxy.kind == Kind::Http);
        let authorization = forwarder.and_then(Proxy::authorization);
        let mut headers = headers.to_vec();
        if let Some(authorization) = &authorization {
            headers.push(("Proxy-Authorization", authorization));
        }
        let request = target.request(&headers, form, forwarder.is_some())?;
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

    /// 连到目标：直连，或者经图片代理。
    async fn reach(&self, target: &Target, proxy: Option<&Proxy>) -> io::Result<TcpStream> {
        let (host, port) = (target.host.as_str(), target.port);
        let Some(proxy) = proxy else {
            return dial::dial(host, port, self.local).await;
        };
        let mut stream = dial::dial(&proxy.host, proxy.port, self.local).await?;
        match proxy.kind {
            Kind::Socks => proxy.socks5(&mut stream, host, port).await?,
            Kind::Http if target.secure => proxy.tunnel(&mut stream, host, port).await?,
            // 明文的请求直接交给代理转发，用不着隧道
            Kind::Http => {}
        }
        Ok(stream)
    }
}

/// 连接要在 limit 之内建好。
async fn within<T>(
    limit: Duration,
    work: impl Future<Output = io::Result<T>>,
) -> Result<T, FetchError> {
    let late = || io::Error::new(io::ErrorKind::TimedOut, "connecting took too long");
    timeout(limit, work).await.unwrap_or_else(|_| Err(late())).map_err(FetchError::while_connecting)
}

/// 在一条连好的连接上发出请求，等对方的响应头。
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
    let driving = tokio::spawn(async move {
        // 连接上出的错，等着响应的那一边也会看到
        let _ = connection.await;
    });
    let driver = Driver(driving.abort_handle());
    let response = timeout(stall, sender.send_request(request))
        .await
        .map_err(|_| FetchError::new("the remote host did not answer in time"))??;
    Ok((response, driver))
}

/// 一个正在到来的响应。
pub struct Incoming {
    length: u64,
    body: Payload,
}

impl Incoming {
    /// 对方声明的正文长度。正文不足这个长度就断了的话，chunk 会报错。
    pub fn length(&self) -> u64 {
        self.length
    }

    /// 正文的下一块；None 表示正文结束。
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, FetchError> {
        self.body.chunk().await
    }
}

/// 正在到来的正文，和等它的两个时限。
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

    /// 正文的下一块；None 表示正文结束。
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
            // 正文后面要是还跟着头部，用不着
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
    use tokio::net::{TcpListener, TcpSocket};
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const LIMITS: Limits = Limits { stall: Duration::from_secs(5), total: Duration::from_secs(5) };

    /// 假服务器收到的各个头部，按到达的先后排列。
    type Heads = Arc<Mutex<Vec<String>>>;

    /// 给 localhost 签一张证书，得到信任它的根，和出示它的 TLS 服务端。
    fn identity() -> (RootCertStore, TlsAcceptor) {
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = issued.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .unwrap();
        (roots, TlsAcceptor::from(Arc::new(config)))
    }

    /// 读到头部结束为止。
    async fn head(stream: &mut (impl AsyncRead + Unpin)) -> String {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(head).unwrap()
    }

    /// 一台 TLS 假服务器，不管要什么都给 "secret"。tunnelled 时它先扮演 HTTP 代理，答应打
    /// 隧道，再充当隧道那一头的主机。返回它的端口和收到的各个头部。
    async fn serve(acceptor: TlsAcceptor, tunnelled: bool) -> (u16, Heads) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Heads::default();
        let seen = heads.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                if tunnelled {
                    let asked = head(&mut socket).await;
                    seen.lock().unwrap().push(asked);
                    socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                }
                // 不信任这张证书的客户端握手到一半就走了
                let Ok(mut secured) = acceptor.accept(socket).await else {
                    continue;
                };
                let asked = head(&mut secured).await;
                seen.lock().unwrap().push(asked);
                secured
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret")
                    .await
                    .unwrap();
                secured.shutdown().await.unwrap();
            }
        });
        (port, heads)
    }

    /// 取 url，把正文读完。
    async fn fetch(fetcher: &Fetcher, url: &str) -> Result<Vec<u8>, FetchError> {
        let mut incoming = fetcher.get(url, &[], LIMITS, true).await?;
        let mut body = Vec::new();
        while let Some(chunk) = incoming.chunk().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// 一条连好的连接上，TOS 那个字节现在的值。
    fn tos(stream: TcpStream) -> u32 {
        TcpSocket::from_std_stream(stream.into_std().unwrap()).tos_v4().unwrap()
    }

    #[test]
    fn the_usual_port_is_left_out_of_the_host_header() {
        for (url, host) in [
            ("http://files.example/x", "files.example"),
            ("http://files.example:80/x", "files.example"),
            ("https://files.example:443/x", "files.example"),
            ("http://files.example:443/x", "files.example:443"),
        ] {
            let request = Target::parse(url).unwrap().request(&[], None, false).unwrap();
            assert_eq!(request.headers()[HOST], host, "{url}");
        }
    }

    #[test]
    fn only_http_and_https_addresses_are_understood() {
        for odd in ["ftp://files.example/x", "files.example/x", "/x", "http://"] {
            assert!(Target::parse(odd).is_err(), "{odd}");
        }
    }

    #[tokio::test]
    async fn an_https_address_is_fetched_over_tls() {
        let (roots, acceptor) = identity();
        let (port, heads) = serve(acceptor, false).await;
        let fetcher = Fetcher::trusting(roots, None, Local::default()).unwrap();

        let body = fetch(&fetcher, &format!("https://localhost:{port}/x")).await.unwrap();

        assert_eq!(body, b"secret");
        let heads = heads.lock().unwrap();
        assert!(heads[0].starts_with(&format!("GET /x HTTP/1.1\r\nHost: localhost:{port}\r\n")));
    }

    #[tokio::test]
    async fn an_https_address_is_reached_through_a_tunnel_of_the_http_proxy() {
        let (roots, acceptor) = identity();
        let (port, heads) = serve(acceptor, true).await;
        let proxy = format!("http://127.0.0.1:{port}");
        let fetcher = Fetcher::trusting(roots, Some(&proxy), Local::default()).unwrap();

        let body = fetch(&fetcher, "https://localhost:8443/x").await.unwrap();

        assert_eq!(body, b"secret");
        let heads = heads.lock().unwrap();
        assert_eq!(heads[0], "CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost:8443\r\n\r\n");
        assert!(heads[1].starts_with("GET /x HTTP/1.1\r\nHost: localhost:8443\r\n"));
    }

    #[tokio::test]
    async fn the_proxy_s_user_name_and_password_go_with_the_tunnel_and_not_into_it() {
        let (roots, acceptor) = identity();
        let (port, heads) = serve(acceptor, true).await;
        let proxy = format!("http://user:pass@127.0.0.1:{port}");
        let fetcher = Fetcher::trusting(roots, Some(&proxy), Local::default()).unwrap();

        let body = fetch(&fetcher, "https://localhost:8443/x").await.unwrap();

        assert_eq!(body, b"secret");
        let heads = heads.lock().unwrap();
        assert_eq!(
            heads[0],
            "CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost:8443\r\n\
             Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
        assert!(!heads[1].contains("Proxy-Authorization"), "{}", heads[1]);
    }

    #[tokio::test]
    async fn a_certificate_that_nobody_vouches_for_is_refused() {
        let (_, acceptor) = identity();
        let (port, heads) = serve(acceptor, false).await;
        let fetcher = Fetcher::new(None, Local::default()).unwrap();

        let error = fetch(&fetcher, &format!("https://localhost:{port}/x")).await.unwrap_err();

        assert!(error.to_string().contains("UnknownIssuer"), "{error}");
        assert!(heads.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_mark_is_on_the_connection_whether_it_goes_to_the_host_or_to_the_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = Local { dscp: 12, ..Local::default() };
        let fetcher = Fetcher::new(Some(&format!("http://127.0.0.1:{port}")), local).unwrap();

        let here = Target::parse(&format!("http://127.0.0.1:{port}/x")).unwrap();
        assert_eq!(tos(fetcher.reach(&here, None).await.unwrap()), 48);

        let elsewhere = Target::parse("http://files.example/x").unwrap();
        let proxy = fetcher.proxy.as_ref();
        assert_eq!(tos(fetcher.reach(&elsewhere, proxy).await.unwrap()), 48);
    }
}

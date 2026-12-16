//! Server 面对真实 TLS 与 HTTP/3 连接时的端到端行为测试；server 里的单元测试也用这里的辅助函数搭服务。

use std::fs::{self, File};
use std::future::{Future, poll_fn};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use crate::cache::Cache;
use crate::fetch::{Fetcher, Local};
use crate::http::{Context, LocalLimits, MetricsAccess, Server};
use crate::metrics::Metrics;
use crate::rpc::RpcClient;
use crate::rpc::mock::closed_at;
use h3::error::{Code, StreamError};
use hath_protocol::hvfile::HvFile;
use hath_protocol::settings::{Settings, unix_now};
use hath_protocol::sign::{Credentials, sha1_hex};
use hyper::body::{Buf, Bytes};
use hyper::{Request, Response, StatusCode};
use parking_lot::{Mutex, RwLock};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

const ID: u32 = 12345;
pub(crate) const KEY: &str = "abcdefghij0123456789";

/// 收下本线程里发出的日志（含 debug）；守卫放掉就不收了。
#[derive(Clone, Default)]
pub(crate) struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    pub(crate) fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        // tracing 只登记着一个分发器时，按头一个碰到调用点的线程算兴趣并缓存：那个线程没装订阅者，
        // 这里要收的日志就一直收不到了。常驻一个同样收 debug、收了就扔的分发器，不让它走这条捷径
        static KEEPER: OnceLock<tracing::Dispatch> = OnceLock::new();
        let fmt =
            || tracing_subscriber::fmt().with_max_level(tracing::Level::DEBUG).with_ansi(false);
        KEEPER.get_or_init(|| fmt().with_writer(io::sink).finish().into());
        let logs = Self::default();
        let sink = logs.clone();
        let subscriber = fmt().with_writer(move || sink.clone()).finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    pub(crate) fn has(&self, text: &str) -> bool {
        String::from_utf8_lossy(&self.0.lock()).contains(text)
    }

    pub(crate) async fn eventually_has(&self, text: &str) {
        eventually(text, || self.has(text)).await;
    }
}

/// 新签一张 hath.network 的自签证书，连同装着它的证书包。
fn issue() -> (CertificateDer<'static>, Vec<u8>) {
    let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
    let certificate = issued.cert.der().clone();
    let p12 =
        p12::PFX::new(&certificate, &issued.signing_key.serialize_der(), None, KEY, "hath.network")
            .unwrap()
            .to_der();
    (certificate, p12)
}

/// 搭服务用的证书：同一个测试进程里共用一张，省得每回现签。
fn issued() -> &'static (CertificateDer<'static>, Vec<u8>) {
    static ISSUED: OnceLock<(CertificateDer<'static>, Vec<u8>)> = OnceLock::new();
    ISSUED.get_or_init(issue)
}

/// 回环上 host 这个地址、连不进去的端口。
fn closed(host: u8) -> SocketAddr {
    closed_at(Ipv4Addr::new(127, 0, 0, host))
}

/// 访客从 127.0.0.1 连进来，不是 RPC 服务器。
pub(crate) fn rpc_elsewhere() -> SocketAddr {
    closed(2)
}

fn response(declared: usize, body: &[u8]) -> Vec<u8> {
    [format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n").as_bytes(), body].concat()
}

/// 假的上游：一个连接一个连接地接，读完请求头、计数，再连同请求头交给 serve 去回话。
async fn upstream<F, Fut>(serve: F) -> (SocketAddr, Arc<AtomicUsize>)
where
    F: Fn(TcpStream, String) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            serve(socket, String::from_utf8_lossy(&head).into_owned()).await;
        }
    });
    (address, hits)
}

/// 每回都说要发 declared 字节、实际发出 body 就断开的上游。
pub(crate) async fn answering_with(declared: usize, body: &[u8]) -> (SocketAddr, Arc<AtomicUsize>) {
    let reply = response(declared, body);
    upstream(move |mut socket, _| {
        let reply = reply.clone();
        async move { socket.write_all(&reply).await.unwrap() }
    })
    .await
}

pub(crate) async fn answering(body: &[u8]) -> SocketAddr {
    answering_with(body.len(), body).await.0
}

pub(crate) fn store(cache_dir: &Path, content: &str) -> HvFile {
    let fileid = format!("{}-{}-jpg", sha1_hex(content), content.len());
    let file = HvFile::parse(&fileid).unwrap();
    let path = file.local_path(cache_dir);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    file
}

fn signed(lines: &[&str]) -> Vec<u8> {
    let data: String = lines.iter().map(|line| format!("\n{line}")).collect();
    format!("OK-1-{}{data}", sha1_hex(&format!("1-{KEY}{data}"))).into_bytes()
}

pub(crate) struct Fixture {
    pub(crate) server: Server,
    pub(crate) certificate: CertificateDer<'static>,
    temp: TempDir,
    start_downloader: Arc<Notify>,
    http3: Option<SocketAddr>,
}

#[derive(Default)]
pub(crate) struct Setup {
    pub(crate) hide_server_header: bool,
    pub(crate) proxy: Option<String>,
    pub(crate) metrics_access: Option<MetricsAccess>,
    pub(crate) sni_strict: bool,
    pub(crate) http3: bool,
    pub(crate) http3_tos: u32,
    pub(crate) max_filesize: Option<u64>,
    /// 换掉发给服务的证书包。
    pub(crate) p12: Option<Vec<u8>>,
}

pub(crate) async fn try_bind(
    cache_dir: &Path,
    files: &[HvFile],
    rpc: SocketAddr,
    setup: Setup,
) -> io::Result<Fixture> {
    let ranges: Vec<String> = files.iter().map(|f| format!("{:04x}", f.static_range())).collect();
    let mut settings = Settings::default();
    settings.apply("static_ranges", &ranges.join(";")).unwrap();
    settings.apply("rpc_server_ip", &rpc.ip().to_string()).unwrap();
    settings.apply("rpc_server_port", &rpc.port().to_string()).unwrap();
    if let Some(limit) = setup.max_filesize {
        settings.apply("max_allowed_filesize", &limit.to_string()).unwrap();
    }
    let cache = Arc::new(Cache::open(cache_dir, &settings).unwrap());
    let settings = Arc::new(RwLock::new(settings));
    let credentials = Credentials::new(ID, KEY).unwrap();
    let fetcher = Arc::new(Fetcher::new(setup.proxy.as_deref(), Local::default()).unwrap());
    let rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));
    let (certificate, p12) = issued().clone();
    let (temp, start_downloader) = (tempfile::tempdir().unwrap(), Arc::new(Notify::new()));
    let quic = if setup.http3 { Some(UdpSocket::bind("127.0.0.1:0").await.unwrap()) } else { None };
    if let Some(socket) = &quic {
        socket.set_tos_v4(setup.http3_tos).unwrap();
    }
    let http3 = quic.as_ref().map(|socket| socket.local_addr().unwrap());
    let context = Context {
        credentials,
        settings,
        cache,
        rpc,
        fetcher,
        temp_dir: temp.path().to_owned(),
        start_downloader: start_downloader.clone(),
        server_header: !setup.hide_server_header,
        sni_strict: setup.sni_strict,
        metrics: Arc::new(Metrics::new()),
        metrics_access: setup.metrics_access.unwrap_or(MetricsAccess::Nobody),
        limits: LocalLimits::default(),
        quic,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = Server::start(listener, &setup.p12.unwrap_or(p12), context)?;
    Ok(Fixture { server, certificate, temp, start_downloader, http3 })
}

pub(crate) async fn bind_with(
    cache_dir: &Path,
    files: &[HvFile],
    rpc: SocketAddr,
    setup: Setup,
) -> Fixture {
    try_bind(cache_dir, files, rpc, setup).await.unwrap()
}

/// 绑好就放行所有访客的服务（bind_with 绑好的还停在启动阶段，只让 RPC 服务器连进来）。
pub(crate) async fn start(
    cache_dir: &Path,
    files: &[HvFile],
    rpc: SocketAddr,
    setup: Setup,
) -> Fixture {
    let fixture = bind_with(cache_dir, files, rpc, setup).await;
    fixture.server.allow_normal_connections();
    fixture
}

/// 缓存里没有 content 这个文件、要到 origin 去取的服务；它的 RPC 服务器就在访客那里。
async fn relaying(content: &str, origin: SocketAddr, setup: Setup) -> (TempDir, HvFile, Fixture) {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), content);
    fs::remove_file(file.local_path(dir.path())).unwrap();
    let rpc = answering(&signed(&[&format!("http://{origin}/whatever")])).await;
    let fixture = start(dir.path(), &[file], rpc, setup).await;
    (dir, file, fixture)
}

struct Reply {
    status: String,
    headers: Vec<String>,
    body: Vec<u8>,
    resumed: bool,
}

impl Reply {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }

    fn has(&self, header: &str) -> bool {
        self.headers.iter().any(|line| line == header)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find_map(|line| {
            let (key, value) = line.split_once(": ")?;
            key.eq_ignore_ascii_case(name).then_some(value)
        })
    }
}

fn client_config(trusted: &CertificateDer<'static>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn visitor(trusted: &CertificateDer<'static>) -> TlsConnector {
    TlsConnector::from(Arc::new(client_config(trusted)))
}

/// headers 是若干行，每行以 \r\n 结尾。
fn request(method: &str, target: &str, headers: &str) -> String {
    format!("{method} {target} HTTP/1.1\r\nHost: hath.network\r\n{headers}\r\n")
}

async fn exchange(visitor: &TlsConnector, server: SocketAddr, request: &str) -> io::Result<Reply> {
    let name = ServerName::try_from("hath.network").unwrap();
    let mut tls = visitor.connect(name, TcpStream::connect(server).await?).await?;
    tls.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;
    let split = response.windows(4).position(|window| window == b"\r\n\r\n").unwrap();
    let mut lines =
        std::str::from_utf8(&response[..split]).unwrap().split("\r\n").map(str::to_owned);
    Ok(Reply {
        status: lines.next().unwrap(),
        headers: lines.collect(),
        body: response[split + 4..].to_vec(),
        resumed: tls.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed),
    })
}

async fn send(fixture: &Fixture, method: &str, target: &str, headers: &str) -> Reply {
    let (visitor, address) = (visitor(&fixture.certificate), fixture.server.local_addr());
    exchange(&visitor, address, &request(method, target, headers)).await.unwrap()
}

async fn get(fixture: &Fixture, target: &str) -> Reply {
    send(fixture, "GET", target, "").await
}

fn spawn_get(fixture: &Fixture, target: &str) -> JoinHandle<Reply> {
    let (visitor, address) = (visitor(&fixture.certificate), fixture.server.local_addr());
    let request = request("GET", target, "");
    tokio::spawn(async move { exchange(&visitor, address, &request).await.unwrap() })
}

fn file_url(file: &HvFile) -> String {
    let time = unix_now();
    let signature = sha1_hex(&format!("{time}-{file}-{KEY}-hotlinkthis"));
    format!("/h/{file}/keystamp={time}-{};fileindex=1;xres=org/x.jpg", &signature[..10])
}

fn command_url(command: &str, additional: &str) -> String {
    let time = unix_now();
    let key = sha1_hex(&format!("hentai@home-servercmd-{command}-{additional}-{ID}-{time}-{KEY}"));
    format!("/servercmd/{command}/{additional}/{time}/{key}")
}

fn speed_test_url(size: u32) -> String {
    let time = unix_now();
    let key = sha1_hex(&format!("hentai@home-speedtest-{size}-{time}-{ID}-{KEY}"));
    format!("/t/{size}/{time}/{key}")
}

pub(crate) async fn eventually(what: &str, settled: impl Fn() -> bool) {
    for _ in 0..2500 {
        if settled() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("{what} never happened");
}

async fn downloads_settled(fixture: &Fixture) {
    eventually("temp empty", || fs::read_dir(fixture.temp.path()).unwrap().next().is_none()).await;
}

fn quic_visitor(trusted: &CertificateDer<'static>, protocol: &[u8]) -> quinn::Endpoint {
    let mut config = client_config(trusted);
    config.alpn_protocols = vec![protocol.to_vec()];
    config.enable_early_data = true;
    let mut client =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    // 收的窗口开小些：响应稍大一点就得停在半路，等访客来取
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(100_000u32.into());
    client.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    endpoint.set_default_client_config(client);
    endpoint
}

type Asked = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

struct Http3 {
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Http3 {
    async fn open(
        visitor: &quinn::Endpoint,
        fixture: &Fixture,
    ) -> Result<Self, quinn::ConnectionError> {
        let connecting = visitor.connect(fixture.http3.unwrap(), "hath.network").unwrap();
        Ok(Self::over(connecting.await?).await)
    }

    async fn over(connection: quinn::Connection) -> Self {
        let (mut driver, requests) =
            h3::client::new(h3_quinn::Connection::new(connection)).await.unwrap();
        tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
        Self { requests }
    }

    async fn ask(&mut self, target: &str) -> Result<(Response<()>, Asked), StreamError> {
        let request = Request::get(format!("https://hath.network{target}")).body(()).unwrap();
        let mut stream = self.requests.send_request(request).await?;
        // 服务端收下请求头就叫访客别再发了，这时再收尾可能已被拒
        let _ = stream.finish().await;
        Ok((stream.recv_response().await?, stream))
    }

    async fn get(&mut self, target: &str) -> Result<Response<Vec<u8>>, StreamError> {
        let (head, mut stream) = self.ask(target).await?;
        let body = rest(&mut stream).await?;
        Ok(head.map(|()| body))
    }
}

async fn rest(stream: &mut Asked) -> Result<Vec<u8>, StreamError> {
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(body)
}

#[tokio::test]
async fn cached_files_headers_ranges_and_conditional_requests() {
    let dir = tempfile::tempdir().unwrap();
    let big = "0123456789".repeat(20_000);
    let (big_file, small_file) = (store(dir.path(), &big), store(dir.path(), "0123456789"));
    let corrupt = store(dir.path(), "abcdefghij");
    let path = corrupt.local_path(dir.path());
    fs::write(&path, "abcdefghi0").unwrap();
    // 最近改过的文件启动时就当是刚访问过；要它算“头一回被要”，得是很久没动过的
    let last_week = SystemTime::now() - Duration::from_secs(8 * 24 * 3600);
    File::open(&path).unwrap().set_modified(last_week).unwrap();
    let files = [big_file, small_file, corrupt];
    let fixture = start(dir.path(), &files, rpc_elsewhere(), Setup::default()).await;
    let (big_url, small_url) = (file_url(&big_file), file_url(&small_file));

    // 缓存里的文件头一回被要时校验：损坏的照发，发完删掉
    assert_eq!(get(&fixture, &file_url(&corrupt)).await.text(), "abcdefghi0");
    eventually("the corrupt file is deleted", || !path.exists()).await;

    let reply = get(&fixture, &big_url).await;
    assert_eq!((reply.status.as_str(), reply.text()), ("HTTP/1.1 200 OK", big.as_str()));
    let etag = format!("\"{}\"", &sha1_hex(&big)[..8]);
    for header in [
        "Server: Genetic Lifeform and Distributed Open Server 1.6.6",
        "Connection: close",
        "Content-Type: image/jpeg",
        "Cache-Control: public, max-age=31536000, immutable",
        "Content-Length: 200000",
        "Accept-Ranges: bytes",
        format!("Etag: {etag}").as_str(),
    ] {
        assert!(reply.has(header), "{header} missing from {:?}", reply.headers);
    }
    assert!(reply.header("Date").is_some());

    // 中间一段；带着对得上的 If-Range 续传尾巴
    let middle = send(&fixture, "GET", &big_url, "Range: bytes=150005-150014\r\n").await;
    assert_eq!(middle.status, "HTTP/1.1 206 Partial Content");
    assert_eq!(middle.text(), "5678901234");
    assert!(middle.has("Content-Range: bytes 150005-150014/200000"));
    assert!(middle.has("Content-Length: 10"));
    assert!(middle.has("Content-Disposition: inline; filename=\"x.jpg\""));
    let resumed = format!("Range: bytes=199997-\r\nIf-Range: {etag}\r\n");
    let tail = send(&fixture, "GET", &big_url, &resumed).await;
    assert_eq!(tail.header("Content-Range"), Some("bytes 199997-199999/200000"));
    assert_eq!(tail.text(), "789");
    let head = send(&fixture, "HEAD", &small_url, "").await;
    assert!(head.has("Content-Length: 10") && head.body.is_empty());

    // 要不到的范围、对不上的 If-Range：整个文件照发
    for headers in ["Range: bytes=10-\r\n", "Range: bytes=2-5\r\nIf-Range: \"ffffffff\"\r\n"] {
        let reply = send(&fixture, "GET", &small_url, headers).await;
        assert_eq!((reply.status.as_str(), reply.text()), ("HTTP/1.1 200 OK", "0123456789"));
        assert!(reply.header("Content-Range").is_none());
    }
    let small_etag = format!("\"{}\"", &sha1_hex("0123456789")[..8]);
    let matching = format!("If-None-Match: {small_etag}\r\n");
    let unchanged = send(&fixture, "GET", &small_url, &matching).await;
    assert_eq!(unchanged.status, "HTTP/1.1 304 Not Modified");
    assert!(unchanged.body.is_empty() && unchanged.has(&format!("Etag: {small_etag}")));
    assert!(unchanged.header("Content-Length").is_none());
    let changed = send(&fixture, "GET", &small_url, "If-None-Match: \"ffffffff\"\r\n").await;
    assert_eq!(changed.status, "HTTP/1.1 200 OK");

    // 不发 Server 头的服务。HEAD 和只要一段的请求没发整个文件，不占首次校验的名额；
    // Range 要的正好是整个文件也校验
    let dir = tempfile::tempdir().unwrap();
    let corrupt = store(dir.path(), "0123456789");
    let path = corrupt.local_path(dir.path());
    fs::write(&path, "0123456780").unwrap();
    File::open(&path).unwrap().set_modified(last_week).unwrap();
    let setup = Setup { hide_server_header: true, ..Setup::default() };
    let anonymous = start(dir.path(), &[corrupt], rpc_elsewhere(), setup).await;
    assert!(send(&anonymous, "HEAD", &file_url(&corrupt), "").await.has("Content-Length: 10"));
    let part = send(&anonymous, "GET", &file_url(&corrupt), "Range: bytes=0-4\r\n").await;
    assert_eq!(part.text(), "01234");
    let reply = send(&anonymous, "GET", &file_url(&corrupt), "Range: bytes=0-9\r\n").await;
    assert_eq!((reply.text(), reply.header("Server")), ("0123456780", None));
    eventually("the corrupt file is deleted", || !path.exists()).await;
}

#[tokio::test]
async fn static_routes_errors_and_speed_test() {
    let (logs, _guard) = Logs::capture();
    let dir = tempfile::tempdir().unwrap();
    let (file, locked) = (store(dir.path(), "0123456789"), store(dir.path(), "locked"));
    fs::set_permissions(locked.local_path(dir.path()), fs::Permissions::from_mode(0o000)).unwrap();
    let fixture = start(dir.path(), &[file, locked], rpc_elsewhere(), Setup::default()).await;

    let forbidden = get(&fixture, &file_url(&file).replace("keystamp=", "keystamp=1")).await;
    assert_eq!(forbidden.status, "HTTP/1.1 403 Forbidden");
    assert_eq!(forbidden.text(), "An error has occurred. (403)");
    assert!(forbidden.has("Content-Type: text/html; charset=ISO-8859-1"));
    assert!(forbidden.header("Cache-Control").is_none());
    assert!(forbidden.header("Content-Disposition").is_none());
    logs.eventually_has("Code=403 Bytes=28 GET /h/").await;

    fs::remove_file(file.local_path(dir.path())).unwrap();
    let missing = get(&fixture, &file_url(&file)).await;
    assert_eq!(missing.status, "HTTP/1.1 404 Not Found");
    assert_eq!(missing.text(), "An error has occurred. (404)");
    // 缓存里的文件打不开：500（root 照样打得开，那就不测）
    if File::open(locked.local_path(dir.path())).is_err() {
        let reply = get(&fixture, &file_url(&locked)).await;
        assert_eq!(reply.status, "HTTP/1.1 500 Internal Server Error");
    }

    let speed = get(&fixture, &speed_test_url(150_000)).await;
    assert!(speed.has("Content-Length: 150000") && speed.body.len() == 150_000);
    let robots = get(&fixture, "/robots.txt").await;
    assert_eq!(robots.text(), "User-agent: *\nDisallow: /");
    assert!(robots.has("Content-Type: text/plain; charset=ISO-8859-1"));
    assert!(robots.header("Alt-Svc").is_none(), "Alt-Svc without HTTP/3");
    let favicon = get(&fixture, "/favicon.ico").await;
    assert_eq!(favicon.status, "HTTP/1.1 301 Moved Permanently");
    assert!(favicon.has("Location: https://e-hentai.org/favicon.ico") && favicon.body.is_empty());
    let post = send(&fixture, "POST", "/robots.txt", "").await;
    assert_eq!(post.status, "HTTP/1.1 405 Method Not Allowed");
    assert!(post.has("Allow: GET,HEAD") && post.text() == "An error has occurred. (405)");
    logs.eventually_has("Code=405 Bytes=28 POST /robots.txt").await;

    // 请求行都不成样子：回 400，连接就此作罢
    let address = fixture.server.local_addr();
    let garbled = exchange(&visitor(&fixture.certificate), address, "GARBAGE\r\n\r\n").await;
    assert_eq!(garbled.unwrap().status, "HTTP/1.1 400 Bad Request");
    logs.eventually_has("Connection from 127.0.0.1 ended early").await;
}

#[tokio::test]
async fn upstream_relay_keeps_valid_files_and_drops_corrupt_ones() {
    // 正常回源：转发给访客，存进缓存（权限和普通文件一样），记进指标
    let content = "0123456789".repeat(20_000);
    let origin = answering(content.as_bytes()).await;
    let setup = Setup { metrics_access: Some(MetricsAccess::OwnNetwork), ..Setup::default() };
    let (dir, file, fixture) = relaying(&content, origin, setup).await;
    let reply = get(&fixture, &file_url(&file)).await;
    assert_eq!((reply.status.as_str(), reply.text()), ("HTTP/1.1 200 OK", content.as_str()));
    assert!(reply.has("Cache-Control: public, max-age=31536000, immutable"));
    downloads_settled(&fixture).await;
    let path = file.local_path(dir.path());
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    let ordinary = dir.path().join("ordinary");
    fs::write(&ordinary, "").unwrap();
    let mode = |path| fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode(&path), mode(&ordinary));
    let metrics = get(&fixture, "/metrics").await;
    for line in [
        "hath_cache_sent_size_bytes_total{version=\"HTTP/1.1\"} 200000",
        "hath_cache_received_total 1",
        "hath_cache_received_size_bytes_total 200000",
        "hath_cache_received_duration_seconds_count{phase=\"FetchUrl\"} 1",
        "hath_cache_received_duration_seconds_count{phase=\"Download\"} 1",
    ] {
        assert!(metrics.text().lines().any(|each| each == line), "{line}");
    }

    // 上游内容损坏：照发但不入缓存，下回还向上游要
    let (corrupt, hits) = answering_with(10, b"0123456780").await;
    let (dir, small, fixture) = relaying("0123456789", corrupt, Setup::default()).await;
    assert_eq!(get(&fixture, &file_url(&small)).await.text(), "0123456780");
    downloads_settled(&fixture).await;
    assert!(!small.local_path(dir.path()).exists());
    get(&fixture, &file_url(&small)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn upstream_relay_gives_up_on_wrong_lengths_and_broken_transfers() {
    let (logs, _guard) = Logs::capture();
    // 上游长度不符或超出上限：502
    let short = answering(b"too short").await;
    for setup in [Setup::default(), Setup { max_filesize: Some(4), ..Setup::default() }] {
        let (_dir, small, fixture) = relaying("0123456789", short, setup).await;
        assert_eq!(get(&fixture, &file_url(&small)).await.status, "HTTP/1.1 502 Bad Gateway");
    }

    // 上游中途断流、重试也不完整：回源 3 次，最后不入缓存
    let (cut, hits) = answering_with(10, b"0123").await;
    let (dir, small, fixture) = relaying("0123456789", cut, Setup::default()).await;
    let request = request("GET", &file_url(&small), "");
    let _ = exchange(&visitor(&fixture.certificate), fixture.server.local_addr(), &request).await;
    downloads_settled(&fixture).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert!(!small.local_path(dir.path()).exists());
    logs.eventually_has("is incomplete, and will not be stored").await;

    // HTTP/3 上也一样断在半路：流被作废，访客不会把残缺的当成完整的收下
    let (cut, _) = answering_with(10, b"0123").await;
    let setup = Setup { http3: true, ..Setup::default() };
    let (_dir, small, fixture) = relaying("0123456789", cut, setup).await;
    let visitor = quic_visitor(&fixture.certificate, b"h3");
    let mut http3 = Http3::open(&visitor, &fixture).await.unwrap();
    let cut_short = http3.get(&file_url(&small)).await;
    let reset = matches!(
        cut_short,
        Err(StreamError::RemoteTerminate { code: Code::H3_INTERNAL_ERROR, .. })
    );
    assert!(reset, "{cut_short:?}");
}

#[tokio::test]
async fn visitors_share_one_download_and_the_last_attempt_skips_the_proxy() {
    // 几个访客同时要同一个文件：只向上游要一回，各自都收全
    let content = "0123456789".repeat(20_000);
    let gates: [Arc<Notify>; 4] = Default::default();
    let [first_asked, send_first, first_sent, send_second] = gates.clone();
    let (origin, asked) = upstream({
        let body = content.clone().into_bytes();
        move |mut socket, _| {
            let [first_asked, send_first, first_sent, send_second] = gates.clone();
            let (half, length) = (body.len() / 2, body.len());
            let (head, second) = (response(length, &body[..half]), body[half..].to_vec());
            async move {
                first_asked.notify_one();
                send_first.notified().await;
                socket.write_all(&head).await.unwrap();
                first_sent.notify_one();
                send_second.notified().await;
                socket.write_all(&second).await.unwrap();
            }
        }
    })
    .await;
    let (dir, file, fixture) = relaying(&content, origin, Setup::default()).await;
    let url = file_url(&file);
    let r1 = spawn_get(&fixture, &url);
    first_asked.notified().await;
    let r2 = spawn_get(&fixture, &url);
    tokio::time::sleep(Duration::from_millis(20)).await;
    send_first.notify_one();
    first_sent.notified().await;
    let r3 = spawn_get(&fixture, &url);
    tokio::time::sleep(Duration::from_millis(20)).await;
    send_second.notify_one();
    for reply in [r1.await.unwrap(), r2.await.unwrap(), r3.await.unwrap()] {
        assert_eq!((reply.status.as_str(), reply.text()), ("HTTP/1.1 200 OK", content.as_str()));
    }
    downloads_settled(&fixture).await;
    assert_eq!(fs::read_to_string(file.local_path(dir.path())).unwrap(), content);
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // 经代理的几回都断在半路，最后一回直连取全
    let direct = answering(content.as_bytes()).await;
    let (proxy, forwarded) = answering_with(content.len(), &content.as_bytes()[..100_000]).await;
    let setup = Setup { proxy: Some(format!("http://{proxy}")), ..Setup::default() };
    let (dir, file, fixture) = relaying(&content, direct, setup).await;
    assert_eq!(get(&fixture, &file_url(&file)).await.text(), content);
    downloads_settled(&fixture).await;
    assert_eq!(fs::read_to_string(file.local_path(dir.path())).unwrap(), content);
    assert_eq!(forwarded.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn startup_gate_server_commands_and_certificate_renewal() {
    let (logs, _guard) = Logs::capture();
    let dir = tempfile::tempdir().unwrap();
    let robots = request("GET", "/robots.txt", "");
    let ask = async |fixture: &Fixture, trusted: &CertificateDer<'static>| {
        exchange(&visitor(trusted), fixture.server.local_addr(), &robots).await
    };

    // 启动阶段只有 RPC 服务器连得进来，放行之后谁都行；不说 TLS 的好好收场
    let gated = bind_with(dir.path(), &[], rpc_elsewhere(), Setup::default()).await;
    assert!(ask(&gated, &gated.certificate).await.is_err());
    gated.server.allow_normal_connections();
    assert!(ask(&gated, &gated.certificate).await.is_ok());
    let mut plain = TcpStream::connect(gated.server.local_addr()).await.unwrap();
    plain.write_all(robots.as_bytes()).await.unwrap();
    let _ = plain.read(&mut [0; 16]).await;
    logs.eventually_has("TLS handshake with 127.0.0.1 failed").await;

    // 指令只听 RPC 服务器的
    assert_eq!(get(&gated, &command_url("still_alive", "")).await.status, "HTTP/1.1 403 Forbidden");
    let (renewed, renewed_p12) = issue();
    let (rpc_server, _) = upstream(move |mut socket, head| {
        let body = if head.contains("act=get_cert") { renewed_p12.clone() } else { signed(&[]) };
        async move { socket.write_all(&response(body.len(), &body)).await.unwrap() }
    })
    .await;
    let rpc = bind_with(dir.path(), &[], rpc_server, Setup::default()).await;
    assert!(ask(&rpc, &rpc.certificate).await.is_ok());
    for (command, answer) in [
        ("still_alive", "I feel FANTASTIC and I'm still alive"),
        ("nonsense", "INVALID_COMMAND"),
        ("refresh_settings", ""),
        ("start_downloader", ""),
    ] {
        let reply = get(&rpc, &command_url(command, "")).await;
        assert_eq!((reply.status.as_str(), reply.text()), ("HTTP/1.1 200 OK", answer), "{command}");
    }
    tokio::time::timeout(Duration::from_secs(1), rpc.start_downloader.notified()).await.unwrap();
    assert_eq!(get(&rpc, &command_url("speed_test", "testsize=100")).await.body.len(), 100);

    // threaded_proxy_test：拉三回测速数据，拉够了才算数
    let speedy = answering(&[0; 1000]).await.port();
    let test = |port: u16, size: u32| {
        let test =
            format!("hostname=127.0.0.1;protocol=http;port={port};testsize={size};testcount=3");
        command_url("threaded_proxy_test", &format!("{test};testtime=1;testkey=k"))
    };
    assert!(get(&rpc, &test(speedy, 1000)).await.text().starts_with("OK:3-"));
    assert_eq!(get(&rpc, &test(speedy, 1001)).await.text(), "OK:0-0");
    assert_eq!(get(&rpc, &test(closed(1).port(), 1000)).await.text(), "OK:0-0");

    // refresh_certs 换上新证书：认新证书的握得上手，只认旧证书的不行
    assert!(ask(&rpc, &renewed).await.is_err());
    assert_eq!(get(&rpc, &command_url("refresh_certs", "")).await.status, "HTTP/1.1 200 OK");
    assert!(ask(&rpc, &renewed).await.is_ok() && ask(&rpc, &rpc.certificate).await.is_err());
    logs.eventually_has("Installed the newly issued certificate.").await;

    // 不再接连接：stopped_listening 等到真的不接了才返回；放掉 Server 端口也就关了
    let waiting = tokio::time::timeout(Duration::from_millis(10), rpc.server.stopped_listening());
    assert!(waiting.await.is_err());
    rpc.server.stop_listening();
    tokio::time::timeout(Duration::from_secs(5), rpc.server.stopped_listening()).await.unwrap();
    let address = gated.server.local_addr();
    drop(gated);
    // 别的测试正好在起子进程时，子进程手里还有一份监听套接字，到它 exec 端口才真的关上
    let closing = async {
        while TcpStream::connect(address).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), closing).await.unwrap();
}

/// 一秒一秒地拨时钟，直到日志里出现 text：服务那头什么时候真的动起来、什么时候在等，不由时钟说了算。
async fn ticking_until(logs: &Logs, text: &str) {
    for _ in 0..300 {
        if logs.has(text) {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("{text} was never logged");
}

/// 时钟停着：谁都不动的时候时间自己往前跳，到时限的连接就被收掉。
#[tokio::test(start_paused = true)]
async fn silent_and_stalled_connections_are_closed() {
    let (logs, _guard) = Logs::capture();
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_elsewhere(), Setup::default()).await;
    let _silent = TcpStream::connect(fixture.server.local_addr()).await.unwrap();
    ticking_until(&logs, "TLS handshake with 127.0.0.1 timed out").await;

    // 请求发出去就不再收：缓冲区灌满之后，正文再没人来取
    let name = ServerName::try_from("hath.network").unwrap();
    let stream = TcpStream::connect(fixture.server.local_addr()).await.unwrap();
    let mut tls = visitor(&fixture.certificate).connect(name, stream).await.unwrap();
    tls.write_all(request("GET", &speed_test_url(100_000_000), "").as_bytes()).await.unwrap();
    ticking_until(&logs, "Connection from 127.0.0.1 stalled; closing it").await;
}

async fn handshake_failure(fixture: &Fixture, host: &'static str) -> Option<rustls::Error> {
    let stream = TcpStream::connect(fixture.server.local_addr()).await.unwrap();
    let name = ServerName::try_from(host).unwrap();
    let error = visitor(&fixture.certificate).connect(name, stream).await.err()?;
    Some(*error.into_inner().unwrap().downcast().unwrap())
}

#[tokio::test]
async fn tls_session_resumption_and_strict_sni() {
    let dir = tempfile::tempdir().unwrap();
    let open = start(dir.path(), &[], rpc_elsewhere(), Setup::default()).await;
    let (returning, robots) = (visitor(&open.certificate), request("GET", "/robots.txt", ""));
    for resumed in [false, true] {
        let reply = exchange(&returning, open.server.local_addr(), &robots).await.unwrap();
        assert_eq!(reply.resumed, resumed);
    }

    // SNI 对不上证书：平常照样出示证书，让访客自己拒；严格时握手就拒
    let refused = handshake_failure(&open, "scanner.example").await;
    assert!(matches!(refused, Some(rustls::Error::InvalidCertificate(_))));
    let setup = Setup { sni_strict: true, ..Setup::default() };
    let strict = start(dir.path(), &[], rpc_elsewhere(), setup).await;
    let refused = handshake_failure(&strict, "scanner.example").await;
    assert!(matches!(refused, Some(rustls::Error::AlertReceived(_))));
    assert!(handshake_failure(&strict, "hath.network").await.is_none());
}

#[tokio::test]
async fn http3_startup_gate_alt_svc_marked_socket_and_0rtt() {
    let (logs, _guard) = Logs::capture();
    let dir = tempfile::tempdir().unwrap();

    // 启动阶段 HTTP/3 也只让 RPC 服务器连进来，放行之后谁都行
    let pending = Setup { http3: true, ..Setup::default() };
    let gated = bind_with(dir.path(), &[], rpc_elsewhere(), pending).await;
    let visitor = quic_visitor(&gated.certificate, b"h3");
    assert!(Http3::open(&visitor, &gated).await.is_err());
    gated.server.allow_normal_connections();
    let mut http3 = Http3::open(&visitor, &gated).await.unwrap();
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);

    // 带 DSCP 标记的套接字照样收发；TCP 上的 Alt-Svc 指向它；回头客 0-RTT 直接发请求
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let setup = Setup { http3: true, http3_tos: 10 << 2, ..Setup::default() };
    let marked = start(dir.path(), &[file], rpc_elsewhere(), setup).await;
    let address = marked.http3.unwrap();
    let alt_svc = format!("h3=\":{}\"; persist=1", address.port());
    assert_eq!(get(&marked, "/robots.txt").await.header("Alt-Svc"), Some(alt_svc.as_str()));
    let mut http3 = Http3::open(&visitor, &marked).await.unwrap();
    let reply = http3.get(&file_url(&file)).await.unwrap();
    assert_eq!((reply.status(), reply.body().as_slice()), (StatusCode::OK, content.as_bytes()));
    assert!(reply.headers().contains_key("date") && !reply.headers().contains_key("connection"));
    logs.eventually_has("Code=200 Bytes=200000 GET /h/").await;
    drop(http3);
    let returning = quic_visitor(&marked.certificate, b"h3");
    let mut http3 = Http3::open(&returning, &marked).await.unwrap();
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);
    drop(http3);
    let (connection, accepted) =
        returning.connect(address, "hath.network").unwrap().into_0rtt().unwrap();
    let mut http3 = Http3::over(connection).await;
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);
    assert!(accepted.await);
}

#[tokio::test]
async fn http3_request_bodies_cancellations_goodbyes_and_shutdown() {
    const SIZE: usize = 400_000;
    let (logs, _guard) = Logs::capture();
    let dir = tempfile::tempdir().unwrap();
    let setup = Setup { http3: true, ..Setup::default() };
    let fixture = start(dir.path(), &[], rpc_elsewhere(), setup).await;
    let (open, url) = (|| fixture.server.open_connections(), speed_test_url(SIZE as u32));
    let visitor = quic_visitor(&fixture.certificate, b"h3");

    // 请求带着正文：照常答复，同时叫访客别再发（H3_NO_ERROR）
    let mut http3 = Http3::open(&visitor, &fixture).await.unwrap();
    let request = Request::get("https://hath.network/robots.txt").body(()).unwrap();
    let mut stream = http3.requests.send_request(request).await.unwrap();
    stream.send_data(Bytes::from_static(b"more")).await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), StatusCode::OK);
    assert!(!rest(&mut stream).await.unwrap().is_empty());
    let declined = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Err(error) = stream.send_data(Bytes::from_static(b"more")).await {
                break error;
            }
            tokio::task::yield_now().await;
        }
    });
    let declined = declined.await.unwrap();
    assert!(matches!(declined, StreamError::RemoteTerminate { code: Code::H3_NO_ERROR, .. }));
    drop((stream, http3));

    // 证书不受信、ALPN 对不上：握手失败
    for stranger in [quic_visitor(&issue().0, b"h3"), quic_visitor(&fixture.certificate, b"h2")] {
        assert!(stranger.connect(fixture.http3.unwrap(), "hath.network").unwrap().await.is_err());
    }
    logs.eventually_has("QUIC handshake with 127.0.0.1 failed").await;

    // 访客半路不要了；开了请求流却不发请求头就收尾的，这条流作废
    let connection =
        visitor.connect(fixture.http3.unwrap(), "hath.network").unwrap().await.unwrap();
    let mut http3 = Http3::over(connection.clone()).await;
    let (_, mut stream) = http3.ask(&url).await.unwrap();
    stream.stop_sending(Code::H3_REQUEST_CANCELLED);
    let (mut headless, mut answer) = connection.open_bi().await.unwrap();
    headless.finish().unwrap();
    assert!(answer.read_to_end(1).await.is_err());
    drop((stream, http3));
    eventually("the cancelled request let go", || open() == 0).await;

    // 访客先道别，进行中的响应照样收完
    let connection = visitor.connect(fixture.http3.unwrap(), "hath.network").unwrap().await;
    let quic = h3_quinn::Connection::new(connection.unwrap());
    let (mut driver, requests) = h3::client::new(quic).await.unwrap();
    let mut parting = Http3 { requests };
    let (head, mut stream) = parting.ask(&url).await.unwrap();
    driver.shutdown(0).await.unwrap();
    tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
    assert_eq!((head.status(), rest(&mut stream).await.unwrap().len()), (StatusCode::OK, SIZE));
    drop((stream, parting));
    eventually("the parting visitor let go", || open() == 0).await;

    // 停服：在途的 HTTP/3 连接照样走完，新请求、新连接都不收了
    let mut http3 = Http3::open(&visitor, &fixture).await.unwrap();
    let (_, mut stream) = http3.ask(&url).await.unwrap();
    assert_eq!(open(), 1);
    fixture.server.stop_listening();
    eventually("the connection being counted", || open() == 2).await;
    assert_eq!(rest(&mut stream).await.unwrap().len(), SIZE);
    let late = [http3.get("/robots.txt").await, http3.get("/robots.txt").await];
    assert!(late.iter().any(Result::is_err), "{late:?}");
    assert!(Http3::open(&visitor, &fixture).await.is_err());
    eventually("the requests being done with", || open() == 1).await;
    drop((stream, http3));
    eventually("the connection being let go", || open() == 0).await;
}

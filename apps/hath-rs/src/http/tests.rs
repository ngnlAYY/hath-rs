//! Server 面对真实 TLS 与 HTTP/3 连接时的端到端行为测试。

use std::fs::{self, File};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use crate::cache::Cache;
use crate::fetch::{Fetcher, Local};
use crate::http::{Context, LocalLimits, MetricsAccess, Server};
use crate::metrics::Metrics;
use crate::rpc::RpcClient;
use h3::error::{Code, StreamError};
use hath_protocol::hvfile::HvFile;
use hath_protocol::settings::{Settings, unix_now};
use hath_protocol::sign::{Credentials, sha1_hex};
use hyper::body::{Buf, Bytes};
use hyper::{Request, Response, StatusCode};
use parking_lot::RwLock;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;

const ID: u32 = 12345;
const KEY: &str = "abcdefghij0123456789";

fn issue() -> (CertificateDer<'static>, Vec<u8>) {
    let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
    let certificate = issued.cert.der().clone();
    let p12 =
        p12::PFX::new(&certificate, &issued.signing_key.serialize_der(), None, KEY, "hath.network")
            .unwrap()
            .to_der();
    (certificate, p12)
}

async fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

async fn rpc_elsewhere() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], closed_port().await))
}

async fn rpc_here() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], closed_port().await))
}

async fn rpc_answering_counting(body: Vec<u8>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let read = socket.read(&mut buffer).await.unwrap();
                assert!(read > 0, "request ended before its headers did");
                head.extend_from_slice(&buffer[..read]);
            }
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
        }
    });
    (address, hits)
}

async fn rpc_answering(body: Vec<u8>) -> SocketAddr {
    rpc_answering_counting(body).await.0
}

fn store(cache_dir: &Path, content: &str) -> HvFile {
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

struct Fixture {
    server: Server,
    certificate: CertificateDer<'static>,
    temp: TempDir,
    start_downloader: Arc<Notify>,
    http3: Option<SocketAddr>,
}

struct Setup {
    server_header: bool,
    proxy: Option<String>,
    metrics_access: MetricsAccess,
    sni_strict: bool,
    http3: bool,
    http3_tos: u32,
    max_filesize: Option<u64>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            server_header: true,
            proxy: None,
            metrics_access: MetricsAccess::Nobody,
            sni_strict: false,
            http3: false,
            http3_tos: 0,
            max_filesize: None,
        }
    }
}

async fn bind(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr) -> Fixture {
    bind_with(cache_dir, files, rpc, Setup::default()).await
}

async fn bind_with(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr, setup: Setup) -> Fixture {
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

    let (certificate, p12) = issue();
    let temp = tempfile::tempdir().unwrap();
    let start_downloader = Arc::new(Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quic = if setup.http3 { Some(UdpSocket::bind("127.0.0.1:0").await.unwrap()) } else { None };
    if let Some(socket) = quic.as_ref().filter(|_| setup.http3_tos != 0) {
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
        server_header: setup.server_header,
        sni_strict: setup.sni_strict,
        metrics: Arc::new(Metrics::new()),
        metrics_access: setup.metrics_access,
        limits: LocalLimits::default(),
        quic,
    };
    let server = Server::start(listener, &p12, context).unwrap();
    Fixture { server, certificate, temp, start_downloader, http3 }
}

async fn start(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr) -> Fixture {
    let fixture = bind(cache_dir, files, rpc).await;
    fixture.server.allow_normal_connections();
    fixture
}

async fn start_with(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr, setup: Setup) -> Fixture {
    let fixture = bind_with(cache_dir, files, rpc, setup).await;
    fixture.server.allow_normal_connections();
    fixture
}

struct Reply {
    status: String,
    headers: Vec<String>,
    body: Vec<u8>,
}

impl Reply {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }

    fn has(&self, header: &str) -> bool {
        self.headers.iter().any(|line| line == header)
    }
}

fn visitor(trusted: &CertificateDer<'static>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

async fn exchange(
    server: SocketAddr,
    trusted: &CertificateDer<'static>,
    request: &str,
) -> io::Result<Reply> {
    let name = ServerName::try_from("hath.network").unwrap();
    let stream = TcpStream::connect(server).await?;
    let mut tls = visitor(trusted).connect(name, stream).await?;
    tls.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;

    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("the response has no header block");
    let head = std::str::from_utf8(&response[..split]).unwrap();
    let mut lines = head.split("\r\n").map(str::to_owned);
    Ok(Reply {
        status: lines.next().unwrap(),
        headers: lines.collect(),
        body: response[split + 4..].to_vec(),
    })
}

async fn send(fixture: &Fixture, method: &str, target: &str) -> Reply {
    let request = format!("{method} {target} HTTP/1.1\r\nHost: hath.network\r\n\r\n");
    exchange(fixture.server.local_addr(), &fixture.certificate, &request).await.unwrap()
}

async fn get_with(fixture: &Fixture, target: &str, header: &str) -> Reply {
    let request = format!("GET {target} HTTP/1.1\r\nHost: hath.network\r\n{header}\r\n\r\n");
    exchange(fixture.server.local_addr(), &fixture.certificate, &request).await.unwrap()
}

async fn get(fixture: &Fixture, target: &str) -> Reply {
    send(fixture, "GET", target).await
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

async fn eventually(what: &str, settled: impl Fn() -> bool) {
    for _ in 0..2500 {
        if settled() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("{what} never happened");
}

async fn downloads_settled(fixture: &Fixture) {
    eventually("downloads settled", || fs::read_dir(fixture.temp.path()).unwrap().next().is_none())
        .await;
}

fn quic_visitor(trusted: &CertificateDer<'static>) -> quinn::Endpoint {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.enable_early_data = true;
    let config = QuicClientConfig::try_from(config).unwrap();
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(config)));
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
        match stream.finish().await {
            Ok(()) | Err(StreamError::RemoteTerminate { code: Code::H3_NO_ERROR, .. }) => {}
            Err(error) => return Err(error),
        }
        let head = stream.recv_response().await?;
        Ok((head, stream))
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
    let big_file = store(dir.path(), &big);
    let small_file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[big_file, small_file], rpc_elsewhere().await).await;

    let big_url = file_url(&big_file);
    let reply = get(&fixture, &big_url).await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.text(), big);
    for header in [
        "Server: Genetic Lifeform and Distributed Open Server 1.6.6",
        "Connection: close",
        "Content-Type: image/jpeg",
        "Cache-Control: public, max-age=31536000, immutable",
        "Content-Length: 200000",
        "Accept-Ranges: bytes",
    ] {
        assert!(reply.has(header), "{header} missing from {:?}", reply.headers);
    }
    assert!(reply.headers.iter().any(|l| l.starts_with("Date: ")));
    let big_etag = reply.headers.iter().find_map(|l| l.strip_prefix("Etag: ")).unwrap();
    assert_eq!(big_etag, format!("\"{}\"", &sha1_hex(&big)[..8]));

    let middle = get_with(&fixture, &big_url, "Range: bytes=150005-150014").await;
    assert_eq!(middle.status, "HTTP/1.1 206 Partial Content");
    assert_eq!(middle.text(), "5678901234");
    assert!(middle.has("Content-Range: bytes 150005-150014/200000"));
    assert!(middle.has("Content-Length: 10"));
    assert!(middle.has("Content-Disposition: inline; filename=\"x.jpg\""));

    let resumed = format!("Range: bytes=199997-\r\nIf-Range: {big_etag}");
    let tail = get_with(&fixture, &big_url, &resumed).await;
    assert_eq!(tail.status, "HTTP/1.1 206 Partial Content");
    assert_eq!(tail.text(), "789");
    assert!(tail.has("Content-Range: bytes 199997-199999/200000"));

    // Content-Disposition、HEAD、304 与无效范围
    let small_url = file_url(&small_file);
    for name in ["/%E5%9B%BE.jpg", "/a\"b.jpg", "/", ""] {
        let r = get(&fixture, &small_url.replace("/x.jpg", name)).await;
        assert_eq!(r.status, "HTTP/1.1 200 OK", "{name}");
        assert!(r.has("Content-Disposition: inline"), "{name}: {:?}", r.headers);
    }

    let head = send(&fixture, "HEAD", &small_url).await;
    assert_eq!(head.status, "HTTP/1.1 200 OK");
    assert!(head.has("Content-Length: 10") && head.body.is_empty());

    for header in ["Range: bytes=10-", "Range: bytes=2-5\r\nIf-Range: \"ffffffff\""] {
        let r = get_with(&fixture, &small_url, header).await;
        assert_eq!((r.status.as_str(), r.text()), ("HTTP/1.1 200 OK", "0123456789"));
        assert!(!r.headers.iter().any(|l| l.starts_with("Content-Range")));
    }

    let small_etag = format!("\"{}\"", &sha1_hex("0123456789")[..8]);
    let not_mod = get_with(&fixture, &small_url, &format!("If-None-Match: {small_etag}")).await;
    assert_eq!(not_mod.status, "HTTP/1.1 304 Not Modified");
    assert!(not_mod.body.is_empty() && not_mod.has(&format!("Etag: {small_etag}")));
    assert!(!not_mod.headers.iter().any(|l| l.starts_with("Content-Length")));
    assert_eq!(
        get_with(&fixture, &small_url, "If-None-Match: \"ffffffff\"").await.status,
        "HTTP/1.1 200 OK"
    );

    // 不发 Server 头
    let no_hdr = start_with(
        dir.path(),
        &[small_file],
        rpc_elsewhere().await,
        Setup { server_header: false, ..Default::default() },
    )
    .await;
    let r = get(&no_hdr, &small_url).await;
    assert!(!r.headers.iter().any(|l| l.to_ascii_lowercase().starts_with("server:")));
}

#[tokio::test]
async fn static_routes_errors_and_speed_test() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;

    let forbidden = get(&fixture, &file_url(&file).replace("keystamp=", "keystamp=1")).await;
    assert_eq!(forbidden.status, "HTTP/1.1 403 Forbidden");
    assert_eq!(forbidden.text(), "An error has occurred. (403)");
    assert!(forbidden.has("Content-Type: text/html; charset=ISO-8859-1"));
    assert!(
        !forbidden
            .headers
            .iter()
            .any(|l| l.starts_with("Cache-Control") || l.starts_with("Content-Disposition"))
    );

    fs::remove_file(file.local_path(dir.path())).unwrap();
    let missing = get(&fixture, &file_url(&file)).await;
    assert_eq!(missing.status, "HTTP/1.1 404 Not Found");
    assert_eq!(missing.text(), "An error has occurred. (404)");

    let speed = get(&fixture, &speed_test_url(150_000)).await;
    assert_eq!(speed.status, "HTTP/1.1 200 OK");
    assert!(speed.has("Content-Length: 150000") && speed.body.len() == 150_000);

    let robots = get(&fixture, "/robots.txt").await;
    assert_eq!(
        (robots.status.as_str(), robots.text()),
        ("HTTP/1.1 200 OK", "User-agent: *\nDisallow: /")
    );
    assert!(robots.has("Content-Type: text/plain; charset=ISO-8859-1"));

    let favicon = get(&fixture, "/favicon.ico").await;
    assert_eq!(favicon.status, "HTTP/1.1 301 Moved Permanently");
    assert!(favicon.has("Location: https://e-hentai.org/favicon.ico") && favicon.body.is_empty());

    let method = send(&fixture, "POST", "/robots.txt").await;
    assert_eq!(method.status, "HTTP/1.1 405 Method Not Allowed");
    assert!(method.has("Allow: GET,HEAD") && method.text() == "An error has occurred. (405)");
}

#[tokio::test]
async fn metrics_endpoint_access_and_counters() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let closed = start(dir.path(), &[file], rpc_elsewhere().await).await;
    assert_eq!(get(&closed, "/metrics").await.status, "HTTP/1.1 404 Not Found");

    let own = start_with(
        dir.path(),
        &[file],
        rpc_elsewhere().await,
        Setup { metrics_access: MetricsAccess::OwnNetwork, ..Default::default() },
    )
    .await;
    assert_eq!(get(&own, &file_url(&file)).await.text(), "0123456789");
    let reply = get(&own, "/metrics").await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert!(reply.has("Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8"));
    assert!(!reply.text().lines().any(|w| w == "hath_connections 0"));
    for line in [
        "hath_cache_sent_total 2",
        "hath_cache_count 1",
        "hath_static_range 1",
        "hath_cache_size_bytes 2058",
    ] {
        assert!(reply.text().lines().any(|w| w == line), "{line}");
    }
    assert!(reply.text().ends_with("# EOF\n"));

    let token = "a-token-nobody-would-guess";
    let tokened = start_with(
        dir.path(),
        &[file],
        rpc_elsewhere().await,
        Setup { metrics_access: MetricsAccess::Token(token.to_owned()), ..Default::default() },
    )
    .await;
    let ok = get_with(&tokened, "/metrics", &format!("Authorization: Bearer {token}")).await;
    assert_eq!(ok.status, "HTTP/1.1 200 OK");
    assert!(ok.text().lines().any(|w| w == "hath_cache_count 1"));

    let nowhere = get(&tokened, "/nowhere").await;
    for header in [
        "Accept: */*".to_owned(),
        "Authorization: Bearer a-token-somebody-did-guess".to_owned(),
        format!("Authorization: Basic {token}"),
    ] {
        let refused = get_with(&tokened, "/metrics", &header).await;
        assert_eq!((refused.status, refused.body), (nowhere.status.clone(), nowhere.body.clone()));
    }
    let query_token = get(&tokened, &format!("/metrics?token={token}")).await;
    assert_eq!((query_token.status, query_token.body), (nowhere.status, nowhere.body));
}

#[tokio::test]
async fn upstream_relay_keeps_valid_rejects_corrupt_and_oversized() {
    // 正常回源与指标更新
    let dir = tempfile::tempdir().unwrap();
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let path = file.local_path(dir.path());
    fs::remove_file(&path).unwrap();
    let upstream = rpc_answering(content.clone().into_bytes()).await;
    let source = format!("http://{upstream}/whatever");
    let fixture = start_with(
        dir.path(),
        &[file],
        rpc_answering(signed(&[&source])).await,
        Setup { metrics_access: MetricsAccess::OwnNetwork, ..Default::default() },
    )
    .await;

    let reply = get(&fixture, &file_url(&file)).await;
    assert_eq!((reply.status.as_str(), reply.text()), ("HTTP/1.1 200 OK", content.as_str()));
    assert!(reply.has("Cache-Control: public, max-age=31536000, immutable"));
    downloads_settled(&fixture).await;
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    let ordinary = dir.path().join("ordinary");
    fs::write(&ordinary, "").unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode(),
        fs::metadata(&ordinary).unwrap().permissions().mode()
    );
    let metrics = get(&fixture, "/metrics").await;
    for line in [
        "hath_cache_received_total 1",
        "hath_cache_received_size_bytes_total 200000",
        "hath_cache_received_duration_seconds_count{phase=\"FetchUrl\"} 1",
        "hath_cache_received_duration_seconds_count{phase=\"Download\"} 1",
    ] {
        assert!(metrics.text().lines().any(|w| w == line), "{line}");
    }

    // 上游内容损坏：不入缓存，后续请求会再次向上游索取
    let dir2 = tempfile::tempdir().unwrap();
    let small = store(dir2.path(), "0123456789");
    let small_path = small.local_path(dir2.path());
    fs::remove_file(&small_path).unwrap();
    let (bad_up, hits) = rpc_answering_counting(b"0123456780".to_vec()).await;
    let bad_src = format!("http://{bad_up}/whatever");
    let f2 = start(dir2.path(), &[small], rpc_answering(signed(&[&bad_src])).await).await;
    assert_eq!(get(&f2, &file_url(&small)).await.text(), "0123456780");
    downloads_settled(&f2).await;
    assert!(!small_path.exists());
    get(&f2, &file_url(&small)).await;
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    // 上游长度不符或超出上限 -> 502 Bad Gateway
    let dir3 = tempfile::tempdir().unwrap();
    let small = store(dir3.path(), "0123456789");
    fs::remove_file(small.local_path(dir3.path())).unwrap();
    let short_up = rpc_answering(b"too short".to_vec()).await;
    let short_src = format!("http://{short_up}/whatever");
    let f3 = start(dir3.path(), &[small], rpc_answering(signed(&[&short_src])).await).await;
    assert_eq!(get(&f3, &file_url(&small)).await.status, "HTTP/1.1 502 Bad Gateway");

    let f4 = start_with(
        dir3.path(),
        &[small],
        rpc_answering(signed(&[&short_src])).await,
        Setup { max_filesize: Some(4), ..Default::default() },
    )
    .await;
    assert_eq!(get(&f4, &file_url(&small)).await.status, "HTTP/1.1 502 Bad Gateway");

    // 上游中途断流且重试仍不完整：应回源重试 3 次并在完成后不入缓存
    let trunc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trunc_addr = trunc_listener.local_addr().unwrap();
    let trunc_hits = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let trunc_hits = trunc_hits.clone();
        async move {
            loop {
                let (mut socket, _) = trunc_listener.accept().await.unwrap();
                trunc_hits.fetch_add(1, Ordering::Relaxed);
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123")
                    .await
                    .unwrap();
            }
        }
    });
    let trunc_src = format!("http://{trunc_addr}/whatever");
    let f5 = start(dir3.path(), &[small], rpc_answering(signed(&[&trunc_src])).await).await;
    let _ = exchange(
        f5.server.local_addr(),
        &f5.certificate,
        &format!("GET {} HTTP/1.1\r\nHost: hath.network\r\n\r\n", file_url(&small)),
    )
    .await;
    downloads_settled(&f5).await;
    assert_eq!(trunc_hits.load(Ordering::Relaxed), 3);
    assert!(!small.local_path(dir3.path()).exists());
}

#[tokio::test]
async fn visitors_sharing_download_and_proxy_fallback_and_corrupt_cache_delete() {
    // 并发请求共享一次回源下载
    let dir = tempfile::tempdir().unwrap();
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let path = file.local_path(dir.path());
    fs::remove_file(&path).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let (send_first, send_second, first_asked, first_sent) = (
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
    );
    tokio::spawn({
        let (asked, body) = (asked.clone(), content.clone().into_bytes());
        let (send_first, send_second, first_asked, first_sent) =
            (send_first.clone(), send_second.clone(), first_asked.clone(), first_sent.clone());
        async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                asked.fetch_add(1, Ordering::Relaxed);
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                first_asked.notify_one();
                send_first.notified().await;
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                socket.write_all(hdr.as_bytes()).await.unwrap();
                let (first, second) = body.split_at(body.len() / 2);
                socket.write_all(first).await.unwrap();
                first_sent.notify_one();
                send_second.notified().await;
                socket.write_all(second).await.unwrap();
            }
        }
    });
    let source = format!("http://{upstream}/whatever");
    let fixture = start(dir.path(), &[file], rpc_answering(signed(&[&source])).await).await;
    let url = file_url(&file);
    let r1 = tokio::spawn({
        let u = url.clone();
        let addr = fixture.server.local_addr();
        let cert = fixture.certificate.clone();
        async move {
            exchange(addr, &cert, &format!("GET {u} HTTP/1.1\r\nHost: hath.network\r\n\r\n"))
                .await
                .unwrap()
        }
    });
    first_asked.notified().await;
    let r2 = tokio::spawn({
        let u = url.clone();
        let addr = fixture.server.local_addr();
        let cert = fixture.certificate.clone();
        async move {
            exchange(addr, &cert, &format!("GET {u} HTTP/1.1\r\nHost: hath.network\r\n\r\n"))
                .await
                .unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    send_first.notify_one();
    first_sent.notified().await;
    let r3 = tokio::spawn({
        let u = url.clone();
        let addr = fixture.server.local_addr();
        let cert = fixture.certificate.clone();
        async move {
            exchange(addr, &cert, &format!("GET {u} HTTP/1.1\r\nHost: hath.network\r\n\r\n"))
                .await
                .unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    send_second.notify_one();

    for r in [r1.await.unwrap(), r2.await.unwrap(), r3.await.unwrap()] {
        assert_eq!((r.status.as_str(), r.text()), ("HTTP/1.1 200 OK", content.as_str()));
    }
    downloads_settled(&fixture).await;
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // 代理多次中断后最后一次直连完成
    let dir_p = tempfile::tempdir().unwrap();
    let file_p = store(dir_p.path(), &content);
    let path_p = file_p.local_path(dir_p.path());
    fs::remove_file(&path_p).unwrap();
    let up_p = rpc_answering(content.clone().into_bytes()).await;
    let src_p = format!("http://{up_p}/whatever");
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());
    let forwarded = Arc::new(AtomicUsize::new(0));
    let (counting, half) = (forwarded.clone(), content[..100_000].to_owned());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = proxy_listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            counting.fetch_add(1, Ordering::SeqCst);
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n{half}");
            socket.write_all(resp.as_bytes()).await.unwrap();
        }
    });
    let f_p = start_with(
        dir_p.path(),
        &[file_p],
        rpc_answering(signed(&[&src_p])).await,
        Setup { proxy: Some(proxy_url), ..Default::default() },
    )
    .await;
    let rp = get(&f_p, &file_url(&file_p)).await;
    assert_eq!((rp.status.as_str(), rp.text()), ("HTTP/1.1 200 OK", content.as_str()));
    downloads_settled(&f_p).await;
    assert_eq!(fs::read_to_string(&path_p).unwrap(), content);
    assert_eq!(forwarded.load(Ordering::SeqCst), 2);

    // 缓存文件首次校验损坏时发出后删除
    let dir_c = tempfile::tempdir().unwrap();
    let file_c = store(dir_c.path(), "0123456789");
    let path_c = file_c.local_path(dir_c.path());
    fs::write(&path_c, "0123456780").unwrap();
    let last_week = SystemTime::now() - Duration::from_secs(8 * 24 * 3600);
    File::open(&path_c).unwrap().set_modified(last_week).unwrap();
    let f_c = start(dir_c.path(), &[file_c], rpc_elsewhere().await).await;
    assert_eq!(get(&f_c, &file_url(&file_c)).await.text(), "0123456780");
    eventually("the corrupt file is deleted", || !path_c.exists()).await;
}

#[tokio::test]
async fn server_commands_startup_gate_and_tls_behaviour() {
    let dir = tempfile::tempdir().unwrap();
    let robots = "GET /robots.txt HTTP/1.1\r\nHost: hath.network\r\n\r\n";

    // 启动阶段仅 RPC 服务器可读，放行后所有人可读；非 TLS / 早退连接正常收尾
    let pending = bind(dir.path(), &[], rpc_elsewhere().await).await;
    let addr = pending.server.local_addr();
    assert!(exchange(addr, &pending.certificate, robots).await.is_err());
    pending.server.allow_normal_connections();
    assert!(exchange(addr, &pending.certificate, robots).await.is_ok());

    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain.write_all(robots.as_bytes()).await.unwrap();
    let mut buf = [0u8; 16];
    let _ = plain.read(&mut buf).await;

    let name = ServerName::try_from("hath.network").unwrap();
    let early = visitor(&pending.certificate)
        .connect(name, TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    drop(early);

    let url = command_url("still_alive", "");
    assert_eq!(get(&pending, &url).await.status, "HTTP/1.1 403 Forbidden");

    let rpc_fixture = bind(dir.path(), &[], rpc_here().await).await;
    assert!(
        exchange(rpc_fixture.server.local_addr(), &rpc_fixture.certificate, robots).await.is_ok()
    );
    rpc_fixture.server.allow_normal_connections();
    assert_eq!(get(&rpc_fixture, &url).await.text(), "I feel FANTASTIC and I'm still alive");

    let refresh = get(&rpc_fixture, &command_url("refresh_settings", "")).await;
    assert_eq!(refresh.status, "HTTP/1.1 200 OK");
    assert!(refresh.has("Content-Length: 0") && refresh.body.is_empty());

    let dl = get(&rpc_fixture, &command_url("start_downloader", "")).await;
    assert_eq!(dl.status, "HTTP/1.1 200 OK");
    tokio::time::timeout(Duration::from_secs(1), rpc_fixture.start_downloader.notified())
        .await
        .unwrap();

    // refresh_certs 换新证书（及坏证书不崩溃）
    let (renewed, renewed_p12) = issue();
    let f_cert = start(dir.path(), &[], rpc_answering(renewed_p12).await).await;
    let cert_addr = f_cert.server.local_addr();
    assert!(exchange(cert_addr, &renewed, robots).await.is_err());
    assert_eq!(get(&f_cert, &command_url("refresh_certs", "")).await.status, "HTTP/1.1 200 OK");
    assert!(exchange(cert_addr, &renewed, robots).await.is_ok());
    assert!(exchange(cert_addr, &f_cert.certificate, robots).await.is_err());

    let f_bad_cert = start(dir.path(), &[], rpc_answering(b"bad-p12".to_vec()).await).await;
    assert_eq!(get(&f_bad_cert, &command_url("refresh_certs", "")).await.status, "HTTP/1.1 200 OK");

    // threaded_proxy_test
    let other = rpc_answering(vec![0; 1000]).await.port();
    let test = |port: u16, size: u32| {
        command_url(
            "threaded_proxy_test",
            &format!(
                "hostname=127.0.0.1;protocol=http;port={port};testsize={size};testcount=3;testtime=1;testkey=k"
            ),
        )
    };
    assert!(get(&rpc_fixture, &test(other, 1000)).await.text().starts_with("OK:3-"));
    assert_eq!(get(&rpc_fixture, &test(other, 1001)).await.text(), "OK:0-0");
    assert_eq!(get(&rpc_fixture, &test(closed_port().await, 1000)).await.text(), "OK:0-0");

    // 停服等待
    tokio::task::yield_now().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(10), rpc_fixture.server.stopped_listening())
            .await
            .is_err()
    );
    rpc_fixture.server.stop_listening();
    tokio::time::timeout(Duration::from_secs(5), rpc_fixture.server.stopped_listening())
        .await
        .unwrap();

    let drop_fixture = start(dir.path(), &[], rpc_elsewhere().await).await;
    let drop_addr = drop_fixture.server.local_addr();
    drop(drop_fixture);
    tokio::task::yield_now().await;
    assert!(TcpStream::connect(drop_addr).await.is_err());
}

async fn visit(fixture: &Fixture, visitor: &TlsConnector) -> HandshakeKind {
    let name = ServerName::try_from("hath.network").unwrap();
    let mut tls = visitor
        .connect(name, TcpStream::connect(fixture.server.local_addr()).await.unwrap())
        .await
        .unwrap();
    tls.write_all(b"GET /robots.txt HTTP/1.1\r\nHost: hath.network\r\n\r\n").await.unwrap();
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.unwrap();
    tls.get_ref().1.handshake_kind().unwrap()
}

async fn handshake_failure(fixture: &Fixture, host: &'static str) -> Option<rustls::Error> {
    let stream = TcpStream::connect(fixture.server.local_addr()).await.unwrap();
    let name = ServerName::try_from(host).unwrap();
    let error = visitor(&fixture.certificate).connect(name, stream).await.err()?;
    Some(*error.into_inner().unwrap().downcast().unwrap())
}

#[tokio::test]
async fn tls_ticket_resumption_and_sni_strictness() {
    let dir = tempfile::tempdir().unwrap();
    let open = start(dir.path(), &[], rpc_elsewhere().await).await;

    let returning = visitor(&open.certificate);
    assert_eq!(visit(&open, &returning).await, HandshakeKind::Full);
    for _ in 0..300 {
        visit(&open, &visitor(&open.certificate)).await;
    }
    assert_eq!(visit(&open, &returning).await, HandshakeKind::Resumed);

    assert!(matches!(
        handshake_failure(&open, "scanner.example").await,
        Some(rustls::Error::InvalidCertificate(_))
    ));
    let strict = start_with(
        dir.path(),
        &[],
        rpc_elsewhere().await,
        Setup { sni_strict: true, ..Default::default() },
    )
    .await;
    assert!(matches!(
        handshake_failure(&strict, "scanner.example").await,
        Some(rustls::Error::AlertReceived(_))
    ));
    assert_eq!(handshake_failure(&strict, "hath.network").await, None);
}

#[tokio::test]
async fn http3_files_marked_socket_alt_svc_startup_and_0rtt() {
    let dir = tempfile::tempdir().unwrap();
    let content = "0123456789".repeat(20_000);

    // TCP 仅在开启 HTTP/3 时通告 Alt-Svc
    let tcp_only = start(dir.path(), &[], rpc_elsewhere().await).await;
    assert!(!get(&tcp_only, "/robots.txt").await.headers.iter().any(|l| l.starts_with("Alt-Svc:")));

    // 启动期 HTTP/3 仅接受 RPC 服务器，放行后正常
    let pending = bind_with(
        dir.path(),
        &[],
        rpc_elsewhere().await,
        Setup { http3: true, ..Default::default() },
    )
    .await;
    let visitor = quic_visitor(&pending.certificate);
    assert!(Http3::open(&visitor, &pending).await.is_err());
    pending.server.allow_normal_connections();
    let mut http3 = Http3::open(&visitor, &pending).await.unwrap();
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);

    let rpc_pending =
        bind_with(dir.path(), &[], rpc_here().await, Setup { http3: true, ..Default::default() })
            .await;
    let mut rpc_h3 =
        Http3::open(&quic_visitor(&rpc_pending.certificate), &rpc_pending).await.unwrap();
    assert_eq!(rpc_h3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);

    // 带 TOS 标记的套接字、Alt-Svc 与 0-RTT 复用
    let dir_m = tempfile::tempdir().unwrap();
    let file = store(dir_m.path(), &content);
    let marked = start_with(
        dir_m.path(),
        &[file],
        rpc_elsewhere().await,
        Setup { http3: true, http3_tos: 10 << 2, ..Default::default() },
    )
    .await;
    let port = marked.http3.unwrap().port();
    assert!(get(&marked, "/robots.txt").await.has(&format!("Alt-Svc: h3=\":{port}\"; persist=1")));

    let v = quic_visitor(&marked.certificate);
    let address = marked.http3.unwrap();
    let Err(connecting) = v.connect(address, "hath.network").unwrap().into_0rtt() else {
        panic!("a first visit cannot skip the handshake");
    };
    let mut h3 = Http3::over(connecting.await.unwrap()).await;
    for _ in 0..2 {
        let reply = h3.get(&file_url(&file)).await.unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.body(), content.as_bytes());
        assert!(reply.headers().contains_key("date"));
        assert!(!reply.headers().contains_key("connection"));
    }
    drop(h3);

    // 300 个其他访客之后仍支持 0-RTT
    for _ in 0..300 {
        quic_visitor(&marked.certificate).connect(address, "hath.network").unwrap().await.unwrap();
    }
    let Ok((conn, accepted)) = v.connect(address, "hath.network").unwrap().into_0rtt() else {
        panic!("the server gave the visitor nothing to come back with");
    };
    let mut h3_0rtt = Http3::over(conn).await;
    assert_eq!(h3_0rtt.get("/robots.txt").await.unwrap().status(), StatusCode::OK);
    assert!(accepted.await);
}

#[tokio::test]
async fn http3_graceful_shutdown_and_request_body_decline() {
    const SIZE: u32 = 8_000_000;
    let dir = tempfile::tempdir().unwrap();
    let fixture = start_with(
        dir.path(),
        &[],
        rpc_elsewhere().await,
        Setup { http3: true, ..Default::default() },
    )
    .await;
    let open = || fixture.server.open_connections();
    let visitor = quic_visitor(&fixture.certificate);

    // 请求带正文时立即拒绝发送（H3_NO_ERROR）而不影响完整响应
    let mut h3_body = Http3::open(&visitor, &fixture).await.unwrap();
    let req = Request::get("https://hath.network/robots.txt").body(()).unwrap();
    let mut s = h3_body.requests.send_request(req).await.unwrap();
    s.send_data(Bytes::from_static(b"more")).await.unwrap();
    assert_eq!(s.recv_response().await.unwrap().status(), StatusCode::OK);
    assert!(!rest(&mut s).await.unwrap().is_empty());
    let declined = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Err(error) = s.send_data(Bytes::from_static(b"more")).await {
                break error;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(declined, StreamError::RemoteTerminate { code: Code::H3_NO_ERROR, .. }));
    drop((s, h3_body));

    // 不可信证书导致 QUIC 握手失败，以及客户端中途放弃大响应流
    let untrusted = quic_visitor(&issue().0);
    assert!(untrusted.connect(fixture.http3.unwrap(), "hath.network").unwrap().await.is_err());

    let mut h3_abort = Http3::open(&visitor, &fixture).await.unwrap();
    let (_, mut stream_abort) = h3_abort.ask(&speed_test_url(SIZE)).await.unwrap();
    stream_abort.stop_sending(Code::H3_REQUEST_CANCELLED);
    drop((stream_abort, h3_abort));
    eventually("aborted stream closed", || open() == 0).await;

    // 对端主动道别仍可收完进行中的响应
    let connecting = visitor.connect(fixture.http3.unwrap(), "hath.network").unwrap();
    let (mut driver, requests) =
        h3::client::new(h3_quinn::Connection::new(connecting.await.unwrap())).await.unwrap();
    let mut h3_bye = Http3 { requests };
    let (head, mut stream_bye) = h3_bye.ask(&speed_test_url(SIZE)).await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    driver.shutdown(0).await.unwrap();
    tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
    assert_eq!(rest(&mut stream_bye).await.unwrap().len(), usize::try_from(SIZE).unwrap());
    drop((stream_bye, h3_bye));
    eventually("bye connection closed", || open() == 0).await;

    // 停服时等待在途 HTTP/3 连接完成
    let mut http3 = Http3::open(&visitor, &fixture).await.unwrap();
    let (head, mut stream) = http3.ask(&speed_test_url(SIZE)).await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(open(), 1);
    fixture.server.stop_listening();
    eventually("the connection being counted", || open() == 2).await;
    assert_eq!(rest(&mut stream).await.unwrap().len(), usize::try_from(SIZE).unwrap());
    let late = [http3.get("/robots.txt").await, http3.get("/robots.txt").await];
    assert!(late.iter().any(Result::is_err), "{late:?}");
    assert!(Http3::open(&visitor, &fixture).await.is_err());
    eventually("the requests being done with", || open() == 1).await;
    drop((stream, http3));
    eventually("the connection being let go", || open() == 0).await;
}

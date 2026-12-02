//! Server 面对真实的 TLS 连接时的行为。
//!
//! 测试里的客户端都从 127.0.0.1 连过来，所以它是不是 RPC 服务器，取决于设置里的
//! rpc_server_ip 写的是不是这个地址。RPC 服务器总是设成本机上的某个地址，这样 RpcClient
//! 无论如何都不会去连真实的服务器。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use h3::error::{Code, StreamError};
use hath_cache::Cache;
use hath_fetch::{Fetcher, Local};
use hath_http::{Context, LocalLimits, MetricsAccess, Server};
use hath_metrics::Metrics;
use hath_protocol::hvfile::HvFile;
use hath_protocol::settings::{Settings, unix_now};
use hath_protocol::sign::{Credentials, sha1_hex};
use hath_rpc::RpcClient;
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

/// 一张自签名证书，以及服务器会下发的那种 PKCS#12（口令是客户端密钥）。
fn issue() -> (CertificateDer<'static>, Vec<u8>) {
    let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
    let certificate = issued.cert.der().clone();
    let key = issued.signing_key.serialize_der();
    let p12 = p12::PFX::new(&certificate, &key, None, KEY, "hath.network").unwrap().to_der();
    (certificate, p12)
}

/// 本机上一个没有人监听的端口。
async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// RPC 服务器在别处：测试里的客户端只是本地网络里的一个普通对端。
async fn rpc_elsewhere() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], closed_port().await))
}

/// RPC 服务器在 127.0.0.1（但没有在听）：测试里的客户端被当作 RPC 服务器。
async fn rpc_here() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], closed_port().await))
}

/// 一台假的 RPC 服务器：不管问什么都答复 body。
async fn rpc_answering(body: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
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
    address
}

/// 在缓存目录里按规范的位置放一个内容为 content 的文件。
fn store(cache_dir: &Path, content: &str) -> HvFile {
    let fileid = format!("{}-{}-jpg", sha1_hex(content), content.len());
    let file = HvFile::parse(&fileid).unwrap();
    let path = file.local_path(cache_dir);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    file
}

/// 服务器签名的成功答复，数据行是 lines。
fn signed(lines: &[&str]) -> Vec<u8> {
    let data: String = lines.iter().map(|line| format!("\n{line}")).collect();
    format!("OK-1-{}{data}", sha1_hex(&format!("1-{KEY}{data}"))).into_bytes()
}

struct Fixture {
    server: Server,
    /// 服务握手时出示的证书。
    certificate: CertificateDer<'static>,
    /// 从上游下载的文件暂时放在这里。
    temp: TempDir,
    /// 服务器要求下载画廊时，服务在这上面通知。
    start_downloader: Arc<Notify>,
    /// 服务答 HTTP/3 的地址；没让它答的话是 None。
    http3: Option<SocketAddr>,
}

/// 启动服务时，个别测试要另作安排的地方。
struct Setup {
    /// 响应里报不报自己是什么服务器。
    server_header: bool,
    /// 图片代理的地址。
    proxy: Option<String>,
    /// 读数给谁看。
    metrics_access: MetricsAccess,
    /// 证书是不是只出示给要对了名字的访客。
    sni_strict: bool,
    /// 也答不答 HTTP/3。
    http3: bool,
    /// 答 HTTP/3 的套接字上，TOS 那个字节设成多少；0 是不设。
    http3_tos: u32,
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
        }
    }
}

/// 启动服务，但还停在启动阶段。缓存里是 files 这些文件，RPC 服务器在 rpc 这个地址上。
async fn bind(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr) -> Fixture {
    bind_with(cache_dir, files, rpc, Setup::default()).await
}

async fn bind_with(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr, setup: Setup) -> Fixture {
    let ranges: Vec<String> =
        files.iter().map(|file| format!("{:04x}", file.static_range())).collect();
    let mut settings = Settings::default();
    settings.apply("static_ranges", &ranges.join(";")).unwrap();
    settings.apply("rpc_server_ip", &rpc.ip().to_string()).unwrap();
    settings.apply("rpc_server_port", &rpc.port().to_string()).unwrap();
    let cache = Arc::new(Cache::open(cache_dir, &settings).unwrap());
    let settings = Arc::new(RwLock::new(settings));
    let credentials = Credentials::new(ID, KEY).unwrap();
    let fetcher = Arc::new(Fetcher::new(setup.proxy.as_deref(), Local::default()).unwrap());
    let rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));

    let (certificate, p12) = issue();
    let temp = tempfile::tempdir().unwrap();
    let start_downloader = Arc::new(Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // 端口号特意不与 TCP 那边相同：访客该去哪个端口，得看服务是怎么告诉它的
    let quic = match setup.http3 {
        true => Some(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
        false => None,
    };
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

/// 启动服务并对所有人开放。
async fn start(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr) -> Fixture {
    let fixture = bind(cache_dir, files, rpc).await;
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

/// 一个只信任 trusted 这一张证书的访客。它记得住自己的会话，下次来可以接着用。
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

/// 只信任 trusted 这一张证书，向 server 发一个请求，把响应读到连接关闭为止。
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

/// 带着一个额外的请求头去 GET。
async fn get_with(fixture: &Fixture, target: &str, header: &str) -> Reply {
    let request = format!("GET {target} HTTP/1.1\r\nHost: hath.network\r\n{header}\r\n\r\n");
    exchange(fixture.server.local_addr(), &fixture.certificate, &request).await.unwrap()
}

async fn get(fixture: &Fixture, target: &str) -> Reply {
    send(fixture, "GET", target).await
}

/// 服务器签发的、指向 file 的地址。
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

#[tokio::test]
async fn a_cached_file_is_sent_with_the_official_headers() {
    let dir = tempfile::tempdir().unwrap();
    // 比一块数据大，所以要分几块送
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;

    let reply = get(&fixture, &file_url(&file)).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.text(), content);
    for header in [
        "Server: Genetic Lifeform and Distributed Open Server 1.6.6",
        "Connection: close",
        "Content-Type: image/jpeg",
        "Cache-Control: public, max-age=31536000, immutable",
        "Content-Length: 200000",
    ] {
        assert!(reply.has(header), "{header} is missing from {:?}", reply.headers);
    }
    assert!(reply.headers.iter().any(|line| line.starts_with("Date: ")));
}

#[tokio::test]
async fn the_server_does_not_name_itself_when_told_not_to() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let setup = Setup { server_header: false, ..Setup::default() };
    let fixture = bind_with(dir.path(), &[file], rpc_elsewhere().await, setup).await;
    fixture.server.allow_normal_connections();

    let reply = get(&fixture, &file_url(&file)).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.text(), "0123456789");
    let named = |line: &String| line.to_ascii_lowercase().starts_with("server:");
    assert!(!reply.headers.iter().any(named), "{:?}", reply.headers);
}

#[tokio::test]
async fn a_file_is_handed_over_under_the_name_at_the_end_of_its_address() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;
    let url = file_url(&file);
    let disposition = |reply: &Reply| -> Vec<String> {
        let told = |line: &&String| line.starts_with("Content-Disposition: ");
        reply.headers.iter().filter(told).cloned().collect()
    };

    let reply = get(&fixture, &url).await;
    assert_eq!(disposition(&reply), ["Content-Disposition: inline; filename=\"x.jpg\""]);
    let reply = get_with(&fixture, &url, "Range: bytes=2-5").await;
    assert_eq!(reply.status, "HTTP/1.1 206 Partial Content");
    assert_eq!(disposition(&reply), ["Content-Disposition: inline; filename=\"x.jpg\""]);

    // 转义过的名字浏览器自己从地址里认，引号会把头弄坏，没有名字也不要紧
    for name in ["/%E5%9B%BE.jpg", "/a\"b.jpg", "/", ""] {
        let reply = get(&fixture, &url.replace("/x.jpg", name)).await;
        assert_eq!(reply.status, "HTTP/1.1 200 OK", "{name}");
        assert_eq!(disposition(&reply), ["Content-Disposition: inline"], "{name}");
    }

    // 不发文件的时候没有这个头
    let reply = get(&fixture, &url.replace("keystamp=", "keystamp=1")).await;
    assert_eq!(reply.status, "HTTP/1.1 403 Forbidden");
    assert_eq!(disposition(&reply), [] as [&str; 0]);
}

#[tokio::test]
async fn the_metrics_are_handed_out_only_when_that_was_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;
    assert_eq!(get(&fixture, "/metrics").await.status, "HTTP/1.1 404 Not Found");

    let setup = Setup { metrics_access: MetricsAccess::OwnNetwork, ..Setup::default() };
    let fixture = bind_with(dir.path(), &[file], rpc_elsewhere().await, setup).await;
    fixture.server.allow_normal_connections();
    assert_eq!(get(&fixture, &file_url(&file)).await.text(), "0123456789");

    let reply = get(&fixture, "/metrics").await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    let kind = "Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8";
    assert!(reply.has(kind), "{:?}", reply.headers);
    // 算上要读数的这一个，来过两个请求；眼下正在处理的至少有这一个
    assert!(!reply.text().lines().any(|written| written == "hath_connections 0"));
    for line in [
        "hath_cache_sent_total 2",
        "hath_cache_count 1",
        "hath_static_range 1",
        "hath_cache_size_bytes 2058",
    ] {
        assert!(reply.text().lines().any(|written| written == line), "{line}: {}", reply.text());
    }
    assert!(reply.text().ends_with("# EOF\n"));
}

#[tokio::test]
async fn with_a_token_the_metrics_go_only_to_requests_that_carry_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let token = "a-token-nobody-would-guess";
    let setup =
        Setup { metrics_access: MetricsAccess::Token(token.to_owned()), ..Setup::default() };
    let fixture = bind_with(dir.path(), &[file], rpc_elsewhere().await, setup).await;
    fixture.server.allow_normal_connections();

    let reply = get_with(&fixture, "/metrics", &format!("Authorization: Bearer {token}")).await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert!(reply.text().lines().any(|written| written == "hath_cache_count 1"));

    // 测试里的访客都在本机上：没带口令、带错了的，得到的与随便一个没有的地址一模一样
    let nowhere = get(&fixture, "/nowhere").await;
    assert_eq!(nowhere.status, "HTTP/1.1 404 Not Found");
    let without = [
        "Accept: */*".to_owned(),
        "Authorization: Bearer a-token-somebody-did-guess".to_owned(),
        format!("Authorization: Basic {token}"),
    ];
    for header in without {
        let refused = get_with(&fixture, "/metrics", &header).await;
        assert_eq!(refused.status, nowhere.status, "{header}");
        assert_eq!(refused.body, nowhere.body, "{header}");
    }
    // 口令写在地址里不算数：地址是要记进日志的
    let refused = get(&fixture, &format!("/metrics?token={token}")).await;
    assert_eq!((refused.status, refused.body), (nowhere.status, nowhere.body));
}

#[tokio::test]
async fn a_file_fetched_from_upstream_shows_in_the_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let content = "fetched from upstream";
    let fileid = format!("{}-{}-jpg", sha1_hex(content), content.len());
    let file = HvFile::parse(&fileid).unwrap();
    let upstream = rpc_answering(content.as_bytes().to_vec()).await;
    let source = format!("http://{upstream}/image");
    let rpc = rpc_answering(signed(&[&source])).await;
    let setup = Setup { metrics_access: MetricsAccess::OwnNetwork, ..Setup::default() };
    let fixture = bind_with(dir.path(), &[file], rpc, setup).await;
    fixture.server.allow_normal_connections();

    assert_eq!(get(&fixture, &file_url(&file)).await.text(), content);
    downloads_settled(&fixture).await;

    let reply = get(&fixture, "/metrics").await;
    for line in [
        "hath_cache_received_total 1",
        "hath_cache_received_size_bytes_total 21",
        "hath_cache_received_duration_seconds_count{phase=\"FetchUrl\"} 1",
        "hath_cache_received_duration_seconds_count{phase=\"Download\"} 1",
    ] {
        assert!(reply.text().lines().any(|written| written == line), "{line}: {}", reply.text());
    }
}

#[tokio::test]
async fn head_gets_the_headers_without_the_content() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;

    let reply = send(&fixture, "HEAD", &file_url(&file)).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert!(reply.has("Content-Type: image/jpeg"));
    assert!(reply.has("Content-Length: 10"));
    assert!(reply.body.is_empty());
}

#[tokio::test]
async fn a_part_of_a_cached_file_can_be_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    // 比一块数据大，所以那一段要从文件的中间读起
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;
    let url = file_url(&file);

    let whole = get(&fixture, &url).await;
    assert!(whole.has("Accept-Ranges: bytes"));
    let etag = whole.headers.iter().find_map(|line| line.strip_prefix("Etag: ")).unwrap();
    assert_eq!(etag, format!("\"{}\"", &sha1_hex(&content)[..8]));

    let middle = get_with(&fixture, &url, "Range: bytes=150005-150014").await;
    assert_eq!(middle.status, "HTTP/1.1 206 Partial Content");
    assert_eq!(middle.text(), "5678901234");
    for header in [
        "Content-Range: bytes 150005-150014/200000",
        "Content-Length: 10",
        "Content-Type: image/jpeg",
        "Accept-Ranges: bytes",
    ] {
        assert!(middle.has(header), "{header} is missing from {:?}", middle.headers);
    }

    // 下载断了接着下：只要手里那一份的 ETag 还对得上
    let resumed = format!("Range: bytes=199997-\r\nIf-Range: {etag}");
    let rest = get_with(&fixture, &url, &resumed).await;
    assert_eq!(rest.status, "HTTP/1.1 206 Partial Content");
    assert_eq!(rest.text(), "789");
    assert!(rest.has("Content-Range: bytes 199997-199999/200000"));
}

#[tokio::test]
async fn a_range_that_does_not_apply_gets_the_whole_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;
    let url = file_url(&file);

    for header in ["Range: bytes=10-", "Range: bytes=2-5\r\nIf-Range: \"ffffffff\""] {
        let reply = get_with(&fixture, &url, header).await;
        assert_eq!(reply.status, "HTTP/1.1 200 OK", "{header}");
        assert_eq!(reply.text(), "0123456789", "{header}");
        assert!(!reply.headers.iter().any(|line| line.starts_with("Content-Range")), "{header}");
    }
}

#[tokio::test]
async fn a_copy_that_is_still_good_is_not_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let content = "0123456789";
    let file = store(dir.path(), content);
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;
    let etag = format!("\"{}\"", &sha1_hex(content)[..8]);

    let reply = get_with(&fixture, &file_url(&file), &format!("If-None-Match: {etag}")).await;

    assert_eq!(reply.status, "HTTP/1.1 304 Not Modified");
    assert!(reply.body.is_empty());
    // 头的名字按官方客户端的写法逐词大写，所以是 Etag
    assert!(reply.has(&format!("Etag: {etag}")));
    assert!(reply.has("Cache-Control: public, max-age=31536000, immutable"));
    assert!(!reply.headers.iter().any(|line| line.starts_with("Content-Length")));

    let other = get_with(&fixture, &file_url(&file), "If-None-Match: \"ffffffff\"").await;
    assert_eq!(other.status, "HTTP/1.1 200 OK");
    assert_eq!(other.text(), content);
}

#[tokio::test]
async fn a_bad_keystamp_is_forbidden() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;

    let url = file_url(&file).replace("keystamp=", "keystamp=1");
    let reply = get(&fixture, &url).await;

    assert_eq!(reply.status, "HTTP/1.1 403 Forbidden");
    assert_eq!(reply.text(), "An error has occurred. (403)");
    assert!(reply.has("Content-Type: text/html; charset=ISO-8859-1"));
    assert!(!reply.headers.iter().any(|line| line.starts_with("Cache-Control")));
}

#[tokio::test]
async fn a_file_that_nobody_can_point_to_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;
    fs::remove_file(file.local_path(dir.path())).unwrap();

    let reply = get(&fixture, &file_url(&file)).await;

    assert_eq!(reply.status, "HTTP/1.1 404 Not Found");
    assert_eq!(reply.text(), "An error has occurred. (404)");
}

/// 等到从上游下载的任务都收了尾：它们的临时文件那时都不在了。
async fn downloads_settled(fixture: &Fixture) {
    for _ in 0..500 {
        if fs::read_dir(fixture.temp.path()).unwrap().next().is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("a download from upstream never finished");
}

#[tokio::test]
async fn a_file_that_is_not_cached_is_fetched_from_upstream_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    // 比一块数据大，所以要分几块转发
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let path = file.local_path(dir.path());
    let upstream = rpc_answering(content.clone().into_bytes()).await;
    let source = format!("http://{upstream}/whatever");
    let fixture = start(dir.path(), &[file], rpc_answering(signed(&[&source])).await).await;
    fs::remove_file(&path).unwrap();

    let reply = get(&fixture, &file_url(&file)).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.text(), content);
    assert!(reply.has("Content-Type: image/jpeg"));
    assert!(reply.has("Cache-Control: public, max-age=31536000, immutable"));
    downloads_settled(&fixture).await;
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    // 它和随手建的文件一样谁都读得了，不像临时文件那样只归属主
    let ordinary = dir.path().join("ordinary");
    fs::write(&ordinary, "").unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode(&path), mode(&ordinary));
}

#[tokio::test]
async fn what_upstream_sends_is_not_kept_when_it_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let path = file.local_path(dir.path());
    let upstream = rpc_answering(b"0123456780".to_vec()).await;
    let source = format!("http://{upstream}/whatever");
    let fixture = start(dir.path(), &[file], rpc_answering(signed(&[&source])).await).await;
    fs::remove_file(&path).unwrap();

    // 内容对不对要到收完才知道，那时已经转发出去了
    let reply = get(&fixture, &file_url(&file)).await;
    assert_eq!(reply.text(), "0123456780");

    downloads_settled(&fixture).await;
    assert!(!path.exists());
}

/// 慢吞吞的上游每一步之间停这么久。
const PAUSE: Duration = Duration::from_millis(150);

/// 一台慢吞吞的上游：停一下才答复，正文分两半发，中间再停两下。返回它的地址和它收到的
/// 请求数。
async fn slow_upstream(body: Vec<u8>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
            let body = body.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                tokio::time::sleep(PAUSE).await;
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                socket.write_all(head.as_bytes()).await.unwrap();
                let (first, second) = body.split_at(body.len() / 2);
                socket.write_all(first).await.unwrap();
                tokio::time::sleep(PAUSE * 2).await;
                socket.write_all(second).await.unwrap();
            });
        }
    });
    (address, asked)
}

#[tokio::test]
async fn visitors_asking_for_the_same_missing_file_share_one_download() {
    let dir = tempfile::tempdir().unwrap();
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let path = file.local_path(dir.path());
    let (upstream, asked) = slow_upstream(content.clone().into_bytes()).await;
    let source = format!("http://{upstream}/whatever");
    let fixture = start(dir.path(), &[file], rpc_answering(signed(&[&source])).await).await;
    fs::remove_file(&path).unwrap();
    let url = file_url(&file);

    // 头两位在上游答复之前就到了；第三位到的时候，正文已经下了一半
    let latecomer = async {
        tokio::time::sleep(PAUSE * 2).await;
        get(&fixture, &url).await
    };
    let replies = tokio::join!(get(&fixture, &url), get(&fixture, &url), latecomer);

    for reply in [replies.0, replies.1, replies.2] {
        assert_eq!(reply.status, "HTTP/1.1 200 OK");
        assert_eq!(reply.text(), content);
    }
    downloads_settled(&fixture).await;
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_download_that_is_over_is_not_there_to_be_shared_any_more() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    // 上游给的内容不对，所以下完了也不收进缓存：再来要，还得向上游取
    let (upstream, asked) = slow_upstream(b"0123456780".to_vec()).await;
    let source = format!("http://{upstream}/whatever");
    let fixture = start(dir.path(), &[file], rpc_answering(signed(&[&source])).await).await;
    fs::remove_file(file.local_path(dir.path())).unwrap();
    let url = file_url(&file);

    get(&fixture, &url).await;
    downloads_settled(&fixture).await;
    get(&fixture, &url).await;

    assert_eq!(asked.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn a_download_that_keeps_breaking_off_through_the_proxy_is_finished_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let path = file.local_path(dir.path());
    let upstream = rpc_answering(content.clone().into_bytes()).await;
    let source = format!("http://{upstream}/whatever");
    // 这个代理每一回都只转过来前一半就挂断
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let forwarded = Arc::new(AtomicUsize::new(0));
    let (counting, half) = (forwarded.clone(), content[..100_000].to_owned());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            counting.fetch_add(1, Ordering::SeqCst);
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n{half}");
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let setup = Setup { proxy: Some(proxy), ..Setup::default() };
    let rpc = rpc_answering(signed(&[&source])).await;
    let fixture = bind_with(dir.path(), &[file], rpc, setup).await;
    fixture.server.allow_normal_connections();
    fs::remove_file(&path).unwrap();

    let reply = get(&fixture, &file_url(&file)).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.text(), content);
    downloads_settled(&fixture).await;
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    // 经代理试了两回，最后一回是直接去的
    assert_eq!(forwarded.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_upstream_with_the_wrong_length_is_a_bad_gateway() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let upstream = rpc_answering(b"too short".to_vec()).await;
    let source = format!("http://{upstream}/whatever");
    let fixture = start(dir.path(), &[file], rpc_answering(signed(&[&source])).await).await;
    fs::remove_file(file.local_path(dir.path())).unwrap();

    let reply = get(&fixture, &file_url(&file)).await;

    assert_eq!(reply.status, "HTTP/1.1 502 Bad Gateway");
}

#[tokio::test]
async fn a_corrupt_file_is_deleted_after_it_was_sent() {
    let dir = tempfile::tempdir().unwrap();
    let file = store(dir.path(), "0123456789");
    let path = file.local_path(dir.path());
    fs::write(&path, "0123456780").unwrap();
    // 只有每周头一次访问才校验，而一周之内动过的文件在清点时就算作访问过了
    let last_week = SystemTime::now() - Duration::from_secs(8 * 24 * 3600);
    File::open(&path).unwrap().set_modified(last_week).unwrap();
    let fixture = start(dir.path(), &[file], rpc_elsewhere().await).await;

    let reply = get(&fixture, &file_url(&file)).await;
    assert_eq!(reply.text(), "0123456780");

    // 删除发生在正文送完之后，所以可能比响应晚一点
    for _ in 0..500 {
        if !path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the corrupt file is still in the cache");
}

#[tokio::test]
async fn a_speed_test_sends_as_much_as_was_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;

    let reply = get(&fixture, &speed_test_url(150_000)).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert!(reply.has("Content-Length: 150000"));
    assert_eq!(reply.body.len(), 150_000);
}

#[tokio::test]
async fn robots_and_favicon_are_answered_like_the_official_client() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;

    let robots = get(&fixture, "/robots.txt").await;
    assert_eq!(robots.status, "HTTP/1.1 200 OK");
    assert_eq!(robots.text(), "User-agent: *\nDisallow: /");
    assert!(robots.has("Content-Type: text/plain; charset=ISO-8859-1"));

    let favicon = get(&fixture, "/favicon.ico").await;
    assert_eq!(favicon.status, "HTTP/1.1 301 Moved Permanently");
    assert!(favicon.has("Location: https://e-hentai.org/favicon.ico"));
    assert!(favicon.body.is_empty());
}

#[tokio::test]
async fn other_methods_are_not_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;

    let reply = send(&fixture, "POST", "/robots.txt").await;

    assert_eq!(reply.status, "HTTP/1.1 405 Method Not Allowed");
    assert!(reply.has("Allow: GET,HEAD"));
    assert_eq!(reply.text(), "An error has occurred. (405)");
}

#[tokio::test]
async fn server_commands_are_for_rpc_servers_only() {
    let dir = tempfile::tempdir().unwrap();
    let url = command_url("still_alive", "");

    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;
    assert_eq!(get(&fixture, &url).await.status, "HTTP/1.1 403 Forbidden");

    let fixture = start(dir.path(), &[], rpc_here().await).await;
    let reply = get(&fixture, &url).await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.text(), "I feel FANTASTIC and I'm still alive");
}

#[tokio::test]
async fn only_rpc_servers_are_let_in_during_startup() {
    let dir = tempfile::tempdir().unwrap();
    let request = "GET /robots.txt HTTP/1.1\r\nHost: hath.network\r\n\r\n";

    let fixture = bind(dir.path(), &[], rpc_elsewhere().await).await;
    let address = fixture.server.local_addr();
    assert!(exchange(address, &fixture.certificate, request).await.is_err());
    fixture.server.allow_normal_connections();
    assert!(exchange(address, &fixture.certificate, request).await.is_ok());

    let fixture = bind(dir.path(), &[], rpc_here().await).await;
    let address = fixture.server.local_addr();
    assert!(exchange(address, &fixture.certificate, request).await.is_ok());
}

#[tokio::test]
async fn refresh_settings_is_acknowledged_even_when_the_rpc_fails() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_here().await).await;

    let reply = get(&fixture, &command_url("refresh_settings", "")).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert!(reply.has("Content-Length: 0"));
    assert!(reply.body.is_empty());
}

#[tokio::test]
async fn refresh_certs_installs_the_newly_issued_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let (renewed, renewed_p12) = issue();
    let fixture = start(dir.path(), &[], rpc_answering(renewed_p12).await).await;
    let address = fixture.server.local_addr();
    let robots = "GET /robots.txt HTTP/1.1\r\nHost: hath.network\r\n\r\n";
    assert!(exchange(address, &renewed, robots).await.is_err());

    let reply = get(&fixture, &command_url("refresh_certs", "")).await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert!(reply.body.is_empty());

    assert!(exchange(address, &renewed, robots).await.is_ok());
    assert!(exchange(address, &fixture.certificate, robots).await.is_err());
}

#[tokio::test]
async fn start_downloader_wakes_whoever_runs_the_downloader() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_here().await).await;

    let reply = get(&fixture, &command_url("start_downloader", "")).await;

    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert!(reply.body.is_empty());
    // 通知已经记下了，所以这里不会等
    tokio::time::timeout(Duration::from_secs(1), fixture.start_downloader.notified())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_proxy_test_reports_how_many_downloads_succeeded() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_here().await).await;
    // 被测的另一个客户端：不管问什么都给 1000 个字节
    let other = rpc_answering(vec![0; 1000]).await.port();
    let test = |port: u16, size: u32| {
        let additional = format!(
            "hostname=127.0.0.1;protocol=http;port={port};testsize={size};testcount=3;testtime=1;testkey=k"
        );
        command_url("threaded_proxy_test", &additional)
    };

    let reply = get(&fixture, &test(other, 1000)).await;
    assert!(reply.text().starts_with("OK:3-"), "{}", reply.text());

    // 对方给的比要求的少，不算成功
    let reply = get(&fixture, &test(other, 1001)).await;
    assert_eq!(reply.text(), "OK:0-0");

    // 对方连不上
    let reply = get(&fixture, &test(closed_port().await, 1000)).await;
    assert_eq!(reply.text(), "OK:0-0");
}

/// visitor 来访一次：握手、问一个地址、读完答复。返回这次握手是从头来的还是接着上次的。
async fn visit(fixture: &Fixture, visitor: &TlsConnector) -> HandshakeKind {
    let name = ServerName::try_from("hath.network").unwrap();
    let stream = TcpStream::connect(fixture.server.local_addr()).await.unwrap();
    let mut tls = visitor.connect(name, stream).await.unwrap();
    tls.write_all(b"GET /robots.txt HTTP/1.1\r\nHost: hath.network\r\n\r\n").await.unwrap();
    // 票据跟在握手后面发来，读过答复才收得到
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.unwrap();
    tls.get_ref().1.handshake_kind().unwrap()
}

#[tokio::test]
async fn a_returning_visitor_resumes_however_many_came_in_between() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;
    let returning = visitor(&fixture.certificate);
    assert_eq!(visit(&fixture, &returning).await, HandshakeKind::Full);

    // 会话要是存在服务这边，只记得住最近的 256 个，中间来过这么多人就该忘了
    for _ in 0..300 {
        visit(&fixture, &visitor(&fixture.certificate)).await;
    }
    assert_eq!(visit(&fixture, &returning).await, HandshakeKind::Resumed);
}

/// 以 name 这个名字去握手，握不成的话是为什么。
async fn handshake_failure(fixture: &Fixture, name: &'static str) -> Option<rustls::Error> {
    let stream = TcpStream::connect(fixture.server.local_addr()).await.unwrap();
    let name = ServerName::try_from(name).unwrap();
    let error = visitor(&fixture.certificate).connect(name, stream).await.err()?;
    Some(*error.into_inner().unwrap().downcast().unwrap())
}

#[tokio::test]
async fn the_certificate_is_shown_only_to_those_who_ask_for_its_name_when_told_so() {
    let dir = tempfile::tempdir().unwrap();
    let open = start(dir.path(), &[], rpc_elsewhere().await).await;
    // 证书照样出示，是访客自己看出它不是给这个名字的
    let failure = handshake_failure(&open, "scanner.example").await;
    assert!(matches!(failure, Some(rustls::Error::InvalidCertificate(_))), "{failure:?}");

    let setup = Setup { sni_strict: true, ..Setup::default() };
    let strict = bind_with(dir.path(), &[], rpc_elsewhere().await, setup).await;
    strict.server.allow_normal_connections();
    let failure = handshake_failure(&strict, "scanner.example").await;
    assert!(matches!(failure, Some(rustls::Error::AlertReceived(_))), "{failure:?}");
    assert_eq!(handshake_failure(&strict, "hath.network").await, None);
}

#[tokio::test]
async fn dropping_the_server_stops_it_listening() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;
    let address = fixture.server.local_addr();
    let Fixture { server, .. } = fixture;
    drop(server);
    // 接受连接的任务要等到下一次调度才真的结束
    tokio::task::yield_now().await;

    assert!(TcpStream::connect(address).await.is_err());
}

/// 启动也答 HTTP/3 的服务，但还停在启动阶段。
async fn bind_http3(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr) -> Fixture {
    let setup = Setup { http3: true, ..Setup::default() };
    bind_with(cache_dir, files, rpc, setup).await
}

/// 启动也答 HTTP/3 的服务，并对所有人开放。
async fn start_http3(cache_dir: &Path, files: &[HvFile], rpc: SocketAddr) -> Fixture {
    let fixture = bind_http3(cache_dir, files, rpc).await;
    fixture.server.allow_normal_connections();
    fixture
}

/// 一个经 QUIC 来访、只信任 trusted 这一张证书的访客。它记得住自己的会话，回头再来时不等握手
/// 做完就可以发请求。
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

/// 一个已经发出去的 HTTP/3 请求：响应从这上面读。
type Asked = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// 一条 HTTP/3 连接，从访客这一头看。丢弃它就是访客关了连接。
struct Http3 {
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Http3 {
    /// visitor 连到 fixture 的服务上。
    async fn open(
        visitor: &quinn::Endpoint,
        fixture: &Fixture,
    ) -> Result<Self, quinn::ConnectionError> {
        let connecting = visitor.connect(fixture.http3.unwrap(), "hath.network").unwrap();
        Ok(Self::over(connecting.await?).await)
    }

    /// 在 connection 上说 HTTP/3。
    async fn over(connection: quinn::Connection) -> Self {
        let (mut driver, requests) =
            h3::client::new(h3_quinn::Connection::new(connection)).await.unwrap();
        // 服务那边发来的设置和道别，要有人一直读着
        tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
        Self { requests }
    }

    /// 要 target，等到响应的头回来；正文还留在返回的流上。
    async fn ask(&mut self, target: &str) -> Result<(Response<()>, Asked), StreamError> {
        let request = Request::get(format!("https://hath.network{target}")).body(()).unwrap();
        let mut stream = self.requests.send_request(request).await?;
        // 服务读完请求头就叫访客这一边别再发了（H3_NO_ERROR），不等请求的末尾。叫停赶在 finish
        // 前头到的话 finish 就失败：这不算出错，响应照读（RFC 9114 第 4.1 节）
        match stream.finish().await {
            Ok(()) | Err(StreamError::RemoteTerminate { code: Code::H3_NO_ERROR, .. }) => {}
            Err(error) => return Err(error),
        }
        let head = stream.recv_response().await?;
        Ok((head, stream))
    }

    /// 要 target，把响应读完。
    async fn get(&mut self, target: &str) -> Result<Response<Vec<u8>>, StreamError> {
        let (head, mut stream) = self.ask(target).await?;
        let body = rest(&mut stream).await?;
        Ok(head.map(|()| body))
    }
}

/// 把 stream 上还没读的正文读完。
async fn rest(stream: &mut Asked) -> Result<Vec<u8>, StreamError> {
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(body)
}

/// 等到 settled 成立；等了五秒还不成立就算失败，what 说的是在等什么。
async fn eventually(what: &str, settled: impl Fn() -> bool) {
    for _ in 0..500 {
        if settled() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what} never happened");
}

#[tokio::test]
async fn a_cached_file_is_sent_over_http3_as_well() {
    let dir = tempfile::tempdir().unwrap();
    // 比一块数据大，所以要分几块送
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    let fixture = start_http3(dir.path(), &[file], rpc_elsewhere().await).await;
    let mut http3 = Http3::open(&quic_visitor(&fixture.certificate), &fixture).await.unwrap();

    // 一条连接上可以接着要
    for _ in 0..2 {
        let reply = http3.get(&file_url(&file)).await.unwrap();

        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.body(), content.as_bytes());
        for (name, value) in [
            ("server", "Genetic Lifeform and Distributed Open Server 1.6.6"),
            ("content-type", "image/jpeg"),
            ("cache-control", "public, max-age=31536000, immutable"),
            ("content-length", "200000"),
        ] {
            let sent = reply.headers().get(name).map(|sent| sent.to_str().unwrap());
            assert_eq!(sent, Some(value), "{name} in {:?}", reply.headers());
        }
        assert!(reply.headers().contains_key("date"));
        // 这个头只在 HTTP/1.1 里有意义，HTTP/3 的响应里不许有
        assert!(!reply.headers().contains_key("connection"));
    }
}

#[tokio::test]
async fn a_file_is_sent_over_http3_from_a_socket_that_carries_a_mark() {
    let dir = tempfile::tempdir().unwrap();
    // 要分许多个包送
    let content = "0123456789".repeat(20_000);
    let file = store(dir.path(), &content);
    // 标记是 10
    let setup = Setup { http3: true, http3_tos: 10 << 2, ..Setup::default() };
    let fixture = bind_with(dir.path(), &[file], rpc_elsewhere().await, setup).await;
    fixture.server.allow_normal_connections();
    let mut http3 = Http3::open(&quic_visitor(&fixture.certificate), &fixture).await.unwrap();

    let reply = http3.get(&file_url(&file)).await.unwrap();

    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.body(), content.as_bytes());
}

#[tokio::test]
async fn visitors_over_tcp_are_told_where_http3_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let advertises = |reply: &Reply| reply.headers.iter().any(|line| line.starts_with("Alt-Svc:"));

    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;
    let reply = get(&fixture, "/robots.txt").await;
    assert!(!advertises(&reply), "{:?}", reply.headers);

    let fixture = start_http3(dir.path(), &[], rpc_elsewhere().await).await;
    let reply = get(&fixture, "/robots.txt").await;
    let port = fixture.http3.unwrap().port();
    assert!(reply.has(&format!("Alt-Svc: h3=\":{port}\"; persist=1")), "{:?}", reply.headers);
}

#[tokio::test]
async fn only_rpc_servers_are_let_in_over_http3_during_startup() {
    let dir = tempfile::tempdir().unwrap();

    let fixture = bind_http3(dir.path(), &[], rpc_elsewhere().await).await;
    let visitor = quic_visitor(&fixture.certificate);
    assert!(Http3::open(&visitor, &fixture).await.is_err());
    fixture.server.allow_normal_connections();
    let mut http3 = Http3::open(&visitor, &fixture).await.unwrap();
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);

    let fixture = bind_http3(dir.path(), &[], rpc_here().await).await;
    let mut http3 = Http3::open(&quic_visitor(&fixture.certificate), &fixture).await.unwrap();
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn an_http3_connection_is_seen_out_when_the_server_stops_listening() {
    // 大到访客不读就送不完
    const SIZE: u32 = 8_000_000;
    let dir = tempfile::tempdir().unwrap();
    let fixture = start_http3(dir.path(), &[], rpc_elsewhere().await).await;
    let open = || fixture.server.open_connections();
    let visitor = quic_visitor(&fixture.certificate);
    let mut http3 = Http3::open(&visitor, &fixture).await.unwrap();
    let (head, mut stream) = http3.ask(&speed_test_url(SIZE)).await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    // 正在答的每个请求算一条连接
    assert_eq!(open(), 1);

    fixture.server.stop_listening();

    // 这条连接本身从此也算一条：程序要等它收完尾才退出
    eventually("the connection being counted", || open() == 2).await;
    // 已经在答的照样答完
    assert_eq!(rest(&mut stream).await.unwrap().len(), usize::try_from(SIZE).unwrap());
    // 这条连接上不再接新的请求；至多还有一个，是道别传到之前就发出来的
    let late = [http3.get("/robots.txt").await, http3.get("/robots.txt").await];
    assert!(late.iter().any(Result::is_err), "{late:?}");
    // 新的连接也不接
    assert!(Http3::open(&visitor, &fixture).await.is_err());
    // 都答完了，连接还开着：数据也许还在路上
    eventually("the requests being done with", || open() == 1).await;
    drop((stream, http3));
    eventually("the connection being let go", || open() == 0).await;
}

#[tokio::test]
async fn it_can_be_waited_for_that_connections_are_no_longer_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start(dir.path(), &[], rpc_elsewhere().await).await;
    let server = &fixture.server;
    let accepting = tokio::time::timeout(Duration::from_millis(200), server.stopped_listening());
    assert!(accepting.await.is_err(), "connections are still accepted");

    server.stop_listening();

    tokio::time::timeout(Duration::from_secs(5), server.stopped_listening()).await.unwrap();
}

#[tokio::test]
async fn a_visitor_that_says_goodbye_over_http3_still_gets_what_it_asked_for() {
    // 大到访客不读就送不完
    const SIZE: u32 = 8_000_000;
    let dir = tempfile::tempdir().unwrap();
    let fixture = start_http3(dir.path(), &[], rpc_elsewhere().await).await;
    let visitor = quic_visitor(&fixture.certificate);
    let connecting = visitor.connect(fixture.http3.unwrap(), "hath.network").unwrap();
    let quic = h3_quinn::Connection::new(connecting.await.unwrap());
    let (mut driver, requests) = h3::client::new(quic).await.unwrap();
    let mut http3 = Http3 { requests };
    let (head, mut stream) = http3.ask(&speed_test_url(SIZE)).await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);

    // 访客说它不会再发请求了
    driver.shutdown(0).await.unwrap();
    tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });

    assert_eq!(rest(&mut stream).await.unwrap().len(), usize::try_from(SIZE).unwrap());
}

#[tokio::test]
async fn a_request_body_is_declined_over_http3_without_it_counting_as_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start_http3(dir.path(), &[], rpc_elsewhere().await).await;
    let mut http3 = Http3::open(&quic_visitor(&fixture.certificate), &fixture).await.unwrap();
    // 请求头后面还跟着东西，而且没有发完
    let request = Request::get("https://hath.network/robots.txt").body(()).unwrap();
    let mut stream = http3.requests.send_request(request).await.unwrap();
    stream.send_data(Bytes::from_static(b"more")).await.unwrap();

    // 响应不等它
    let head = stream.recv_response().await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert!(!rest(&mut stream).await.unwrap().is_empty());

    // 再往下发，就得知服务叫它别发了
    let declined = async {
        loop {
            if let Err(error) = stream.send_data(Bytes::from_static(b"more")).await {
                break error;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let declined = tokio::time::timeout(Duration::from_secs(5), declined).await.unwrap();
    // 这不算出错：响应是完整的，访客不该当它是被掐断的
    assert!(
        matches!(declined, StreamError::RemoteTerminate { code: Code::H3_NO_ERROR, .. }),
        "{declined:?}"
    );
}

#[tokio::test]
async fn a_returning_visitor_is_answered_over_http3_before_the_handshake_is_done() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = start_http3(dir.path(), &[], rpc_elsewhere().await).await;
    let address = fixture.http3.unwrap();
    let visitor = quic_visitor(&fixture.certificate);

    // 头一回来，没有会话可接，只能等握手做完
    let Err(connecting) = visitor.connect(address, "hath.network").unwrap().into_0rtt() else {
        panic!("a first visit cannot skip the handshake");
    };
    let mut http3 = Http3::over(connecting.await.unwrap()).await;
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);
    drop(http3);
    // 这种会话存在服务这边。中间来过这么多人，服务也还得记着头一位
    for _ in 0..300 {
        let other = quic_visitor(&fixture.certificate);
        other.connect(address, "hath.network").unwrap().await.unwrap();
    }

    let Ok((connection, accepted)) = visitor.connect(address, "hath.network").unwrap().into_0rtt()
    else {
        panic!("the server gave the visitor nothing to come back with");
    };
    let mut http3 = Http3::over(connection).await;
    assert_eq!(http3.get("/robots.txt").await.unwrap().status(), StatusCode::OK);
    assert!(accepted.await, "the server made the visitor wait for the handshake");
}

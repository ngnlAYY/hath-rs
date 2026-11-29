//! 一个请求该得到什么响应。对应官方客户端的 HTTPResponse，以及 HTTPSession 里写响应头的部分。

use std::fs::File;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use hath_metrics::Readings;
use hath_protocol::hvfile::HvFile;
use hath_protocol::request::{Command, Route, route};
use hyper::header::{
    ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue, LOCATION, SERVER,
};
use hyper::{Method, Request, Response, StatusCode};
use tracing::{info, warn};

use super::body::{self, Accounted, Body};
use super::relay::{self, Relayed};
use super::{Session, Shared, blocking, conditional, proxy_test, source};
use crate::admission::Peer;

const HTML: &str = "text/html; charset=ISO-8859-1";
const PLAIN: &str = "text/plain; charset=ISO-8859-1";
const OPENMETRICS: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// 读数在这个地址上，与 hath-rust 一致。
const METRICS_PATH: &str = "/metrics";

/// 文件由内容的 SHA-1 命名，同一个地址下的内容永远不变。官方客户端没有写 immutable。
const FILE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// 一个响应：状态、类型、这类响应特有的头，以及正文从哪里来。
struct Reply {
    status: StatusCode,
    content_type: &'static str,
    extra: Vec<(HeaderName, String)>,
    content: Content,
}

enum Content {
    Text(String),
    /// 缓存里的一个文件的 span 这一段；verify 表示边发送边核对它的 SHA-1。
    File {
        handle: File,
        file: HvFile,
        span: Range<u64>,
        verify: bool,
    },
    /// 正在从上游下载的一个文件。
    Relay {
        relayed: Relayed,
        file: HvFile,
    },
    /// 这么多字节的随机数据。
    Random(u64),
}

impl Reply {
    fn ok(content_type: &'static str, content: Content) -> Self {
        Self { status: StatusCode::OK, content_type, extra: Vec::new(), content }
    }

    fn text(content_type: &'static str, text: &str) -> Self {
        Self::ok(content_type, Content::Text(text.to_owned()))
    }

    /// 一个文件，不管它是来自缓存还是上游。
    fn file(file: HvFile, etag: String, content: Content) -> Self {
        Self {
            extra: vec![(CACHE_CONTROL, FILE_CACHE_CONTROL.to_owned()), (ETAG, etag)],
            ..Self::ok(file.kind().mime(), content)
        }
    }

    /// 缓存里的一个文件；span 是请求方只要其中一段时的那一段。
    fn cached(
        file: HvFile,
        etag: String,
        handle: File,
        span: Option<Range<u64>>,
        verify: bool,
    ) -> Self {
        let size = u64::from(file.size());
        let sent = span.clone().unwrap_or(0..size);
        let mut reply = Self::file(file, etag, Content::File { handle, file, span: sent, verify });
        reply.extra.push((ACCEPT_RANGES, "bytes".to_owned()));
        if let Some(span) = span {
            reply.status = StatusCode::PARTIAL_CONTENT;
            let range = format!("bytes {}-{}/{size}", span.start, span.end - 1);
            reply.extra.push((CONTENT_RANGE, range));
        }
        reply
    }

    /// 请求方手里的那一份还能用，不必再发。
    fn not_modified(file: HvFile, etag: String) -> Self {
        Self {
            status: StatusCode::NOT_MODIFIED,
            ..Self::file(file, etag, Content::Text(String::new()))
        }
    }

    /// 官方客户端的错误页。
    fn error(status: StatusCode) -> Self {
        let text = format!("An error has occurred. ({})", status.as_u16());
        Self { status, ..Self::ok(HTML, Content::Text(text)) }
    }

    /// 测速数据。官方客户端没有给它另定类型，用的也是默认的 text/html。
    fn random(length: u32) -> Self {
        Self::ok(HTML, Content::Random(u64::from(length)))
    }
}

impl Content {
    fn length(&self) -> u64 {
        match self {
            Self::Text(text) => u64::try_from(text.len()).unwrap_or(u64::MAX),
            Self::File { span, .. } => span.end - span.start,
            Self::Relay { file, .. } => u64::from(file.size()),
            Self::Random(length) => *length,
        }
    }

    /// 开始送出正文。文件和随机数据由另一个任务一块一块地送。
    fn into_body(self, shared: &Arc<Shared>, peer: Peer, session: &Arc<Session>) -> Body {
        let stream = || {
            // 与官方客户端一样，本地网络里的对端不限速
            let throttle = shared.throttle.clone().filter(|_| !peer.local);
            body::channel(throttle, session.clone())
        };
        match self {
            Self::Text(text) => Body::full(text),
            Self::File { handle, file, span, verify } => {
                let (sink, chunks) = stream();
                let cache = shared.cache.clone();
                tokio::spawn(source::send_file(sink, handle, file, span, verify, cache));
                Body::Stream(chunks)
            }
            Self::Relay { relayed, file } => {
                let (sink, chunks) = stream();
                let length = u64::from(file.size());
                tokio::spawn(source::send_relay(sink, relayed, length));
                Body::Stream(chunks)
            }
            Self::Random(length) => {
                let (sink, chunks) = stream();
                tokio::spawn(source::send_random(sink, length));
                Body::Stream(chunks)
            }
        }
    }
}

/// 答复一个请求。
pub(crate) async fn respond<B>(
    shared: &Arc<Shared>,
    peer: Peer,
    session: &Arc<Session>,
    request: Request<B>,
) -> Response<Accounted> {
    let since = Instant::now();
    shared.metrics.request_started();
    let method = request.method();
    let target = request.uri().path_and_query().map_or("", |target| target.as_str());
    let reply = if method == Method::GET || method == Method::HEAD {
        answer(shared, peer, session, method, request.headers(), target).await
    } else {
        Reply {
            extra: vec![(ALLOW, "GET,HEAD".to_owned())],
            ..Reply::error(StatusCode::METHOD_NOT_ALLOWED)
        }
    };
    let length = reply.content.length();
    info!("{} Code={} Bytes={length} {method} {target}", peer.ip, reply.status.as_u16());

    // 304 没有正文，也不报长度
    let unmodified = reply.status == StatusCode::NOT_MODIFIED;
    let body = if method == Method::HEAD || unmodified {
        Body::empty()
    } else {
        reply.content.into_body(shared, peer, session)
    };
    let mut response = Response::new(Accounted::new(body, since, shared.metrics.clone()));
    *response.status_mut() = reply.status;
    let headers = response.headers_mut();
    if let Some(name) = &shared.server_name {
        headers.insert(SERVER, name.clone());
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(reply.content_type));
    for (name, value) in reply.extra {
        // 这些值都是本程序自己拼出来的 ASCII，没有不合规的
        if let Ok(value) = HeaderValue::try_from(value) {
            headers.insert(name, value);
        }
    }
    if !unmodified {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    }
    response
}

/// GET 和 HEAD 请求的响应。
async fn answer(
    shared: &Arc<Shared>,
    peer: Peer,
    session: &Session,
    method: &Method,
    headers: &HeaderMap,
    target: &str,
) -> Reply {
    // 这个端口是对所有人开着的，读数却不是谁来要都给：不给的，就当没有这个地址
    let metrics = target.split('?').next() == Some(METRICS_PATH);
    if metrics && shared.metrics_access.admits(peer, headers) {
        return metrics_reply(shared);
    }
    let server_time = shared.settings.read().server_time();
    match route(target, peer.rpc_server, &shared.credentials, server_time) {
        Route::Reject(code) => {
            Reply::error(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        }
        Route::Favicon => Reply {
            status: StatusCode::MOVED_PERMANENTLY,
            extra: vec![(LOCATION, "https://e-hentai.org/favicon.ico".to_owned())],
            ..Reply::text(HTML, "")
        },
        Route::Robots => Reply::text(PLAIN, "User-agent: *\nDisallow: /"),
        Route::File { file, fileindex, xres } => {
            let condition = (method, headers);
            let mut reply = file_reply(shared, condition, file, &fileindex, &xres).await;
            if reply.status.is_success() {
                // 官方客户端不发这个头；与 hath-rust 一样带上
                reply.extra.push((CONTENT_DISPOSITION, disposition(target)));
            }
            reply
        }
        Route::SpeedTest(size) => Reply::random(size),
        Route::Command(command) => {
            session.command.store(true, Ordering::Relaxed);
            command_reply(shared, command).await
        }
    }
}

/// 此刻的各种读数。
fn metrics_reply(shared: &Shared) -> Reply {
    let readings = Readings {
        connections: shared.gate.open_connections(),
        static_ranges: u64::try_from(shared.cache.range_count()).unwrap_or(u64::MAX),
        cache_capacity: shared.settings.read().disk_limit_bytes,
        cache_count: shared.cache.count(),
        cache_size: shared.cache.size_with_overhead(),
    };
    match shared.metrics.encode(&readings) {
        Ok(text) => Reply::text(OPENMETRICS, &text),
        Err(error) => {
            warn!("Could not write out the metrics: {error}");
            Reply::error(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// 文件该怎样交给浏览器：就地显示，另存时叫地址 /h/{fileid}/{additional}/{filename} 末尾的
/// 那个名字。名字里有转义（%）或者写不进引号里的字符时就不提它，浏览器自己会从地址里认出来。
fn disposition(target: &str) -> String {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let plain = |byte: u8| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'%');
    match path.splitn(5, '/').nth(4) {
        Some(name) if !name.is_empty() && name.bytes().all(plain) => {
            format!("inline; filename=\"{name}\"")
        }
        _ => "inline".to_owned(),
    }
}

/// 发送一个文件：缓存里有就发缓存里的，没有就向上游取。condition 是请求的方法和头，里面
/// 可能有条件和范围；fileindex 和 xres 是向上游取时要交给服务器的参数。
async fn file_reply(
    shared: &Arc<Shared>,
    (method, headers): (&Method, &HeaderMap),
    file: HvFile,
    fileindex: &str,
    xres: &str,
) -> Reply {
    let etag = conditional::etag(&file);
    if conditional::not_modified(headers, &etag) {
        return Reply::not_modified(file, etag);
    }
    let condition = (method, headers);
    if let Some(reply) = cached_reply(shared, condition, file, &etag).await {
        return reply;
    }
    // 上游的文件是边下边转的，只能从头发起：这时不理会 Range
    match relay::start(shared, file, fileindex, xres).await {
        Ok(Some(relayed)) => Reply::file(file, etag, Content::Relay { relayed, file }),
        // 刚才在缓存里还没有，这会儿别的请求已经把它取回来了
        Ok(None) => cached_reply(shared, condition, file, &etag)
            .await
            .unwrap_or_else(|| Reply::error(StatusCode::NOT_FOUND)),
        Err(status) => Reply::error(status),
    }
}

/// 从缓存里发 file；缓存里没有它时是 None。
async fn cached_reply(
    shared: &Arc<Shared>,
    (method, headers): (&Method, &HeaderMap),
    file: HvFile,
    etag: &str,
) -> Option<Reply> {
    let cache = shared.cache.clone();
    match blocking(move || cache.open_file(&file)).await {
        Ok(Some((handle, first_access))) => {
            let size = u64::from(file.size());
            let span = conditional::requested_span(method, headers, etag, size);
            // 与官方客户端一样，只在文件每周头一次被访问时校验，而且校验不能太密。
            // 只发一段的时候算不出整个文件的摘要，这一回就不校验了
            let verify = first_access
                && span.as_ref().is_none_or(|span| *span == (0..size))
                && !shared.settings.read().disable_file_verification
                && shared.verification.ready();
            Some(Reply::cached(file, etag.to_owned(), handle, span, verify))
        }
        Ok(None) => None,
        Err(error) => {
            warn!("Could not open {file} in the cache: {error}");
            Some(Reply::error(StatusCode::INTERNAL_SERVER_ERROR))
        }
    }
}

/// 执行 RPC 服务器下发的命令。
async fn command_reply(shared: &Arc<Shared>, command: Command) -> Reply {
    match command {
        Command::StillAlive => Reply::text(HTML, "I feel FANTASTIC and I'm still alive"),
        Command::SpeedTest(size) => Reply::random(size),
        Command::RefreshSettings => {
            if let Err(error) = shared.rpc.refresh_settings().await {
                warn!("Could not refresh the settings from the server: {error}");
            }
            Reply::text(HTML, "")
        }
        Command::RefreshCerts => {
            shared.refresh_certificate().await;
            Reply::text(HTML, "")
        }
        Command::StartDownloader => {
            // 下载器已经在跑的话，这一声会让它跑完之后再看一眼队列
            shared.start_downloader.notify_one();
            Reply::text(HTML, "")
        }
        Command::ProxyTest(test) => {
            Reply::text(HTML, &proxy_test::run(&shared.fetcher, &test).await)
        }
        Command::Invalid => Reply::text(HTML, "INVALID_COMMAND"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use hath_cache::Cache;
    use hath_fetch::{Fetcher, Local};
    use hath_metrics::Metrics;
    use hath_protocol::settings::Settings;
    use hath_protocol::sign::{Credentials, sha1_hex};
    use hath_rpc::RpcClient;
    use parking_lot::RwLock;
    use tokio::net::TcpListener;
    use tokio::sync::{Notify, watch};

    use super::*;
    use crate::server::relay::Stage;
    use crate::server::{Context, MetricsAccess, Server};

    const KEY: &str = "abcdefghij0123456789";
    const CONTENT: &str = "0123456789";

    /// 内容为 CONTENT 的那个文件。
    fn file() -> HvFile {
        HvFile::parse(&format!("{}-{}-jpg", sha1_hex(CONTENT), CONTENT.len())).unwrap()
    }

    /// 把它放进缓存目录里它该在的位置。
    fn put_in(cache_dir: &Path) {
        let path = file().local_path(cache_dir);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, CONTENT).unwrap();
    }

    /// 一个跑着的服务，缓存在 cache_dir，里面还什么都没有；读数给人看。RPC 服务器的地址上
    /// 没有人在听：真去向上游取文件的话，问不到去哪里取，得到的是 404。
    async fn serving(cache_dir: &Path, temp_dir: &Path) -> Server {
        let nobody = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut settings = Settings::default();
        settings.apply("static_ranges", &format!("{:04x}", file().static_range())).unwrap();
        settings.apply("rpc_server_ip", &nobody.ip().to_string()).unwrap();
        settings.apply("rpc_server_port", &nobody.port().to_string()).unwrap();
        let cache = Arc::new(Cache::open(cache_dir, &settings).unwrap());
        let settings = Arc::new(RwLock::new(settings));
        let credentials = Credentials::new(12345, KEY).unwrap();
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));

        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        let key = issued.signing_key.serialize_der();
        let p12 = p12::PFX::new(issued.cert.der(), &key, None, KEY, "hath.network").unwrap();
        let context = Context {
            credentials,
            settings,
            cache,
            rpc,
            fetcher,
            temp_dir: temp_dir.to_owned(),
            start_downloader: Arc::new(Notify::new()),
            server_header: true,
            sni_strict: false,
            metrics: Arc::new(Metrics::new()),
            metrics_access: MetricsAccess::OwnNetwork,
            quic: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Server::start(listener, &p12.to_der(), context).unwrap()
    }

    #[tokio::test]
    async fn the_metrics_are_for_this_machine_and_its_own_network_only() {
        let (cache_dir, temp_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let server = serving(cache_dir.path(), temp_dir.path()).await;
        let ask = async |address: &str, target: &str| {
            let peer = Peer::classify(address.parse().unwrap(), &Settings::default());
            let (session, headers) = (Session::default(), HeaderMap::new());
            let reply =
                answer(&server.shared, peer, &session, &Method::GET, &headers, target).await;
            let text = match reply.content {
                Content::Text(text) => text,
                _ => panic!("{target} was not answered with a page of text"),
            };
            (reply.status, reply.content_type, text)
        };

        for near in ["127.0.0.1", "192.168.1.2", "10.0.0.5"] {
            let (status, content_type, text) = ask(near, "/metrics").await;
            assert_eq!((status, content_type), (StatusCode::OK, OPENMETRICS), "{near}");
            assert!(text.contains("hath_cache_count"), "{near}");
        }
        // 别处来要，得到的与随便一个没有的地址一模一样
        let refused = ask("203.0.113.8", "/metrics").await;
        assert_eq!(refused.0, StatusCode::NOT_FOUND);
        assert_eq!(refused, ask("203.0.113.8", "/nowhere").await);
    }

    #[tokio::test]
    async fn a_file_that_reached_the_cache_a_moment_ago_is_not_fetched_again() {
        let (cache_dir, temp_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let server = serving(cache_dir.path(), temp_dir.path()).await;
        // 访客在缓存里没找到它才会来取；来到的时候它却已经在了，上一回下载刚做完就是这样
        put_in(cache_dir.path());

        let started = relay::start(&server.shared, file(), "1", "org").await;

        assert!(matches!(started, Ok(None)));
    }

    #[tokio::test]
    async fn a_visitor_whose_fetch_turned_out_not_to_be_needed_gets_the_file_from_the_cache() {
        let (cache_dir, temp_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let server = serving(cache_dir.path(), temp_dir.path()).await;
        let shared = server.shared.clone();
        // 有一个任务正登记着这个文件，还没有结果
        let (stage, watching) = watch::channel(Stage::Asking);
        shared.relays.lock().insert(file(), watching);

        let asking = tokio::spawn(async move {
            file_reply(&shared, (&Method::GET, &HeaderMap::new()), file(), "1", "org").await
        });
        // 访客在缓存里没找到它，等起了那个任务的结果
        while stage.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }
        put_in(cache_dir.path());
        stage.send_replace(Stage::Stored);

        let reply = asking.await.unwrap();
        assert_eq!(reply.status, StatusCode::OK);
        assert!(matches!(reply.content, Content::File { .. }));
    }
}

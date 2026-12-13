//! 构建 HTTP 响应：状态码、零拷贝静态头、缓存文件内联快路径与流式回源。

use std::fs::File;
use std::io::Write;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use crate::metrics::Readings;
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use hath_protocol::hvfile::HvFile;
use hath_protocol::request::{Command, Route, route};
use hyper::body::Bytes;
use hyper::header::{
    ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue, LOCATION, SERVER,
};
use hyper::{Method, Request, Response, StatusCode};
use tracing::{info, warn};

use super::body::{self, Accounted, Body};
use super::relay::{self, Relayed};
use super::{Session, Shared, blocking, conditional, proxy_test, source};
use crate::http::admission::Peer;
use crate::http::throttle::{self, MAX_CHUNK};

const HTML: &str = "text/html; charset=ISO-8859-1";
const PLAIN: &str = "text/plain; charset=ISO-8859-1";
const OPENMETRICS: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";
const METRICS_PATH: &str = "/metrics";
const FILE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const FAVICON_URL: &str = "https://e-hentai.org/favicon.ico";

#[derive(Default)]
struct ExtraHeaders {
    items: [Option<(HeaderName, HeaderValue)>; 5],
    len: usize,
}

impl ExtraHeaders {
    fn push(&mut self, name: HeaderName, value: HeaderValue) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some((name, value));
            self.len += 1;
        }
    }

    fn push_static(&mut self, name: HeaderName, value: &'static str) {
        self.push(name, HeaderValue::from_static(value));
    }

    fn write_to(self, headers: &mut HeaderMap) {
        for item in self.items.into_iter().take(self.len).flatten() {
            headers.insert(item.0, item.1);
        }
    }
}

struct Reply {
    status: StatusCode,
    content_type: &'static str,
    extra: ExtraHeaders,
    content: Content,
}

enum Content {
    Bytes(Bytes),
    File { handle: File, file: HvFile, span: Range<u64>, verify: bool },
    Relay { relayed: Relayed, file: HvFile },
    Random(u64),
}

impl Reply {
    fn ok(content_type: &'static str, content: Content) -> Self {
        Self { status: StatusCode::OK, content_type, extra: ExtraHeaders::default(), content }
    }

    fn static_text(content_type: &'static str, text: &'static str) -> Self {
        Self::ok(content_type, Content::Bytes(Bytes::from_static(text.as_bytes())))
    }

    fn owned_text(content_type: &'static str, text: String) -> Self {
        Self::ok(content_type, Content::Bytes(Bytes::from(text)))
    }

    fn file(file: HvFile, etag: HeaderValue, content: Content) -> Self {
        let mut extra = ExtraHeaders::default();
        extra.push_static(CACHE_CONTROL, FILE_CACHE_CONTROL);
        extra.push(ETAG, etag);
        Self { extra, ..Self::ok(file.kind().mime(), content) }
    }

    fn cached(
        file: HvFile,
        etag: HeaderValue,
        handle: File,
        span: Option<Range<u64>>,
        verify: bool,
    ) -> Self {
        let size = u64::from(file.size());
        let sent = span.clone().unwrap_or(0..size);
        let mut reply = Self::file(file, etag, Content::File { handle, file, span: sent, verify });
        reply.extra.push_static(ACCEPT_RANGES, "bytes");
        if let Some(span) = span {
            reply.status = StatusCode::PARTIAL_CONTENT;
            reply.extra.push(CONTENT_RANGE, content_range_header(span.start, span.end - 1, size));
        }
        reply
    }

    fn not_modified(file: HvFile, etag: HeaderValue) -> Self {
        Self {
            status: StatusCode::NOT_MODIFIED,
            ..Self::file(file, etag, Content::Bytes(Bytes::new()))
        }
    }

    fn error(status: StatusCode) -> Self {
        let bytes = match status.as_u16() {
            400 => Bytes::from_static(b"An error has occurred. (400)"),
            403 => Bytes::from_static(b"An error has occurred. (403)"),
            404 => Bytes::from_static(b"An error has occurred. (404)"),
            405 => Bytes::from_static(b"An error has occurred. (405)"),
            500 => Bytes::from_static(b"An error has occurred. (500)"),
            502 => Bytes::from_static(b"An error has occurred. (502)"),
            503 => Bytes::from_static(b"An error has occurred. (503)"),
            code => Bytes::from(format!("An error has occurred. ({code})")),
        };
        Self { status, ..Self::ok(HTML, Content::Bytes(bytes)) }
    }

    fn random(length: u32) -> Self {
        Self::ok(HTML, Content::Random(u64::from(length)))
    }
}

fn content_range_header(start: u64, end: u64, size: u64) -> HeaderValue {
    let mut buf = [0u8; 80];
    let total = buf.len();
    let mut cursor = &mut buf[..];
    let _ = write!(cursor, "bytes {start}-{end}/{size}");
    let written = total - cursor.len();
    HeaderValue::from_bytes(&buf[..written])
        .unwrap_or_else(|_| HeaderValue::from_static("bytes */*"))
}

impl Content {
    fn length(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            Self::File { span, .. } => span.end - span.start,
            Self::Relay { file, .. } => u64::from(file.size()),
            Self::Random(length) => *length,
        }
    }

    fn into_body(self, shared: &Arc<Shared>, peer: Peer, session: &Arc<Session>) -> Body {
        let stream = |throttles| body::channel(throttles, session.clone());
        match self {
            Self::Bytes(bytes) => Body::full(bytes),
            Self::File { handle, file, span, verify } => {
                let throttles = shared.pacing.for_peer(peer);
                let length = span.end - span.start;
                if throttle::unlimited(&throttles)
                    && let Ok(len) = usize::try_from(length)
                    && len <= MAX_CHUNK
                    && let Some(chunk) = source::read_cached(&handle, span.start, len)
                {
                    if verify && digest(&SHA1_FOR_LEGACY_USE_ONLY, &chunk).as_ref() != file.hash() {
                        warn!(
                            "{file} turned out to be corrupt while it was being sent; deleting it from the cache."
                        );
                        let cache = shared.cache.clone();
                        tokio::spawn(async move {
                            if let Err(error) = blocking(move || cache.delete(&file)).await {
                                warn!("Could not delete the corrupt file {file}: {error}");
                            }
                        });
                    }
                    return Body::full(chunk);
                }
                let (sink, chunks) = stream(throttles);
                let cache = shared.cache.clone();
                tokio::spawn(source::send_file(sink, handle, file, span, verify, cache));
                Body::Stream(chunks)
            }
            Self::Relay { relayed, file } => {
                let (sink, chunks) = stream(shared.pacing.for_peer(peer));
                tokio::spawn(source::send_relay(sink, relayed, u64::from(file.size())));
                Body::Stream(chunks)
            }
            Self::Random(length) => {
                let (sink, chunks) = stream(shared.pacing.for_peer(peer));
                tokio::spawn(source::send_random(sink, length));
                Body::Stream(chunks)
            }
        }
    }
}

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
        let mut reply = Reply::error(StatusCode::METHOD_NOT_ALLOWED);
        reply.extra.push_static(ALLOW, "GET,HEAD");
        reply
    };
    let length = reply.content.length();
    info!("{} Code={} Bytes={length} {method} {target}", peer.ip, reply.status.as_u16());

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
    reply.extra.write_to(headers);
    if !unmodified {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    }
    response
}

async fn answer(
    shared: &Arc<Shared>,
    peer: Peer,
    session: &Session,
    method: &Method,
    headers: &HeaderMap,
    target: &str,
) -> Reply {
    if target.split('?').next() == Some(METRICS_PATH) && shared.metrics_access.admits(peer, headers)
    {
        return metrics_reply(shared);
    }
    let server_time = shared.settings.read().server_time();
    match route(target, peer.rpc_server, &shared.credentials, server_time) {
        Route::Reject(code) => {
            Reply::error(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        }
        Route::Favicon => {
            let mut reply = Reply::static_text(HTML, "");
            reply.status = StatusCode::MOVED_PERMANENTLY;
            reply.extra.push_static(LOCATION, FAVICON_URL);
            reply
        }
        Route::Robots => Reply::static_text(PLAIN, "User-agent: *\nDisallow: /"),
        Route::File { file, fileindex, xres } => {
            let mut reply = file_reply(shared, (method, headers), file, &fileindex, &xres).await;
            if reply.status.is_success() {
                reply.extra.push(CONTENT_DISPOSITION, disposition(target));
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

fn metrics_reply(shared: &Shared) -> Reply {
    let readings = Readings {
        connections: shared.gate.open_connections(),
        static_ranges: u64::try_from(shared.cache.range_count()).unwrap_or(u64::MAX),
        cache_capacity: shared.settings.read().disk_limit_bytes,
        cache_count: shared.cache.count(),
        cache_size: shared.cache.size_with_overhead(),
    };
    match shared.metrics.encode(&readings) {
        Ok(text) => Reply::owned_text(OPENMETRICS, text),
        Err(error) => {
            warn!("Could not write out the metrics: {error}");
            Reply::error(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn disposition(target: &str) -> HeaderValue {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let plain = |byte: u8| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'%');
    match path.splitn(5, '/').nth(4) {
        Some(name) if !name.is_empty() && name.bytes().all(plain) => {
            let mut buf = [0u8; 256];
            let total = buf.len();
            let mut cursor = &mut buf[..];
            if write!(cursor, "inline; filename=\"{name}\"").is_ok() {
                let written = total - cursor.len();
                if let Ok(value) = HeaderValue::from_bytes(&buf[..written]) {
                    return value;
                }
            }
            HeaderValue::try_from(format!("inline; filename=\"{name}\""))
                .unwrap_or_else(|_| HeaderValue::from_static("inline"))
        }
        _ => HeaderValue::from_static("inline"),
    }
}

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
    match relay::start(shared, file, fileindex, xres).await {
        Ok(Some(relayed)) => Reply::file(file, etag, Content::Relay { relayed, file }),
        Ok(None) => cached_reply(shared, condition, file, &etag)
            .await
            .unwrap_or_else(|| Reply::error(StatusCode::NOT_FOUND)),
        Err(status) => Reply::error(status),
    }
}

async fn cached_reply(
    shared: &Arc<Shared>,
    (method, headers): (&Method, &HeaderMap),
    file: HvFile,
    etag: &HeaderValue,
) -> Option<Reply> {
    let cache = shared.cache.clone();
    match blocking(move || cache.open_file(&file)).await {
        Ok(Some((handle, first_access))) => {
            let size = u64::from(file.size());
            let span = conditional::requested_span(method, headers, etag, size);
            let verify = first_access
                && span.as_ref().is_none_or(|span| *span == (0..size))
                && !shared.settings.read().disable_file_verification
                && shared.verification.ready();
            Some(Reply::cached(file, etag.clone(), handle, span, verify))
        }
        Ok(None) => None,
        Err(error) => {
            warn!("Could not open {file} in the cache: {error}");
            Some(Reply::error(StatusCode::INTERNAL_SERVER_ERROR))
        }
    }
}

async fn command_reply(shared: &Arc<Shared>, command: Command) -> Reply {
    match command {
        Command::StillAlive => Reply::static_text(HTML, "I feel FANTASTIC and I'm still alive"),
        Command::SpeedTest(size) => Reply::random(size),
        Command::RefreshSettings => {
            if let Err(error) = shared.rpc.refresh_settings().await {
                warn!("Could not refresh the settings from the server: {error}");
            }
            Reply::static_text(HTML, "")
        }
        Command::RefreshCerts => {
            shared.refresh_certificate().await;
            Reply::static_text(HTML, "")
        }
        Command::StartDownloader => {
            shared.start_downloader.notify_one();
            Reply::static_text(HTML, "")
        }
        Command::ProxyTest(test) => {
            Reply::owned_text(HTML, proxy_test::run(&shared.fetcher, &test).await)
        }
        Command::Invalid => Reply::static_text(HTML, "INVALID_COMMAND"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use crate::cache::Cache;
    use crate::fetch::{Fetcher, Local};
    use crate::metrics::Metrics;
    use crate::rpc::RpcClient;
    use hath_protocol::settings::Settings;
    use hath_protocol::sign::{Credentials, sha1_hex};
    use hyper::body::Body as _;
    use parking_lot::RwLock;
    use tokio::net::TcpListener;
    use tokio::sync::{Notify, watch};

    use super::*;
    use crate::http::limits::LocalLimits;
    use crate::http::server::relay::Stage;
    use crate::http::server::{Context, MetricsAccess, Server};

    const KEY: &str = "abcdefghij0123456789";
    const CONTENT: &str = "0123456789";

    fn file() -> HvFile {
        HvFile::parse(&format!("{}-{}-jpg", sha1_hex(CONTENT), CONTENT.len())).unwrap()
    }

    fn put_in(cache_dir: &Path) {
        let path = file().local_path(cache_dir);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, CONTENT).unwrap();
    }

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
            limits: LocalLimits::default(),
            quic: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Server::start(listener, &p12.to_der(), context).unwrap()
    }

    #[tokio::test]
    async fn metrics_access_and_relay_handoff_and_commands() {
        let (cache_dir, temp_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let server = serving(cache_dir.path(), temp_dir.path()).await;

        let ask = async |address: &str, target: &str| {
            let peer = Peer::classify(address.parse().unwrap(), &Settings::default());
            let reply = answer(
                &server.shared,
                peer,
                &Session::default(),
                &Method::GET,
                &HeaderMap::new(),
                target,
            )
            .await;
            let Content::Bytes(bytes) = reply.content else {
                panic!("{target} was not answered with inline bytes");
            };
            (reply.status, reply.content_type, String::from_utf8(bytes.to_vec()).unwrap())
        };
        for near in ["127.0.0.1", "192.168.1.2", "10.0.0.5"] {
            let (status, content_type, text) = ask(near, "/metrics").await;
            assert_eq!((status, content_type), (StatusCode::OK, OPENMETRICS), "{near}");
            assert!(text.contains("hath_cache_count"), "{near}");
        }
        let refused = ask("203.0.113.8", "/metrics").await;
        assert_eq!(refused.0, StatusCode::NOT_FOUND);
        assert_eq!(refused, ask("203.0.113.8", "/nowhere").await);

        // servercmd 分支（Invalid / SpeedTest）与错误页状态码
        let invalid = command_reply(&server.shared, Command::Invalid).await;
        assert_eq!(invalid.content.length(), 15);
        let speed = command_reply(&server.shared, Command::SpeedTest(64)).await;
        assert!(matches!(speed.content, Content::Random(64)));
        for code in [400, 403, 404, 405, 500, 502, 503, 418] {
            assert!(Reply::error(StatusCode::from_u16(code).unwrap()).content.length() >= 28);
        }

        // 长文件名回退分支
        let long_name = "a".repeat(260);
        assert_eq!(
            disposition(&format!("/h/x/y/{long_name}.jpg")),
            HeaderValue::try_from(format!("inline; filename=\"{long_name}.jpg\"")).unwrap()
        );

        // 中途文件已落入缓存时，relay::start 返回 Ok(None)，并发等待方从缓存读取
        let shared = server.shared.clone();
        let (stage, watching) = watch::channel(Stage::Asking);
        shared.relays.lock().insert(file(), watching);
        let asking = tokio::spawn(async move {
            file_reply(&shared, (&Method::GET, &HeaderMap::new()), file(), "1", "org").await
        });
        while stage.receiver_count() < 2 {
            tokio::task::yield_now().await;
        }
        put_in(cache_dir.path());
        stage.send_replace(Stage::Stored);
        let reply = asking.await.unwrap();
        assert_eq!(reply.status, StatusCode::OK);
        assert!(matches!(reply.content, Content::File { .. }));
        assert!(matches!(relay::start(&server.shared, file(), "1", "org").await, Ok(None)));

        // 在真实磁盘文件系统上测试页缓存内联快路径（正常文件与损坏文件删除）
        let disk_dir = tempfile::tempdir_in(std::env::current_exe().unwrap().parent().unwrap())
            .unwrap_or_else(|_| tempfile::tempdir().unwrap());
        let disk_server = serving(disk_dir.path(), temp_dir.path()).await;
        put_in(disk_dir.path());
        let peer = Peer::classify("127.0.0.1".parse().unwrap(), &Settings::default());
        let (handle, _) = disk_server.shared.cache.open_file(&file()).unwrap().unwrap();
        let body = Content::File { handle, file: file(), span: 0..10, verify: true }.into_body(
            &disk_server.shared,
            peer,
            &Arc::new(Session::default()),
        );
        assert!(!body.is_end_stream());

        let corrupt_path = file().local_path(disk_dir.path());
        fs::write(&corrupt_path, "0123456780").unwrap();
        let (handle, _) = disk_server.shared.cache.open_file(&file()).unwrap().unwrap();
        let _body = Content::File { handle, file: file(), span: 0..10, verify: true }.into_body(
            &disk_server.shared,
            peer,
            &Arc::new(Session::default()),
        );
        for _ in 0..500 {
            if !corrupt_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert!(!corrupt_path.exists());
    }
}

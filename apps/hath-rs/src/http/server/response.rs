//! 构建 HTTP 响应：状态码、零拷贝静态头、缓存文件内联快路径与流式回源。

use std::fs::File;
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

use super::body::{Accounted, Body};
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
}

impl ExtraHeaders {
    fn push(&mut self, name: HeaderName, value: HeaderValue) {
        let slot = self.items.iter_mut().find(|slot| slot.is_none());
        // 一个响应最多带几个附加头是数好的；再添新的头，先把上面的格子加够，不然它会被悄悄丢掉
        debug_assert!(slot.is_some(), "no room left for the header {name}");
        if let Some(slot) = slot {
            *slot = Some((name, value));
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

    fn text(content_type: &'static str, text: impl Into<Bytes>) -> Self {
        Self::ok(content_type, Content::Bytes(text.into()))
    }

    fn file(file: HvFile, etag: HeaderValue, content: Content) -> Self {
        let mut extra = ExtraHeaders::default();
        extra.push(CACHE_CONTROL, HeaderValue::from_static(FILE_CACHE_CONTROL));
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
        reply.extra.push(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Some(span) = span {
            reply.status = StatusCode::PARTIAL_CONTENT;
            let range =
                HeaderValue::try_from(format!("bytes {}-{}/{size}", span.start, span.end - 1));
            reply.extra.push(CONTENT_RANGE, range.unwrap_or(HeaderValue::from_static("bytes */*")));
        }
        reply
    }

    fn error(status: StatusCode) -> Self {
        Self { status, ..Self::text(HTML, format!("An error has occurred. ({})", status.as_u16())) }
    }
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
        match self {
            Self::Bytes(bytes) => Body::Full(Some(bytes)),
            Self::File { handle, file, span, verify } => {
                let throttles = shared.pacing.for_peer(peer);
                let cache = shared.cache.clone();
                if throttle::unlimited(&throttles)
                    && let Ok(length) = usize::try_from(span.end - span.start)
                    && length <= MAX_CHUNK
                    && let Some(chunk) = source::read_once(&handle, span.start, length, false)
                {
                    if verify && digest(&SHA1_FOR_LEGACY_USE_ONLY, &chunk).as_ref() != file.hash() {
                        tokio::spawn(source::discard(cache, file));
                    }
                    return Body::Full(Some(chunk.into()));
                }
                Body::stream(throttles, session, |sink| {
                    source::send_file(sink, handle, file, span, verify, cache)
                })
            }
            Self::Relay { relayed, file } => {
                Body::stream(shared.pacing.for_peer(peer), session, |sink| {
                    source::send_relay(sink, relayed, u64::from(file.size()))
                })
            }
            Self::Random(length) => Body::stream(shared.pacing.for_peer(peer), session, |sink| {
                source::send_random(sink, length)
            }),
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
        reply.extra.push(ALLOW, HeaderValue::from_static("GET,HEAD"));
        reply
    };
    let length = reply.content.length();
    info!("{} Code={} Bytes={length} {method} {target}", peer.ip, reply.status.as_u16());

    let unmodified = reply.status == StatusCode::NOT_MODIFIED;
    let (body, declared) = if method == Method::HEAD || unmodified {
        (Body::Full(None), 0)
    } else {
        (reply.content.into_body(shared, peer, session), length)
    };
    let mut response = Response::new(Accounted::new(body, declared, since, shared.metrics.clone()));
    *response.status_mut() = reply.status;
    let headers = response.headers_mut();
    if let Some(name) = &shared.server_name {
        headers.insert(SERVER, name.clone());
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(reply.content_type));
    for (name, value) in reply.extra.items.into_iter().flatten() {
        headers.insert(name, value);
    }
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
            let mut reply = Reply::text(HTML, "");
            reply.status = StatusCode::MOVED_PERMANENTLY;
            reply.extra.push(LOCATION, HeaderValue::from_static(FAVICON_URL));
            reply
        }
        Route::Robots => Reply::text(PLAIN, "User-agent: *\nDisallow: /"),
        Route::File { file, fileindex, xres } => {
            let mut reply = file_reply(shared, (method, headers), file, &fileindex, &xres).await;
            if reply.status.is_success() {
                reply.extra.push(CONTENT_DISPOSITION, disposition(target));
            }
            reply
        }
        Route::SpeedTest(size) => Reply::ok(HTML, Content::Random(size.into())),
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
        Ok(text) => Reply::text(OPENMETRICS, text),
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
            // 拼进一块大小正好的内存，Bytes 直接接手：整个头只分配这一次
            let value = [&b"inline; filename=\""[..], name.as_bytes(), b"\""].concat();
            HeaderValue::try_from(value).unwrap_or(HeaderValue::from_static("inline"))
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
        let unchanged = Reply::file(file, etag, Content::Bytes(Bytes::new()));
        return Reply { status: StatusCode::NOT_MODIFIED, ..unchanged };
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
            // 首次访问时借着发整个文件校验它。这一回不发整个文件（HEAD，或者只要一段），
            // 就把首次访问的标记擦掉，名额留给下一回
            let whole =
                method == Method::GET && span.as_ref().is_none_or(|span| *span == (0..size));
            if first_access && !whole {
                shared.cache.unmark_lru(&file);
            }
            let verify = first_access
                && whole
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
        Command::StillAlive => return Reply::text(HTML, "I feel FANTASTIC and I'm still alive"),
        Command::SpeedTest(size) => return Reply::ok(HTML, Content::Random(size.into())),
        Command::ProxyTest(test) => {
            return Reply::text(HTML, proxy_test::run(&shared.fetcher, &test).await);
        }
        Command::Invalid => return Reply::text(HTML, "INVALID_COMMAND"),
        Command::RefreshSettings => {
            if let Err(error) = shared.rpc.refresh_settings().await {
                warn!("Could not refresh the settings from the server: {error}");
            }
        }
        Command::RefreshCerts => {
            shared.refresh_certificate().await;
        }
        Command::StartDownloader => shared.start_downloader.notify_one(),
    }
    Reply::text(HTML, "")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use hath_protocol::settings::Settings;
    use tokio::sync::watch;

    use super::*;
    use crate::http::server::MetricsAccess;
    use crate::http::server::relay::Stage;
    use crate::http::tests::{
        Logs, Setup, answering, answering_with, bind_with, eventually, store,
    };

    #[tokio::test]
    async fn metrics_for_own_network_and_relay_handoff() {
        let (logs, _guard) = Logs::capture();
        let dir = tempfile::tempdir().unwrap();
        let file = store(dir.path(), "0123456789");
        fs::remove_file(file.local_path(dir.path())).unwrap();
        let setup = Setup { metrics_access: Some(MetricsAccess::OwnNetwork), ..Setup::default() };
        let fixture = bind_with(dir.path(), &[file], answering_with(1, b"").await.0, setup).await;
        let (shared, none, session) =
            (&fixture.server.shared, HeaderMap::new(), Session::default());
        let peer = |address: &str| Peer::classify(address.parse().unwrap(), &Settings::default());

        // /metrics 只给自家网络里的看；外头来的看到的和不存在的路径一模一样
        let ask = async |from: &str, target: &str| {
            let reply = answer(shared, peer(from), &session, &Method::GET, &none, target).await;
            (reply.status, reply.content_type, reply.content.length())
        };
        for near in ["127.0.0.1", "192.168.1.2", "10.0.0.5"] {
            assert_eq!(ask(near, "/metrics").await.1, OPENMETRICS, "{near}");
        }
        let refused = ask("203.0.113.8", "/metrics").await;
        assert_eq!((refused.0, refused), (StatusCode::NOT_FOUND, ask("203.0.113.8", "/x").await));

        // 文件名没法原样放进 Content-Disposition 的只写 inline
        for name in ["/%E5%9B%BE.jpg", "/a\"b.jpg", "/", ""] {
            assert_eq!(disposition(&format!("/h/x/y{name}?z")), "inline", "{name}");
        }
        // RPC 服务器每回都只答一半就断：指令照样答复，只记一笔
        command_reply(shared, Command::RefreshSettings).await;
        command_reply(shared, Command::RefreshCerts).await;
        assert!(logs.has("Could not refresh the settings from the server"));
        assert!(logs.has("Could not fetch a new certificate"));

        // 并发等待的回源方说文件已经落入缓存：读得到就从缓存发，读不到就是 404
        for (lands, expected) in [(false, StatusCode::NOT_FOUND), (true, StatusCode::OK)] {
            let (stage, watching) = watch::channel(Stage::Asking);
            shared.relays.lock().insert(file, watching);
            let storing = async {
                while stage.receiver_count() < 2 {
                    tokio::task::yield_now().await;
                }
                if lands {
                    store(dir.path(), "0123456789");
                }
                stage.send_replace(Stage::Stored);
            };
            let asking = file_reply(shared, (&Method::GET, &none), file, "1", "org");
            assert_eq!(tokio::join!(asking, storing).0.status, expected);
        }
        assert!(matches!(relay::start(shared, file, "1", "org").await, Ok(None)));
    }

    /// 首次校验发现损坏的，照发之后删掉。这条快路径要 preadv2 从页缓存里取现成的数据：放在真的磁盘
    /// 文件系统上；QEMU 8.2 的用户态模拟不认 preadv2，cross-test 跳过这一项。
    #[tokio::test]
    async fn small_cached_files_go_out_whole_and_corrupt_ones_are_deleted() {
        let (logs, _guard) = Logs::capture();
        let dir = tempfile::tempdir_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap();
        let file = store(dir.path(), "0123456789");
        let fixture = bind_with(dir.path(), &[file], answering(b"").await, Setup::default()).await;
        let shared = &fixture.server.shared;
        let path = file.local_path(dir.path());
        fs::write(&path, "0123456780").unwrap();
        let (handle, _) = shared.cache.open_file(&file).unwrap().unwrap();
        let content = Content::File { handle, file, span: 0..10, verify: true };
        let peer = Peer::classify("127.0.0.1".parse().unwrap(), &Settings::default());
        let body = content.into_body(shared, peer, &Arc::default());
        assert!(matches!(body, Body::Full(Some(chunk)) if chunk == "0123456780"));
        eventually("the corrupt file is deleted", || !path.exists()).await;
        assert!(logs.has("turned out to be corrupt while it was being sent"));
    }
}

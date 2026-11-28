//! 一个请求该得到什么响应。对应官方客户端的 HTTPResponse，以及 HTTPSession 里写响应头的部分。

use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hath_protocol::hvfile::HvFile;
use hath_protocol::request::{Command, Route, route};
use hyper::body::Incoming;
use hyper::header::{
    ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION, SERVER,
};
use hyper::{Method, Request, Response, StatusCode};
use tracing::{info, warn};

use super::body::{self, Body};
use super::relay::{self, Relayed};
use super::{Session, Shared, blocking, proxy_test, source};
use crate::admission::Peer;

const HTML: &str = "text/html; charset=ISO-8859-1";
const PLAIN: &str = "text/plain; charset=ISO-8859-1";

/// 一个响应：状态、类型、这类响应特有的一个头，以及正文从哪里来。
struct Reply {
    status: StatusCode,
    content_type: &'static str,
    extra: Option<(HeaderName, &'static str)>,
    content: Content,
}

enum Content {
    Text(String),
    /// 缓存里的一个文件；verify 表示边发送边核对它的 SHA-1。
    File {
        handle: File,
        file: HvFile,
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
        Self {
            status: StatusCode::OK,
            content_type,
            extra: None,
            content,
        }
    }

    fn text(content_type: &'static str, text: &str) -> Self {
        Self::ok(content_type, Content::Text(text.to_owned()))
    }

    /// 一个文件，不管它是来自缓存还是上游。
    fn file(file: HvFile, content: Content) -> Self {
        Self {
            extra: Some((CACHE_CONTROL, "public, max-age=31536000")),
            ..Self::ok(file.kind().mime(), content)
        }
    }

    /// 官方客户端的错误页。
    fn error(status: StatusCode) -> Self {
        let text = format!("An error has occurred. ({})", status.as_u16());
        Self {
            status,
            ..Self::ok(HTML, Content::Text(text))
        }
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
            Self::File { file, .. } | Self::Relay { file, .. } => u64::from(file.size()),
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
            Self::File {
                handle,
                file,
                verify,
            } => {
                let (sink, chunks) = stream();
                let cache = shared.cache.clone();
                tokio::spawn(source::send_file(sink, handle, file, verify, cache));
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
pub(crate) async fn respond(
    shared: &Arc<Shared>,
    peer: Peer,
    session: &Arc<Session>,
    request: Request<Incoming>,
) -> Response<Body> {
    let method = request.method();
    let target = request
        .uri()
        .path_and_query()
        .map_or("", |target| target.as_str());
    let reply = if method == Method::GET || method == Method::HEAD {
        answer(shared, peer, session, target).await
    } else {
        Reply {
            extra: Some((ALLOW, "GET,HEAD")),
            ..Reply::error(StatusCode::METHOD_NOT_ALLOWED)
        }
    };
    let length = reply.content.length();
    info!(
        "{} Code={} Bytes={length} {method} {target}",
        peer.ip,
        reply.status.as_u16()
    );

    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        reply.content.into_body(shared, peer, session)
    };
    let mut response = Response::new(body);
    *response.status_mut() = reply.status;
    let headers = response.headers_mut();
    headers.insert(SERVER, shared.server_name.clone());
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(reply.content_type));
    if let Some((name, value)) = reply.extra {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    response
}

/// GET 和 HEAD 请求的响应。
async fn answer(shared: &Arc<Shared>, peer: Peer, session: &Session, target: &str) -> Reply {
    let server_time = shared.settings.read().server_time();
    match route(target, peer.rpc_server, &shared.credentials, server_time) {
        Route::Reject(code) => {
            Reply::error(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        }
        Route::Favicon => Reply {
            status: StatusCode::MOVED_PERMANENTLY,
            extra: Some((LOCATION, "https://e-hentai.org/favicon.ico")),
            ..Reply::text(HTML, "")
        },
        Route::Robots => Reply::text(PLAIN, "User-agent: *\nDisallow: /"),
        Route::File {
            file,
            fileindex,
            xres,
        } => file_reply(shared, file, &fileindex, &xres).await,
        Route::SpeedTest(size) => Reply::random(size),
        Route::Command(command) => {
            session.command.store(true, Ordering::Relaxed);
            command_reply(shared, command).await
        }
    }
}

/// 发送一个文件：缓存里有就发缓存里的，没有就向上游取。fileindex 和 xres 是向上游取时
/// 要交给服务器的参数。
async fn file_reply(shared: &Arc<Shared>, file: HvFile, fileindex: &str, xres: &str) -> Reply {
    let cache = shared.cache.clone();
    match blocking(move || cache.open_file(&file)).await {
        Ok(Some((handle, first_access))) => {
            // 与官方客户端一样，只在文件每周头一次被访问时校验，而且校验不能太密
            let verify = first_access
                && !shared.settings.read().disable_file_verification
                && shared.verification.ready();
            Reply::file(
                file,
                Content::File {
                    handle,
                    file,
                    verify,
                },
            )
        }
        Ok(None) => match relay::start(shared, file, fileindex, xres).await {
            Ok(relayed) => Reply::file(file, Content::Relay { relayed, file }),
            Err(status) => Reply::error(status),
        },
        Err(error) => {
            warn!("Could not open {file} in the cache: {error}");
            Reply::error(StatusCode::INTERNAL_SERVER_ERROR)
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
            warn!("The server asked for the gallery downloader, which is not implemented yet.");
            Reply::text(HTML, "")
        }
        Command::ProxyTest(test) => {
            Reply::text(HTML, &proxy_test::run(&shared.fetcher, &test).await)
        }
        Command::Invalid => Reply::text(HTML, "INVALID_COMMAND"),
    }
}

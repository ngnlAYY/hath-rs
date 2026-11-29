//! HTTP/3：在 UDP 上经 QUIC 答复与 TCP 那边同样的请求。照 hath-rust 的做法来，算是实验性的。
//!
//! TCP 那边一条连接只答一个请求，这里一条连接上可以接着来许多个。所以过闸的是请求：每个请求
//! 占一个连接数，防洪也照请求算。连接在握手之前只挡掉明摆着进不来的。

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use h3::error::{Code, StreamError};
use h3::server::{RequestResolver, RequestStream};
use hyper::body::{Body, Bytes};
use hyper::header::{DATE, HeaderValue};
use hyper::{Request, Response};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    BloomTokenLog, Connection, Endpoint, EndpointConfig, IdleTimeout, Incoming, TokioRuntime,
    TransportConfig, ValidationTokenConfig,
};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, warn};

use super::udp::{self, Marked};
use super::{CONNECTION_BUFFER, READ_TIMEOUT, Session, Shared, response};
use crate::admission::{Peer, Refusal};

/// 一条连接这么久没有动静就关掉，与 hath-rust 一样。
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// 一条连接上发出去还没被确认的数据最多攒这么多字节，与 hath-rust 一样：够 100 Mbps 跑 200 毫秒。
const SEND_WINDOW: u64 = 2_500_000;

/// 同时在握手的连接最多这么多条，再来的直接回绝。与 hath-rust 一样。
const MAX_HANDSHAKES: usize = 500;

/// 发给对端、供它下次来时证明地址的令牌管这么久：Alt-Svc 默认也是记这么久。
const TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// 记着哪些令牌用过了的那张表占这么多字节，估计要记这么多个。
const TOKEN_LOG_BYTES: usize = 2 * 1024 * 1024;
const TOKEN_LOG_ITEMS: u64 = 65536;

type Resolver = RequestResolver<h3_quinn::Connection, Bytes>;
type Stream = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// 在 socket 上开始接 QUIC 连接；tls 是握手用的配置。
pub(super) fn endpoint(socket: UdpSocket, tls: rustls::ServerConfig) -> io::Result<Endpoint> {
    let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let idle = IdleTimeout::try_from(IDLE_TIMEOUT).map_err(io::Error::other)?;
    let mut transport = TransportConfig::default();
    transport
        .congestion_controller_factory(Arc::new(BbrConfig::default()))
        // 各个请求的数据谁备好了谁先发，不必轮着来
        .send_fairness(false)
        .send_window(SEND_WINDOW)
        .max_idle_timeout(Some(idle));
    let mut tokens = ValidationTokenConfig::default();
    tokens
        .lifetime(TOKEN_LIFETIME)
        .log(Arc::new(BloomTokenLog::new_expected_items(TOKEN_LOG_BYTES, TOKEN_LOG_ITEMS)))
        .sent(1);
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config
        .transport_config(Arc::new(transport))
        .validation_token_config(tokens)
        .max_incoming(MAX_HANDSHAKES);
    let (endpoint, runtime) = (EndpointConfig::default(), Arc::new(TokioRuntime));
    // 套接字上设了标记的话，包得换个发法才留得住它
    if udp::is_marked(&socket)? {
        let socket = Arc::new(Marked::new(socket)?);
        Endpoint::new_with_abstract_socket(endpoint, Some(config), socket, runtime)
    } else {
        Endpoint::new(endpoint, Some(config), socket.into_std()?, runtime)
    }
}

/// TCP 那边的响应里带的 Alt-Svc 头：告诉对端，UDP 的 port 上也能用 HTTP/3 来要。
pub(super) fn advertisement(port: u16) -> io::Result<HeaderValue> {
    HeaderValue::try_from(format!("h3=\":{port}\"; persist=1")).map_err(io::Error::other)
}

/// 起一个任务去接 QUIC 连接。那个任务半路出了岔子的话告警一声：从那以后没有人接 HTTP/3 的
/// 新连接了，TCP 那边照常。
pub(super) fn start(shared: Arc<Shared>, endpoint: Endpoint) {
    let accepting = tokio::spawn(accept(shared, endpoint));
    tokio::spawn(async move {
        if accepting.await.is_err_and(|ended| ended.is_panic()) {
            warn!(
                "The task that accepts HTTP/3 connections has stopped; visitors still get through over TCP. Start the client again to have HTTP/3 back."
            );
        }
    });
}

/// 接 QUIC 连接，各自交给一个任务去服务，直到 endpoint 关掉。服务要停之后新来的一概回绝：
/// 明说不接，对端马上就知道该换个地方，不必等到超时。
async fn accept(shared: Arc<Shared>, endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        let stopping = *shared.stopping.borrow();
        let refused = stopping || {
            let settings = shared.settings.read();
            let peer = Peer::classify(incoming.remote_address().ip(), &settings);
            // 空着不来请求的连接不过闸，条数要另外管住：不比连接数的上限多
            let open = u64::try_from(endpoint.open_connections()).unwrap_or(u64::MAX);
            let crowded = !peer.rpc_server && !peer.local && open > settings.max_connections();
            crowded || shared.gate.shuts_out(peer, &settings, Instant::now())
        };
        if refused {
            // 握手都不做，回一个包说不接
            incoming.refuse();
            continue;
        }
        tokio::spawn(serve(shared.clone(), incoming));
    }
}

/// 等到服务要停为止。
async fn stopped(stopping: &mut watch::Receiver<bool>) {
    // 说这话的那一头没了，也就是服务没了
    let _ = stopping.wait_for(|&stopping| stopping).await;
}

/// 服务一条 QUIC 连接：握手，然后把上面来的请求各自交给一个任务去答复。
async fn serve(shared: Arc<Shared>, incoming: Incoming) {
    let address = incoming.remote_address().ip();
    let opening = async {
        let connection = handshake(incoming).await?;
        let mut builder = h3::server::builder();
        builder.max_field_section_size(u64::try_from(CONNECTION_BUFFER).unwrap_or(u64::MAX));
        let h3: h3::server::Connection<h3_quinn::Connection, Bytes> =
            builder.build(h3_quinn::Connection::new(connection.clone())).await.ok()?;
        Some((connection, h3))
    };
    let Ok(Some((connection, mut h3))) = timeout(READ_TIMEOUT, opening).await else {
        debug!("QUIC handshake with {address} failed");
        return;
    };
    let mut stopping = shared.stopping.subscribe();
    // 服务要停之后，这条连接算作一条开着的连接：等它收完尾，程序才好退出
    let mut held = None;
    loop {
        tokio::select! {
            request = h3.accept() => match request {
                Ok(Some(resolver)) => {
                    tokio::spawn(answer(shared.clone(), connection.clone(), resolver));
                }
                // 不会再有请求来了，已有的也都答完了
                Ok(None) => break,
                Err(_) => return,
            },
            () = stopped(&mut stopping), if held.is_none() => {
                // 告诉对端别再来新的请求；已经接下的照样答完。话传到之前它刚发出来的那一个，
                // h3 还会交过来，也照样答
                if h3.shutdown(1).await.is_err() {
                    return;
                }
                held = Some(shared.gate.hold());
            }
        }
    }
    // 答完的响应可能还有数据在路上，而 h3 一丢，连接立刻就关。所以等对端先关：它收完了自然
    // 会关；迟迟不关的，没有动静满 IDLE_TIMEOUT 连接自己会断
    connection.closed().await;
}

/// 握手。回头客头一个包里带来的请求（0-RTT）不等握手做完就可以答。
async fn handshake(incoming: Incoming) -> Option<Connection> {
    let mut connecting = incoming.accept().ok()?;
    // 等对端的头一个包解出来：它要的是不是 h3，这时才知道
    connecting.handshake_data().await.ok()?;
    match connecting.into_0rtt() {
        Ok((connection, _)) => Some(connection),
        Err(connecting) => connecting.await.ok(),
    }
}

/// 答复连接上来的一个请求。
async fn answer(shared: Arc<Shared>, connection: Connection, resolver: Resolver) {
    let Ok(Ok((request, mut stream))) = timeout(READ_TIMEOUT, resolver.resolve_request()).await
    else {
        return;
    };
    // 请求头之后的东西一概不读，这就明说，而且说明不是出了错。不说的话，quinn 丢掉这条流时
    // 会拿错误码 0 去叫停，那话又常常赶在响应的末尾前头到：curl 就当整个响应是被掐断的
    stream.stop_sending(Code::H3_NO_ERROR);
    let (peer, ticket) = {
        let settings = shared.settings.read();
        let peer = Peer::classify(connection.remote_address().ip(), &settings);
        (peer, shared.gate.admit(peer, &settings, Instant::now()))
    };
    let ticket = match ticket {
        Ok(ticket) => ticket,
        // 这个请求碰都没碰，对端可以放心换个地方再要
        Err(Refusal::Busy) => return stream.stop_stream(Code::H3_REQUEST_REJECTED),
        Err(Refusal::Flood) => return stream.stop_stream(Code::H3_EXCESSIVE_LOAD),
    };
    shared.warn_server_if_crowded(&ticket);
    let session = Arc::new(Session::default());
    let sent = tokio::select! {
        sent = send(&shared, peer, &session, request, &mut stream) => sent,
        () = session.stalled.notified() => {
            debug!("A request from {} over HTTP/3 stalled; dropping it", peer.ip);
            return stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
        () = session.expired() => {
            debug!("A request from {} over HTTP/3 took too long; dropping it", peer.ip);
            return stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
    };
    if let Err(error) = sent {
        debug!("A request from {} over HTTP/3 ended early: {error}", peer.ip);
    }
}

/// 把 request 的响应送上 stream。
async fn send(
    shared: &Arc<Shared>,
    peer: Peer,
    session: &Arc<Session>,
    request: Request<()>,
    stream: &mut Stream,
) -> Result<(), StreamError> {
    let (mut head, mut body) = response::respond(shared, peer, session, request).await.into_parts();
    // HTTP/1.1 那边这个头是 hyper 给加的
    if let Ok(date) = HeaderValue::try_from(httpdate::fmt_http_date(SystemTime::now())) {
        head.headers.insert(DATE, date);
    }
    stream.send_response(Response::from_parts(head, ())).await?;
    while let Some(Ok(frame)) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(data) = frame.into_data() {
            stream.send_data(data).await?;
        }
    }
    stream.finish().await
}

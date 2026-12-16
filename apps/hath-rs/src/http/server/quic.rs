//! HTTP/3：在 UDP 上经 QUIC 答复请求。

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use h3::error::{Code, StreamError};
use h3::server::{RequestResolver, RequestStream};
use hyper::body::Bytes;
use hyper::header::{DATE, HeaderValue};
use hyper::{Request, Response};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    BloomTokenLog, Connection, Endpoint, EndpointConfig, Incoming, TokioRuntime, TransportConfig,
    ValidationTokenConfig, VarInt,
};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinError;
use tokio::time::timeout;
use tracing::{debug, warn};

use super::udp::Marked;
use super::{CONNECTION_BUFFER, READ_TIMEOUT, Session, Shared, response, tls};
use crate::http::admission::{Peer, Refusal};
use crate::http::cert::Identity;

/// 空闲多久就断开，单位毫秒。
const IDLE_TIMEOUT: VarInt = VarInt::from_u32(10_000);
const SEND_WINDOW: u64 = 2_500_000;
const MAX_HANDSHAKES: usize = 500;
const TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 3600);
const TOKEN_LOG_BYTES: usize = 2 * 1024 * 1024;
const TOKEN_LOG_ITEMS: u64 = 65536;

type Resolver = RequestResolver<h3_quinn::Connection, Bytes>;
type Stream = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// 在 socket 上开 QUIC 端点，连同要在 TCP 上通告它的 Alt-Svc 头一起返回。
pub(super) fn endpoint(
    socket: UdpSocket,
    identity: Arc<Identity>,
    hardware_aes: bool,
) -> io::Result<(Endpoint, HeaderValue)> {
    let tls = tls::quic(identity, hardware_aes)?;
    let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut transport = TransportConfig::default();
    transport
        .congestion_controller_factory(Arc::new(BbrConfig::default()))
        .send_fairness(false)
        .send_window(SEND_WINDOW)
        .max_idle_timeout(Some(IDLE_TIMEOUT.into()));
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
    let port = socket.local_addr()?.port();
    let alt_svc = HeaderValue::try_from(format!("h3=\":{port}\"; persist=1"));
    let (endpoint, runtime) = (EndpointConfig::default(), Arc::new(TokioRuntime));
    let endpoint = if socket.tos_v4()? != 0 {
        let socket = Arc::new(Marked::new(socket)?);
        Endpoint::new_with_abstract_socket(endpoint, Some(config), socket, runtime)
    } else {
        Endpoint::new(endpoint, Some(config), socket.into_std()?, runtime)
    };
    Ok((endpoint?, alt_svc.map_err(io::Error::other)?))
}

pub(super) fn start(shared: Arc<Shared>, endpoint: Endpoint) {
    let accepting = tokio::spawn(accept(shared, endpoint));
    tokio::spawn(async move {
        if accepting.await.as_ref().is_err_and(JoinError::is_panic) {
            warn!(
                "The task that accepts HTTP/3 connections has stopped; visitors still get through over TCP. Start the client again to have HTTP/3 back."
            );
        }
    });
}

async fn accept(shared: Arc<Shared>, endpoint: Endpoint) {
    let mut h3_builder = h3::server::builder();
    h3_builder.max_field_section_size(u64::try_from(CONNECTION_BUFFER).unwrap_or(u64::MAX));
    let h3_builder = Arc::new(h3_builder);
    while let Some(incoming) = endpoint.accept().await {
        let refused = *shared.stopping.borrow() || {
            let settings = shared.settings.read();
            let peer = Peer::classify(incoming.remote_address().ip(), &settings);
            let open = u64::try_from(endpoint.open_connections()).unwrap_or(u64::MAX);
            let crowded = !peer.rpc_server && !peer.local && open > settings.max_connections();
            crowded || shared.gate.shuts_out(peer, &settings, Instant::now())
        };
        if refused {
            incoming.refuse();
            continue;
        }
        tokio::spawn(serve(shared.clone(), h3_builder.clone(), incoming));
    }
}

/// 单独成函数，是为了不让 wait_for 返回的守卫活过 select 里的 await。
async fn stopped(stopping: &mut watch::Receiver<bool>) {
    let _ = stopping.wait_for(|&stopping| stopping).await;
}

async fn serve(shared: Arc<Shared>, h3_builder: Arc<h3::server::Builder>, incoming: Incoming) {
    let address = incoming.remote_address().ip();
    let opening = async {
        let mut connecting = incoming.accept().ok()?;
        connecting.handshake_data().await.ok()?;
        // 服务端这一步总能成：握手还没完就能发 0.5-RTT 数据、收 0-RTT 请求
        let (connection, _) = connecting.into_0rtt().ok()?;
        let h3: h3::server::Connection<h3_quinn::Connection, Bytes> =
            h3_builder.build(h3_quinn::Connection::new(connection.clone())).await.ok()?;
        Some((connection, h3))
    };
    let Ok(Some((connection, mut h3))) = timeout(READ_TIMEOUT, opening).await else {
        debug!("QUIC handshake with {address} failed");
        return;
    };
    let mut stopping = shared.stopping.subscribe();
    let mut held = None;
    loop {
        tokio::select! {
            request = h3.accept() => match request {
                Ok(Some(resolver)) => {
                    tokio::spawn(answer(shared.clone(), connection.clone(), resolver));
                }
                Ok(None) => break,
                Err(_) => return,
            },
            () = stopped(&mut stopping), if held.is_none() => {
                if h3.shutdown(1).await.is_err() {
                    return;
                }
                held = Some(shared.gate.hold());
            }
        }
    }
    connection.closed().await;
}

async fn answer(shared: Arc<Shared>, connection: Connection, resolver: Resolver) {
    let Ok(Ok((request, mut stream))) = timeout(READ_TIMEOUT, resolver.resolve_request()).await
    else {
        return;
    };
    stream.stop_sending(Code::H3_NO_ERROR);
    let (peer, ticket) = {
        let settings = shared.settings.read();
        let peer = Peer::classify(connection.remote_address().ip(), &settings);
        (peer, shared.gate.admit(peer, &settings, Instant::now()))
    };
    let ticket = match ticket {
        Ok(ticket) => ticket,
        Err(Refusal::Busy) => return stream.stop_stream(Code::H3_REQUEST_REJECTED),
        Err(Refusal::Flood) => return stream.stop_stream(Code::H3_EXCESSIVE_LOAD),
    };
    shared.warn_server_if_crowded(&ticket);
    let session = Arc::new(Session::default());
    let sent = tokio::select! {
        sent = send(&shared, peer, &session, request, &mut stream) => sent,
        () = session.stalled() => {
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

async fn send(
    shared: &Arc<Shared>,
    peer: Peer,
    session: &Arc<Session>,
    request: Request<()>,
    stream: &mut Stream,
) -> Result<(), StreamError> {
    let (mut head, mut body) = response::respond(shared, peer, session, request).await.into_parts();
    head.headers.extend(shared.date_header().map(|date| (DATE, date)));
    // 响应头也可能发不出去（对端不给流控额度）：和等对端收正文一样算停滞
    session.wait(true);
    stream.send_response(Response::from_parts(head, ())).await?;
    session.wait(false);
    while let Some(data) = body.next().await {
        stream.send_data(data).await?;
    }
    if body.fell_short() {
        // 照常收尾的话，对端分不清这是发完了还是断在半路：把流作废。HTTP/1 那边 hyper 会直接断开连接
        debug!(
            "A response to {} over HTTP/3 could not be completed; resetting the stream",
            peer.ip
        );
        stream.stop_stream(Code::H3_INTERNAL_ERROR);
        return Ok(());
    }
    stream.finish().await
}

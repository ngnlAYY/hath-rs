//! 接受连接，在每条连接上经 TLS 答复一个 HTTP/1.1 请求。对应官方客户端的 HTTPServer 和 HTTPSession。
//! 开了 HTTP/3 的话，同样的请求也经 QUIC 答复。

mod body;
mod conditional;
mod metrics_access;
mod proxy_test;
mod quic;
mod relay;
mod response;
mod source;
mod tls;
mod udp;

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hath_cache::Cache;
use hath_fetch::Fetcher;
use hath_metrics::Metrics;
use hath_protocol::CLIENT_VERSION;
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use hath_rpc::RpcClient;
use hyper::header::{ALT_SVC, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::RwLock;
use quinn::Endpoint;
use rustls::crypto::CryptoProvider;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub use self::metrics_access::MetricsAccess;
use self::relay::Relays;
pub use self::relay::TEMP_FILE_PREFIX;
use self::tls::Tls;
use crate::admission::{Gate, Peer, Refusal, Ticket};
use crate::cert::{self, Identity};
use crate::limits::LocalLimits;
use crate::throttle::{Cooldown, Pacing};

/// 对端迟迟不把 TLS 握手做完、或者不把请求头发完时，等这么久就断开。
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// 一条连接最多存在这么久。
const SESSION_LIMIT: Duration = Duration::from_secs(180);

/// 执行 servercmd 的连接最多存在这么久：有的命令要做很久的测试。
const COMMAND_LIMIT: Duration = Duration::from_secs(1800);

/// 每条连接上请求头的大小上限，也是攒着还没发出去的响应数据的上限。
const CONNECTION_BUFFER: usize = 16 * 1024;

/// 接受连接失败后隔这么久再试，免得一直出错时空转。
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// 连接数吃紧时，最多每隔这么久告诉服务器一次。
const OVERLOAD_NOTICE_INTERVAL: Duration = Duration::from_secs(30);

/// 边发送边校验文件，最多每隔这么久做一次。
const VERIFICATION_INTERVAL: Duration = Duration::from_secs(2);

/// 服务要用到的、由应用装配好的东西。
pub struct Context {
    /// 客户端的 ID 和密钥：验证请求的签名、解开服务器发来的证书都要用。
    pub credentials: Credentials,
    /// 运行期设置；服务器随时可能改它。
    pub settings: Arc<RwLock<Settings>>,
    /// 要发送的文件从这里面找；从上游取来的也收进这里面。
    pub cache: Arc<Cache>,
    /// 向服务器打听上游的地址、报告连接数吃紧、换证书，都经过它。
    pub rpc: Arc<RpcClient>,
    /// 向上游取文件、向别的客户端取测速数据用的 HTTP 客户端。
    pub fetcher: Arc<Fetcher>,
    /// 从上游下载的文件收进缓存之前放在这里。
    pub temp_dir: PathBuf,
    /// 服务器要求开始下载画廊时，在这上面通知一声。
    pub start_downloader: Arc<Notify>,
    /// 响应里带不带 Server 头。不带的话，扫描器就认不出这是个 H@H 客户端。
    pub server_header: bool,
    /// 证书只出示给要对了名字的对端。拿着地址挨个试的扫描器就看不到这张 H@H 的证书。
    pub sni_strict: bool,
    /// 服务做了什么都记在这里面。
    pub metrics: Arc<Metrics>,
    /// 这些读数在 /metrics 上给谁看。
    pub metrics_access: MetricsAccess,
    /// 本机自己定的连接数和上行速度的限制。
    pub limits: LocalLimits,
    /// 在这个 UDP 套接字上也用 HTTP/3 答复；None 是不开 HTTP/3。套接字上设了 DSCP 标记的话，
    /// 发出去的包都带着它。
    pub quic: Option<UdpSocket>,
}

/// 正在运行的 HTTPS 服务；丢弃它就不再接受新连接。
pub struct Server {
    local_addr: SocketAddr,
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
    /// 接收的那一头在接受连接的任务手里：任务没了，那一头就没了。
    listening: watch::Sender<()>,
    /// 开了 HTTP/3 时接 QUIC 连接的那一头。
    quic: Option<Endpoint>,
}

impl Server {
    /// 开始在 listener 上接受连接。p12 是服务器签发的证书，RpcClient::certificate 取回的原样。
    ///
    /// 一开始只有 RPC 服务器连得进来，供它在登录过程中测试本客户端；
    /// allow_normal_connections 之后才对所有人开放。
    pub fn start(listener: TcpListener, p12: &[u8], context: Context) -> io::Result<Self> {
        let Context {
            credentials,
            settings,
            cache,
            rpc,
            fetcher,
            temp_dir,
            start_downloader,
            server_header,
            sni_strict,
            metrics,
            metrics_access,
            limits,
            quic,
        } = context;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate = cert::parse(p12, &credentials, &provider)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let identity = Arc::new(Identity::new(certificate, sni_strict));
        let hardware_aes = tls::hardware_aes();
        let tls = Tls::new(identity.clone(), hardware_aes)?;
        let quic = match quic {
            Some(socket) => {
                Some(quic::endpoint(socket, tls::quic(identity.clone(), hardware_aes)?)?)
            }
            None => None,
        };
        let alt_svc = match &quic {
            Some(endpoint) => Some(quic::advertisement(endpoint.local_addr()?.port())?),
            None => None,
        };
        let server_name = if server_header {
            let name = format!("Genetic Lifeform and Distributed Open Server {CLIENT_VERSION}");
            Some(HeaderValue::try_from(name).map_err(io::Error::other)?)
        } else {
            None
        };
        let pacing = Pacing::new(&settings.read(), &limits);

        let local_addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            credentials,
            settings,
            cache,
            rpc,
            fetcher,
            temp_dir,
            relays: Relays::default(),
            start_downloader,
            provider,
            identity,
            tls,
            pacing,
            gate: Gate::new(&limits),
            overload_notice: Cooldown::new(OVERLOAD_NOTICE_INTERVAL),
            verification: Cooldown::new(VERIFICATION_INTERVAL),
            server_name,
            alt_svc,
            stopping: watch::Sender::new(false),
            metrics,
            metrics_access,
        });
        let (listening, held) = watch::channel(());
        let accepting = tokio::spawn({
            let shared = shared.clone();
            async move {
                // 任务不管是怎么没的，这一头都跟着没
                let _held = held;
                accept(shared, listener).await;
            }
        });
        if let Some(endpoint) = &quic {
            quic::start(shared.clone(), endpoint.clone());
        }
        Ok(Self { local_addr, shared, accepting, listening, quic })
    }

    /// 实际监听的地址。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 启动流程走完了：从现在起接受所有人的连接。
    pub fn allow_normal_connections(&self) {
        self.shared.gate.open_to_all();
    }

    /// 现在出示的证书到期的时间（Unix 秒）。
    pub fn certificate_expiry(&self) -> i64 {
        self.shared.identity.not_after()
    }

    /// 向服务器取一张新证书换上；没有换成的话，原因已经记在日志里。
    pub async fn refresh_certificate(&self) {
        self.shared.refresh_certificate().await;
    }

    /// 不再接受新连接；已经在处理的请求不受影响。HTTP/3 的连接上不再接新的请求。
    pub fn stop_listening(&self) {
        self.accepting.abort();
        self.shared.stopping.send_replace(true);
    }

    /// 等到不再接受新连接为止：被 stop_listening 叫停了，或者接受连接的任务自己半路没了。
    pub async fn stopped_listening(&self) {
        self.listening.closed().await;
    }

    /// 正在处理的连接数。
    pub fn open_connections(&self) -> u64 {
        self.shared.gate.open_connections()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop_listening();
        if let Some(endpoint) = &self.quic {
            endpoint.close(0u8.into(), b"shutting down");
        }
    }
}

/// 所有连接共用的东西。
struct Shared {
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    cache: Arc<Cache>,
    rpc: Arc<RpcClient>,
    fetcher: Arc<Fetcher>,
    temp_dir: PathBuf,
    /// 眼下正在向上游取的文件。
    relays: Relays,
    start_downloader: Arc<Notify>,
    provider: Arc<CryptoProvider>,
    identity: Arc<Identity>,
    tls: Tls,
    /// 上行限速的各道。
    pacing: Pacing,
    gate: Arc<Gate>,
    overload_notice: Cooldown,
    verification: Cooldown,
    /// Server 头的内容；不发这个头时是 None。
    server_name: Option<HeaderValue>,
    /// Alt-Svc 头的内容：HTTP/3 在哪个 UDP 端口上；没开 HTTP/3 时是 None。
    alt_svc: Option<HeaderValue>,
    /// 服务要停了，不再接新的连接和请求。
    stopping: watch::Sender<bool>,
    metrics: Arc<Metrics>,
    /// 读数在 /metrics 上给谁看。
    metrics_access: MetricsAccess,
}

impl Shared {
    /// 向服务器取一张新证书换上，之后的握手就出示它。
    async fn refresh_certificate(&self) {
        let p12 = match self.rpc.certificate().await {
            Ok(p12) => p12,
            Err(error) => {
                warn!("Could not fetch a new certificate: {error}");
                return;
            }
        };
        match cert::parse(&p12, &self.credentials, &self.provider) {
            Ok(certificate) => {
                self.identity.replace(certificate);
                info!("Installed the newly issued certificate.");
            }
            Err(error) => warn!("The newly issued certificate is unusable: {error}"),
        }
    }

    /// ticket 是连接数吃紧的时候放进来的话，告诉服务器一声。
    fn warn_server_if_crowded(&self, ticket: &Ticket) {
        if ticket.crowded && self.overload_notice.ready() {
            let rpc = self.rpc.clone();
            tokio::spawn(async move {
                if let Err(error) = rpc.notify_overload().await {
                    warn!("Could not notify the server of the overload: {error}");
                }
            });
        }
    }
}

/// 一条连接从握手完成到关闭的这段时间。
#[derive(Default)]
struct Session {
    /// 这条连接上来的是 servercmd。
    command: AtomicBool,
    /// 响应的正文发不出去了。
    stalled: Notify,
}

impl Session {
    /// 等到这条连接存在得太久为止。
    async fn expired(&self) {
        tokio::time::sleep(SESSION_LIMIT).await;
        if self.command.load(Ordering::Relaxed) {
            tokio::time::sleep(COMMAND_LIMIT - SESSION_LIMIT).await;
        }
    }
}

/// 在阻塞线程池里做一次磁盘操作。
async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .unwrap_or_else(|error| Err(io::Error::other(error)))
}

/// 接受连接，放行的各自交给一个任务去服务。
async fn accept(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!("Could not accept an incoming connection: {error}");
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                continue;
            }
        };
        let (peer, ticket) = {
            let settings = shared.settings.read();
            let peer = Peer::classify(address.ip(), &settings);
            (peer, shared.gate.admit(peer, &settings, Instant::now()))
        };
        let ticket = match ticket {
            Ok(ticket) => ticket,
            // 不放行的连接直接关掉，连握手都不做
            Err(Refusal::Busy) => continue,
            // 连得太勤的，连好好关掉都省了：给它一个 RST，这边不必留着连接等它那头回话
            Err(Refusal::Flood) => {
                if let Err(error) = stream.set_zero_linger() {
                    debug!("Could not reset the connection from {}: {error}", peer.ip);
                }
                continue;
            }
        };
        shared.warn_server_if_crowded(&ticket);
        tokio::spawn(serve(shared.clone(), stream, peer, ticket));
    }
}

/// 服务一条已经放行的连接，直到它答复完一个请求、或者被掐断。
async fn serve(shared: Arc<Shared>, stream: TcpStream, peer: Peer, _ticket: Ticket) {
    // 写下去的就发出去，不等对端确认了前一段再攒着一起发（Nagle）：一块数据加上 TLS 的封装
    // 往往比整数个报文段多出一点零头，这点零头要等对端的确认，而对端可能故意晚一些才确认
    if let Err(error) = stream.set_nodelay(true) {
        debug!("Could not turn off Nagle's algorithm for {}: {error}", peer.ip);
    }
    let tls = match tokio::time::timeout(READ_TIMEOUT, shared.tls.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => {
            debug!("TLS handshake with {} failed: {error}", peer.ip);
            return;
        }
        Err(_) => {
            debug!("TLS handshake with {} timed out", peer.ip);
            return;
        }
    };
    let session = Arc::new(Session::default());
    let service = service_fn(|request| {
        let (shared, session) = (shared.clone(), session.clone());
        async move {
            let mut response = response::respond(&shared, peer, &session, request).await;
            if let Some(alt_svc) = &shared.alt_svc {
                response.headers_mut().insert(ALT_SVC, alt_svc.clone());
            }
            Ok::<_, Infallible>(response)
        }
    });
    let connection = http1::Builder::new()
        .keep_alive(false)
        .title_case_headers(true)
        .max_buf_size(CONNECTION_BUFFER)
        .timer(TokioTimer::new())
        .header_read_timeout(READ_TIMEOUT)
        .serve_connection(TokioIo::new(tls), service);
    tokio::select! {
        result = connection => {
            if let Err(error) = result {
                debug!("Connection from {} ended early: {error}", peer.ip);
            }
        }
        () = session.stalled.notified() => {
            debug!("Connection from {} stalled; closing it", peer.ip);
        }
        () = session.expired() => {
            debug!("Connection from {} took too long; closing it", peer.ip);
        }
    }
}

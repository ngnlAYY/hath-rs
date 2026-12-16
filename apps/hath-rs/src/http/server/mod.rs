//! HTTP/1.1 与可选 HTTP/3 服务入口及连接生命周期管理。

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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cache::Cache;
use crate::fetch::Fetcher;
use crate::metrics::Metrics;
use crate::rpc::RpcClient;
use hath_protocol::CLIENT_VERSION;
use hath_protocol::settings::Settings;
use hath_protocol::sign::Credentials;
use hyper::body::Bytes;
use hyper::header::{ALT_SVC, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::{Mutex, RwLock};
use quinn::Endpoint;
use rustls::crypto::CryptoProvider;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub(crate) use self::metrics_access::MetricsAccess;
use self::relay::Relays;
pub(crate) use self::relay::TEMP_FILE_PREFIX;
use self::tls::Tls;
use crate::http::admission::{Gate, Peer, Refusal, Ticket};
use crate::http::cert::{self, Identity};
use crate::http::limits::LocalLimits;
use crate::http::throttle::{Cooldown, Pacing};

const READ_TIMEOUT: Duration = Duration::from_secs(10);
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
const SESSION_LIMIT: Duration = Duration::from_secs(180);
const COMMAND_LIMIT: Duration = Duration::from_secs(1800);
const CONNECTION_BUFFER: usize = 16 * 1024;
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const OVERLOAD_NOTICE_INTERVAL: Duration = Duration::from_secs(30);
const VERIFICATION_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) struct Context {
    pub(crate) credentials: Credentials,
    pub(crate) settings: Arc<RwLock<Settings>>,
    pub(crate) cache: Arc<Cache>,
    pub(crate) rpc: Arc<RpcClient>,
    pub(crate) fetcher: Arc<Fetcher>,
    pub(crate) temp_dir: PathBuf,
    pub(crate) start_downloader: Arc<Notify>,
    pub(crate) server_header: bool,
    pub(crate) sni_strict: bool,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) metrics_access: MetricsAccess,
    pub(crate) limits: LocalLimits,
    pub(crate) quic: Option<UdpSocket>,
}

pub(crate) struct Server {
    local_addr: SocketAddr,
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
    listening: watch::Sender<()>,
    quic: Option<Endpoint>,
}

impl Server {
    pub(crate) fn start(listener: TcpListener, p12: &[u8], context: Context) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate = cert::parse(p12, &context.credentials, &provider)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let identity = Arc::new(Identity::new(certificate, context.sni_strict));
        let hardware_aes = tls::hardware_aes();
        let tls = Tls::new(identity.clone(), hardware_aes)?;
        let quic =
            context.quic.map(|socket| quic::endpoint(socket, identity.clone(), hardware_aes));
        let (quic, alt_svc) = quic.transpose()?.unzip();
        let server_name = if context.server_header {
            let name = format!("Genetic Lifeform and Distributed Open Server {CLIENT_VERSION}");
            Some(HeaderValue::try_from(name).map_err(io::Error::other)?)
        } else {
            None
        };
        let pacing = Pacing::new(&context.settings.read(), &context.limits);
        let mut http1 = http1::Builder::new();
        http1
            .keep_alive(false)
            .title_case_headers(true)
            .max_buf_size(CONNECTION_BUFFER)
            .timer(TokioTimer::new())
            .header_read_timeout(READ_TIMEOUT);

        let local_addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            credentials: context.credentials,
            settings: context.settings,
            cache: context.cache,
            rpc: context.rpc,
            fetcher: context.fetcher,
            temp_dir: context.temp_dir,
            relays: Relays::default(),
            start_downloader: context.start_downloader,
            provider,
            identity,
            tls,
            http1,
            pacing,
            gate: Gate::new(&context.limits),
            overload_notice: Cooldown::new(OVERLOAD_NOTICE_INTERVAL),
            verification: Cooldown::new(VERIFICATION_INTERVAL),
            server_name,
            alt_svc,
            date_cache: Mutex::new((u64::MAX, HeaderValue::from_static(""))),
            stopping: watch::Sender::new(false),
            metrics: context.metrics,
            metrics_access: context.metrics_access,
        });
        let (listening, held) = watch::channel(());
        let accepting = tokio::spawn(accept(shared.clone(), listener, held));
        if let Some(endpoint) = &quic {
            quic::start(shared.clone(), endpoint.clone());
        }
        Ok(Self { local_addr, shared, accepting, listening, quic })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) fn allow_normal_connections(&self) {
        self.shared.gate.open_to_all();
    }

    /// 换上新的本机限额，不必重启：连接数上限只管此后来的连接，限速连正在发的响应一起管。
    pub(crate) fn limit(&self, limits: &LocalLimits) {
        self.shared.gate.limit(limits);
        self.shared.pacing.limit(limits);
    }

    pub(crate) fn certificate_expiry(&self) -> i64 {
        self.shared.identity.not_after()
    }

    /// 向服务器要一张新证书换上；换成了返回 true。
    pub(crate) async fn refresh_certificate(&self) -> bool {
        self.shared.refresh_certificate().await
    }

    pub(crate) fn stop_listening(&self) {
        self.accepting.abort();
        self.shared.stopping.send_replace(true);
    }

    pub(crate) async fn stopped_listening(&self) {
        self.listening.closed().await;
    }

    pub(crate) fn open_connections(&self) -> u64 {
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

struct Shared {
    credentials: Credentials,
    settings: Arc<RwLock<Settings>>,
    cache: Arc<Cache>,
    rpc: Arc<RpcClient>,
    fetcher: Arc<Fetcher>,
    temp_dir: PathBuf,
    relays: Relays,
    start_downloader: Arc<Notify>,
    provider: Arc<CryptoProvider>,
    identity: Arc<Identity>,
    tls: Tls,
    http1: http1::Builder,
    pacing: Pacing,
    gate: Arc<Gate>,
    overload_notice: Cooldown,
    verification: Cooldown,
    server_name: Option<HeaderValue>,
    alt_svc: Option<HeaderValue>,
    date_cache: Mutex<(u64, HeaderValue)>,
    stopping: watch::Sender<bool>,
    metrics: Arc<Metrics>,
    metrics_access: MetricsAccess,
}

impl Shared {
    fn date_header(&self) -> Option<HeaderValue> {
        let now = SystemTime::now();
        let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut cached = self.date_cache.lock();
        if cached.0 != secs {
            let value = HeaderValue::try_from(httpdate::fmt_http_date(now)).ok()?;
            *cached = (secs, value);
        }
        Some(cached.1.clone())
    }

    async fn refresh_certificate(&self) -> bool {
        let p12 = match self.rpc.certificate().await {
            Ok(p12) => p12,
            Err(error) => {
                warn!("Could not fetch a new certificate: {error}");
                return false;
            }
        };
        match cert::parse(&p12, &self.credentials, &self.provider) {
            Ok(certificate) => {
                self.identity.replace(certificate);
                info!("Installed the newly issued certificate.");
                true
            }
            Err(error) => {
                warn!("The newly issued certificate is unusable: {error}");
                false
            }
        }
    }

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

#[derive(Default)]
struct Session {
    command: AtomicBool,
    flow: Mutex<Flow>,
}

/// 流式正文和连接交接的地方。
#[derive(Default)]
struct Flow {
    /// 正文刚产出、连接还没取走的一块。
    chunk: Option<Bytes>,
    /// 正文从什么时候起在等：等连接取走交出去的那一块，或者等限速放行。
    waiting: Option<tokio::time::Instant>,
}

impl Session {
    fn wait(&self, waiting: bool) {
        self.flow.lock().waiting = waiting.then(tokio::time::Instant::now);
    }

    /// 正文一次等满了 STALL_TIMEOUT 时返回：对端不收，或者限速下排不上。
    async fn stalled(&self) {
        let mut since = tokio::time::Instant::now();
        loop {
            tokio::time::sleep_until(since + STALL_TIMEOUT).await;
            since = match self.flow.lock().waiting {
                Some(waiting) if waiting.elapsed() >= STALL_TIMEOUT => return,
                Some(waiting) => waiting,
                None => tokio::time::Instant::now(),
            };
        }
    }

    async fn expired(&self) {
        tokio::time::sleep(SESSION_LIMIT).await;
        if self.command.load(Ordering::Relaxed) {
            tokio::time::sleep(COMMAND_LIMIT - SESSION_LIMIT).await;
        }
    }
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .unwrap_or_else(|error| Err(io::Error::other(error)))
}

/// 接 TCP 连接；held 跟着这个任务一起放掉，stopped_listening 靠它知道不再接了。
async fn accept(shared: Arc<Shared>, listener: TcpListener, _held: watch::Receiver<()>) {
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
            Err(refusal) => {
                if refusal == Refusal::Flood
                    && let Err(error) = stream.set_zero_linger()
                {
                    debug!("Could not reset the connection from {}: {error}", peer.ip);
                }
                continue;
            }
        };
        shared.warn_server_if_crowded(&ticket);
        tokio::spawn(serve(shared.clone(), stream, peer, ticket));
    }
}

async fn serve(shared: Arc<Shared>, stream: TcpStream, peer: Peer, _ticket: Ticket) {
    if let Err(error) = stream.set_nodelay(true) {
        debug!("Could not turn off Nagle's algorithm for {}: {error}", peer.ip);
    }
    let tls = match tokio::time::timeout(READ_TIMEOUT, shared.tls.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => return debug!("TLS handshake with {} failed: {error}", peer.ip),
        Err(_) => return debug!("TLS handshake with {} timed out", peer.ip),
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
    let connection = shared.http1.serve_connection(TokioIo::new(tls), service);
    tokio::select! {
        result = connection => {
            if let Err(error) = result {
                debug!("Connection from {} ended early: {error}", peer.ip);
            }
        }
        () = session.stalled() => {
            debug!("Connection from {} stalled; closing it", peer.ip);
        }
        () = session.expired() => {
            debug!("Connection from {} took too long; closing it", peer.ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::tests::{Logs, Setup, answering, rpc_elsewhere, start, try_bind};

    #[tokio::test(start_paused = true)]
    async fn sessions_of_server_commands_expire_later() {
        for (command, limit) in [(false, SESSION_LIMIT), (true, COMMAND_LIMIT)] {
            let session = Session { command: command.into(), ..Session::default() };
            let start = tokio::time::Instant::now();
            session.expired().await;
            assert_eq!(start.elapsed(), limit);
        }
    }

    #[tokio::test]
    async fn limits_change_while_running_and_failures_on_the_side_are_logged() {
        let (logs, _guard) = Logs::capture();
        assert!(blocking(|| -> io::Result<()> { panic!("boom") }).await.is_err());
        let dir = tempfile::tempdir().unwrap();
        let broken = Setup { p12: Some(b"not-a-p12".to_vec()), ..Setup::default() };
        assert!(try_bind(dir.path(), &[], rpc_elsewhere(), broken).await.is_err());
        let garbling = answering(b"garbage").await;
        let fixture = start(dir.path(), &[], garbling, Setup::default()).await;
        let server = &fixture.server;
        assert!(server.certificate_expiry() > 60_000_000_000);
        assert!(!server.refresh_certificate().await);
        assert!(logs.has("The newly issued certificate is unusable"));

        // 运行中换本机限额：连接数上限和限速都立刻换上，去掉之后又放开
        let stranger = Peer { ip: [203, 0, 113, 8].into(), rpc_server: false, local: false };
        let pacing = || -> Vec<u64> {
            server.shared.pacing.for_peer(stranger).iter().map(|t| t.bytes_per_second()).collect()
        };
        let settings = || server.shared.settings.read();
        let admit = || server.shared.gate.admit(stranger, &settings(), Instant::now());
        let seated = admit().unwrap();
        server.limit(&LocalLimits {
            connections: 1,
            upload: 5000,
            upload_per_connection: 1000,
            ..LocalLimits::default()
        });
        assert_eq!((pacing(), admit().err()), (vec![1000, 5000], Some(Refusal::Busy)));
        server.limit(&LocalLimits::default());
        assert_eq!(pacing(), [0, 0]);
        assert!(admit().is_ok());
        drop(seated);

        // 拥挤时异步告诉服务器，告诉不成只记一笔
        let mut ticket = server.shared.gate.hold();
        ticket.crowded = true;
        server.shared.warn_server_if_crowded(&ticket);
        logs.eventually_has("Could not notify the server of the overload").await;
    }
}

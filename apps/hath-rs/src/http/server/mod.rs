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
        let mut http1 = http1::Builder::new();
        http1
            .keep_alive(false)
            .title_case_headers(true)
            .max_buf_size(CONNECTION_BUFFER)
            .timer(TokioTimer::new())
            .header_read_timeout(READ_TIMEOUT);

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
            http1,
            pacing,
            gate: Gate::new(&limits),
            overload_notice: Cooldown::new(OVERLOAD_NOTICE_INTERVAL),
            verification: Cooldown::new(VERIFICATION_INTERVAL),
            server_name,
            alt_svc,
            date_cache: Mutex::new((u64::MAX, HeaderValue::from_static(""))),
            stopping: watch::Sender::new(false),
            metrics,
            metrics_access,
        });
        let (listening, held) = watch::channel(());
        let accepting = tokio::spawn({
            let shared = shared.clone();
            async move {
                let _held = held;
                accept(shared, listener).await;
            }
        });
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

    pub(crate) async fn refresh_certificate(&self) {
        self.shared.refresh_certificate().await;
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
            Err(Refusal::Busy) => continue,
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

async fn serve(shared: Arc<Shared>, stream: TcpStream, peer: Peer, _ticket: Ticket) {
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
    use crate::fetch::Local;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    #[tokio::test(start_paused = true)]
    async fn session_expiry_respects_command_extension() {
        let normal = Session::default();
        let start = tokio::time::Instant::now();
        normal.expired().await;
        assert_eq!(start.elapsed(), SESSION_LIMIT);

        let command = Session::default();
        command.command.store(true, Ordering::Relaxed);
        let start = tokio::time::Instant::now();
        command.expired().await;
        assert_eq!(start.elapsed(), COMMAND_LIMIT);
    }

    #[tokio::test]
    async fn server_cert_refresh_error_paths_and_blocking_panic() {
        assert!(blocking(|| -> io::Result<()> { panic!("boom") }).await.is_err());

        let dir = tempfile::tempdir().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let nobody = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", &nobody.ip().to_string()).unwrap();
        settings.apply("rpc_server_port", &nobody.port().to_string()).unwrap();
        let cache = Arc::new(Cache::open(dir.path(), &settings).unwrap());
        let settings = Arc::new(RwLock::new(settings));
        let credentials = Credentials::new(12345, KEY).unwrap();
        let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
        let rpc = Arc::new(RpcClient::new(credentials.clone(), settings.clone(), fetcher.clone()));
        let make_ctx = || Context {
            credentials: credentials.clone(),
            settings: settings.clone(),
            cache: cache.clone(),
            rpc: rpc.clone(),
            fetcher: fetcher.clone(),
            temp_dir: temp.path().to_owned(),
            start_downloader: Arc::new(Notify::new()),
            server_header: false,
            sni_strict: false,
            metrics: Arc::new(Metrics::new()),
            metrics_access: MetricsAccess::Nobody,
            limits: LocalLimits::default(),
            quic: None,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(Server::start(listener, b"not-a-p12", make_ctx()).is_err());

        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        let p12 = p12::PFX::new(
            issued.cert.der(),
            &issued.signing_key.serialize_der(),
            None,
            KEY,
            "hath.network",
        )
        .unwrap()
        .to_der();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Server::start(listener, &p12, make_ctx()).unwrap();
        assert!(server.certificate_expiry() > 60_000_000_000);
        // RPC 未监听：refresh_certificate 应平稳返回且证书不变
        server.refresh_certificate().await;
        assert!(server.certificate_expiry() > 60_000_000_000);
        assert!(server.shared.date_header().is_some());

        // 运行中换本机限额：连接数上限和限速都立刻换上，去掉之后又放开
        let stranger = Peer { ip: [203, 0, 113, 8].into(), rpc_server: false, local: false };
        let rates = |server: &Server| -> Vec<u64> {
            server.shared.pacing.for_peer(stranger).iter().map(|t| t.bytes_per_second()).collect()
        };
        let admit =
            |server: &Server| server.shared.gate.admit(stranger, &settings.read(), Instant::now());
        server.allow_normal_connections();
        assert_eq!(rates(&server), [0, 0]);
        let seated = admit(&server).unwrap();
        server.limit(&LocalLimits {
            connections: 1,
            upload: 5000,
            upload_per_connection: 1000,
            ..LocalLimits::default()
        });
        assert_eq!(rates(&server), [1000, 5000]);
        assert_eq!(admit(&server).err(), Some(Refusal::Busy));
        server.limit(&LocalLimits::default());
        assert_eq!(rates(&server), [0, 0]);
        assert!(admit(&server).is_ok());
        drop(seated);

        // 拥挤告警异步发送分支
        let mut ticket = server.shared.gate.hold();
        ticket.crowded = true;
        server.shared.warn_server_if_crowded(&ticket);
        tokio::task::yield_now().await;
    }
}

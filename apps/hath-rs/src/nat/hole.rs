//! TCP 打洞与保活：在同一本地端口监听、发送 HTTP `HEAD` 心跳并用 STUN 监测公网映射变化。

use std::error::Error;
use std::fmt;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout, timeout_at};
use tracing::{debug, info, warn};

use crate::nat::shared_port::{self, Local};
use crate::nat::stun;
use crate::resolve::Dns;

const STUN_SERVERS: [&str; 11] = [
    "fwa.lifesizecloud.com",
    "global.turn.twilio.com",
    "turn.cloudflare.com",
    "stun.nextcloud.com",
    "stun.freeswitch.org",
    "stun.voip.blackberry.com",
    "stun.sipnet.com",
    "stun.radiojar.com",
    "stun.sonetel.com",
    "stun.telnyx.com",
    "turn.cloud-rtc.com:80",
];

const BEATS_PER_CHECK: u32 = 20;
const KEEPALIVE_PORT: u16 = 80;
const KEEPALIVE_LIMIT: Duration = Duration::from_secs(5);
const KEEPALIVE_MAX_REPLY: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct HoleConfig {
    pub(crate) local_address: Ipv4Addr,
    pub(crate) interface: Option<&'static str>,
    pub(crate) local_port: u16,
    pub(crate) stun_servers: Vec<String>,
    pub(crate) keepalive_host: String,
    pub(crate) keepalive_interval: Duration,
    pub(crate) dscp: u8,
    pub(crate) dns: Dns,
}

impl HoleConfig {
    pub(crate) fn local(&self, port: u16) -> Local {
        Local {
            address: self.local_address,
            interface: self.interface,
            port,
            dscp: self.dscp,
            dns: self.dns,
        }
    }
}

impl Default for HoleConfig {
    fn default() -> Self {
        Self {
            local_address: Ipv4Addr::UNSPECIFIED,
            interface: None,
            local_port: 0,
            stun_servers: STUN_SERVERS.map(String::from).to_vec(),
            keepalive_host: "www.baidu.com".to_owned(),
            keepalive_interval: Duration::from_secs(15),
            dscp: 0,
            dns: Dns::default(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum PunchError {
    Listen(io::Error),
    KeepAlive(io::Error),
    NoStunServer(io::Error),
    OneStunServer(SocketAddrV4),
    NotFullCone(SocketAddrV4, SocketAddrV4),
}

impl fmt::Display for PunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listen(e) => write!(f, "could not listen on the local port: {e}"),
            Self::KeepAlive(e) => write!(f, "could not reach the keep-alive server: {e}"),
            Self::NoStunServer(e) => {
                write!(f, "none of the STUN servers answered; the last one: {e}")
            }
            Self::OneStunServer(seen) => write!(
                f,
                "only one STUN server answered (it sees this client at {seen}), and it takes two to see how the NAT maps; others can be named with --nat-stun-servers"
            ),
            Self::NotFullCone(a, b) => write!(
                f,
                "the NAT is not full cone: one STUN server sees this client at {a}, another at {b}"
            ),
        }
    }
}

impl Error for PunchError {}

/// 已打通的 NAT 映射；持有期间后台维持心跳与公网地址复查。
pub(crate) struct Hole {
    local_port: u16,
    public: watch::Receiver<SocketAddrV4>,
    keeper: JoinHandle<()>,
}

impl Hole {
    pub(crate) async fn punch(config: HoleConfig) -> Result<(TcpListener, Self), PunchError> {
        let (listener, local) =
            shared_port::listen(config.local(config.local_port)).map_err(PunchError::Listen)?;

        let host = config.keepalive_host;
        let request = format!(
            "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: keep-alive\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
        );
        let mut keeper = Keeper {
            local,
            host,
            request: request.into_bytes(),
            stream: None,
            interval: config.keepalive_interval,
            stun_servers: config.stun_servers,
            next_server: 0,
            unanswered: 0,
            suspect: None,
        };
        keeper.beat().await.map_err(PunchError::KeepAlive)?;
        let (asked, first) = keeper.observe(None).await.map_err(PunchError::NoStunServer)?;
        let (other, second) = keeper.observe(None).await.map_err(PunchError::NoStunServer)?;
        if keeper.stun_servers[other] == keeper.stun_servers[asked] {
            return Err(PunchError::OneStunServer(first));
        }
        if first != second {
            return Err(PunchError::NotFullCone(first, second));
        }

        let (announce, public) = watch::channel(first);
        let keeper = tokio::spawn(keeper.run(announce));
        Ok((listener, Self { local_port: local.port, public, keeper }))
    }

    pub(crate) fn local_port(&self) -> u16 {
        self.local_port
    }

    pub(crate) fn public_addr(&self) -> SocketAddrV4 {
        *self.public.borrow()
    }

    pub(crate) async fn moved(&self, known: SocketAddrV4) -> Option<SocketAddrV4> {
        let mut public = self.public.clone();
        let moved = public.wait_for(|&current| current != known).await;
        moved.ok().map(|current| *current)
    }
}

impl Drop for Hole {
    fn drop(&mut self) {
        self.keeper.abort();
    }
}

/// 维持心跳连接、复查公网地址的后台任务。
struct Keeper {
    local: Local,
    host: String,
    request: Vec<u8>,
    stream: Option<TcpStream>,
    interval: Duration,
    stun_servers: Vec<String>,
    next_server: usize,
    unanswered: usize,
    /// 还没有第二台证实的新地址，和报它的那台。
    suspect: Option<(usize, SocketAddrV4)>,
}

impl Keeper {
    /// 发一次心跳；连接断了就从同一本地端口重连，返回是否重连过。
    async fn beat(&mut self) -> io::Result<bool> {
        if let Some(mut stream) = self.stream.take()
            && beat_once(&mut stream, &self.request).await.is_ok()
        {
            self.stream = Some(stream);
            return Ok(false);
        }
        let mut stream = shared_port::connect(self.local, &self.host, KEEPALIVE_PORT).await?;
        beat_once(&mut stream, &self.request).await?;
        self.stream = Some(stream);
        Ok(true)
    }

    /// 轮流问 STUN 服务器，`except` 那台不问、算它没答；被下一拍打断时记着已有几台没答，下回接着问，
    /// 问遍了都不答才报错。
    async fn observe(&mut self, except: Option<usize>) -> io::Result<(usize, SocketAddrV4)> {
        let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no STUN server was given");
        while self.unanswered < self.stun_servers.len() {
            let asked = self.next_server;
            let server = &self.stun_servers[asked];
            self.next_server = (asked + 1) % self.stun_servers.len();
            if except.is_some_and(|except| self.stun_servers[except] == *server) {
                self.unanswered += 1;
                continue;
            }
            match stun::observe(self.local, server).await {
                Ok(address) => {
                    debug!("STUN server {server} sees this client at {address}");
                    self.unanswered = 0;
                    return Ok((asked, address));
                }
                Err(error) => {
                    debug!("STUN server {server} did not answer: {error}");
                    self.unanswered += 1;
                    last = error;
                }
            }
        }
        self.unanswered = 0;
        Err(last)
    }

    /// 复查公网地址。一台报了新地址，要另一台也这么说才算数：报信的那台自己再说一遍，证明不了
    /// NAT 对别的目的地也是这样映射的。
    async fn check(&mut self, known: SocketAddrV4) -> io::Result<Option<SocketAddrV4>> {
        let (claimant, seen) = match self.suspect.take() {
            Some(suspect) => suspect,
            None => self.observe(None).await?,
        };
        if seen == known {
            return Ok(Some(known));
        }
        self.suspect = Some((claimant, seen));
        let again = self.observe(Some(claimant)).await;
        self.suspect = None;
        match again {
            Ok((_, again)) if again == seen => return Ok(Some(seen)),
            Ok(_) => {
                warn!("The STUN servers disagree about the public address; checking again shortly");
            }
            Err(_) => {
                warn!(
                    "A STUN server now sees this client at {seen}, but no other one answered to confirm it; checking again shortly"
                );
            }
        }
        Ok(None)
    }

    async fn run(mut self, announce: watch::Sender<SocketAddrV4>) {
        let mut beat = interval_at(Instant::now() + self.interval, self.interval);
        beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let (mut broken, mut beats, mut check_due) = (false, 0, false);
        loop {
            beat.tick().await;
            let next_beat = Instant::now() + self.interval;
            match self.beat().await {
                Ok(reconnected) => {
                    if mem::take(&mut broken) {
                        info!("The keep-alive connection is back");
                    }
                    check_due |= reconnected;
                }
                Err(error) => {
                    if !broken {
                        warn!(
                            "The keep-alive connection that holds the NAT mapping broke: {error}"
                        );
                    }
                    broken = true;
                    check_due = true;
                    continue;
                }
            }
            beats = (beats + 1) % BEATS_PER_CHECK;
            check_due |= beats == 0;
            if !check_due {
                continue;
            }
            let known = *announce.borrow();
            let Ok(checked) = timeout_at(next_beat, self.check(known)).await else {
                continue;
            };
            let address = match checked {
                Ok(Some(address)) => address,
                Ok(None) => continue,
                Err(error) => {
                    warn!(
                        "None of the STUN servers answered (the last one: {error}); the public address was not checked"
                    );
                    continue;
                }
            };
            check_due = false;
            if announce.send_if_modified(|public| mem::replace(public, address) != address) {
                warn!("The NAT now maps this client to {address}");
            }
        }
    }
}

async fn beat_once(stream: &mut TcpStream, request: &[u8]) -> io::Result<()> {
    let work = async {
        stream.write_all(request).await?;
        let (mut buf, mut carry, mut total) = ([0u8; 1027], 0usize, 0usize);
        loop {
            let read = stream.read(&mut buf[carry..]).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            total += read;
            if total > KEEPALIVE_MAX_REPLY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the reply does not look like HTTP",
                ));
            }
            let len = carry + read;
            if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(());
            }
            let keep = len.min(3);
            buf.copy_within(len - keep..len, 0);
            carry = keep;
        }
    };
    timeout(KEEPALIVE_LIMIT, work).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

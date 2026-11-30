//! 打洞，并且守住它：定期在 keep-alive 连接上发请求，断了就重连，再隔一阵向 STUN
//! 服务器复查公网地址有没有变。

use std::error::Error;
use std::fmt;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout, timeout_at};
use tracing::{debug, info, warn};

use crate::keepalive::KeepAlive;
use crate::shared_port::{self, Local};
use crate::stun;

/// 支持 TCP 的公共 STUN 服务器，取自 Natter 的默认列表。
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

/// 每发这么多次 keep-alive 请求，复查一次公网地址。
const BEATS_PER_CHECK: u32 = 20;

/// 打洞时的各项设定。
#[derive(Debug, Clone)]
pub struct HoleConfig {
    /// 本地地址；0.0.0.0 表示哪个都行。
    pub local_address: Ipv4Addr,
    /// 只走这块网卡；None 表示由系统挑。
    pub interface: Option<&'static str>,
    /// 本地端口；0 表示由系统挑一个。
    pub local_port: u16,
    /// STUN 服务器，写成“主机”或者“主机:端口”；它们得支持 TCP。打洞要其中两台答复。
    pub stun_servers: Vec<String>,
    /// 用来维持映射的 HTTP 服务器，写成“主机”或者“主机:端口”。
    pub keepalive_host: String,
    /// 两次 keep-alive 请求之间的间隔。
    pub keepalive_interval: Duration,
    /// 给出门的包打的 DSCP 标记；0 是不打。
    pub dscp: u8,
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
        }
    }
}

/// 洞没有打成的原因。
#[derive(Debug)]
pub enum PunchError {
    /// 本地端口用不了。
    Listen(io::Error),
    /// 连不上用来维持映射的服务器。
    KeepAlive(io::Error),
    /// 没有一台 STUN 服务器答复；带着的是最后问的那台出的错。
    NoStunServer(io::Error),
    /// 只有一台 STUN 服务器答复，带着的是它看到的地址：换一个目的地映射变不变，看不出来。
    OneStunServer(SocketAddrV4),
    /// 两台 STUN 服务器看到的地址不一样：这个 NAT 给不同的目的地分配不同的映射，洞打不了。
    NotFullCone(SocketAddrV4, SocketAddrV4),
}

impl fmt::Display for PunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listen(error) => write!(f, "could not listen on the local port: {error}"),
            Self::KeepAlive(error) => {
                write!(f, "could not reach the keep-alive server: {error}")
            }
            Self::NoStunServer(error) => {
                write!(f, "none of the STUN servers answered; the last one: {error}")
            }
            Self::OneStunServer(seen) => write!(
                f,
                "only one STUN server answered (it sees this client at {seen}), and it takes two to see how the NAT maps; others can be named with --nat-stun-servers"
            ),
            Self::NotFullCone(first, second) => write!(
                f,
                "the NAT is not full cone: one STUN server sees this client at {first}, another at {second}"
            ),
        }
    }
}

impl Error for PunchError {}

/// 一个打好的洞。它在，守着映射的后台任务就在。
pub struct Hole {
    local_port: u16,
    public: watch::Receiver<SocketAddrV4>,
    keeper: JoinHandle<()>,
}

impl Hole {
    /// 打洞。返回的监听套接字收得到发往公网地址的连接。须在 runtime 里调用。
    pub async fn punch(config: HoleConfig) -> Result<(TcpListener, Self), PunchError> {
        let asked = Local {
            address: config.local_address,
            interface: config.interface,
            port: config.local_port,
            dscp: config.dscp,
        };
        let listener = shared_port::listen(asked).map_err(PunchError::Listen)?;
        let local_port = listener.local_addr().map_err(PunchError::Listen)?.port();
        let local = Local { port: local_port, ..asked };

        let mut keeper = Keeper {
            local,
            keepalive: KeepAlive::new(local, config.keepalive_host),
            interval: config.keepalive_interval,
            stun_servers: config.stun_servers,
            next_server: 0,
            unanswered: 0,
            suspect: None,
        };
        keeper.keepalive.beat().await.map_err(PunchError::KeepAlive)?;
        // 问两台不同的服务器：完全锥形的 NAT 不管连到哪里都用同一个映射
        let (asked, first) = keeper.observe().await.map_err(PunchError::NoStunServer)?;
        let (other, second) = keeper.observe().await.map_err(PunchError::NoStunServer)?;
        // 别的都不答复时，转了一圈又问回头一台：同一个目的地说两遍，什么也说明不了
        if keeper.stun_servers[other] == keeper.stun_servers[asked] {
            return Err(PunchError::OneStunServer(first));
        }
        if first != second {
            return Err(PunchError::NotFullCone(first, second));
        }

        let (announce, public) = watch::channel(first);
        let keeper = tokio::spawn(keeper.run(announce));
        let hole = Self { local_port, public, keeper };
        Ok((listener, hole))
    }

    /// 监听所在的本地端口。
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// 现在的公网地址。
    pub fn public_addr(&self) -> SocketAddrV4 {
        *self.public.borrow()
    }

    /// 等到公网地址不再是 known，返回新的地址。None 是等不到了：守着映射的后台任务没了，
    /// 映射没有人维持，地址变了也没有人知道。
    pub async fn moved(&self, known: SocketAddrV4) -> Option<SocketAddrV4> {
        let mut public = self.public.clone();
        // 发送的那一头在后台任务手里：任务没了，这里等到的才是错
        let moved = public.wait_for(|&current| current != known).await;
        moved.ok().map(|current| *current)
    }
}

impl Drop for Hole {
    fn drop(&mut self) {
        self.keeper.abort();
    }
}

/// 守着映射的后台任务。
struct Keeper {
    local: Local,
    keepalive: KeepAlive,
    interval: Duration,
    stun_servers: Vec<String>,
    /// 下一次先问哪台 STUN 服务器。
    next_server: usize,
    /// 接连有几台 STUN 服务器没有答复。
    unanswered: usize,
    /// 有一台服务器说地址变成了它，还等着另一台来证实。
    suspect: Option<SocketAddrV4>,
}

impl Keeper {
    /// 向 STUN 服务器打听公网地址：从上次问过的下一台开始，挨个问到有答复为止，返回答复的是
    /// 第几台、它看到的地址。接连问了一圈都没有答复时，返回的是最后问的那台出的错。问到一半被
    /// 放下的话（见 run），问到了哪一台、接连几台没有答复都记着，下一回接着来。
    async fn observe(&mut self) -> io::Result<(usize, SocketAddrV4)> {
        let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no STUN server was given");
        while self.unanswered < self.stun_servers.len() {
            let asked = self.next_server;
            let server = &self.stun_servers[asked];
            self.next_server = (asked + 1) % self.stun_servers.len();
            let answer = timeout(stun::LIMIT, stun::observe(self.local, server))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            match answer {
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

    /// 复查公网地址，返回现在的地址；None 是服务器们的说法对不上。看到地址不是 known 了，要换
    /// 一台服务器再问一次，两台都这么说才算数：单独一台答错了，不该让客户端下线。
    async fn check(&mut self, known: SocketAddrV4) -> io::Result<Option<SocketAddrV4>> {
        let seen = match self.suspect.take() {
            Some(seen) => seen,
            None => self.observe().await?.1,
        };
        if seen == known {
            return Ok(Some(known));
        }
        // 等证实的时候被放下的话（见 run），下一回从这里接着来，不从头问起
        self.suspect = Some(seen);
        let again = self.observe().await;
        self.suspect = None;
        Ok(again.is_ok_and(|(_, again)| again == seen).then_some(seen))
    }

    async fn run(mut self, announce: watch::Sender<SocketAddrV4>) {
        let mut beat = interval_at(Instant::now() + self.interval, self.interval);
        beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut broken = false;
        let mut beats = 0;
        let mut check_due = false;
        loop {
            beat.tick().await;
            let next_beat = Instant::now() + self.interval;
            match self.keepalive.beat().await {
                Ok(reconnected) => {
                    if mem::take(&mut broken) {
                        info!("The keep-alive connection is back");
                    }
                    // 连接换过一条，映射可能已经不是原来的了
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
            // 复查做到下一拍为止，问不完就先放下，下一拍接着问：守住映射的是心跳，不能让它等着
            // 服务器一台一台地超时
            let Ok(checked) = timeout_at(next_beat, self.check(known)).await else {
                continue;
            };
            let address = match checked {
                Ok(Some(address)) => address,
                Ok(None) => {
                    warn!(
                        "The STUN servers disagree about the public address; checking again shortly"
                    );
                    continue;
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_keeper_that_died_ends_the_wait_for_a_new_address() {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4000);
        let (announce, public) = watch::channel(address);
        let keeper = tokio::spawn(async move {
            let _announce = announce;
            panic!("the keeper broke off");
        });
        let hole = Hole { local_port: address.port(), public, keeper };

        let moved = timeout(Duration::from_secs(5), hole.moved(address)).await;

        assert_eq!(moved, Ok(None));
    }
}

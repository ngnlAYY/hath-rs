//! 请路由器把它 WAN 口上的一个端口转给本机，并且一直续着。先用 NAT-PMP 问默认网关，
//! 不成再用 UPnP 在局域网里找路由器。

use std::convert::Infallible;
use std::error::Error;
use std::fmt;
use std::iter;
use std::mem;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::gateway;
use crate::natpmp;
use crate::origin::Origin;
use crate::upnp::{self, Service};

/// 端口是哪一种协议的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// TCP 的端口。
    Tcp,
    /// UDP 的端口。
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

/// 请路由器转发端口时的各项设定。
#[derive(Debug, Clone)]
pub struct ForwardConfig {
    /// 要转进来的端口是哪一种协议的。
    pub protocol: Protocol,
    /// 要转进来的端口：路由器 WAN 口上的，和本机上的，是同一个号。
    pub port: u16,
    /// NAT-PMP 的请求发往哪里；None 表示默认网关。
    pub natpmp_gateway: Option<SocketAddrV4>,
    /// 找 UPnP 路由器的搜索发往哪里。None 表示发给局域网里所有的设备，另外单独给默认网关
    /// 发一份：多播出不去的时候（比如它让代理软件的虚拟网卡接走了），路由器照样收得到。
    pub upnp_search: Option<SocketAddrV4>,
    /// 跟路由器说话时从本机的哪个地址出门；0.0.0.0 表示由系统挑。路由器把端口转给它看到的
    /// 这个地址。找路由器的搜索是多播，照系统挑的路走不一定出得了局域网；从局域网里的那个
    /// 地址发就出得去。
    pub local_address: Ipv4Addr,
    /// 只走这块网卡，默认网关也只在它上面找；None 表示由系统挑。
    pub interface: Option<&'static str>,
    /// 搜索发出之后，答复等多久。
    pub upnp_search_wait: Duration,
    /// 隔多久续一次。
    pub renew_interval: Duration,
}

impl Default for ForwardConfig {
    fn default() -> Self {
        Self {
            protocol: Protocol::Tcp,
            port: 0,
            natpmp_gateway: None,
            upnp_search: None,
            local_address: Ipv4Addr::UNSPECIFIED,
            interface: None,
            upnp_search_wait: Duration::from_secs(3),
            renew_interval: Duration::from_secs(60),
        }
    }
}

impl ForwardConfig {
    /// 每次要的租期，以秒计：续租间隔的三倍，错过一两次也不至于断；客户端要是被杀掉了，
    /// 转发也留不了多久。
    fn lifetime(&self) -> u32 {
        // 至少一秒：租期为 0 是撤销的意思
        u32::try_from((self.renew_interval * 3).as_secs()).unwrap_or(u32::MAX).max(1)
    }

    /// 跟路由器说话时本机的这一头。
    pub(crate) fn origin(&self) -> Origin {
        Origin { address: self.local_address, interface: self.interface }
    }
}

/// 两种办法都没有做成，和各自的原因。
#[derive(Debug)]
pub struct ForwardError {
    natpmp: String,
    upnp: String,
}

impl fmt::Display for ForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NAT-PMP: {}; UPnP: {}", self.natpmp, self.upnp)
    }
}

impl Error for ForwardError {}

/// 请路由器转发一个端口的这份差事：做成了就一直续着，没做成就隔一阵再试。丢掉它，后台任务
/// 就去请路由器撤销。
pub struct Forward {
    stop: oneshot::Sender<Infallible>,
    keeper: JoinHandle<()>,
}

impl Forward {
    /// 请路由器建立转发。返回的第二项是这一回的结果：做不成也照样有 Forward，后台每到该续租
    /// 的时候再试一次。须在 runtime 里调用。
    pub async fn open(config: ForwardConfig) -> (Self, Result<(), ForwardError>) {
        let (route, outcome) = match Route::open(&config).await {
            Ok(route) => {
                let ForwardConfig { protocol, port, .. } = config;
                info!("The router at {route} forwards {protocol} port {port} to this machine");
                (Some(route), Ok(()))
            }
            Err(error) => (None, Err(error)),
        };
        let (stop, stopped) = oneshot::channel();
        let (protocol, port) = (config.protocol, config.port);
        let keeper = Keeper { config, failing: route.is_none(), route };
        let renewing = tokio::spawn(keeper.run(stopped));
        let keeper = tokio::spawn(async move {
            // 续租的任务半路出了岔子：从此没有人续，退出时也没有人去撤
            if renewing.await.is_err_and(|ended| ended.is_panic()) {
                warn!(
                    "The task that keeps {protocol} port {port} forwarded has stopped: the router drops the forwarding when its lease runs out. Start the client again to have the port forwarded."
                );
            }
        });
        (Self { stop, keeper }, outcome)
    }

    /// 撤销转发，等路由器答复了才返回。
    pub async fn close(self) {
        drop(self.stop);
        // 等的是盯着续租的那个任务：它不会 panic，也没有人取消它
        let _ = self.keeper.await;
    }
}

/// 路由器给的租期再短，也不比这更勤地去续。
const SHORTEST_RENEWAL: Duration = Duration::from_secs(1);

/// 转发是经谁、用哪种协议办成的。
enum Route {
    /// lease 是网关上一回给的租期。
    NatPmp {
        gateway: SocketAddrV4,
        lease: Duration,
    },
    Upnp(Service),
}

impl Route {
    /// 建立转发：两种协议挨个试。
    async fn open(config: &ForwardConfig) -> Result<Self, ForwardError> {
        let (protocol, port, lifetime) = (config.protocol, config.port, config.lifetime());
        let origin = config.origin();
        let gateway = gateway::default_gateway(config.interface);
        let natpmp_gateway =
            config.natpmp_gateway.or_else(|| gateway.map(|ip| SocketAddrV4::new(ip, natpmp::PORT)));
        let natpmp = match natpmp_gateway {
            Some(gateway) => match natpmp::map(origin, gateway, protocol, port, lifetime).await {
                Ok(lease) => return Ok(Self::NatPmp { gateway, lease }),
                Err(reason) => reason,
            },
            None => "this machine has no default gateway".to_owned(),
        };
        let targets = search_targets(config.upnp_search, gateway);
        let wait = config.upnp_search_wait;
        match upnp::open(&targets, origin, wait, protocol, port, lifetime).await {
            Ok(service) => Ok(Self::Upnp(service)),
            Err(upnp) => Err(ForwardError { natpmp, upnp }),
        }
    }

    /// 给转发续期。
    async fn renew(&mut self, config: &ForwardConfig) -> Result<(), String> {
        let (protocol, port, lifetime) = (config.protocol, config.port, config.lifetime());
        match self {
            Self::NatPmp { gateway, lease } => {
                *lease = natpmp::map(config.origin(), *gateway, protocol, port, lifetime).await?;
                Ok(())
            }
            Self::Upnp(service) => service.map(protocol, port, lifetime).await,
        }
    }

    /// 撤销转发。
    async fn close(&self, config: &ForwardConfig) -> Result<(), String> {
        let (protocol, port) = (config.protocol, config.port);
        match self {
            Self::NatPmp { gateway, .. } => {
                natpmp::unmap(config.origin(), *gateway, protocol, port).await
            }
            Self::Upnp(service) => service.unmap(protocol, port).await,
        }
    }

    /// 路由器说的这份转发留多久。只有 NAT-PMP 的网关会说，而且可以比要的短。
    fn lease(&self) -> Option<Duration> {
        match self {
            Self::NatPmp { lease, .. } => Some(*lease),
            Self::Upnp(_) => None,
        }
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NatPmp { gateway, .. } => write!(f, "{} (NAT-PMP)", gateway.ip()),
            Self::Upnp(service) => write!(f, "{} (UPnP)", service.router()),
        }
    }
}

/// 找 UPnP 路由器的搜索发往哪些地址。
pub(crate) fn search_targets(
    search: Option<SocketAddrV4>,
    gateway: Option<Ipv4Addr>,
) -> Vec<SocketAddrV4> {
    match search {
        Some(target) => vec![target],
        None => iter::once(upnp::SEARCH_GROUP)
            .chain(gateway.map(|ip| SocketAddrV4::new(ip, upnp::SEARCH_GROUP.port())))
            .collect(),
    }
}

/// 过多久该续一回：照设定的间隔 interval；路由器给的租期 lease 要是短，就赶在它过半的时候
/// （RFC 6886 的做法）。
fn renew_after(interval: Duration, lease: Option<Duration>) -> Duration {
    match lease {
        Some(lease) => interval.min((lease / 2).max(SHORTEST_RENEWAL)),
        None => interval,
    }
}

/// 给转发续租的后台任务。
struct Keeper {
    config: ForwardConfig,
    /// 转发是经它做成的；None 表示一直还没有做成。续不上的时候它留着不动：退出时还得
    /// 照着它去撤销。
    route: Option<Route>,
    /// 眼下转发是断着的，而且已经有人说过了。
    failing: bool,
}

impl Keeper {
    /// 隔一阵续一次，直到 Forward 被丢掉；然后撤销转发。
    async fn run(mut self, mut stopped: oneshot::Receiver<Infallible>) {
        loop {
            let lease = self.route.as_ref().and_then(Route::lease);
            // 续到一半不打断：免得新路由上的转发建好了，这里却还记着旧的
            tokio::select! {
                _ = &mut stopped => break,
                () = sleep(renew_after(self.config.renew_interval, lease)) => self.renew().await,
            }
        }
        let (ForwardConfig { protocol, port, .. }, Some(route)) = (&self.config, &self.route)
        else {
            return;
        };
        info!("Withdrawing the forwarding of {protocol} port {port} from the router at {route}...");
        if let Err(error) = route.close(&self.config).await {
            warn!(
                "Could not withdraw the forwarding of {protocol} port {port} from the router: {error}"
            );
        }
    }

    /// 手上有转发就续期；没有，或者续不上，就从头再找一遍路由器。
    async fn renew(&mut self) {
        let (protocol, port) = (self.config.protocol, self.config.port);
        if let Some(route) = &mut self.route {
            match route.renew(&self.config).await {
                Ok(()) => {
                    if mem::take(&mut self.failing) {
                        info!("The router forwards {protocol} port {port} again");
                    }
                    return;
                }
                // 路由器重启过、换了一台、或者关掉了原先那种协议
                Err(error) => debug!("Could not renew the forwarding at {route}: {error}"),
            }
        }
        match Route::open(&self.config).await {
            Ok(route) => {
                info!("The router at {route} now forwards {protocol} port {port} to this machine");
                self.route = Some(route);
                self.failing = false;
            }
            Err(error) => {
                if !mem::replace(&mut self.failing, true) {
                    warn!(
                        "The router no longer forwards {protocol} port {port} ({error}); will keep trying"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_search_also_goes_to_the_default_gateway_by_itself() {
        let group = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
        let gateway = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(search_targets(None, Some(gateway)), [group, SocketAddrV4::new(gateway, 1900)]);
        assert_eq!(search_targets(None, None), [group]);

        let chosen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19000);
        assert_eq!(search_targets(Some(chosen), Some(gateway)), [chosen]);
    }

    #[test]
    fn a_lease_shorter_than_asked_for_is_renewed_when_half_of_it_is_gone() {
        let (minute, seconds) = (Duration::from_secs(60), Duration::from_secs);
        // 路由器没说留多久（UPnP），或者给足了：照设定的间隔
        assert_eq!(renew_after(minute, None), minute);
        assert_eq!(renew_after(minute, Some(seconds(180))), minute);
        assert_eq!(renew_after(minute, Some(seconds(86_400))), minute);
        // 给得短
        assert_eq!(renew_after(minute, Some(seconds(40))), seconds(20));
        // 短到不像话的，也不至于转个不停
        assert_eq!(renew_after(minute, Some(seconds(1))), seconds(1));
        assert_eq!(renew_after(minute, Some(Duration::ZERO)), seconds(1));
        // 设定的间隔本来就更短
        assert_eq!(
            renew_after(Duration::from_millis(20), Some(seconds(1))),
            Duration::from_millis(20)
        );
    }

    #[test]
    fn the_lease_is_three_renewals_long_and_never_zero() {
        let lifetime = |renew_interval| {
            ForwardConfig { renew_interval, ..ForwardConfig::default() }.lifetime()
        };
        assert_eq!(lifetime(Duration::from_secs(60)), 180);
        assert_eq!(lifetime(Duration::from_millis(20)), 1);
        assert_eq!(lifetime(Duration::MAX / 4), u32::MAX);
    }
}

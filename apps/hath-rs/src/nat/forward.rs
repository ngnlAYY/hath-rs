//! 通过 NAT-PMP 或 UPnP 请求路由器将 WAN 端口转发到本机并持续续租。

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

use crate::nat::natpmp;
use crate::nat::origin::{self, Origin};
use crate::nat::upnp::{self, Service};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Tcp,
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

#[derive(Debug, Clone)]
pub(crate) struct ForwardConfig {
    pub(crate) protocol: Protocol,
    pub(crate) port: u16,
    pub(crate) natpmp_gateway: Option<SocketAddrV4>,
    pub(crate) upnp_search: Option<SocketAddrV4>,
    pub(crate) local_address: Ipv4Addr,
    pub(crate) interface: Option<&'static str>,
    pub(crate) upnp_search_wait: Duration,
    /// 每隔多久照看一回映射。NAT-PMP 每回都续租（只是一个数据报），租期是三个间隔，客户端被杀掉后
    /// 映射很快自己消失。
    pub(crate) renew_interval: Duration,
    /// 向 UPnP 路由器要的租期，过半才重新添加，其间每回只问一句映射还在不在。
    pub(crate) upnp_lease: Duration,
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
            // UPnP IGD 2 建议的默认租期
            upnp_lease: Duration::from_secs(3600),
        }
    }
}

impl ForwardConfig {
    fn lifetime(&self) -> u32 {
        u32::try_from((self.renew_interval * 3).as_secs()).unwrap_or(u32::MAX).max(1)
    }

    pub(crate) fn origin(&self) -> Origin {
        Origin { address: self.local_address, interface: self.interface }
    }

    /// 默认网关，以及要问的 NAT-PMP 网关（没有时是原因）与 UPnP 搜索目标。
    pub(crate) fn routers(
        &self,
    ) -> (Option<Ipv4Addr>, Result<SocketAddrV4, String>, Vec<SocketAddrV4>) {
        let gateway = origin::default_gateway(self.interface);
        let natpmp = self
            .natpmp_gateway
            .or_else(|| gateway.map(|ip| SocketAddrV4::new(ip, natpmp::PORT)))
            .ok_or_else(|| "this machine has no default gateway".to_owned());
        let upnp = match self.upnp_search {
            Some(target) => vec![target],
            None => iter::once(upnp::SEARCH_GROUP)
                .chain(gateway.map(|ip| SocketAddrV4::new(ip, upnp::SEARCH_GROUP.port())))
                .collect(),
        };
        (gateway, natpmp, upnp)
    }
}

#[derive(Debug)]
pub(crate) struct ForwardError {
    natpmp: String,
    upnp: String,
}

impl fmt::Display for ForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NAT-PMP: {}; UPnP: {}", self.natpmp, self.upnp)
    }
}

impl Error for ForwardError {}

/// 保持端口转发并负责退出时撤销映射的句柄。
pub(crate) struct Forward {
    /// 丢掉它就是叫停。
    stop: Option<oneshot::Sender<Infallible>>,
    keeper: JoinHandle<()>,
}

impl Forward {
    pub(crate) async fn open(config: ForwardConfig) -> (Self, Result<(), ForwardError>) {
        let (protocol, port) = (config.protocol, config.port);
        let (route, outcome) = match Route::open(&config).await {
            Ok(route) => {
                info!("The router at {route} forwards {protocol} port {port} to this machine");
                (Some(route), Ok(()))
            }
            Err(error) => (None, Err(error)),
        };
        let (stop, stopped) = oneshot::channel();
        let renewing = tokio::spawn(keep(config, route, stopped));
        let keeper = tokio::spawn(async move {
            if renewing.await.is_err_and(|ended| ended.is_panic()) {
                warn!(
                    "The task that keeps {protocol} port {port} forwarded has stopped: the router drops the forwarding when its lease runs out. Start the client again to have the port forwarded."
                );
            }
        });
        (Self { stop: Some(stop), keeper }, outcome)
    }

    /// 叫停：不再照看映射，转去撤销它。不等撤销做完，几个转发可以先都叫停再一起等。
    pub(crate) fn release(&mut self) {
        self.stop = None;
    }

    /// 叫停并等撤销做完。等到一半被丢下的，再调用就接着等。
    pub(crate) async fn close(&mut self) {
        self.release();
        if !self.keeper.is_finished() {
            let _ = (&mut self.keeper).await;
        }
    }
}

const SHORTEST_RENEWAL: Duration = Duration::from_secs(1);

enum Route {
    NatPmp { gateway: SocketAddrV4, lease: Duration },
    Upnp(Service),
}

impl Route {
    async fn open(config: &ForwardConfig) -> Result<Self, ForwardError> {
        let (protocol, port, lifetime) = (config.protocol, config.port, config.lifetime());
        let origin = config.origin();
        let (_, natpmp_gateway, targets) = config.routers();
        let natpmp = match natpmp_gateway {
            Ok(gateway) => match natpmp::map(origin, gateway, protocol, port, lifetime).await {
                Ok(lease) => return Ok(Self::NatPmp { gateway, lease }),
                Err(reason) => reason,
            },
            Err(reason) => reason,
        };
        let (wait, lease) = (config.upnp_search_wait, config.upnp_lease);
        match upnp::open(&targets, origin, wait, protocol, port, lease).await {
            Ok(service) => Ok(Self::Upnp(service)),
            Err(upnp) => Err(ForwardError { natpmp, upnp }),
        }
    }

    fn router(&self) -> Ipv4Addr {
        match self {
            Self::NatPmp { gateway, .. } => *gateway.ip(),
            Self::Upnp(service) => service.router(),
        }
    }

    async fn withdraw(&self, origin: Origin, protocol: Protocol, port: u16) {
        info!("Withdrawing the forwarding of {protocol} port {port} from the router at {self}...");
        let withdrawn = match self {
            Self::NatPmp { gateway, .. } => natpmp::unmap(origin, *gateway, protocol, port).await,
            Self::Upnp(service) => service.unmap(protocol, port).await,
        };
        if let Err(error) = withdrawn {
            warn!(
                "Could not withdraw the forwarding of {protocol} port {port} from the router: {error}"
            );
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

fn renew_after(interval: Duration, lease: Option<Duration>) -> Duration {
    match lease {
        Some(lease) => interval.min((lease / 2).max(SHORTEST_RENEWAL)),
        None => interval,
    }
}

/// 按时照看映射；续不上就从头再找路由器，直到 `stopped` 那头放手，再撤销映射。
async fn keep(
    config: ForwardConfig,
    mut route: Option<Route>,
    mut stopped: oneshot::Receiver<Infallible>,
) {
    let ForwardConfig { protocol, port, .. } = config;
    let (origin, lifetime) = (config.origin(), config.lifetime());
    let mut failing = route.is_none();
    loop {
        let lease = match &route {
            Some(Route::NatPmp { lease, .. }) => Some(*lease),
            _ => None,
        };
        tokio::select! {
            _ = &mut stopped => break,
            () = sleep(renew_after(config.renew_interval, lease)) => {}
        }
        if let Some(held) = &mut route {
            let renewing = async {
                match held {
                    Route::NatPmp { gateway, lease } => {
                        let granted = natpmp::map(origin, *gateway, protocol, port, lifetime).await;
                        granted.map(|granted| *lease = granted)
                    }
                    Route::Upnp(service) => service.renew(protocol, port, config.upnp_lease).await,
                }
            };
            // 路由器可能好几秒才答话：其间叫停了就不等它，映射还记在 route 上，出去照常撤销
            let renewed = tokio::select! {
                _ = &mut stopped => break,
                renewed = renewing => renewed,
            };
            match renewed {
                Ok(()) => {
                    if mem::take(&mut failing) {
                        info!("The router forwards {protocol} port {port} again");
                    }
                    continue;
                }
                Err(error) => debug!("Could not renew the forwarding at {held}: {error}"),
            }
        }
        // 从头再找路由器的这一步不能半路丢下：映射也许已经添上了，得等它答完话才知道该到哪里去撤
        match Route::open(&config).await {
            Ok(opened) => {
                info!("The router at {opened} now forwards {protocol} port {port} to this machine");
                // 换到了另一台路由器上：旧的那台上的映射撤掉，不然只收永久映射的会一直留着它。
                // 还是同一台的话，那上面这个端口已经是新映射了，不能撤
                let left = route.take().filter(|left| left.router() != opened.router());
                route = Some(opened);
                if let Some(left) = left {
                    left.withdraw(origin, protocol, port).await;
                }
                failing = false;
            }
            Err(error) => {
                if !mem::replace(&mut failing, true) {
                    warn!(
                        "The router no longer forwards {protocol} port {port} ({error}); will keep trying"
                    );
                }
            }
        }
    }
    if let Some(route) = route {
        route.withdraw(origin, protocol, port).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_comes_halfway_through_the_lease_but_not_sooner_than_a_second() {
        let (minute, second) = (Duration::from_secs(60), Duration::from_secs);
        for (lease, after) in
            [(None, 60), (Some(180), 60), (Some(40), 20), (Some(1), 1), (Some(0), 1)]
        {
            assert_eq!(renew_after(minute, lease.map(second)), second(after), "{lease:?}");
        }
    }
}

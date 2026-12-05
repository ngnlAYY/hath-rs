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
    pub(crate) renew_interval: Duration,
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
    fn lifetime(&self) -> u32 {
        u32::try_from((self.renew_interval * 3).as_secs()).unwrap_or(u32::MAX).max(1)
    }

    pub(crate) fn origin(&self) -> Origin {
        Origin { address: self.local_address, interface: self.interface }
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
    stop: oneshot::Sender<Infallible>,
    keeper: JoinHandle<()>,
}

impl Forward {
    pub(crate) async fn open(config: ForwardConfig) -> (Self, Result<(), ForwardError>) {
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
            if renewing.await.is_err_and(|ended| ended.is_panic()) {
                warn!(
                    "The task that keeps {protocol} port {port} forwarded has stopped: the router drops the forwarding when its lease runs out. Start the client again to have the port forwarded."
                );
            }
        });
        (Self { stop, keeper }, outcome)
    }

    pub(crate) async fn close(self) {
        drop(self.stop);
        let _ = self.keeper.await;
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
        let gateway = origin::default_gateway(config.interface);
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
        match upnp::open(&targets, origin, config.upnp_search_wait, protocol, port, lifetime).await
        {
            Ok(service) => Ok(Self::Upnp(service)),
            Err(upnp) => Err(ForwardError { natpmp, upnp }),
        }
    }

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

    async fn close(&self, config: &ForwardConfig) -> Result<(), String> {
        let (protocol, port) = (config.protocol, config.port);
        match self {
            Self::NatPmp { gateway, .. } => {
                natpmp::unmap(config.origin(), *gateway, protocol, port).await
            }
            Self::Upnp(service) => service.unmap(protocol, port).await,
        }
    }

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

fn renew_after(interval: Duration, lease: Option<Duration>) -> Duration {
    match lease {
        Some(lease) => interval.min((lease / 2).max(SHORTEST_RENEWAL)),
        None => interval,
    }
}

struct Keeper {
    config: ForwardConfig,
    route: Option<Route>,
    failing: bool,
}

impl Keeper {
    async fn run(mut self, mut stopped: oneshot::Receiver<Infallible>) {
        loop {
            let lease = self.route.as_ref().and_then(Route::lease);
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
    fn search_targets_renewal_and_lease_calculations() {
        let group = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(search_targets(None, Some(gw)), [group, SocketAddrV4::new(gw, 1900)]);
        assert_eq!(search_targets(None, None), [group]);
        let chosen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19000);
        assert_eq!(search_targets(Some(chosen), Some(gw)), [chosen]);

        let (min, sec) = (Duration::from_secs(60), Duration::from_secs);
        assert_eq!(renew_after(min, None), min);
        assert_eq!(renew_after(min, Some(sec(180))), min);
        assert_eq!(renew_after(min, Some(sec(86_400))), min);
        assert_eq!(renew_after(min, Some(sec(40))), sec(20));
        assert_eq!(renew_after(min, Some(sec(1))), sec(1));
        assert_eq!(renew_after(min, Some(Duration::ZERO)), sec(1));
        assert_eq!(renew_after(Duration::from_millis(20), Some(sec(1))), Duration::from_millis(20));

        let lifetime = |renew_interval| {
            ForwardConfig { renew_interval, ..ForwardConfig::default() }.lifetime()
        };
        assert_eq!(lifetime(sec(60)), 180);
        assert_eq!(lifetime(Duration::from_millis(20)), 1);
        assert_eq!(lifetime(Duration::MAX / 4), u32::MAX);
    }
}

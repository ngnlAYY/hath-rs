//! 套接字本机端配置（源地址、网卡绑定 `SO_BINDTODEVICE`）与 Linux 默认网关发现。

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use tokio::net::{TcpSocket, UdpSocket};

const VIA_GATEWAY: u16 = 0x2;

/// 与路由器通信时使用的本机出口端点。
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    pub(crate) address: Ipv4Addr,
    pub(crate) interface: Option<&'static str>,
}

impl Origin {
    pub(crate) async fn udp(self) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind((self.address, 0)).await?;
        if let Some(interface) = self.interface {
            socket.bind_device(Some(interface.as_bytes()))?;
        }
        Ok(socket)
    }

    pub(crate) async fn facing(self, host: SocketAddrV4) -> io::Result<Ipv4Addr> {
        let socket = self.udp().await?;
        socket.connect(host).await?;
        match socket.local_addr()? {
            SocketAddr::V4(local) => Ok(*local.ip()),
            SocketAddr::V6(_) => Err(io::ErrorKind::AddrNotAvailable.into()),
        }
    }

    pub(crate) fn tcp(self) -> io::Result<TcpSocket> {
        let socket = tcp_on(self.interface)?;
        socket.bind(SocketAddrV4::new(self.address, 0).into())?;
        Ok(socket)
    }
}

pub(crate) fn tcp_on(interface: Option<&str>) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    if let Some(interface) = interface {
        socket.bind_device(Some(interface.as_bytes()))?;
    }
    Ok(socket)
}

/// 读取 Linux `/proc/net/route` 默认 IPv4 网关；指定 `interface` 时仅看该网卡。
pub(crate) fn default_gateway(interface: Option<&str>) -> Option<Ipv4Addr> {
    parse_route_table(&std::fs::read_to_string("/proc/net/route").ok()?, interface)
}

fn parse_route_table(table: &str, interface: Option<&str>) -> Option<Ipv4Addr> {
    let routes = table.lines().filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        // 只看默认路由：目的地址与掩码都是 0
        let [through, "00000000", gateway, flags, _, _, metric, "00000000", ..] = fields[..] else {
            return None;
        };
        let parsed = (
            u32::from_str_radix(gateway, 16),
            u16::from_str_radix(flags, 16),
            metric.parse::<u32>(),
        );
        let (Ok(gateway), Ok(flags), Ok(metric)) = parsed else {
            return None;
        };
        let via =
            flags & VIA_GATEWAY != 0 && interface.is_none_or(|interface| interface == through);
        via.then_some((metric, Ipv4Addr::from(gateway.to_ne_bytes())))
    });
    routes.min_by_key(|&(metric, _)| metric).map(|(_, gateway)| gateway)
}

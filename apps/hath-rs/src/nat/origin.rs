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
            #[cfg(target_os = "linux")]
            socket.bind_device(Some(interface.as_bytes()))?;
            #[cfg(not(target_os = "linux"))]
            return Err(untied(interface));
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
        #[cfg(target_os = "linux")]
        socket.bind_device(Some(interface.as_bytes()))?;
        #[cfg(not(target_os = "linux"))]
        return Err(untied(interface));
    }
    Ok(socket)
}

#[cfg(not(target_os = "linux"))]
fn untied(interface: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("a socket can be bound to an interface ({interface}) only on Linux"),
    )
}

/// 读取 Linux `/proc/net/route` 默认 IPv4 网关；指定 `interface` 时仅看该网卡。
pub(crate) fn default_gateway(interface: Option<&str>) -> Option<Ipv4Addr> {
    parse_route_table(&std::fs::read_to_string("/proc/net/route").ok()?, interface)
}

fn parse_route_table(table: &str, interface: Option<&str>) -> Option<Ipv4Addr> {
    table
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let (Some(iface), Some(dst), Some(gw), Some(flags), _, _, Some(metric), Some(mask)) =
                (f.next(), f.next(), f.next(), f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                return None;
            };
            let flags = u16::from_str_radix(flags, 16).ok()?;
            if dst != "00000000" || mask != "00000000" || flags & VIA_GATEWAY == 0 {
                return None;
            }
            let gw = u32::from_str_radix(gw, 16).ok()?;
            Some((iface, metric.parse::<u32>().ok()?, Ipv4Addr::from(gw.to_ne_bytes())))
        })
        .filter(|&(through, ..)| interface.is_none_or(|iface| iface == through))
        .min_by_key(|&(_, metric, _)| metric)
        .map(|(.., ip)| ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOOPBACK: &str = "lo";

    #[tokio::test]
    async fn sockets_leave_from_the_address_and_the_interface_they_were_given() {
        let origin = Origin { address: Ipv4Addr::new(127, 0, 0, 3), interface: Some(LOOPBACK) };

        let udp = origin.udp().await.unwrap();
        assert_eq!(udp.local_addr().unwrap().ip(), origin.address);
        assert_eq!(udp.device().unwrap().as_deref(), Some(LOOPBACK.as_bytes()));

        let tcp = origin.tcp().unwrap();
        assert_eq!(tcp.local_addr().unwrap().ip(), origin.address);
        assert_eq!(tcp.device().unwrap().as_deref(), Some(LOOPBACK.as_bytes()));
    }

    #[tokio::test]
    async fn left_to_the_system_a_socket_is_tied_to_no_interface() {
        let origin = Origin { address: Ipv4Addr::UNSPECIFIED, interface: None };
        assert_eq!(origin.udp().await.unwrap().device().unwrap(), None);
        assert_eq!(origin.tcp().unwrap().device().unwrap(), None);
    }

    #[tokio::test]
    async fn an_interface_that_does_not_exist_is_an_error() {
        let origin = Origin { address: Ipv4Addr::UNSPECIFIED, interface: Some("no-such-nic0") };
        assert!(origin.udp().await.is_err());
        assert!(origin.tcp().is_err());
    }

    #[test]
    fn default_route_lowest_metric_and_missing_cases() {
        let printed = |ip: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(ip));
        let table = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
             wlan0\t00000000\t{}\t0003\t0\t0\t600\t00000000\n\
             eth0\t00000000\t{}\t0003\t0\t0\t100\t00000000\n\
             eth0\t{}\t00000000\t0001\t0\t0\t100\t{}\n",
            printed([10, 0, 0, 1]),
            printed([192, 168, 1, 1]),
            printed([192, 168, 1, 0]),
            printed([255, 255, 255, 0]),
        );
        assert_eq!(parse_route_table(&table, None), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(parse_route_table(&table, Some("wlan0")), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parse_route_table(&table, Some("eth0")), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(parse_route_table(&table, Some("eth1")), None);
        assert_eq!(parse_route_table("", None), None);
    }
}

//! 套接字在本机的这一头：从哪个地址出门，拴在哪块网卡上。

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use tokio::net::{TcpSocket, UdpSocket};

/// 跟路由器说话时本机的这一头。
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    /// 从这个地址出门；0.0.0.0 是由系统挑。
    pub(crate) address: Ipv4Addr,
    /// 只走这块网卡；None 是由系统挑。
    pub(crate) interface: Option<&'static str>,
}

impl Origin {
    /// 一个从这里出门的 UDP 套接字，端口由系统挑。
    pub(crate) async fn udp(self) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind((self.address, 0)).await?;
        if let Some(interface) = self.interface {
            // 端口是系统刚挑的，没有人来抢：绑定之后再拴也不迟
            #[cfg(target_os = "linux")]
            socket.bind_device(Some(interface.as_bytes()))?;
            #[cfg(not(target_os = "linux"))]
            return Err(untied(interface));
        }
        Ok(socket)
    }

    /// 本机从这里跟 host 说话时用的地址。
    pub(crate) async fn facing(self, host: SocketAddrV4) -> io::Result<Ipv4Addr> {
        let socket = self.udp().await?;
        // UDP 的 connect 不发包，只是让内核把路选好
        socket.connect(host).await?;
        match socket.local_addr()? {
            SocketAddr::V4(local) => Ok(*local.ip()),
            SocketAddr::V6(_) => Err(io::ErrorKind::AddrNotAvailable.into()),
        }
    }

    /// 一个从这里出门、还没有连的 TCP 套接字，端口由系统挑。
    pub(crate) fn tcp(self) -> io::Result<TcpSocket> {
        let socket = tcp_on(self.interface)?;
        socket.bind(SocketAddrV4::new(self.address, 0).into())?;
        Ok(socket)
    }
}

/// 一个还没有绑定地址的 TCP 套接字，拴在网卡 interface 上（SO_BINDTODEVICE）：它的包只从这块
/// 网卡出门，也只收这块网卡上来的。None 是不拴。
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

/// 套接字只在 Linux 上拴得了网卡。
#[cfg(not(target_os = "linux"))]
fn untied(interface: &str) -> io::Error {
    let reason = format!("a socket can be bound to an interface ({interface}) only on Linux");
    io::Error::new(io::ErrorKind::Unsupported, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回环网卡在 Linux 上的名字。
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
}

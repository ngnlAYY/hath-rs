//! 建一条出门的 TCP 连接：解析名字，打上标记，连上。H@H 只走 IPv4，这里也一样。

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use tokio::net::{TcpSocket, TcpStream, lookup_host};

/// 出门的连接在本机的这一头。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Local {
    /// 从这个地址出门；None 是由系统挑。
    pub address: Option<Ipv4Addr>,
    /// 只走这块网卡（SO_BINDTODEVICE，只在 Linux 上有）；None 是由系统挑。
    pub interface: Option<&'static str>,
    /// 给出门的包打的 DSCP 标记；0 是不打。
    pub dscp: u8,
}

/// 连到 host:port。名字有几个 IPv4 地址就挨个试，直到连上一个。
pub(crate) async fn dial(host: &str, port: u16, local: Local) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the host has no IPv4 address");
    for address in lookup_host((host, port)).await? {
        let SocketAddr::V4(address) = address else {
            continue;
        };
        match connect(address, local).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn connect(address: SocketAddrV4, local: Local) -> io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    if local.dscp != 0 {
        // 标记占 TOS 那个字节的高六位。要在连接之前打，握手的包才带着它
        socket.set_tos_v4(u32::from(local.dscp) << 2)?;
    }
    if let Some(interface) = local.interface {
        #[cfg(target_os = "linux")]
        socket.bind_device(Some(interface.as_bytes()))?;
        #[cfg(not(target_os = "linux"))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("a socket can be bound to an interface ({interface}) only on Linux"),
        ));
    }
    if let Some(from) = local.address {
        socket.bind(SocketAddrV4::new(from, 0).into())?;
    }
    let stream = socket.connect(address.into()).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// 一条连好的连接上，TOS 那个字节现在的值。
    fn tos(stream: TcpStream) -> u32 {
        TcpSocket::from_std_stream(stream.into_std().unwrap()).tos_v4().unwrap()
    }

    #[tokio::test]
    async fn the_mark_sits_in_the_upper_six_bits_of_the_tos_byte() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let marked = |dscp| Local { dscp, ..Local::default() };
        assert_eq!(tos(dial("127.0.0.1", port, marked(10)).await.unwrap()), 40);
        assert_eq!(tos(dial("127.0.0.1", port, marked(63)).await.unwrap()), 252);
        assert_eq!(tos(dial("127.0.0.1", port, marked(0)).await.unwrap()), 0);
    }

    #[tokio::test]
    async fn a_name_is_reached_at_its_ipv4_address_and_no_other() {
        // localhost 多半先解析出 ::1，那个地址不去
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = dial("localhost", port, Local::default()).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());

        let error = dial("::1", port, Local::default()).await.unwrap_err();
        assert_eq!(error.to_string(), "the host has no IPv4 address");
    }

    #[tokio::test]
    async fn the_connection_leaves_from_the_address_it_was_given() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = Local { address: Some([127, 0, 0, 2].into()), ..Local::default() };

        dial("127.0.0.1", port, local).await.unwrap();
        let (_, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::new(127, 0, 0, 2));
    }

    #[tokio::test]
    async fn the_connection_is_tied_to_the_interface_it_was_given() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let over = |interface| Local { interface: Some(interface), ..Local::default() };
        let device = |stream: TcpStream| {
            TcpSocket::from_std_stream(stream.into_std().unwrap()).device().unwrap()
        };

        let tied = dial("127.0.0.1", port, over("lo")).await.unwrap();
        assert_eq!(device(tied), Some(b"lo".to_vec()));
        let free = dial("127.0.0.1", port, Local::default()).await.unwrap();
        assert_eq!(device(free), None);
        assert!(dial("127.0.0.1", port, over("no-such-nic0")).await.is_err());
    }
}

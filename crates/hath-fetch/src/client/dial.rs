//! 建一条出门的 TCP 连接：解析名字，打上标记，连上。

use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::net::{TcpSocket, TcpStream, lookup_host};

/// 出门的连接在本机的这一头。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Local {
    /// 从这个地址出门；None 是由系统挑。
    pub address: Option<IpAddr>,
    /// 给出门的包打的 DSCP 标记；0 是不打。
    pub dscp: u8,
}

/// 连到 host:port。名字有几个地址就挨个试，直到连上一个。
pub(crate) async fn dial(host: &str, port: u16, local: Local) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the host has no address to go to");
    for address in lookup_host((host, port)).await? {
        // 从 IPv4 的地址出门，到不了 IPv6 的地方；反过来也一样
        if local.address.is_some_and(|from| from.is_ipv4() != address.is_ipv4()) {
            continue;
        }
        match connect(address, local).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn connect(address: SocketAddr, local: Local) -> io::Result<TcpStream> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    mark(&socket, address, local.dscp)?;
    if let Some(from) = local.address {
        socket.bind(SocketAddr::new(from, 0))?;
    }
    let stream = socket.connect(address).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// 给套接字打上 DSCP 标记：它占 TOS（IPv6 里是 Traffic Class）那个字节的高六位。要在连接
/// 之前打，握手的包才带着它；0 是不打。
fn mark(socket: &TcpSocket, address: SocketAddr, dscp: u8) -> io::Result<()> {
    if dscp == 0 {
        return Ok(());
    }
    let tos = u32::from(dscp) << 2;
    match address {
        SocketAddr::V4(_) => socket.set_tos_v4(tos),
        SocketAddr::V6(_) => socket.set_tclass_v6(tos),
    }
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
    async fn every_address_of_a_name_is_tried() {
        // localhost 多半先解析出 ::1，那边没有人在听
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = dial("localhost", port, Local::default()).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
    }

    #[tokio::test]
    async fn the_connection_leaves_from_the_address_it_was_given() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = Local { address: Some([127, 0, 0, 2].into()), dscp: 0 };

        dial("127.0.0.1", port, local).await.unwrap();
        let (_, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.ip(), IpAddr::from([127, 0, 0, 2]));

        // 这个名字只剩下 IPv6 的地址可去的话，从 IPv4 的地址是出不了门的
        let error = dial("::1", port, local).await.unwrap_err();
        assert_eq!(error.to_string(), "the host has no address to go to");
    }
}

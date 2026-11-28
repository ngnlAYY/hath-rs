//! 在服务器登记的端口上监听；要答 HTTP/3 的话，同号的 UDP 端口也开着。

use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::{TcpListener, TcpSocket, UdpSocket};
use tracing::{info, warn};

use super::notice;

/// 监听队列的长度，与 tokio 的 TcpListener::bind 相同。
const BACKLOG: u32 = 1024;

/// 在 port 上开始监听。host 是只在哪个地址上听，None 是所有的 IPv4 地址；dscp 是给发出去的
/// 包打的标记，0 是不打。
pub(super) fn listen(
    host: Option<IpAddr>,
    port: u16,
    dscp: u8,
) -> Result<TcpListener, Box<dyn Error>> {
    if port == 0 {
        return Err("The server did not tell us which port to listen on.".into());
    }
    let address = SocketAddr::new(host.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), port);
    bind(address, dscp).map_err(|error| {
        notice(&[
            "Could not start the internal HTTP server.",
            &format!(
                "This is most likely caused by something else running on port {port}, which H@H is trying to use."
            ),
            "In order to fix this, either shut down whatever else is using the port, or assign a different port to H@H.",
            "Ports below 1024 may also need elevated privileges.",
        ]);
        format!("Could not listen on {address}: {error}").into()
    })
}

/// 接进来的连接随监听的套接字，带着同样的标记。
fn bind(address: SocketAddr, dscp: u8) -> io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    // 与 TcpListener::bind 一样：重启时不必等上一个进程留下的连接散尽
    socket.set_reuseaddr(true)?;
    if dscp != 0 {
        if address.is_ipv6() {
            socket.set_tclass_v6(tos(dscp))?;
        }
        // IPv6 的套接字也接 IPv4 的连接，所以这一样两种都要设
        socket.set_tos_v4(tos(dscp))?;
    }
    socket.bind(address)?;
    socket.listen(BACKLOG)
}

/// 标记占 TOS（IPv6 里是 Traffic Class）那个字节的高六位。
fn tos(dscp: u8) -> u32 {
    u32::from(dscp) << 2
}

/// 在 listener 听着的那个地址上再开一个 UDP 套接字，给 HTTP/3 用；dscp 的意思与 listen 的
/// 一样。开不成只告警：没有 HTTP/3，TCP 那边照样服务。
pub(super) async fn listen_http3(listener: &TcpListener, dscp: u8) -> Option<UdpSocket> {
    let bound = async {
        let address = listener.local_addr()?;
        let socket = UdpSocket::bind(address).await?;
        if dscp != 0 {
            if address.is_ipv6() {
                socket.set_tclass_v6(tos(dscp))?;
            }
            socket.set_tos_v4(tos(dscp))?;
        }
        io::Result::Ok((socket, address.port()))
    };
    match bound.await {
        Ok((socket, port)) => {
            info!(
                "Experimental HTTP/3 support is on. Make sure that UDP port {port} is open as well."
            );
            Some(socket)
        }
        Err(error) => {
            warn!("Could not open the UDP port for HTTP/3, which stays off: {error}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use tokio::net::TcpStream;

    use super::*;

    /// 本机上一个眼下没有人用的端口。
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// 从 from 连到 listener，返回它接进来的那条连接上 TOS 字节的值。
    async fn accepted_tos(listener: &TcpListener, from: IpAddr) -> u32 {
        let port = listener.local_addr().unwrap().port();
        let _visitor = TcpStream::connect((from, port)).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        TcpSocket::from_std_stream(accepted.into_std().unwrap()).tos_v4().unwrap()
    }

    #[tokio::test]
    async fn connections_that_are_let_in_carry_the_mark() {
        let home = IpAddr::from(Ipv4Addr::LOCALHOST);
        assert_eq!(accepted_tos(&listen(None, free_port(), 10).unwrap(), home).await, 40);
        assert_eq!(accepted_tos(&listen(None, free_port(), 0).unwrap(), home).await, 0);
    }

    #[tokio::test]
    async fn listening_on_every_ipv6_address_lets_ipv4_visitors_in_too() {
        let everywhere = Some(IpAddr::from(Ipv6Addr::UNSPECIFIED));
        let listener = listen(everywhere, free_port(), 10).unwrap();

        assert_eq!(accepted_tos(&listener, Ipv4Addr::LOCALHOST.into()).await, 40);
        accepted_tos(&listener, Ipv6Addr::LOCALHOST.into()).await;
    }

    #[tokio::test]
    async fn a_host_narrows_the_listening_down_to_its_address() {
        let home = IpAddr::from([127, 0, 0, 4]);
        let listener = listen(Some(home), free_port(), 0).unwrap();
        let port = listener.local_addr().unwrap().port();

        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
        TcpStream::connect((home, port)).await.unwrap();
    }

    #[tokio::test]
    async fn http3_gets_the_udp_port_of_the_same_number_and_the_same_mark() {
        let home = IpAddr::from([127, 0, 0, 4]);
        let listener = listen(Some(home), free_port(), 10).unwrap();

        let socket = listen_http3(&listener, 10).await.unwrap();

        assert_eq!(socket.local_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(socket.tos_v4().unwrap(), 40);
        // 这个号的 UDP 端口现在有人占着了
        assert!(listen_http3(&listener, 10).await.is_none());
    }

    #[tokio::test]
    async fn a_port_that_is_taken_or_missing_is_an_error() {
        let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = taken.local_addr().unwrap().port();

        let error = listen(None, port, 0).unwrap_err().to_string();
        assert!(error.starts_with(&format!("Could not listen on 0.0.0.0:{port}: ")), "{error}");
        assert!(listen(None, 0, 0).is_err());
    }
}

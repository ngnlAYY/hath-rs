//! 共用同一个本地端口的套接字：一个监听，其余的向外连。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use hath_resolve::lookup;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::origin;

/// 解析域名加上等对端接受连接，最多花这么久。
const CONNECT_LIMIT: Duration = Duration::from_secs(5);

/// 监听队列的长度，与 tokio 的 TcpListener::bind 相同。
const BACKLOG: u32 = 1024;

/// 连接让代理接走之后该怎么办。
const KEEP_OUT: &str = "hole punching needs direct connections, so keep this client out of the proxy \
     (--dscp marks its packets for a rule to tell them by)";

/// 大家共用的本地的那一头：地址（没有指定时是 0.0.0.0）、拴在哪块网卡上（None 是不拴）、
/// 端口，和从它出门的包带的 DSCP 标记（0 是不打）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct Local {
    pub(crate) address: Ipv4Addr,
    pub(crate) interface: Option<&'static str>,
    pub(crate) port: u16,
    pub(crate) dscp: u8,
}

fn socket(local: Local) -> io::Result<TcpSocket> {
    let socket = origin::tcp_on(local.interface)?;
    socket.set_reuseaddr(true)?;
    #[cfg(unix)]
    socket.set_reuseport(true)?;
    if local.dscp != 0 {
        // 标记占 TOS 那个字节的高六位。连接之前就打上，握手的包才带着它
        socket.set_tos_v4(u32::from(local.dscp) << 2)?;
    }
    socket.bind(SocketAddr::from((local.address, local.port)))?;
    Ok(socket)
}

/// 在端口上监听；端口为 0 时由系统挑一个。接进来的连接带着同样的标记。
pub(crate) fn listen(local: Local) -> io::Result<TcpListener> {
    socket(local)?.listen(BACKLOG)
}

/// 从这个本地端口连到 target。target 是“主机”或者“主机:端口”，没写端口时用 default_port。
/// 连接要是让代理接走了就不算数：那样出门的端口不是这一个，对端也不是 target。
pub(crate) async fn connect(
    local: Local,
    target: &str,
    default_port: u16,
) -> io::Result<TcpStream> {
    let connecting = async {
        let remote = resolve(target, default_port).await?;
        if made_up(remote.ip()) {
            return Err(io::Error::other(format!(
                "a proxy answers for {target} with the made-up address {}; {KEEP_OUT}",
                remote.ip()
            )));
        }
        let socket = socket(local)?;
        // 关闭时直接复位，不留 TIME_WAIT：紧接着还要从同一个端口再连到同一个地方
        socket.set_zero_linger()?;
        let stream = socket.connect(remote).await?;
        let local = stream.local_addr()?.ip();
        if made_up(local) {
            return Err(io::Error::other(format!(
                "the connection to {target} leaves through a proxy on this machine, from {local}; {KEEP_OUT}"
            )));
        }
        Ok(stream)
    };
    timeout(CONNECT_LIMIT, connecting).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// 198.18.0.0/15 里的地址：真的网络上没有这一段，代理软件拿它造假的解析结果（fake-ip），
/// 也拿它给自己的虚拟网卡配地址。
fn made_up(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if matches!(ip.octets(), [198, 18 | 19, ..]))
}

/// target 的地址：“主机”或者“主机:端口”，没写端口时用 default_port。映射是 IPv4 上的事，所以
/// 只要 IPv4 地址。
async fn resolve(target: &str, default_port: u16) -> io::Result<SocketAddr> {
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().map_err(|_| invalid_port())?),
        None => (target, default_port),
    };
    let found = lookup(host).await?.into_iter().next();
    found
        .map(|address| SocketAddr::from((address, port)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the host has no IPv4 address"))
}

fn invalid_port() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid port value")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_range_that_proxies_borrow_counts_as_made_up() {
        for ip in ["198.18.0.1", "198.18.255.255", "198.19.0.0", "198.19.255.254"] {
            assert!(made_up(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["198.17.255.255", "198.20.0.0", "192.168.18.1", "127.0.0.1", "::1"] {
            assert!(!made_up(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_target_carries_its_own_port_or_gets_the_usual_one() {
        let at = |port| SocketAddr::from(([192, 0, 2, 1], port));
        assert_eq!(resolve("192.0.2.1", 3478).await.unwrap(), at(3478));
        assert_eq!(resolve("192.0.2.1:19302", 3478).await.unwrap(), at(19302));

        let error = resolve("192.0.2.1:stun", 3478).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn a_made_up_address_is_turned_down_before_anything_is_sent() {
        let error = connect(anywhere(0), "198.18.0.1", 80).await.unwrap_err().to_string();
        assert!(error.contains("answers for 198.18.0.1 with the made-up address"), "{error}");
    }

    /// 哪个地址都行、哪块网卡都行的本地的那一头。
    fn anywhere(dscp: u8) -> Local {
        Local { address: Ipv4Addr::UNSPECIFIED, interface: None, port: 0, dscp }
    }

    /// 一条连好的连接上，TOS 那个字节现在的值。
    fn tos(stream: TcpStream) -> u32 {
        TcpSocket::from_std_stream(stream.into_std().unwrap()).tos_v4().unwrap()
    }

    #[tokio::test]
    async fn the_mark_is_on_what_goes_out_and_on_what_is_let_in() {
        let listener = listen(anywhere(10)).unwrap();
        let local = Local { port: listener.local_addr().unwrap().port(), ..anywhere(10) };
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let leaving = connect(local, &peer.local_addr().unwrap().to_string(), 80).await.unwrap();
        assert_eq!(tos(leaving), 40);

        let visitor = TcpStream::connect(("127.0.0.1", local.port)).await.unwrap();
        let (arrived, _) = listener.accept().await.unwrap();
        assert_eq!(tos(arrived), 40);
        assert_eq!(tos(visitor), 0);
    }

    #[tokio::test]
    async fn everything_stays_on_the_address_it_was_given() {
        let home = Ipv4Addr::new(127, 0, 0, 3);
        let listener = listen(Local { address: home, ..anywhere(0) }).unwrap();
        let local =
            Local { address: home, port: listener.local_addr().unwrap().port(), ..anywhere(0) };
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();

        connect(local, &peer.local_addr().unwrap().to_string(), 80).await.unwrap();
        let (_, seen) = peer.accept().await.unwrap();
        assert_eq!(seen, SocketAddr::from((home, local.port)));

        // 别的地址上没有人在听
        assert!(TcpStream::connect(("127.0.0.1", local.port)).await.is_err());
        TcpStream::connect((home, local.port)).await.unwrap();
    }

    /// 一条连好的连接拴在哪块网卡上。
    fn device(stream: TcpStream) -> Option<Vec<u8>> {
        TcpSocket::from_std_stream(stream.into_std().unwrap()).device().unwrap()
    }

    #[tokio::test]
    async fn everything_is_tied_to_the_interface_it_was_given() {
        let tied = Local { interface: Some("lo"), ..anywhere(0) };
        let listener = listen(tied).unwrap();
        let local = Local { port: listener.local_addr().unwrap().port(), ..tied };
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let leaving = connect(local, &peer.local_addr().unwrap().to_string(), 80).await.unwrap();
        assert_eq!(device(leaving), Some(b"lo".to_vec()));

        // 接进来的连接随监听的套接字
        let visitor = TcpStream::connect(("127.0.0.1", local.port)).await.unwrap();
        let (arrived, _) = listener.accept().await.unwrap();
        assert_eq!(device(arrived), Some(b"lo".to_vec()));
        assert_eq!(device(visitor), None);

        let nowhere = Local { interface: Some("no-such-nic0"), ..anywhere(0) };
        assert!(listen(nowhere).is_err());
    }
}

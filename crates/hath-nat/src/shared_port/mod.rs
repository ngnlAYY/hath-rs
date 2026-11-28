//! 共用同一个本地端口的套接字：一个监听，其余的向外连。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream, lookup_host};
use tokio::time::timeout;

/// 解析域名加上等对端接受连接，最多花这么久。
const CONNECT_LIMIT: Duration = Duration::from_secs(5);

/// 监听队列的长度，与 tokio 的 TcpListener::bind 相同。
const BACKLOG: u32 = 1024;

/// 连接让代理接走之后该怎么办。
const KEEP_OUT: &str =
    "hole punching needs direct connections, so keep this client out of the proxy";

fn socket(port: u16) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    #[cfg(unix)]
    socket.set_reuseport(true)?;
    socket.bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?;
    Ok(socket)
}

/// 在端口上监听；port 为 0 时由系统挑一个。
pub(crate) fn listen(port: u16) -> io::Result<TcpListener> {
    socket(port)?.listen(BACKLOG)
}

/// 从这个本地端口连到 target。target 是“主机”或者“主机:端口”，没写端口时用 default_port。
/// 连接要是让代理接走了就不算数：那样出门的端口不是这一个，对端也不是 target。
pub(crate) async fn connect(port: u16, target: &str, default_port: u16) -> io::Result<TcpStream> {
    let connecting = async {
        let remote = resolve(target, default_port).await?;
        if made_up(remote.ip()) {
            return Err(io::Error::other(format!(
                "a proxy answers for {target} with the made-up address {}; {KEEP_OUT}",
                remote.ip()
            )));
        }
        let socket = socket(port)?;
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

/// 映射是 IPv4 上的事，所以只要 IPv4 地址。
async fn resolve(target: &str, default_port: u16) -> io::Result<SocketAddr> {
    let found = if target.contains(':') {
        lookup_host(target).await?.find(SocketAddr::is_ipv4)
    } else {
        lookup_host((target, default_port)).await?.find(SocketAddr::is_ipv4)
    };
    found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the host has no IPv4 address"))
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
    async fn a_made_up_address_is_turned_down_before_anything_is_sent() {
        let error = connect(0, "198.18.0.1", 80).await.unwrap_err().to_string();
        assert!(error.contains("answers for 198.18.0.1 with the made-up address"), "{error}");
    }
}

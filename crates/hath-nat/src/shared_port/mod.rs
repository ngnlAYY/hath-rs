//! 共用同一个本地端口的套接字：一个监听，其余的向外连。

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream, lookup_host};
use tokio::time::timeout;

/// 解析域名加上等对端接受连接，最多花这么久。
const CONNECT_LIMIT: Duration = Duration::from_secs(5);

/// 监听队列的长度，与 tokio 的 TcpListener::bind 相同。
const BACKLOG: u32 = 1024;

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
pub(crate) async fn connect(port: u16, target: &str, default_port: u16) -> io::Result<TcpStream> {
    let connecting = async {
        let remote = resolve(target, default_port).await?;
        let socket = socket(port)?;
        // 关闭时直接复位，不留 TIME_WAIT：紧接着还要从同一个端口再连到同一个地方
        socket.set_zero_linger()?;
        socket.connect(remote).await
    };
    timeout(CONNECT_LIMIT, connecting)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// 映射是 IPv4 上的事，所以只要 IPv4 地址。
async fn resolve(target: &str, default_port: u16) -> io::Result<SocketAddr> {
    let found = if target.contains(':') {
        lookup_host(target).await?.find(SocketAddr::is_ipv4)
    } else {
        lookup_host((target, default_port))
            .await?
            .find(SocketAddr::is_ipv4)
    };
    found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the host has no IPv4 address"))
}

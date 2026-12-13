//! 共用同一本地端口的套接字（`SO_REUSEADDR`/`SO_REUSEPORT`）：监听与主动外连并行。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::nat::origin;
use crate::resolve::lookup;

const CONNECT_LIMIT: Duration = Duration::from_secs(5);
const BACKLOG: u32 = 1024;
const KEEP_OUT: &str = "hole punching needs direct connections, so keep this client out of the proxy \
     (--dscp marks its packets for a rule to tell them by)";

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
    socket.set_reuseport(true)?;
    if local.dscp != 0 {
        socket.set_tos_v4(u32::from(local.dscp) << 2)?;
    }
    socket.bind(SocketAddr::from((local.address, local.port)))?;
    Ok(socket)
}

/// 在 `local` 上监听，连同端口已定下来的 `local` 一起返回。
pub(crate) fn listen(local: Local) -> io::Result<(TcpListener, Local)> {
    let listener = socket(local)?.listen(BACKLOG)?;
    let port = listener.local_addr()?.port();
    Ok((listener, Local { port, ..local }))
}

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
        socket.set_zero_linger()?;
        let stream = socket.connect(remote).await?;
        let local_ip = stream.local_addr()?.ip();
        if made_up(local_ip) {
            return Err(io::Error::other(format!(
                "the connection to {target} leaves through a proxy on this machine, from {local_ip}; {KEEP_OUT}"
            )));
        }
        Ok(stream)
    };
    timeout(CONNECT_LIMIT, connecting).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

fn made_up(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if matches!(ip.octets(), [198, 18 | 19, ..]))
}

async fn resolve(target: &str, default_port: u16) -> io::Result<SocketAddr> {
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port value"))?,
        ),
        None => (target, default_port),
    };
    lookup(host)
        .await?
        .into_iter()
        .next()
        .map(|address| SocketAddr::from((address, port)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the host has no IPv4 address"))
}

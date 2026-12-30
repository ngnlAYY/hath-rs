//! 建一条出门的 TCP 连接：解析名字，打上标记，连上（只走 IPv4）。

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use tokio::net::{TcpSocket, TcpStream};

use crate::resolve::{Dns, lookup};

/// 出门的连接在本机的这一头，和要连的名字问谁。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Local {
    pub(crate) address: Option<Ipv4Addr>,
    pub(crate) interface: Option<&'static str>,
    pub(crate) dscp: u8,
    pub(crate) dns: Dns,
}

/// 连到 `host:port`。名字有几个 IPv4 地址就挨个试，直到连上一个。
pub(crate) async fn dial(host: &str, port: u16, local: Local) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the host has no IPv4 address");
    for address in lookup(host, local.dns).await? {
        match connect(SocketAddrV4::new(address, port), local).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn connect(address: SocketAddrV4, local: Local) -> io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    if local.dscp != 0 {
        socket.set_tos_v4(u32::from(local.dscp) << 2)?;
    }
    if let Some(interface) = local.interface {
        socket.bind_device(Some(interface.as_bytes()))?;
    }
    if let Some(from) = local.address {
        socket.bind(SocketAddrV4::new(from, 0).into())?;
    }
    let stream = socket.connect(address.into()).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

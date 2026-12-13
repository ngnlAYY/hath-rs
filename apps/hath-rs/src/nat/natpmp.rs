//! NAT-PMP（RFC 6886）客户端：向网关请求端口映射与外网地址查询。

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::time::timeout;

use crate::nat::forward::Protocol;
use crate::nat::origin::Origin;

pub(crate) const PORT: u16 = 5351;
const VERSION: u8 = 0;
const REPLY: u8 = 0x80;
const ADDRESS: u8 = 0;
const FIRST_WAIT: Duration = Duration::from_millis(250);
const ATTEMPTS: u32 = 3;
/// 结果码 1 到 5 的含义。
const REFUSALS: [&str; 5] = [
    "unsupported version",
    "not authorized; port mapping may be turned off on the gateway",
    "network failure; the gateway may have no address of its own yet",
    "out of resources",
    "unsupported operation",
];

pub(crate) async fn map(
    origin: Origin,
    gateway: SocketAddrV4,
    protocol: Protocol,
    port: u16,
    lifetime: u32,
) -> Result<Duration, String> {
    let (external, lifetime) = ask(origin, gateway, protocol, port, port, lifetime).await?;
    if external != port {
        let _ = unmap(origin, gateway, protocol, port).await;
        return Err(format!("the gateway offered port {external} instead"));
    }
    if lifetime == 0 {
        return Err("the gateway granted the mapping for no time at all".to_owned());
    }
    Ok(Duration::from_secs(lifetime.into()))
}

pub(crate) async fn unmap(
    origin: Origin,
    gateway: SocketAddrV4,
    protocol: Protocol,
    port: u16,
) -> Result<(), String> {
    ask(origin, gateway, protocol, port, 0, 0).await.map(drop)
}

pub(crate) async fn outer_address(
    origin: Origin,
    gateway: SocketAddrV4,
) -> Result<Ipv4Addr, String> {
    let reply = exchange(origin, gateway, &[VERSION, ADDRESS]).await?;
    let [_, _, _, _, a0, a1, a2, a3] = reply[..] else {
        return Err("the answer is truncated".to_owned());
    };
    Ok(Ipv4Addr::new(a0, a1, a2, a3))
}

/// 请求映射（`lifetime` 为 0 时是撤销），返回网关给的外部端口与租期秒数。
async fn ask(
    origin: Origin,
    gateway: SocketAddrV4,
    protocol: Protocol,
    internal: u16,
    external: u16,
    lifetime: u32,
) -> Result<(u16, u32), String> {
    let operation = match protocol {
        Protocol::Udp => 1,
        Protocol::Tcp => 2,
    };
    let mut request = [VERSION, operation, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    request[4..6].copy_from_slice(&internal.to_be_bytes());
    request[6..8].copy_from_slice(&external.to_be_bytes());
    request[8..].copy_from_slice(&lifetime.to_be_bytes());
    let reply = exchange(origin, gateway, &request).await?;
    let [_, _, _, _, i0, i1, e0, e1, l0, l1, l2, l3] = reply[..] else {
        return Err("the answer is truncated".to_owned());
    };
    if u16::from_be_bytes([i0, i1]) != internal {
        return Err("the answer is for another port".to_owned());
    }
    Ok((u16::from_be_bytes([e0, e1]), u32::from_be_bytes([l0, l1, l2, l3])))
}

/// 发出请求（没有答复就加倍等待重发），校验答复的版本、操作码与结果码，返回其后的部分。
async fn exchange(
    origin: Origin,
    gateway: SocketAddrV4,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let mut reply = [0; 64];
    let received = async {
        let socket = origin.udp().await?;
        socket.connect(gateway).await?;
        let mut wait = FIRST_WAIT;
        for _ in 0..ATTEMPTS {
            socket.send(request).await?;
            if let Ok(received) = timeout(wait, socket.recv(&mut reply)).await {
                return received;
            }
            wait *= 2;
        }
        Err(io::ErrorKind::TimedOut.into())
    };
    let len = received.await.map_err(|error| format!("no answer from {gateway}: {error}"))?;
    let &[VERSION, answered, r0, r1, ref rest @ ..] = &reply[..len] else {
        return Err("the answer is not NAT-PMP".to_owned());
    };
    if answered != REPLY | request[1] {
        return Err("the answer is not for this request".to_owned());
    }
    match u16::from_be_bytes([r0, r1]) {
        0 => Ok(rest.to_vec()),
        result => Err(match REFUSALS.get(usize::from(result) - 1) {
            Some(reason) => format!("the gateway refused: {reason}"),
            None => format!("the gateway refused: result code {result}"),
        }),
    }
}
